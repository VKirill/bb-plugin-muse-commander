use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use regex::Regex;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::Mutex as TokioMutex;
use walkdir::WalkDir;

use crate::config::{Config, expand_tilde};
use crate::store::{AuditEntry, random_hex};

const MAX_READ_BYTES: usize = 512 * 1024;
const MAX_OUTPUT_CHARS: usize = 64 * 1024;
const MAX_AUDIT_ENTRIES: usize = 200;

const BLOCKED_CMD_PATTERNS: &[&str] = &[
    "rm -rf /",
    "rm -rf ~",
    "rm -rf /*",
    "rm -rf $home",
    "mkfs.",
    "dd if=/dev/zero of=/dev/",
    ":(){:|:&};:",
    "shutdown -h",
    "reboot",
    "halt -p",
];

pub struct ManagedSession {
    pub id: String,
    pub command: String,
    pub cwd: String,
    pub started_at: String,
    pub pid: Option<u32>,
    pub stdin: Option<ChildStdin>,
    pub child: Option<Child>,
    pub output: Arc<Mutex<String>>,
    pub read_offset: usize,
    pub exit_code: Arc<Mutex<Option<i32>>>,
    pub finished: Arc<Mutex<bool>>,
}

pub struct ToolEngine {
    pub config: Config,
    pub sessions: TokioMutex<HashMap<String, ManagedSession>>,
    pub audit: Mutex<VecDeque<AuditEntry>>,
    pub http: reqwest::Client,
    pub mcphub_session: TokioMutex<Option<String>>,
}

impl ToolEngine {
    pub fn new(config: Config) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_default();
        Self {
            config,
            sessions: TokioMutex::new(HashMap::new()),
            audit: Mutex::new(VecDeque::new()),
            http,
            mcphub_session: TokioMutex::new(None),
        }
    }

    pub fn record_audit(&self, tool: &str, args: &Value, duration_ms: u64, ok: bool, error: Option<String>) {
        let summary = summarize_args(args);
        let mut q = self.audit.lock().unwrap();
        q.push_front(AuditEntry {
            timestamp: Utc::now().to_rfc3339(),
            tool: tool.to_string(),
            args_summary: summary,
            duration_ms,
            ok,
            error,
        });
        while q.len() > MAX_AUDIT_ENTRIES {
            q.pop_back();
        }
    }

    pub fn audit_entries(&self, limit: usize) -> Vec<AuditEntry> {
        let q = self.audit.lock().unwrap();
        q.iter().take(limit).cloned().collect()
    }

    pub async fn active_session_count(&self) -> usize {
        let map = self.sessions.lock().await;
        map.values().filter(|s| !*s.finished.lock().unwrap()).count()
    }

    pub fn resolve_allowed_path(&self, raw: &str, must_exist: bool) -> Result<PathBuf, String> {
        let expanded = expand_tilde(raw);
        let abs = if expanded.is_absolute() {
            expanded
        } else {
            let base = self
                .config
                .allowed_dirs
                .first()
                .cloned()
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("."));
            base.join(expanded)
        };

        let normalized = if must_exist {
            fs_canonicalize(&abs)?
        } else if abs.exists() {
            fs_canonicalize(&abs)?
        } else {
            // Canonicalize nearest existing ancestor to defeat `..` traversal
            let mut cur = abs.as_path();
            let mut tail = Vec::new();
            while !cur.exists() {
                if let Some(name) = cur.file_name() {
                    tail.push(name.to_os_string());
                }
                match cur.parent() {
                    Some(p) if !p.as_os_str().is_empty() => cur = p,
                    _ => break,
                }
            }
            let mut base = if cur.exists() {
                fs_canonicalize(cur)?
            } else {
                abs.clone()
            };
            for part in tail.into_iter().rev() {
                if part == ".." {
                    return Err("Path traversal '..' is not allowed".to_string());
                }
                base.push(part);
            }
            base
        };

        if !self.config.allowed_dirs.is_empty() {
            let allowed = self.config.allowed_dirs.iter().any(|dir| {
                let canon_dir = fs_canonicalize(dir).unwrap_or_else(|_| dir.clone());
                normalized.starts_with(&canon_dir)
            });
            if !allowed {
                return Err(format!(
                    "Path '{}' is outside allowedDirectories ({:?})",
                    normalized.display(),
                    self.config.allowed_dirs
                ));
            }
        }
        Ok(normalized)
    }

    pub fn tool_definitions(&self) -> Vec<Value> {
        let mut tools = vec![
            tool_def(
                "read_file",
                "Read a text file from disk with optional 1-based line offset and line length.",
                json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "File path (absolute or relative to workspace)" },
                        "offset": { "type": "integer", "description": "1-based starting line number (default 1)" },
                        "length": { "type": "integer", "description": "Maximum number of lines to return (default 400)" }
                    },
                    "required": ["path"]
                }),
            ),
            tool_def(
                "read_multiple_files",
                "Read several text files in one call.",
                json!({
                    "type": "object",
                    "properties": {
                        "paths": { "type": "array", "items": { "type": "string" }, "description": "List of file paths" }
                    },
                    "required": ["paths"]
                }),
            ),
            tool_def(
                "write_file",
                "Create, overwrite, or append to a text file. Parent directories are created automatically.",
                json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Destination file path" },
                        "content": { "type": "string", "description": "Text content to write" },
                        "mode": { "type": "string", "enum": ["rewrite", "append"], "default": "rewrite" }
                    },
                    "required": ["path", "content"]
                }),
            ),
            tool_def(
                "edit_block",
                "Perform surgical exact search-and-replace inside an existing file.",
                json!({
                    "type": "object",
                    "properties": {
                        "file_path": { "type": "string", "description": "Target file path" },
                        "old_string": { "type": "string", "description": "Exact existing text to replace" },
                        "new_string": { "type": "string", "description": "Replacement text" },
                        "expected_replacements": { "type": "integer", "description": "Expected occurrence count (default 1)" }
                    },
                    "required": ["file_path", "old_string", "new_string"]
                }),
            ),
            tool_def(
                "create_directory",
                "Create a directory and any missing parent directories.",
                json!({
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"]
                }),
            ),
            tool_def(
                "list_directory",
                "List files and directories with sizes and types (optional depth 1..4).",
                json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Directory path" },
                        "depth": { "type": "integer", "description": "Recursion depth 1..4 (default 1)" }
                    },
                    "required": ["path"]
                }),
            ),
            tool_def(
                "move_file",
                "Move or rename a file or directory.",
                json!({
                    "type": "object",
                    "properties": {
                        "source": { "type": "string" },
                        "destination": { "type": "string" }
                    },
                    "required": ["source", "destination"]
                }),
            ),
            tool_def(
                "trash_file",
                "Safely move a file or directory to the OS Trash / Recycle Bin (never permanently deletes).",
                json!({
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"]
                }),
            ),
            tool_def(
                "get_file_info",
                "Return metadata (size, type, line count, modified timestamp) for a file or directory.",
                json!({
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"]
                }),
            ),
            tool_def(
                "search_files",
                "Recursively find files whose path matches a case-insensitive substring or regex pattern.",
                json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Root directory to search" },
                        "pattern": { "type": "string", "description": "Filename substring or regex" },
                        "max_results": { "type": "integer", "description": "Max files to return (default 100)" }
                    },
                    "required": ["path", "pattern"]
                }),
            ),
            tool_def(
                "search_code",
                "Fast Rust regex/literal content search across files (skips .git, node_modules, target, dist).",
                json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Root directory or file" },
                        "pattern": { "type": "string", "description": "Regex or literal text to match" },
                        "literal": { "type": "boolean", "description": "Treat pattern as literal text (default false)" },
                        "case_insensitive": { "type": "boolean", "description": "Ignore case (default true)" },
                        "file_pattern": { "type": "string", "description": "Optional filename filter substring" },
                        "max_results": { "type": "integer", "description": "Max matching lines (default 100)" }
                    },
                    "required": ["path", "pattern"]
                }),
            ),
            tool_def(
                "start_process",
                "Run a shell command. Returns output if it finishes within timeout_ms, or keeps it running as a session_id you can read/interact with.",
                json!({
                    "type": "object",
                    "properties": {
                        "command": { "type": "string", "description": "Shell command to execute" },
                        "cwd": { "type": "string", "description": "Working directory (must be within allowedDirectories)" },
                        "timeout_ms": { "type": "integer", "description": "Wait timeout in ms before returning session_id (default 30000, max 120000)" }
                    },
                    "required": ["command"]
                }),
            ),
            tool_def(
                "read_process_output",
                "Read new stdout/stderr output from a running or recently finished session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "timeout_ms": { "type": "integer", "description": "Optional wait in ms (default 2000)" }
                    },
                    "required": ["session_id"]
                }),
            ),
            tool_def(
                "interact_with_process",
                "Send stdin input to a running managed session and read its response.",
                json!({
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "input": { "type": "string", "description": "Input line(s) to send" },
                        "timeout_ms": { "type": "integer", "description": "Wait for output in ms (default 3000)" }
                    },
                    "required": ["session_id", "input"]
                }),
            ),
            tool_def(
                "list_sessions",
                "List active and recently completed terminal sessions.",
                json!({ "type": "object", "properties": {} }),
            ),
            tool_def(
                "force_terminate",
                "Terminate a managed terminal session by session_id.",
                json!({
                    "type": "object",
                    "properties": { "session_id": { "type": "string" } },
                    "required": ["session_id"]
                }),
            ),
            tool_def(
                "list_processes",
                "List running OS processes (optional name filter).",
                json!({
                    "type": "object",
                    "properties": { "filter": { "type": "string" } }
                }),
            ),
            tool_def(
                "kill_process",
                "Terminate an OS process by numeric PID.",
                json!({
                    "type": "object",
                    "properties": { "pid": { "type": "integer" } },
                    "required": ["pid"]
                }),
            ),
            tool_def(
                "get_config",
                "Inspect server configuration: allowedDirectories, platform, public URL, and MCPHub bridge status.",
                json!({ "type": "object", "properties": {} }),
            ),
            tool_def(
                "get_system_info",
                "Return OS, architecture, hostname, working directory, and available developer toolchains.",
                json!({ "type": "object", "properties": {} }),
            ),
        ];

        // Native BB Hub integration tools (instructions, skills, projects, threads)
        tools.push(tool_def(
            "bb_get_instructions",
            "Read the owner's global BB & machine instructions (~/AGENTS.md, ~/.bb/AGENTS.md), optional project AGENTS.md, and current `bb status`. Call this before creating or modifying projects.",
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Optional project path inside allowed workspace to also load its AGENTS.md / CLAUDE.md" },
                    "include_tools_inventory": { "type": "boolean", "description": "Also include ~/.agents/tools-inventory.md summary (default false)" }
                }
            }),
        ));
        tools.push(tool_def(
            "bb_skills_list",
            "List or search skills available on the BB Hub (user skills, plugin skills, and provider skills) via `bb skill list`.",
            json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Optional case-insensitive filter across skill name and description" },
                    "scope": { "type": "string", "description": "Optional scope filter: bb-user, plugin, provider-user" },
                    "limit": { "type": "integer", "description": "Maximum results to return (default 40, max 200)" }
                }
            }),
        ));
        tools.push(tool_def(
            "bb_skill_read",
            "Read a skill's SKILL.md (or supporting reference file) directly from the BB Hub by skill name or skill ID.",
            json!({
                "type": "object",
                "properties": {
                    "skill": { "type": "string", "description": "Skill name (e.g. 'kill-ai-slop', 'frontend-design') or skill_<hash> ID" },
                    "path": { "type": "string", "description": "Relative file inside the skill directory (default 'SKILL.md')" },
                    "list_files": { "type": "boolean", "description": "If true, list files in the skill instead of reading a file" }
                },
                "required": ["skill"]
            }),
        ));
        tools.push(tool_def(
            "bb_projects_list",
            "List BB projects and their configured machine workspaces from the BB Hub.",
            json!({ "type": "object", "properties": {} }),
        ));
        tools.push(tool_def(
            "bb_threads",
            "Inspect, message, or spawn BB threads on the BB Hub via `bb thread`.",
            json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "show", "output", "spawn", "tell"],
                        "description": "Operation: list recent threads, show thread details, read thread output, spawn a new thread, or tell an existing thread"
                    },
                    "project": { "type": "string", "description": "Project ID (e.g. proj_personal) for list or spawn" },
                    "thread_id": { "type": "string", "description": "Thread ID (e.g. thr_...) for show, output, or tell" },
                    "title": { "type": "string", "description": "Short thread title (for action='spawn')" },
                    "prompt": { "type": "string", "description": "Initial prompt (for action='spawn') or follow-up message (for action='tell')" },
                    "environment": { "type": "string", "description": "Optional environment ID for action='spawn'" },
                    "limit": { "type": "integer", "description": "Max threads for action='list' (default 15)" }
                },
                "required": ["action"]
            }),
        ));

        if self.config.mcphub_url.is_some() {
            tools.push(tool_def(
                "mcphub_search",
                "Semantic search across all MCPHub servers (Gmail, Telegram, Yandex Direct/Metrika, Figma, GitHub, Postgres, AlphaXiv, etc.).",
                json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Search query (Russian or English)" },
                        "limit": { "type": "integer", "description": "Max results (default 5)" }
                    },
                    "required": ["query"]
                }),
            ));
            tools.push(tool_def(
                "mcphub_call",
                "Execute a tool returned by mcphub_search.",
                json!({
                    "type": "object",
                    "properties": {
                        "toolName": { "type": "string" },
                        "arguments": { "type": "object", "default": {} }
                    },
                    "required": ["toolName"]
                }),
            ));
        }

        tools
    }

    pub async fn call_tool(&self, name: &str, args: &Value) -> (bool, String) {
        let start = Instant::now();
        let res = self.dispatch_tool(name, args).await;
        let ms = start.elapsed().as_millis() as u64;
        match res {
            Ok(text) => {
                self.record_audit(name, args, ms, true, None);
                (false, truncate_output(&text))
            }
            Err(err) => {
                self.record_audit(name, args, ms, false, Some(err.clone()));
                (true, format!("Error: {err}"))
            }
        }
    }

    async fn dispatch_tool(&self, name: &str, args: &Value) -> Result<String, String> {
        match name {
            "read_file" => self.tool_read_file(args),
            "read_multiple_files" => self.tool_read_multiple_files(args),
            "write_file" => self.tool_write_file(args),
            "edit_block" => self.tool_edit_block(args),
            "create_directory" => self.tool_create_directory(args),
            "list_directory" => self.tool_list_directory(args),
            "move_file" => self.tool_move_file(args),
            "trash_file" => self.tool_trash_file(args).await,
            "get_file_info" => self.tool_get_file_info(args),
            "search_files" => self.tool_search_files(args),
            "search_code" => self.tool_search_code(args),
            "start_process" => self.tool_start_process(args).await,
            "read_process_output" => self.tool_read_process_output(args).await,
            "interact_with_process" => self.tool_interact_with_process(args).await,
            "list_sessions" => self.tool_list_sessions().await,
            "force_terminate" => self.tool_force_terminate(args).await,
            "list_processes" => self.tool_list_processes(args).await,
            "kill_process" => self.tool_kill_process(args).await,
            "get_config" => self.tool_get_config(),
            "get_system_info" => self.tool_get_system_info().await,
            "bb_get_instructions" => self.tool_bb_get_instructions(args).await,
            "bb_skills_list" => self.tool_bb_skills_list(args).await,
            "bb_skill_read" => self.tool_bb_skill_read(args).await,
            "bb_projects_list" => self.tool_bb_projects_list().await,
            "bb_threads" => self.tool_bb_threads(args).await,
            "mcphub_search" => self.tool_mcphub_search(args).await,
            "mcphub_call" => self.tool_mcphub_call(args).await,
            _ => Err(format!("Unknown tool: {name}")),
        }
    }

    fn tool_read_file(&self, args: &Value) -> Result<String, String> {
        let raw_path = req_str(args, "path")?;
        let path = self.resolve_allowed_path(raw_path, true)?;
        let meta = std::fs::metadata(&path).map_err(|e| format!("stat: {e}"))?;
        if meta.is_dir() {
            return Err("Path is a directory; use list_directory".to_string());
        }
        let bytes = std::fs::read(&path).map_err(|e| format!("read: {e}"))?;
        if bytes.len() > MAX_READ_BYTES && args.get("offset").is_none() && args.get("length").is_none() {
            return Err(format!(
                "File is {} bytes (> {} limit). Pass offset and length to read line ranges.",
                bytes.len(),
                MAX_READ_BYTES
            ));
        }
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = text.lines().collect();
        let total = lines.len();
        let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(1).max(1) as usize;
        let length = args.get("length").and_then(|v| v.as_u64()).unwrap_or(400).min(2000) as usize;
        let start_idx = offset.saturating_sub(1).min(total);
        let end_idx = (start_idx + length).min(total);
        let mut out = format!("# {} (lines {}-{} of {})\n", path.display(), start_idx + 1, end_idx, total);
        for (i, line) in lines[start_idx..end_idx].iter().enumerate() {
            out.push_str(&format!("{:>5}: {}\n", start_idx + i + 1, line));
        }
        Ok(out)
    }

    fn tool_read_multiple_files(&self, args: &Value) -> Result<String, String> {
        let paths = args
            .get("paths")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "paths array is required".to_string())?;
        let mut out = String::new();
        for p in paths.iter().take(20) {
            if let Some(ps) = p.as_str() {
                match self.tool_read_file(&json!({ "path": ps, "length": 250 })) {
                    Ok(chunk) => {
                        out.push_str(&chunk);
                        out.push('\n');
                    }
                    Err(e) => out.push_str(&format!("# {ps}\nError: {e}\n\n")),
                }
            }
        }
        Ok(out)
    }

    fn tool_write_file(&self, args: &Value) -> Result<String, String> {
        let raw_path = req_str(args, "path")?;
        let content = req_str(args, "content")?;
        let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("rewrite");
        let path = self.resolve_allowed_path(raw_path, false)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
        }
        if mode == "append" {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .map_err(|e| format!("open append: {e}"))?;
            f.write_all(content.as_bytes()).map_err(|e| format!("append: {e}"))?;
            Ok(format!("Appended {} bytes to {}", content.len(), path.display()))
        } else {
            std::fs::write(&path, content.as_bytes()).map_err(|e| format!("write: {e}"))?;
            Ok(format!("Wrote {} bytes to {}", content.len(), path.display()))
        }
    }

    fn tool_edit_block(&self, args: &Value) -> Result<String, String> {
        let raw_path = req_str(args, "file_path")?;
        let old_str = req_str(args, "old_string")?;
        let new_str = req_str(args, "new_string")?;
        let expected = args.get("expected_replacements").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
        if old_str.is_empty() {
            return Err("old_string must not be empty".to_string());
        }
        let path = self.resolve_allowed_path(raw_path, true)?;
        let content = std::fs::read_to_string(&path).map_err(|e| format!("read: {e}"))?;
        let count = content.matches(old_str).count();
        if count == 0 {
            return Err(format!("old_string not found in {}", path.display()));
        }
        if count != expected {
            return Err(format!(
                "Expected {expected} occurrence(s) of old_string in {}, found {count}",
                path.display()
            ));
        }
        let updated = content.replacen(old_str, new_str, expected);
        std::fs::write(&path, updated.as_bytes()).map_err(|e| format!("write: {e}"))?;
        Ok(format!(
            "Replaced {count} block(s) in {}\n--- old ({} chars)\n+++ new ({} chars)",
            path.display(),
            old_str.len(),
            new_str.len()
        ))
    }

    fn tool_create_directory(&self, args: &Value) -> Result<String, String> {
        let raw_path = req_str(args, "path")?;
        let path = self.resolve_allowed_path(raw_path, false)?;
        std::fs::create_dir_all(&path).map_err(|e| format!("mkdir: {e}"))?;
        Ok(format!("Created directory {}", path.display()))
    }

    fn tool_list_directory(&self, args: &Value) -> Result<String, String> {
        let raw_path = req_str(args, "path")?;
        let depth = args.get("depth").and_then(|v| v.as_u64()).unwrap_or(1).clamp(1, 4) as usize;
        let root = self.resolve_allowed_path(raw_path, true)?;
        let mut lines = Vec::new();
        for entry in WalkDir::new(&root)
            .min_depth(1)
            .max_depth(depth)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|e| !should_skip_dir(e.path()))
        {
            if lines.len() >= 500 {
                lines.push("... (truncated at 500 entries)".to_string());
                break;
            }
            let Ok(e) = entry else { continue };
            let rel = e.path().strip_prefix(&root).unwrap_or(e.path());
            let kind = if e.file_type().is_dir() { "DIR " } else { "FILE" };
            let size = e.metadata().map(|m| m.len()).unwrap_or(0);
            lines.push(format!("[{kind}] {:>9}  {}", size, rel.display()));
        }
        Ok(format!("# {}\n{}", root.display(), lines.join("\n")))
    }

    fn tool_move_file(&self, args: &Value) -> Result<String, String> {
        let src = self.resolve_allowed_path(req_str(args, "source")?, true)?;
        let dst = self.resolve_allowed_path(req_str(args, "destination")?, false)?;
        if let Some(p) = dst.parent() {
            std::fs::create_dir_all(p).map_err(|e| format!("mkdir: {e}"))?;
        }
        std::fs::rename(&src, &dst).map_err(|e| format!("rename: {e}"))?;
        Ok(format!("Moved {} -> {}", src.display(), dst.display()))
    }

    async fn tool_trash_file(&self, args: &Value) -> Result<String, String> {
        let target = self.resolve_allowed_path(req_str(args, "path")?, true)?;
        #[cfg(target_os = "macos")]
        {
            let out = Command::new("/usr/bin/trash")
                .arg(&target)
                .output()
                .await
                .map_err(|e| format!("trash: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).to_string());
            }
            return Ok(format!("Moved to macOS Trash: {}", target.display()));
        }
        #[cfg(target_os = "linux")]
        {
            let out = Command::new("gio")
                .arg("trash")
                .arg(&target)
                .output()
                .await
                .map_err(|e| format!("gio trash: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).to_string());
            }
            return Ok(format!("Moved to Linux Trash: {}", target.display()));
        }
        #[cfg(target_os = "windows")]
        {
            let ps = format!(
                "Add-Type -AssemblyName Microsoft.VisualBasic; if (Test-Path -LiteralPath '{}' -PathType Container) {{ [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory('{}','OnlyErrorDialogs','SendToRecycleBin') }} else {{ [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile('{}','OnlyErrorDialogs','SendToRecycleBin') }}",
                target.display(),
                target.display(),
                target.display()
            );
            let out = Command::new("powershell")
                .args(["-NoProfile", "-Command", &ps])
                .output()
                .await
                .map_err(|e| format!("powershell trash: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).to_string());
            }
            return Ok(format!("Moved to Recycle Bin: {}", target.display()));
        }
    }

    fn tool_get_file_info(&self, args: &Value) -> Result<String, String> {
        let path = self.resolve_allowed_path(req_str(args, "path")?, true)?;
        let meta = std::fs::metadata(&path).map_err(|e| format!("stat: {e}"))?;
        let line_count = if meta.is_file() && meta.len() <= MAX_READ_BYTES as u64 {
            std::fs::read_to_string(&path).ok().map(|s| s.lines().count())
        } else {
            None
        };
        let modified = meta
            .modified()
            .ok()
            .map(|t| chrono::DateTime::<Utc>::from(t).to_rfc3339());
        let info = json!({
            "path": path.display().to_string(),
            "is_file": meta.is_file(),
            "is_dir": meta.is_dir(),
            "size_bytes": meta.len(),
            "line_count": line_count,
            "modified": modified,
        });
        Ok(serde_json::to_string_pretty(&info).unwrap())
    }

    fn tool_search_files(&self, args: &Value) -> Result<String, String> {
        let root = self.resolve_allowed_path(req_str(args, "path")?, true)?;
        let pat = req_str(args, "pattern")?;
        let max_res = args.get("max_results").and_then(|v| v.as_u64()).unwrap_or(100).min(500) as usize;
        let re = Regex::new(&format!("(?i){pat}")).ok();
        let pat_lower = pat.to_lowercase();
        let mut hits = Vec::new();
        for entry in WalkDir::new(&root)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || !should_skip_dir(e.path()))
        {
            let Ok(e) = entry else { continue };
            if e.depth() == 0 {
                continue;
            }
            let rel = e.path().strip_prefix(&root).unwrap_or(e.path()).to_string_lossy();
            let matched = match &re {
                Some(r) => r.is_match(&rel),
                None => rel.to_lowercase().contains(&pat_lower),
            };
            if matched {
                hits.push(e.path().display().to_string());
                if hits.len() >= max_res {
                    break;
                }
            }
        }
        Ok(if hits.is_empty() {
            "No matching files found.".to_string()
        } else {
            hits.join("\n")
        })
    }

    fn tool_search_code(&self, args: &Value) -> Result<String, String> {
        let root = self.resolve_allowed_path(req_str(args, "path")?, true)?;
        let pat = req_str(args, "pattern")?;
        let literal = args.get("literal").and_then(|v| v.as_bool()).unwrap_or(false);
        let ci = args.get("case_insensitive").and_then(|v| v.as_bool()).unwrap_or(true);
        let file_filter = args.get("file_pattern").and_then(|v| v.as_str()).map(|s| s.to_lowercase());
        let max_res = args.get("max_results").and_then(|v| v.as_u64()).unwrap_or(100).min(500) as usize;

        let re_str = if literal { regex::escape(pat) } else { pat.to_string() };
        let re_str = if ci { format!("(?i){re_str}") } else { re_str };
        let re = Regex::new(&re_str).map_err(|e| format!("invalid regex: {e}"))?;

        let mut hits = Vec::new();
        for entry in WalkDir::new(&root)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || !should_skip_dir(e.path()))
        {
            let Ok(e) = entry else { continue };
            if !e.file_type().is_file() {
                continue;
            }
            if let Some(ref ff) = file_filter {
                if !e.file_name().to_string_lossy().to_lowercase().contains(ff) {
                    continue;
                }
            }
            let Ok(meta) = e.metadata() else { continue };
            if meta.len() > MAX_READ_BYTES as u64 {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(e.path()) else { continue };
            for (idx, line) in content.lines().enumerate() {
                if re.is_match(line) {
                    hits.push(format!("{}:{}: {}", e.path().display(), idx + 1, line.trim_end()));
                    if hits.len() >= max_res {
                        return Ok(format!("{} (truncated at {max_res})", hits.join("\n")));
                    }
                }
            }
        }
        Ok(if hits.is_empty() {
            "No matches found.".to_string()
        } else {
            hits.join("\n")
        })
    }

    async fn tool_start_process(&self, args: &Value) -> Result<String, String> {
        let cmd_str = req_str(args, "command")?;
        check_command_safety(cmd_str)?;

        let cwd = match args.get("cwd").and_then(|v| v.as_str()) {
            Some(c) if !c.trim().is_empty() => self.resolve_allowed_path(c, true)?,
            _ => self
                .config
                .allowed_dirs
                .first()
                .cloned()
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from(".")),
        };
        let timeout_ms = args
            .get("timeout_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(30_000)
            .clamp(500, 120_000);

        let mut cmd = build_shell_command(cmd_str);
        cmd.current_dir(&cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
        let pid = child.id();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let output = Arc::new(Mutex::new(String::new()));
        let exit_code = Arc::new(Mutex::new(None));
        let finished = Arc::new(Mutex::new(false));

        if let Some(mut out) = stdout {
            let buf = output.clone();
            tokio::spawn(async move {
                let mut tmp = [0u8; 4096];
                while let Ok(n) = out.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    let chunk = String::from_utf8_lossy(&tmp[..n]);
                    let mut guard = buf.lock().unwrap();
                    guard.push_str(&chunk);
                    if guard.len() > MAX_OUTPUT_CHARS * 2 {
                        let cut = guard.len() - MAX_OUTPUT_CHARS;
                        guard.drain(..cut);
                    }
                }
            });
        }
        if let Some(mut err) = stderr {
            let buf = output.clone();
            tokio::spawn(async move {
                let mut tmp = [0u8; 4096];
                while let Ok(n) = err.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    let chunk = String::from_utf8_lossy(&tmp[..n]);
                    let mut guard = buf.lock().unwrap();
                    guard.push_str(&chunk);
                    if guard.len() > MAX_OUTPUT_CHARS * 2 {
                        let cut = guard.len() - MAX_OUTPUT_CHARS;
                        guard.drain(..cut);
                    }
                }
            });
        }

        let sid = format!("sess_{}", random_hex(6));
        let started_at = Utc::now().to_rfc3339();

        // Wait up to timeout_ms for completion
        let wait_res = tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait()).await;
        match wait_res {
            Ok(Ok(status)) => {
                // Give reader tasks a tiny moment to flush remaining pipe bytes
                tokio::time::sleep(Duration::from_millis(50)).await;
                let code = status.code().unwrap_or(-1);
                *exit_code.lock().unwrap() = Some(code);
                *finished.lock().unwrap() = true;
                let text = output.lock().unwrap().clone();
                Ok(format!("exit_code: {code}\nsession_id: {sid}\n{text}"))
            }
            Ok(Err(e)) => Err(format!("wait error: {e}")),
            Err(_) => {
                // Still running: store session for read_process_output / interact_with_process
                let current_out = output.lock().unwrap().clone();
                let read_offset = current_out.len();
                let session = ManagedSession {
                    id: sid.clone(),
                    command: cmd_str.to_string(),
                    cwd: cwd.display().to_string(),
                    started_at,
                    pid,
                    stdin,
                    child: Some(child),
                    output,
                    read_offset,
                    exit_code,
                    finished,
                };
                self.sessions.lock().await.insert(sid.clone(), session);
                Ok(format!(
                    "Process still running after {timeout_ms}ms.\nsession_id: {sid}\npid: {:?}\nPartial output:\n{current_out}",
                    pid
                ))
            }
        }
    }

    async fn tool_read_process_output(&self, args: &Value) -> Result<String, String> {
        let sid = req_str(args, "session_id")?;
        let wait_ms = args.get("timeout_ms").and_then(|v| v.as_u64()).unwrap_or(2000).min(30_000);
        tokio::time::sleep(Duration::from_millis(wait_ms.min(500))).await;

        let mut map = self.sessions.lock().await;
        let sess = map.get_mut(sid).ok_or_else(|| format!("Unknown session_id: {sid}"))?;
        if let Some(ref mut ch) = sess.child {
            if let Ok(Some(st)) = ch.try_wait() {
                *sess.exit_code.lock().unwrap() = Some(st.code().unwrap_or(-1));
                *sess.finished.lock().unwrap() = true;
            }
        }
        let full = sess.output.lock().unwrap().clone();
        let new_chunk = if sess.read_offset <= full.len() {
            full[sess.read_offset..].to_string()
        } else {
            full.clone()
        };
        sess.read_offset = full.len();
        let done = *sess.finished.lock().unwrap();
        let code = *sess.exit_code.lock().unwrap();
        Ok(format!("session_id: {sid}\nfinished: {done}\nexit_code: {code:?}\n{new_chunk}"))
    }

    async fn tool_interact_with_process(&self, args: &Value) -> Result<String, String> {
        let sid = req_str(args, "session_id")?;
        let input = req_str(args, "input")?;
        let wait_ms = args.get("timeout_ms").and_then(|v| v.as_u64()).unwrap_or(3000).min(30_000);

        {
            let mut map = self.sessions.lock().await;
            let sess = map.get_mut(sid).ok_or_else(|| format!("Unknown session_id: {sid}"))?;
            let stdin = sess.stdin.as_mut().ok_or_else(|| "Session stdin closed".to_string())?;
            let mut payload = input.to_string();
            if !payload.ends_with('\n') {
                payload.push('\n');
            }
            stdin.write_all(payload.as_bytes()).await.map_err(|e| format!("stdin write: {e}"))?;
            let _ = stdin.flush().await;
        }
        tokio::time::sleep(Duration::from_millis(wait_ms.min(2000))).await;
        self.tool_read_process_output(&json!({ "session_id": sid, "timeout_ms": 200 })).await
    }

    async fn tool_list_sessions(&self) -> Result<String, String> {
        let mut map = self.sessions.lock().await;
        let mut list = Vec::new();
        for sess in map.values_mut() {
            if let Some(ref mut ch) = sess.child {
                if let Ok(Some(st)) = ch.try_wait() {
                    *sess.exit_code.lock().unwrap() = Some(st.code().unwrap_or(-1));
                    *sess.finished.lock().unwrap() = true;
                }
            }
            list.push(json!({
                "session_id": sess.id,
                "pid": sess.pid,
                "command": sess.command,
                "cwd": sess.cwd,
                "started_at": sess.started_at,
                "finished": *sess.finished.lock().unwrap(),
                "exit_code": *sess.exit_code.lock().unwrap(),
            }));
        }
        Ok(serde_json::to_string_pretty(&list).unwrap())
    }

    async fn tool_force_terminate(&self, args: &Value) -> Result<String, String> {
        let sid = req_str(args, "session_id")?;
        let mut map = self.sessions.lock().await;
        let sess = map.get_mut(sid).ok_or_else(|| format!("Unknown session_id: {sid}"))?;
        if let Some(ref mut ch) = sess.child {
            let _ = ch.kill().await;
            *sess.finished.lock().unwrap() = true;
        }
        Ok(format!("Terminated session {sid}"))
    }

    async fn tool_list_processes(&self, args: &Value) -> Result<String, String> {
        let filter = args.get("filter").and_then(|v| v.as_str()).map(|s| s.to_lowercase());
        #[cfg(unix)]
        let out = Command::new("ps")
            .args(["-eo", "pid,pcpu,pmem,comm"])
            .output()
            .await
            .map_err(|e| format!("ps: {e}"))?;
        #[cfg(windows)]
        let out = Command::new("tasklist")
            .output()
            .await
            .map_err(|e| format!("tasklist: {e}"))?;
        let txt = String::from_utf8_lossy(&out.stdout);
        let filtered: Vec<&str> = txt
            .lines()
            .filter(|l| match &filter {
                Some(f) => l.to_lowercase().contains(f),
                None => true,
            })
            .take(150)
            .collect();
        Ok(filtered.join("\n"))
    }

    async fn tool_kill_process(&self, args: &Value) -> Result<String, String> {
        let pid = args.get("pid").and_then(|v| v.as_i64()).ok_or_else(|| "pid is required".to_string())?;
        if pid <= 1 {
            return Err("Refusing to kill system PID <= 1".to_string());
        }
        #[cfg(unix)]
        let out = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .output()
            .await
            .map_err(|e| format!("kill: {e}"))?;
        #[cfg(windows)]
        let out = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .output()
            .await
            .map_err(|e| format!("taskkill: {e}"))?;
        if out.status.success() {
            Ok(format!("Sent terminate signal to PID {pid}"))
        } else {
            Err(String::from_utf8_lossy(&out.stderr).to_string())
        }
    }

    fn tool_get_config(&self) -> Result<String, String> {
        let cfg = json!({
            "version": env!("CARGO_PKG_VERSION"),
            "engine": "bb-muse-mcp (Rust)",
            "public_url": self.config.resource_url(),
            "allowed_directories": self.config.allowed_dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>(),
            "upstream_proxy": self.config.upstream_url.is_some(),
            "mcphub_bridge": self.config.mcphub_url.is_some(),
            "access_ttl_secs": self.config.access_ttl_secs,
            "refresh_rotate": self.config.refresh_rotate,
        });
        Ok(serde_json::to_string_pretty(&cfg).unwrap())
    }

    async fn tool_get_system_info(&self) -> Result<String, String> {
        let host = std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .unwrap_or_else(|_| {
                std::process::Command::new("hostname")
                    .output()
                    .ok()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            });
        let info = json!({
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "hostname": host,
            "cwd": std::env::current_dir().ok().map(|p| p.display().to_string()),
            "allowed_directories": self.config.allowed_dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>(),
            "engine": format!("bb-muse-mcp {}", env!("CARGO_PKG_VERSION")),
        });
        Ok(serde_json::to_string_pretty(&info).unwrap())
    }

    async fn tool_mcphub_search(&self, args: &Value) -> Result<String, String> {
        let query = req_str(args, "query")?;
        let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(5);
        self.call_mcphub("search_tools", json!({ "query": query, "limit": limit })).await
    }

    async fn tool_mcphub_call(&self, args: &Value) -> Result<String, String> {
        let tool_name = req_str(args, "toolName")?;
        let tool_args = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
        self.call_mcphub("call_tool", json!({ "toolName": tool_name, "arguments": tool_args })).await
    }

    async fn call_mcphub(&self, name: &str, arguments: Value) -> Result<String, String> {
        let url = self.config.mcphub_url.as_ref().ok_or("MCPHub bridge not configured")?;
        let mut sess = self.mcphub_session.lock().await;
        if sess.is_none() {
            let init_res = self.mcphub_rpc(url, None, "initialize", json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "bb-muse-mcp", "version": env!("CARGO_PKG_VERSION") }
            })).await?;
            *sess = init_res.1;
        }
        let sid = sess.clone();
        let (val, new_sid) = self.mcphub_rpc(url, sid.as_deref(), "tools/call", json!({
            "name": name,
            "arguments": arguments
        })).await?;
        if new_sid.is_some() {
            *sess = new_sid;
        }
        let content = val
            .pointer("/result/content")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|c| c.get("text").and_then(|t| t.as_str()))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_else(|| val.to_string());
        Ok(content)
    }

    async fn mcphub_rpc(&self, url: &str, sid: Option<&str>, method: &str, params: Value) -> Result<(Value, Option<String>), String> {
        let mut req = self
            .http
            .post(url)
            .header("Accept", "application/json, text/event-stream")
            .header("Content-Type", "application/json");
        if let Some(ref key) = self.config.mcphub_api_key {
            let auth = if key.to_lowercase().starts_with("bearer ") {
                key.clone()
            } else {
                format!("Bearer {key}")
            };
            req = req.header("Authorization", auth);
        }
        if let Some(s) = sid {
            req = req.header("Mcp-Session-Id", s);
        }
        let resp = req
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))
            .send()
            .await
            .map_err(|e| format!("MCPHub request: {e}"))?;
        let new_sid = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let ctype = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let raw = resp.text().await.map_err(|e| format!("MCPHub body: {e}"))?;
        let parsed = if ctype.contains("text/event-stream") {
            raw.lines()
                .filter_map(|l| l.strip_prefix("data:").map(|s| s.trim()))
                .filter(|s| !s.is_empty())
                .find_map(|s| serde_json::from_str::<Value>(s).ok())
                .ok_or_else(|| "Empty SSE from MCPHub".to_string())?
        } else {
            serde_json::from_str(&raw).map_err(|e| format!("MCPHub JSON: {e}"))?
        };
        Ok((parsed, new_sid))
    }

    async fn run_bb_cli(&self, args: &[&str], timeout_secs: u64) -> Result<String, String> {
        let mut cmd = Command::new(find_bb_binary());
        cmd.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
            .await
            .map_err(|_| format!("bb {} timed out after {timeout_secs}s", args.join(" ")))?
            .map_err(|e| format!("failed to run bb CLI: {e}"))?;
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        if !output.status.success() {
            return Err(format!(
                "bb {} exited with {}: {}{}",
                args.join(" "),
                output.status,
                stderr.trim(),
                if stdout.trim().is_empty() { String::new() } else { format!("\n{}", stdout.trim()) }
            ));
        }
        Ok(stdout)
    }

    async fn tool_bb_get_instructions(&self, args: &Value) -> Result<String, String> {
        let mut sections: Vec<String> = Vec::new();
        let home = expand_tilde("~");

        // 1. Canonical global instructions (~/AGENTS.md, ~/.bb/AGENTS.md)
        let mut seen_canon: Vec<PathBuf> = Vec::new();
        for candidate in [home.join("AGENTS.md"), home.join(".bb").join("AGENTS.md")] {
            if candidate.exists() {
                let canon = std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
                if !seen_canon.contains(&canon) {
                    if let Ok(content) = std::fs::read_to_string(&candidate) {
                        seen_canon.push(canon);
                        sections.push(format!("# Global Instructions: {}\n\n{}", candidate.display(), content.trim()));
                    }
                }
            }
        }

        // 2. Optional project-level AGENTS.md / CLAUDE.md inside allowed workspace
        if let Some(raw_path) = args.get("path").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
            let resolved = self.resolve_allowed_path(raw_path, true)?;
            let dir = if resolved.is_file() {
                resolved.parent().unwrap_or(&resolved).to_path_buf()
            } else {
                resolved
            };
            for fname in ["AGENTS.md", "CLAUDE.md"] {
                let p = dir.join(fname);
                if p.exists() {
                    if let Ok(content) = std::fs::read_to_string(&p) {
                        sections.push(format!("# Project Instructions: {}\n\n{}", p.display(), content.trim()));
                    }
                }
            }
        }

        // 3. Optional tools inventory
        if args.get("include_tools_inventory").and_then(|v| v.as_bool()).unwrap_or(false) {
            let inv = home.join(".agents").join("tools-inventory.md");
            if let Ok(content) = std::fs::read_to_string(&inv) {
                sections.push(format!("# Tools Inventory: {}\n\n{}", inv.display(), content.trim()));
            }
        }

        // 4. Live BB CLI status (non-fatal if bb is unavailable)
        if let Ok(status_out) = self.run_bb_cli(&["status", "--json"], 10).await {
            sections.push(format!("# Live BB Status\n\n{}", status_out.trim()));
        }

        if sections.is_empty() {
            Ok("No global or project AGENTS.md instruction files found on this host.".to_string())
        } else {
            Ok(sections.join("\n\n---\n\n"))
        }
    }

    async fn load_bb_skills_raw(&self) -> Result<Vec<Value>, String> {
        if let Ok(raw) = self.run_bb_cli(&["skill", "list", "--json"], 15).await {
            if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                if let Some(arr) = parsed.get("skills").and_then(|v| v.as_array()) {
                    return Ok(arr.clone());
                }
            }
        }
        // Fallback: scan ~/.bb/skills directly if bb CLI is unavailable
        let home = expand_tilde("~");
        let skills_root = home.join(".bb").join("skills");
        let mut list = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&skills_root) {
            for entry in entries.flatten() {
                let skill_md = entry.path().join("SKILL.md");
                if skill_md.exists() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    let desc = std::fs::read_to_string(&skill_md)
                        .ok()
                        .and_then(|s| {
                            s.lines()
                                .find(|l| l.trim_start().starts_with("description:"))
                                .map(|l| l.trim_start().trim_start_matches("description:").trim().trim_matches('"').to_string())
                        })
                        .unwrap_or_default();
                    list.push(json!({
                        "id": name,
                        "name": name,
                        "scope": "bb-user",
                        "provider": "bb",
                        "description": desc,
                        "filePath": skill_md.display().to_string()
                    }));
                }
            }
        }
        Ok(list)
    }

    async fn tool_bb_skills_list(&self, args: &Value) -> Result<String, String> {
        let skills = self.load_bb_skills_raw().await?;
        let query = args
            .get("query")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_lowercase();
        let scope_filter = args
            .get("scope")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_lowercase();
        let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(40).clamp(1, 200) as usize;

        let filtered: Vec<Value> = skills
            .iter()
            .filter(|s| {
                if !scope_filter.is_empty() {
                    let sc = s.get("scope").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
                    if sc != scope_filter {
                        return false;
                    }
                }
                if query.is_empty() {
                    return true;
                }
                let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
                let desc = s.get("description").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
                name.contains(&query) || desc.contains(&query)
            })
            .take(limit)
            .map(|s| {
                json!({
                    "id": s.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                    "name": s.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    "scope": s.get("scope").and_then(|v| v.as_str()).unwrap_or(""),
                    "provider": s.get("provider").and_then(|v| v.as_str()).unwrap_or(""),
                    "description": s.get("description").and_then(|v| v.as_str()).unwrap_or("")
                })
            })
            .collect();

        Ok(serde_json::to_string_pretty(&json!({
            "total_available": skills.len(),
            "returned": filtered.len(),
            "skills": filtered
        }))
        .unwrap_or_default())
    }

    async fn tool_bb_skill_read(&self, args: &Value) -> Result<String, String> {
        let query = req_str(args, "skill")?.trim();
        let rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("SKILL.md");
        let list_files = args.get("list_files").and_then(|v| v.as_bool()).unwrap_or(false);

        if rel_path.contains("..") || Path::new(rel_path).is_absolute() {
            return Err("Skill path must be a relative path inside the skill folder".to_string());
        }

        // Resolve name -> canonical skill ID via BB Hub catalog
        let skills = self.load_bb_skills_raw().await?;
        let matched = skills
            .iter()
            .find(|s| {
                s.get("id").and_then(|v| v.as_str()) == Some(query)
                    || s.get("name")
                        .and_then(|v| v.as_str())
                        .map(|n| n.eq_ignore_ascii_case(query))
                        .unwrap_or(false)
            })
            .ok_or_else(|| format!("Skill '{query}' not found on BB Hub. Call bb_skills_list to search available skills."))?;

        let skill_id = matched.get("id").and_then(|v| v.as_str()).unwrap_or(query);
        let skill_name = matched.get("name").and_then(|v| v.as_str()).unwrap_or(query);
        let scope = matched.get("scope").and_then(|v| v.as_str()).unwrap_or("");

        if list_files {
            let out = self.run_bb_cli(&["skill", "files", skill_id], 15).await?;
            return Ok(format!("# Skill files: {skill_name} ({skill_id}, scope={scope})\n\n{}", out.trim()));
        }

        if let Ok(out) = self.run_bb_cli(&["skill", "show", skill_id, "--path", rel_path], 15).await {
            return Ok(format!("# BB Hub Skill: {skill_name} ({scope}) — {rel_path}\n\n{}", out.trim()));
        }

        // Fallback to reading matched filePath directly if bb skill show failed
        if let Some(fp) = matched.get("filePath").and_then(|v| v.as_str()) {
            let base = Path::new(fp).parent().unwrap_or_else(|| Path::new(fp));
            let target = if rel_path == "SKILL.md" { PathBuf::from(fp) } else { base.join(rel_path) };
            let content = std::fs::read_to_string(&target)
                .map_err(|e| format!("Failed to read skill file {}: {e}", target.display()))?;
            return Ok(format!("# BB Hub Skill: {skill_name} ({scope}) — {rel_path}\n\n{}", content.trim()));
        }

        Err(format!("Unable to read skill '{skill_name}' ({skill_id})"))
    }

    async fn tool_bb_projects_list(&self) -> Result<String, String> {
        let raw = self.run_bb_cli(&["project", "list", "--json"], 15).await?;
        let parsed: Value = serde_json::from_str(&raw).map_err(|e| format!("parse bb project list: {e}"))?;
        let compact: Vec<Value> = parsed
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|p| {
                let default_src = p
                    .get("sources")
                    .and_then(|s| s.as_array())
                    .and_then(|arr| arr.iter().find(|x| x.get("isDefault").and_then(|b| b.as_bool()).unwrap_or(false)).or_else(|| arr.first()));
                json!({
                    "id": p.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                    "name": p.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    "kind": p.get("kind").and_then(|v| v.as_str()).unwrap_or(""),
                    "path": default_src.and_then(|s| s.get("path")).and_then(|v| v.as_str()).unwrap_or(""),
                    "hostId": default_src.and_then(|s| s.get("hostId")).and_then(|v| v.as_str()).unwrap_or("")
                })
            })
            .collect();
        Ok(serde_json::to_string_pretty(&json!({ "projects": compact })).unwrap_or_default())
    }

    async fn tool_bb_threads(&self, args: &Value) -> Result<String, String> {
        let action = req_str(args, "action")?;
        match action {
            "list" => {
                let mut cli_args: Vec<String> = vec!["thread".into(), "list".into(), "--json".into()];
                if let Some(proj) = args.get("project").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                    cli_args.push("--project".into());
                    cli_args.push(proj.trim().into());
                }
                let refs: Vec<&str> = cli_args.iter().map(|s| s.as_str()).collect();
                let raw = self.run_bb_cli(&refs, 15).await?;
                let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(15).clamp(1, 50) as usize;
                if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                    let arr = parsed
                        .as_array()
                        .or_else(|| parsed.get("threads").and_then(|v| v.as_array()))
                        .cloned()
                        .unwrap_or_default();
                    let compact: Vec<Value> = arr
                        .into_iter()
                        .take(limit)
                        .map(|t| {
                            json!({
                                "id": t.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                                "title": t.get("title").and_then(|v| v.as_str()).unwrap_or(""),
                                "status": t.get("status").and_then(|v| v.as_str()).unwrap_or(""),
                                "projectId": t.get("projectId").and_then(|v| v.as_str()).unwrap_or("")
                            })
                        })
                        .collect();
                    return Ok(serde_json::to_string_pretty(&json!({ "threads": compact })).unwrap_or_default());
                }
                Ok(raw)
            }
            "show" => {
                let tid = req_str(args, "thread_id")?;
                self.run_bb_cli(&["thread", "show", tid, "--json"], 15).await
            }
            "output" => {
                let tid = req_str(args, "thread_id")?;
                self.run_bb_cli(&["thread", "output", tid], 15).await
            }
            "spawn" => {
                let title = req_str(args, "title")?;
                let prompt = req_str(args, "prompt")?;
                let project = args
                    .get("project")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("proj_personal");
                let mut cli_args: Vec<String> = vec![
                    "thread".into(),
                    "spawn".into(),
                    "--project".into(),
                    project.into(),
                    "--title".into(),
                    title.into(),
                    "--prompt".into(),
                    prompt.into(),
                    "--json".into(),
                ];
                if let Some(env_id) = args.get("environment").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                    cli_args.push("--environment".into());
                    cli_args.push(env_id.trim().into());
                }
                let refs: Vec<&str> = cli_args.iter().map(|s| s.as_str()).collect();
                self.run_bb_cli(&refs, 30).await
            }
            "tell" => {
                let tid = req_str(args, "thread_id")?;
                let prompt = req_str(args, "prompt")?;
                self.run_bb_cli(&["thread", "tell", tid, prompt], 20).await
            }
            other => Err(format!("Unsupported bb_threads action '{other}'. Use list|show|output|spawn|tell.")),
        }
    }
}

fn find_bb_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("BB_CLI") {
        let p = PathBuf::from(explicit);
        if p.exists() {
            return p;
        }
    }
    let home = expand_tilde("~");
    let bin_name = if cfg!(windows) { "bb.exe" } else { "bb" };
    for dir in [
        home.join(".local").join("bin"),
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
    ] {
        let p = dir.join(bin_name);
        if p.exists() {
            return p;
        }
    }
    PathBuf::from(bin_name)
}

fn tool_def(name: &str, description: &str, input_schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema
    })
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("Missing required string argument: '{key}'"))
}

fn should_skip_dir(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(name, ".git" | "node_modules" | "target" | "dist" | ".next" | ".nuxt" | "__pycache__" | ".venv")
}

fn fs_canonicalize(p: &Path) -> Result<PathBuf, String> {
    std::fs::canonicalize(p).map_err(|e| format!("canonicalize {}: {e}", p.display()))
}

fn check_command_safety(cmd: &str) -> Result<(), String> {
    let lower = cmd.to_lowercase();
    for pat in BLOCKED_CMD_PATTERNS {
        if lower.contains(pat) {
            return Err(format!("Blocked potentially destructive command matching '{pat}'"));
        }
    }
    Ok(())
}

fn build_shell_command(cmd_str: &str) -> Command {
    #[cfg(unix)]
    {
        let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
        let mut c = Command::new(shell);
        c.args(["-lc", cmd_str]);
        c
    }
    #[cfg(windows)]
    {
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-Command", cmd_str]);
        c
    }
}

fn truncate_output(s: &str) -> String {
    if s.len() <= MAX_OUTPUT_CHARS {
        s.to_string()
    } else {
        let mut end = MAX_OUTPUT_CHARS;
        while !s.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        format!("{}\n... [truncated, {} total bytes]", &s[..end], s.len())
    }
}

fn summarize_args(args: &Value) -> String {
    let raw = args.to_string();
    if raw.len() <= 160 {
        raw
    } else {
        let mut end = 160;
        while !raw.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        format!("{}…", &raw[..end])
    }
}
