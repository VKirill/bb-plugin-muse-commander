use std::collections::HashSet;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct Config {
    pub listen_host: String,
    pub listen_port: u16,
    pub public_host: String,
    pub path_prefix: String,
    pub conf_dir: PathBuf,
    pub access_ttl_secs: u64,
    pub refresh_ttl_secs: u64,
    pub refresh_rotate: bool,
    pub owner_cookie_ttl_secs: u64,
    pub code_ttl_secs: u64,
    pub csrf_ttl_secs: u64,
    pub trusted_redirect_hosts: HashSet<String>,
    pub auth_fail_window_secs: u64,
    pub auth_fail_max: usize,
    pub dcr_window_secs: u64,
    pub dcr_max_per_window: usize,
    pub dcr_max_clients: usize,
    pub allowed_dirs: Vec<PathBuf>,
    pub upstream_url: Option<String>,
    pub mcphub_url: Option<String>,
    pub mcphub_api_key: Option<String>,
}

impl Config {
    pub fn normalized_prefix(&self) -> String {
        let p = self.path_prefix.trim().trim_end_matches('/');
        if p.is_empty() || p == "/" {
            String::new()
        } else if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        }
    }

    pub fn public_base(&self) -> String {
        let host = self.public_host.trim().trim_end_matches('/');
        let base = if host.starts_with("https://") || host.starts_with("http://") {
            host.to_string()
        } else {
            format!("https://{host}")
        };
        let prefix = self.normalized_prefix();
        if !prefix.is_empty() && !base.ends_with(&prefix) {
            format!("{base}{prefix}")
        } else {
            base
        }
    }

    pub fn resource_url(&self) -> String {
        format!("{}/mcp", self.public_base())
    }

    pub fn default_conf_dir() -> PathBuf {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("."));
        home.join(".config").join("bb-muse-commander")
    }

    pub fn parse_trusted_hosts(raw: &str) -> HashSet<String> {
        raw.split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    }

    pub fn parse_allowed_dirs(raw: &str) -> Vec<PathBuf> {
        raw.split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(expand_tilde)
            .collect()
    }
}

pub fn expand_tilde(input: &str) -> PathBuf {
    if let Some(rest) = input.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
            return PathBuf::from(home).join(rest);
        }
    } else if input == "~" {
        if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
            return PathBuf::from(home);
        }
    }
    PathBuf::from(input)
}
