import { execFile, spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { experimental_defineHostEntry } from "@get-bb/plugin-sdk/host";
import {
  hostContract,
  type ConnectAccountsReport,
  type GatewayConfigInput,
  type HostGatewayStatus,
  type OAuthClientInfo,
  type SelfTestReport,
} from "./src/contracts/host.js";
import {
  DEFAULT_CONNECTOR_NAME,
  DEFAULT_LISTEN_HOST,
  DEFAULT_LISTEN_PORT,
  DEFAULT_PATH_PREFIX,
  DEFAULT_TRUSTED_REDIRECT_HOSTS,
  normalizeConnectorName,
  normalizePathPrefix,
  normalizePublicBase,
  normalizePublicUrl,
} from "./src/modules/gateway/models.js";
import {
  readLocalMuseAccounts,
  syncMuseAccounts,
} from "./src/modules/muse-sync/host/muse-authd.js";

const execFileAsync = promisify(execFile);
const HOME = os.homedir();
const BIN_NAME = process.platform === "win32" ? "bb-muse-mcp.exe" : "bb-muse-mcp";

let serverProc: ChildProcess | null = null;
let tunnelProc: ChildProcess | null = null;
let activeTunnelUrl: string | null = null;
let activeTunnelMode: "none" | "cloudflared" | "tailscale" = "none";
let lastError: string | null = null;
let lastKnownConfig: {
  listenHost: string;
  listenPort: number;
  confDir: string;
  publicHost: string;
  pathPrefix: string;
  museHome: string;
} = {
  listenHost: DEFAULT_LISTEN_HOST,
  listenPort: DEFAULT_LISTEN_PORT,
  confDir: defaultConfDir(),
  publicHost: "",
  pathPrefix: DEFAULT_PATH_PREFIX,
  museHome: "",
};

function defaultConfDir(): string {
  return path.join(HOME, ".config", "bb-muse-commander");
}

function buildEnvPath(): string {
  const extras =
    process.platform === "win32"
      ? [path.join(HOME, ".cargo", "bin"), path.join(HOME, ".local", "bin")]
      : [
          path.join(HOME, ".local", "bin"),
          path.join(HOME, ".cargo", "bin"),
          "/opt/homebrew/bin",
          "/usr/local/bin",
          "/usr/bin",
          "/bin",
        ];
  return [...extras, ...(process.env.PATH ?? "").split(path.delimiter)]
    .filter(Boolean)
    .join(path.delimiter);
}

function findExecutable(names: string[], extraDirs: string[] = []): string | null {
  const dirs = [...extraDirs, ...buildEnvPath().split(path.delimiter)].filter(Boolean);
  for (const name of names) {
    for (const dir of dirs) {
      const full = path.join(dir, name);
      try {
        fs.accessSync(full, process.platform === "win32" ? fs.constants.F_OK : fs.constants.X_OK);
        return full;
      } catch {
        // continue
      }
    }
  }
  return null;
}

function findRustBinary(): string | null {
  const candidateDirs = [
    path.join(HOME, ".local", "bin"),
    path.join(HOME, "workspace", "getbb-service", "bb-plugin-muse-commander", "rust", "target", "release"),
    path.resolve(process.cwd(), "rust", "target", "release"),
  ];
  return findExecutable([BIN_NAME], candidateDirs);
}

function findPluginRustDir(explicitRoot?: string): string | null {
  const candidates = [
    explicitRoot ? path.join(explicitRoot, "rust") : "",
    path.join(HOME, "workspace", "getbb-service", "bb-plugin-muse-commander", "rust"),
    path.resolve(process.cwd(), "rust"),
  ].filter(Boolean);
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, "Cargo.toml"))) {
      return dir;
    }
  }
  return null;
}

function readSecretFile(confDir: string, name: string): string | null {
  try {
    return fs.readFileSync(path.join(confDir, name), "utf8").trim() || null;
  } catch {
    return null;
  }
}

async function fetchJson<T>(url: string, init?: RequestInit, timeoutMs = 6000): Promise<T | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, { ...init, signal: controller.signal });
    if (!resp.ok) return null;
    return (await resp.json()) as T;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function probeBinaryVersion(bin: string): Promise<string | null> {
  try {
    const { stdout } = await execFileAsync(bin, ["--version"], {
      timeout: 4000,
      env: { ...process.env, PATH: buildEnvPath() },
    });
    return stdout.trim() || null;
  } catch {
    return null;
  }
}

function pidFile(confDir: string, name: "server" | "tunnel"): string {
  return path.join(confDir, `${name}.pid`);
}

function writePidFile(confDir: string, name: "server" | "tunnel", pid: number | undefined): void {
  if (!pid) return;
  try {
    fs.mkdirSync(confDir, { recursive: true });
    fs.writeFileSync(pidFile(confDir, name), `${pid}\n`, "utf8");
  } catch {
    // ignore
  }
}

function killPidFile(confDir: string, name: "server" | "tunnel"): void {
  const f = pidFile(confDir, name);
  try {
    const raw = fs.readFileSync(f, "utf8").trim();
    const pid = Number(raw);
    if (Number.isInteger(pid) && pid > 1) {
      try {
        process.kill(pid, "SIGTERM");
      } catch {
        // already exited
      }
    }
    fs.unlinkSync(f);
  } catch {
    // not found
  }
}

function stopTunnel(confDir?: string): void {
  if (tunnelProc) {
    try {
      tunnelProc.kill("SIGTERM");
    } catch {
      // ignore
    }
    tunnelProc = null;
  }
  killPidFile(confDir || lastKnownConfig.confDir || defaultConfDir(), "tunnel");
  activeTunnelUrl = null;
  activeTunnelMode = "none";
}

function stopServerProc(confDir?: string): void {
  if (serverProc) {
    try {
      serverProc.kill("SIGTERM");
    } catch {
      // ignore
    }
    serverProc = null;
  }
  killPidFile(confDir || lastKnownConfig.confDir || defaultConfDir(), "server");
}

async function startCloudflaredTunnel(listenHost: string, listenPort: number, confDir: string): Promise<string> {
  const cfBin = findExecutable([process.platform === "win32" ? "cloudflared.exe" : "cloudflared"]);
  if (!cfBin) {
    throw new Error("cloudflared was not found on PATH. Install cloudflared or switch tunnelMode to 'tailscale'.");
  }
  stopTunnel(confDir);
  const target = `http://${listenHost}:${listenPort}`;
  return await new Promise<string>((resolve, reject) => {
    const proc = spawn(cfBin, ["tunnel", "--no-autoupdate", "--url", target], {
      env: { ...process.env, PATH: buildEnvPath() },
      stdio: ["ignore", "pipe", "pipe"],
    });
    tunnelProc = proc;
    writePidFile(confDir, "tunnel", proc.pid);
    let settled = false;
    let collected = "";
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error(`Timed out waiting for cloudflared URL. Log: ${collected.slice(-300)}`));
      }
    }, 20_000);

    const onData = (buf: Buffer) => {
      collected += buf.toString("utf8");
      const match = collected.match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/i);
      if (match && !settled) {
        settled = true;
        clearTimeout(timer);
        activeTunnelUrl = match[0];
        activeTunnelMode = "cloudflared";
        resolve(match[0]);
      }
    };
    proc.stdout?.on("data", onData);
    proc.stderr?.on("data", onData);
    proc.on("exit", (code) => {
      if (tunnelProc === proc) {
        tunnelProc = null;
        activeTunnelUrl = null;
      }
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`cloudflared exited with code ${code}: ${collected.slice(-300)}`));
      }
    });
  });
}

async function startTailscaleFunnel(listenPort: number, pathPrefix: string): Promise<string> {
  const tsBin = findExecutable(
    [process.platform === "win32" ? "tailscale.exe" : "tailscale", "Tailscale"],
    ["/Applications/Tailscale.app/Contents/MacOS"],
  );
  if (!tsBin) {
    throw new Error("tailscale CLI was not found on PATH. Install Tailscale or switch tunnelMode.");
  }
  const env = { ...process.env, PATH: buildEnvPath() };
  let dnsName = "";
  try {
    const { stdout } = await execFileAsync(tsBin, ["status", "--self", "--json"], { timeout: 8000, env });
    const parsed = JSON.parse(stdout) as { Self?: { DNSName?: string }; BackendState?: string };
    if (parsed.BackendState && parsed.BackendState !== "Running") {
      throw new Error(`Tailscale is not running (state: ${parsed.BackendState}). Run 'tailscale up' first.`);
    }
    dnsName = (parsed.Self?.DNSName ?? "").replace(/\.$/, "");
  } catch (err: any) {
    throw new Error(`Failed to query Tailscale status: ${err?.message || err}`);
  }
  if (!dnsName) {
    throw new Error("Could not determine Tailscale MagicDNS name from 'tailscale status --self --json'.");
  }

  const cleanPrefix = normalizePathPrefix(pathPrefix);
  const funnelArgs = ["funnel", "--bg"];
  if (cleanPrefix) {
    funnelArgs.push("--set-path", cleanPrefix);
  }
  funnelArgs.push(String(listenPort));

  try {
    await execFileAsync(tsBin, funnelArgs, { timeout: 15_000, env });
  } catch (err: any) {
    throw new Error(
      `Failed to enable Tailscale Funnel (${funnelArgs.join(" ")}): ${err?.stderr?.trim() || err?.message || err}`,
    );
  }
  const url = `https://${dnsName}${cleanPrefix}`;
  activeTunnelUrl = url;
  activeTunnelMode = "tailscale";
  return url;
}

async function readStatus(opts: {
  listenHost?: string;
  listenPort?: number;
  confDir?: string;
  museHome?: string;
  publicHost?: string;
  pathPrefix?: string;
  tunnelMode?: "none" | "cloudflared" | "tailscale";
}): Promise<HostGatewayStatus> {
  const listenHost = opts.listenHost || lastKnownConfig.listenHost || DEFAULT_LISTEN_HOST;
  const listenPort = opts.listenPort || lastKnownConfig.listenPort || DEFAULT_LISTEN_PORT;
  const confDir = opts.confDir || lastKnownConfig.confDir || defaultConfDir();
  const pathPrefix = normalizePathPrefix(opts.pathPrefix ?? lastKnownConfig.pathPrefix ?? DEFAULT_PATH_PREFIX);
  const museHome = opts.museHome ?? lastKnownConfig.museHome;

  const bin = findRustBinary();
  const binVersion = bin ? await probeBinaryVersion(bin) : null;
  const cargoBin = findExecutable([process.platform === "win32" ? "cargo.exe" : "cargo"]);
  const cfBin = findExecutable([process.platform === "win32" ? "cloudflared.exe" : "cloudflared"]);
  const tsBin = findExecutable(
    [process.platform === "win32" ? "tailscale.exe" : "tailscale", "Tailscale"],
    ["/Applications/Tailscale.app/Contents/MacOS"],
  );
  const museAccounts = readLocalMuseAccounts(museHome);

  const baseLocal = `http://${listenHost}:${listenPort}`;
  const master = readSecretFile(confDir, "master_bearer");
  const live = master
    ? await fetchJson<Record<string, any>>(`${baseLocal}/api/status`, {
        headers: { Authorization: `Bearer ${master}` },
      })
    : null;

  let running = Boolean(live?.ok);
  if (!running) {
    try {
      const hz = await fetch(`${baseLocal}/healthz`, { signal: AbortSignal.timeout(2000) });
      running = hz.ok;
    } catch {
      running = false;
    }
  }

  const effectiveMode = opts.tunnelMode ?? activeTunnelMode;
  const effectivePublicHost = activeTunnelUrl || opts.publicHost || lastKnownConfig.publicHost;
  const fallbackBase = normalizePublicBase(effectivePublicHost, pathPrefix, listenHost, listenPort);
  const publicUrl =
    typeof live?.public_url === "string"
      ? live.public_url
      : normalizePublicUrl(effectivePublicHost, pathPrefix, listenHost, listenPort);
  const restToolsUrl =
    typeof live?.rest_tools_url === "string" ? live.rest_tools_url : `${fallbackBase}/api/tools`;
  const skillUrl =
    typeof live?.skill_url === "string" ? live.skill_url : `${fallbackBase}/skill.md`;
  const effectiveTunnelUrl =
    activeTunnelUrl ||
    (effectiveMode === "tailscale" && publicUrl.startsWith("https://")
      ? publicUrl.replace(/\/mcp$/, "")
      : null);
  const tunnelRunning =
    effectiveMode === "tailscale"
      ? Boolean(effectiveTunnelUrl && running)
      : tunnelProc !== null && !tunnelProc.killed;

  return {
    platform: process.platform,
    arch: process.arch,
    hostname: os.hostname(),
    binaryPath: bin,
    binaryVersion: binVersion,
    cargoAvailable: cargoBin !== null,
    cloudflaredAvailable: cfBin !== null,
    tailscaleAvailable: tsBin !== null,
    museAccountsCount: museAccounts.length,
    museSignedInCount: museAccounts.filter((a) => a.status === "signed_in").length,
    running,
    pid: serverProc?.pid ?? null,
    listenUrl: `${baseLocal}/mcp`,
    publicUrl,
    restToolsUrl,
    skillUrl,
    pathPrefix: typeof live?.path_prefix === "string" ? live.path_prefix : pathPrefix,
    tunnelMode: effectiveMode,
    tunnelUrl: effectiveTunnelUrl,
    tunnelRunning,
    uptimeSecs: typeof live?.uptime_secs === "number" ? live.uptime_secs : null,
    clientsCount: typeof live?.clients_count === "number" ? live.clients_count : 0,
    activeAccessTokens: typeof live?.active_access_tokens === "number" ? live.active_access_tokens : 0,
    activeRefreshTokens: typeof live?.active_refresh_tokens === "number" ? live.active_refresh_tokens : 0,
    activeSessions: typeof live?.active_sessions === "number" ? live.active_sessions : 0,
    toolsCount: typeof live?.tools_count === "number" ? live.tools_count : 0,
    allowedDirs: Array.isArray(live?.allowed_dirs) ? live.allowed_dirs : [],
    mcphubBridge: Boolean(live?.mcphub_bridge),
    upstreamProxy: Boolean(live?.upstream_proxy),
    confDir,
    ownerCodeExists: readSecretFile(confDir, "owner_code") !== null,
    connectorTokenExists: readSecretFile(confDir, "connector_token") !== null,
    audit: Array.isArray(live?.audit) ? live.audit : [],
    lastError,
  };
}

async function startGateway(input: GatewayConfigInput): Promise<HostGatewayStatus> {
  lastError = null;
  const bin = findRustBinary();
  if (!bin) {
    lastError = "Rust binary bb-muse-mcp not found. Click 'Build Rust' first.";
    throw new Error(lastError);
  }

  const listenHost = input.listenHost || DEFAULT_LISTEN_HOST;
  const listenPort = input.listenPort || DEFAULT_LISTEN_PORT;
  const confDir = input.confDir || defaultConfDir();
  const pathPrefix = normalizePathPrefix(input.pathPrefix ?? DEFAULT_PATH_PREFIX);

  stopServerProc(confDir);
  stopTunnel(confDir);
  await new Promise((r) => setTimeout(r, 350));

  let publicHost = input.publicHost.trim();
  if (input.tunnelMode === "cloudflared") {
    const tunnelUrl = await startCloudflaredTunnel(listenHost, listenPort, confDir);
    if (!publicHost) publicHost = tunnelUrl;
  } else if (input.tunnelMode === "tailscale") {
    const tsUrl = await startTailscaleFunnel(listenPort, pathPrefix);
    if (!publicHost) publicHost = tsUrl;
  }

  if (!publicHost) {
    publicHost = `http://${listenHost}:${listenPort}${pathPrefix}`;
  }

  const args = [
    "serve",
    "--host",
    listenHost,
    "--port",
    String(listenPort),
    "--public-host",
    publicHost,
    "--path-prefix",
    pathPrefix,
    "--conf-dir",
    confDir,
    "--access-ttl",
    String((input.accessTtlDays || 30) * 86400),
    "--trusted-redirect-hosts",
    input.trustedRedirectHosts || DEFAULT_TRUSTED_REDIRECT_HOSTS,
  ];
  if (input.refreshRotate) args.push("--refresh-rotate");
  if (input.allowedDirectories.trim()) args.push("--allowed-dirs", input.allowedDirectories.trim());
  if (input.upstreamUrl.trim()) args.push("--upstream-url", input.upstreamUrl.trim());
  if (input.mcphubUrl.trim()) args.push("--mcphub-url", input.mcphubUrl.trim());

  const env: NodeJS.ProcessEnv = { ...process.env, PATH: buildEnvPath() };
  if (input.mcphubApiKey.trim()) env.MCPHUB_API_KEY = input.mcphubApiKey.trim();

  const proc = spawn(bin, args, { env, stdio: ["ignore", "pipe", "pipe"] });
  serverProc = proc;
  writePidFile(confDir, "server", proc.pid);
  let stderrTail = "";
  proc.stderr?.on("data", (d: Buffer) => {
    stderrTail = (stderrTail + d.toString("utf8")).slice(-2000);
  });
  proc.on("exit", (code) => {
    if (serverProc === proc) {
      serverProc = null;
      if (code && code !== 0) {
        lastError = `bb-muse-mcp exited (${code}): ${stderrTail.slice(-300)}`;
      }
    }
  });

  lastKnownConfig = {
    listenHost,
    listenPort,
    confDir,
    publicHost,
    pathPrefix,
    museHome: input.museHome,
  };

  const deadline = Date.now() + 10_000;
  let healthy = false;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) break;
    try {
      const r = await fetch(`http://${listenHost}:${listenPort}/healthz`, {
        signal: AbortSignal.timeout(1000),
      });
      if (r.ok && proc.exitCode === null) {
        healthy = true;
        break;
      }
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 200));
  }

  if (!healthy || proc.exitCode !== null) {
    lastError = `Server did not become healthy on ${listenHost}:${listenPort}: ${stderrTail.slice(-300)}`;
    stopServerProc(confDir);
    stopTunnel(confDir);
    throw new Error(lastError);
  }

  return await readStatus({
    listenHost,
    listenPort,
    confDir,
    museHome: input.museHome,
    publicHost,
    pathPrefix,
    tunnelMode: input.tunnelMode,
  });
}

export default experimental_defineHostEntry({
  contract: hostContract,
  handlers: {
    status: async (input) => readStatus(input),
    start: async (input) => startGateway(input),
    stop: async (input) => {
      stopServerProc(input.confDir);
      stopTunnel(input.confDir);
      await new Promise((r) => setTimeout(r, 300));
      return readStatus(input);
    },
    buildRust: async ({ pluginRoot }) => {
      const cargo = findExecutable([process.platform === "win32" ? "cargo.exe" : "cargo"]);
      if (!cargo) {
        return { ok: false, binaryPath: null, output: "cargo not found on PATH" };
      }
      const rustDir = findPluginRustDir(pluginRoot);
      if (!rustDir) {
        return { ok: false, binaryPath: null, output: "Could not locate rust/Cargo.toml directory" };
      }
      try {
        const { stdout, stderr } = await execFileAsync(cargo, ["build", "--release"], {
          cwd: rustDir,
          timeout: 300_000,
          env: { ...process.env, PATH: buildEnvPath() },
        });
        const built = path.join(rustDir, "target", "release", BIN_NAME);
        const destDir = path.join(HOME, ".local", "bin");
        fs.mkdirSync(destDir, { recursive: true });
        const dest = path.join(destDir, BIN_NAME);
        const tmp = `${dest}.tmp.${process.pid}`;
        fs.copyFileSync(built, tmp);
        if (process.platform !== "win32") fs.chmodSync(tmp, 0o755);
        fs.renameSync(tmp, dest);
        return { ok: true, binaryPath: dest, output: `${stdout}\n${stderr}`.trim().slice(-2000) };
      } catch (e: any) {
        return { ok: false, binaryPath: null, output: String(e?.stderr || e?.message || e).slice(-2000) };
      }
    },
    selfTest: async ({ baseUrl, confDir }): Promise<SelfTestReport> => {
      const bin = findRustBinary();
      if (!bin) {
        return {
          ok: false,
          passed: 0,
          failed: 1,
          checks: [{ name: "binary", ok: false, detail: "bb-muse-mcp binary not found" }],
        };
      }
      const dir = confDir || lastKnownConfig.confDir || defaultConfDir();
      try {
        const { stdout } = await execFileAsync(bin, ["self-test", baseUrl, "--conf-dir", dir], {
          timeout: 45_000,
          env: { ...process.env, PATH: buildEnvPath() },
        });
        return JSON.parse(stdout) as SelfTestReport;
      } catch (e: any) {
        const out = String(e?.stdout || "").trim();
        if (out.startsWith("{")) {
          try {
            return JSON.parse(out) as SelfTestReport;
          } catch {
            // fall through
          }
        }
        return {
          ok: false,
          passed: 0,
          failed: 1,
          checks: [{ name: "self_test_exec", ok: false, detail: String(e?.stderr || e?.message || e).slice(0, 400) }],
        };
      }
    },
    getOwnerCode: async ({ confDir }) => {
      const dir = confDir || lastKnownConfig.confDir || defaultConfDir();
      const code = readSecretFile(dir, "owner_code");
      return { exists: code !== null, ownerCode: code, confDir: dir };
    },
    rotateOwnerCode: async ({ listenHost, listenPort, confDir }) => {
      const host = listenHost || lastKnownConfig.listenHost || DEFAULT_LISTEN_HOST;
      const port = listenPort || lastKnownConfig.listenPort || DEFAULT_LISTEN_PORT;
      const dir = confDir || lastKnownConfig.confDir || defaultConfDir();
      const master = readSecretFile(dir, "master_bearer");
      if (master) {
        const resp = await fetchJson<{ ok: boolean; owner_code: string }>(
          `http://${host}:${port}/api/rotate-owner-code`,
          { method: "POST", headers: { Authorization: `Bearer ${master}` } },
        );
        if (resp?.ok && resp.owner_code) {
          return { ok: true, ownerCode: resp.owner_code };
        }
      }
      throw new Error("Gateway must be running to rotate owner_code via admin API");
    },
    rotateConnectorToken: async ({ listenHost, listenPort, confDir }) => {
      const host = listenHost || lastKnownConfig.listenHost || DEFAULT_LISTEN_HOST;
      const port = listenPort || lastKnownConfig.listenPort || DEFAULT_LISTEN_PORT;
      const dir = confDir || lastKnownConfig.confDir || defaultConfDir();
      const master = readSecretFile(dir, "master_bearer");
      if (master) {
        const resp = await fetchJson<{ ok: boolean; connector_token: string }>(
          `http://${host}:${port}/api/rotate-connector-token`,
          { method: "POST", headers: { Authorization: `Bearer ${master}` } },
        );
        if (resp?.ok && resp.connector_token) {
          return { ok: true, rotated: true };
        }
      }
      throw new Error("Gateway must be running to rotate connector_token via admin API");
    },
    listClients: async ({ listenHost, listenPort, confDir }): Promise<{ clients: OAuthClientInfo[] }> => {
      const host = listenHost || lastKnownConfig.listenHost || DEFAULT_LISTEN_HOST;
      const port = listenPort || lastKnownConfig.listenPort || DEFAULT_LISTEN_PORT;
      const dir = confDir || lastKnownConfig.confDir || defaultConfDir();
      const master = readSecretFile(dir, "master_bearer");
      if (!master) return { clients: [] };
      const resp = await fetchJson<{ ok: boolean; clients: OAuthClientInfo[] }>(
        `http://${host}:${port}/api/clients`,
        { headers: { Authorization: `Bearer ${master}` } },
      );
      return { clients: resp?.clients ?? [] };
    },
    revokeClient: async ({ clientId, listenHost, listenPort, confDir }) => {
      const host = listenHost || lastKnownConfig.listenHost || DEFAULT_LISTEN_HOST;
      const port = listenPort || lastKnownConfig.listenPort || DEFAULT_LISTEN_PORT;
      const dir = confDir || lastKnownConfig.confDir || defaultConfDir();
      const master = readSecretFile(dir, "master_bearer");
      if (!master) throw new Error("master_bearer not found on host");
      const resp = await fetchJson<{ ok: boolean; removed: boolean; client_id: string }>(
        `http://${host}:${port}/api/revoke`,
        {
          method: "POST",
          headers: { Authorization: `Bearer ${master}`, "Content-Type": "application/json" },
          body: JSON.stringify({ client_id: clientId }),
        },
      );
      if (!resp?.ok) throw new Error("Revoke failed");
      return { ok: true, removed: resp.removed, clientId: resp.client_id };
    },
    syncMuseAccounts: async (input): Promise<ConnectAccountsReport> => {
      const dir = input.confDir || lastKnownConfig.confDir || defaultConfDir();
      const connectorToken = readSecretFile(dir, "connector_token");
      return await syncMuseAccounts({
        action: input.action,
        mcpUrl: input.mcpUrl,
        connectorName: normalizeConnectorName(input.connectorName || DEFAULT_CONNECTOR_NAME),
        connectorToken,
        museHome: input.museHome || lastKnownConfig.museHome,
        onlyAccountIds: input.onlyAccountIds,
      });
    },
  },
});
