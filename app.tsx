import { useCallback, useEffect, useState } from "react";
import { definePluginApp, useRpc } from "@get-bb/plugin-sdk/app";
import "./app.css";
import type { MuseAccountSyncRow } from "./src/contracts/host.js";
import type { DashboardState, rpcContract } from "./src/contracts/rpc.js";
import { formatUptime } from "./src/modules/gateway/models.js";

function statusPillClass(status: MuseAccountSyncRow["connectorStatus"]): string {
  if (status === "connected" || status === "already_connected") return "mc-pill mc-pill-ok";
  if (status === "skipped") return "mc-pill mc-pill-warn";
  if (status === "error") return "mc-pill mc-pill-err";
  return "mc-pill mc-pill-muted";
}

function statusPillLabel(status: MuseAccountSyncRow["connectorStatus"]): string {
  switch (status) {
    case "connected":
      return "Connected";
    case "already_connected":
      return "Synced";
    case "disconnected":
      return "Not connected";
    case "skipped":
      return "Signed out";
    case "error":
      return "Error";
  }
}

function MuseCommanderPanel() {
  const rpc = useRpc<typeof rpcContract>();
  const [data, setData] = useState<DashboardState | null>(null);
  const [selectedHost, setSelectedHost] = useState<string>("");
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  // Editable config fields
  const [port, setPort] = useState("8026");
  const [tunnelMode, setTunnelMode] = useState<"tailscale" | "cloudflared" | "none">("tailscale");
  const [pathPrefix, setPathPrefix] = useState("/muse");
  const [publicHost, setPublicHost] = useState("");
  const [connectorName, setConnectorName] = useState("custom.bb_muse_commander");
  const [allowedDirs, setAllowedDirs] = useState("");
  const [mcphubUrl, setMcphubUrl] = useState("");
  const [autoSync, setAutoSync] = useState(true);

  const hydrateConfig = useCallback((dash: DashboardState) => {
    setPort(String(dash.config.listenPort));
    setTunnelMode(dash.config.tunnelMode);
    setPathPrefix(dash.config.pathPrefix);
    setPublicHost(dash.config.publicHost);
    setConnectorName(dash.config.connectorName);
    setAllowedDirs(dash.config.allowedDirectories);
    setMcphubUrl(dash.config.mcphubUrl);
    setAutoSync(dash.config.autoSyncAccounts);
  }, []);

  const load = useCallback(
    async (hostId?: string) => {
      try {
        const dash = await rpc.call("dashboard", hostId ? { hostId } : {});
        setData(dash);
        setSelectedHost(dash.selectedHostId);
        hydrateConfig(dash);
        setErr(dash.error);
      } catch (e: any) {
        setErr(String(e?.message || e));
      }
    },
    [hydrateConfig, rpc],
  );

  useEffect(() => {
    void load();
  }, [load]);

  const runAction = async (label: string, fn: () => Promise<void>) => {
    setBusy(label);
    setErr(null);
    setNotice(null);
    try {
      await fn();
    } catch (e: any) {
      setErr(String(e?.message || e));
    } finally {
      setBusy(null);
    }
  };

  const copyText = (text: string, label: string) => {
    void navigator.clipboard?.writeText(text).then(() => setNotice(`Copied ${label}`));
  };

  const status = data?.status ?? null;
  const accountsReport = data?.lastAccountSync ?? null;
  const selfTest = data?.lastSelfTest ?? null;

  const museCodeSnippet = status
    ? JSON.stringify(
        {
          mcp_servers: {
            "bb-muse-commander": {
              type: "streamable_http",
              url: status.publicUrl,
            },
          },
        },
        null,
        2,
      )
    : "";

  const museChatSnippet = status
    ? `Use the registered custom connector ${data?.config.connectorName ?? "custom.bb_muse_commander"} to access my machine at ${status.restToolsUrl} (GET for tool list, POST /<tool_name> with JSON args, or JSON-RPC MCP at ${status.publicUrl}). Start by calling bb_get_instructions.`
    : "";

  return (
    <div className="mc-page" data-bb-plugin="muse-commander">
      <div className="mc-header">
        <div className="mc-title-group">
          <h1 className="mc-title">Muse Commander</h1>
          <p className="mc-subtitle">
            Rust MCP + REST + OAuth 2.1 gateway over Tailscale Funnel with native multi-account Meta Muse sync
          </p>
        </div>
        <div className="mc-actions">
          {data?.hosts.length ? (
            <select
              className="mc-input"
              style={{ width: "auto" }}
              value={selectedHost}
              disabled={busy !== null}
              onChange={(e) => {
                setSelectedHost(e.target.value);
                void load(e.target.value);
              }}
            >
              {data.hosts.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.name} ({h.connected ? "online" : "offline"})
                </option>
              ))}
            </select>
          ) : null}
          <button
            type="button"
            className="mc-btn"
            disabled={busy !== null}
            onClick={() => void runAction("refresh", () => load(selectedHost))}
          >
            Refresh
          </button>
          <button
            type="button"
            className="mc-btn"
            disabled={busy !== null}
            onClick={() =>
              void runAction("build", async () => {
                const res = await rpc.call("buildRust", { hostId: selectedHost });
                if (!res.ok) throw new Error(res.output || "Rust build failed");
                setNotice(`Built Rust binary: ${res.binaryPath}`);
                await load(selectedHost);
              })
            }
          >
            {busy === "build" ? "Building…" : "Build Rust"}
          </button>
          {status?.running ? (
            <>
              <button
                type="button"
                className="mc-btn"
                disabled={busy !== null}
                onClick={() =>
                  void runAction("restart", async () => {
                    const next = await rpc.call("restart", { hostId: selectedHost });
                    setData(next);
                    setNotice("Gateway restarted");
                  })
                }
              >
                Restart
              </button>
              <button
                type="button"
                className="mc-btn mc-btn-danger"
                disabled={busy !== null}
                onClick={() =>
                  void runAction("stop", async () => {
                    const next = await rpc.call("stop", { hostId: selectedHost });
                    setData(next);
                    setNotice("Gateway stopped");
                  })
                }
              >
                Stop
              </button>
            </>
          ) : (
            <button
              type="button"
              className="mc-btn mc-btn-primary"
              disabled={busy !== null}
              onClick={() =>
                void runAction("start", async () => {
                  const next = await rpc.call("start", { hostId: selectedHost });
                  setData(next);
                  setNotice(`Gateway started: ${next.status?.publicUrl ?? ""}`);
                })
              }
            >
              {busy === "start" ? "Starting…" : "Start Gateway"}
            </button>
          )}
        </div>
      </div>

      {err ? <div className="mc-error">{err}</div> : null}
      {notice ? <div className="mc-notice">{notice}</div> : null}

      <div className="mc-stats-grid">
        <div className="mc-stat">
          <span className="mc-stat-label">Gateway</span>
          <span className="mc-stat-value">
            <span className={status?.running ? "mc-pill mc-pill-ok" : "mc-pill mc-pill-muted"}>
              {status?.running ? `Running · ${formatUptime(status.uptimeSecs)}` : "Stopped"}
            </span>
          </span>
        </div>
        <div className="mc-stat">
          <span className="mc-stat-label">Tunnel</span>
          <span className="mc-stat-value">
            {status?.tunnelMode ?? "—"} {status?.tunnelRunning ? "✓" : ""}
          </span>
        </div>
        <div className="mc-stat">
          <span className="mc-stat-label">Tools &amp; Bridge</span>
          <span className="mc-stat-value">
            {status?.toolsCount ?? 0} tools · MCPHub {status?.mcphubBridge ? "on" : "off"}
          </span>
        </div>
        <div className="mc-stat">
          <span className="mc-stat-label">Muse Accounts</span>
          <span className="mc-stat-value">
            {status ? `${status.museSignedInCount}/${status.museAccountsCount} signed in` : "—"}
          </span>
        </div>
        <div className="mc-stat">
          <span className="mc-stat-label">Self-Test</span>
          <span className="mc-stat-value">
            {selfTest ? (
              <span className={selfTest.ok ? "mc-pill mc-pill-ok" : "mc-pill mc-pill-err"}>
                {selfTest.passed}/{selfTest.checks.length} passed
              </span>
            ) : (
              "Not run"
            )}
          </span>
        </div>
      </div>

      {status ? (
        <div className="mc-card">
          <div className="mc-card-head">
            <h2 className="mc-card-title">Endpoints &amp; Verification</h2>
            <div className="mc-actions">
              <button
                type="button"
                className="mc-btn mc-btn-sm"
                disabled={busy !== null}
                onClick={() => copyText(status.publicUrl, "MCP URL")}
              >
                Copy MCP URL
              </button>
              <button
                type="button"
                className="mc-btn mc-btn-sm"
                disabled={busy !== null}
                onClick={() => copyText(museChatSnippet, "Muse prompt")}
              >
                Copy Muse Prompt
              </button>
              <button
                type="button"
                className="mc-btn mc-btn-sm"
                disabled={busy !== null}
                onClick={() => copyText(museCodeSnippet, "Muse Code JSON")}
              >
                Copy Muse Code JSON
              </button>
              <button
                type="button"
                className="mc-btn mc-btn-sm mc-btn-primary"
                disabled={busy !== null || !status.running}
                onClick={() =>
                  void runAction("selftest", async () => {
                    const rep = await rpc.call("selfTest", { hostId: selectedHost });
                    await load(selectedHost);
                    setNotice(`Self-test: ${rep.passed}/${rep.checks.length} passed`);
                  })
                }
              >
                {busy === "selftest" ? "Testing…" : "Run Self-Test"}
              </button>
            </div>
          </div>
          <div className="mc-code">
            {`MCP (Streamable HTTP): ${status.publicUrl}\nREST Tools API:        ${status.restToolsUrl}\nSkill Markdown:        ${status.skillUrl}\nConnector Name:        ${data?.config.connectorName ?? "custom.bb_muse_commander"}\nBinary:                ${status.binaryVersion ?? "missing"} (${status.binaryPath ?? "not built"})`}
          </div>
        </div>
      ) : null}

      <div className="mc-card">
        <div className="mc-card-head">
          <h2 className="mc-card-title">Muse Accounts (Tile Grid)</h2>
          <div className="mc-actions">
            <button
              type="button"
              className="mc-btn mc-btn-sm"
              disabled={busy !== null}
              onClick={() =>
                void runAction("check-accounts", async () => {
                  const rep = await rpc.call("syncMuseAccounts", {
                    hostId: selectedHost,
                    action: "list",
                  });
                  await load(selectedHost);
                  setNotice(`Checked ${rep.accounts.length} Muse accounts`);
                })
              }
            >
              {busy === "check-accounts" ? "Checking…" : "Check All"}
            </button>
            <button
              type="button"
              className="mc-btn mc-btn-sm mc-btn-primary"
              disabled={busy !== null || !status?.running}
              onClick={() =>
                void runAction("connect-all", async () => {
                  const rep = await rpc.call("syncMuseAccounts", {
                    hostId: selectedHost,
                    action: "connect",
                  });
                  await load(selectedHost);
                  const okCount = rep.accounts.filter(
                    (a) => a.connectorStatus === "connected" || a.connectorStatus === "already_connected",
                  ).length;
                  setNotice(`Connected ${okCount}/${rep.accounts.length} Muse accounts to ${rep.publicHostname}`);
                })
              }
            >
              {busy === "connect-all" ? "Connecting…" : "Connect All Accounts"}
            </button>
            <button
              type="button"
              className="mc-btn mc-btn-sm"
              disabled={busy !== null || !status?.running}
              onClick={() =>
                void runAction("rotate-token", async () => {
                  await rpc.call("rotateConnectorToken", { hostId: selectedHost });
                  const rep = await rpc.call("syncMuseAccounts", {
                    hostId: selectedHost,
                    action: "connect",
                  });
                  await load(selectedHost);
                  setNotice(`Rotated connector token & re-synced ${rep.accounts.length} accounts`);
                })
              }
            >
              Rotate Token &amp; Re-Sync
            </button>
          </div>
        </div>

        {accountsReport?.accounts.length ? (
          <div className="mc-accounts-grid">
            {accountsReport.accounts.map((acc) => (
              <div key={acc.id} className="mc-account-tile">
                <div className="mc-tile-top">
                  <div style={{ minWidth: 0 }}>
                    <div className="mc-tile-name" title={acc.label}>
                      {acc.label}
                    </div>
                    <div className="mc-tile-id" title={acc.id}>
                      {acc.id}
                    </div>
                  </div>
                  <span className={statusPillClass(acc.connectorStatus)}>
                    {statusPillLabel(acc.connectorStatus)}
                  </span>
                </div>
                <div className="mc-tile-detail">{acc.detail}</div>
                <div className="mc-tile-footer">
                  <button
                    type="button"
                    className="mc-btn mc-btn-sm"
                    disabled={busy !== null || !status?.running || acc.loginStatus === "signed_out"}
                    onClick={() =>
                      void runAction(`connect:${acc.id}`, async () => {
                        await rpc.call("syncMuseAccounts", {
                          hostId: selectedHost,
                          action: "connect",
                          onlyAccountIds: [acc.id],
                        });
                        await load(selectedHost);
                      })
                    }
                  >
                    Connect
                  </button>
                  <button
                    type="button"
                    className="mc-btn mc-btn-sm mc-btn-danger"
                    disabled={busy !== null || acc.loginStatus === "signed_out"}
                    onClick={() =>
                      void runAction(`disconnect:${acc.id}`, async () => {
                        await rpc.call("syncMuseAccounts", {
                          hostId: selectedHost,
                          action: "disconnect",
                          onlyAccountIds: [acc.id],
                        });
                        await load(selectedHost);
                      })
                    }
                  >
                    Disconnect
                  </button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="mc-subtitle">
            Click &ldquo;Check All&rdquo; or &ldquo;Connect All Accounts&rdquo; to inspect and sync Muse accounts from ~/.muse-bridge via Noise XX authd.
          </div>
        )}
      </div>

      <div className="mc-card">
        <div className="mc-card-head">
          <h2 className="mc-card-title">Gateway Configuration</h2>
          <button
            type="button"
            className="mc-btn mc-btn-sm mc-btn-primary"
            disabled={busy !== null}
            onClick={() =>
              void runAction("save-config", async () => {
                await rpc.call("saveConfig", {
                  targetHostId: selectedHost,
                  listenPort: Number(port) || 8026,
                  tunnelMode,
                  pathPrefix,
                  publicHost,
                  connectorName,
                  allowedDirectories: allowedDirs,
                  mcphubUrl,
                  autoSyncAccounts: autoSync,
                });
                setNotice("Configuration saved (restart gateway to apply changes)");
                await load(selectedHost);
              })
            }
          >
            Save Config
          </button>
        </div>
        <div className="mc-form-grid">
          <div className="mc-field">
            <label>Tunnel Mode</label>
            <select
              className="mc-input"
              value={tunnelMode}
              onChange={(e) => setTunnelMode(e.target.value as "tailscale" | "cloudflared" | "none")}
            >
              <option value="tailscale">Tailscale Funnel (permanent HTTPS)</option>
              <option value="cloudflared">Cloudflare Quick Tunnel</option>
              <option value="none">None (local / custom reverse proxy)</option>
            </select>
          </div>
          <div className="mc-field">
            <label>Listen Port</label>
            <input className="mc-input" value={port} onChange={(e) => setPort(e.target.value)} />
          </div>
          <div className="mc-field">
            <label>Tailscale Funnel Path Prefix</label>
            <input
              className="mc-input"
              value={pathPrefix}
              placeholder="/muse"
              onChange={(e) => setPathPrefix(e.target.value)}
            />
          </div>
          <div className="mc-field">
            <label>Custom Connector Name (custom.*)</label>
            <input
              className="mc-input"
              value={connectorName}
              onChange={(e) => setConnectorName(e.target.value)}
            />
          </div>
          <div className="mc-field">
            <label>Allowed Directories (comma-separated)</label>
            <input
              className="mc-input"
              value={allowedDirs}
              placeholder="/Users/vechkasov/workspace"
              onChange={(e) => setAllowedDirs(e.target.value)}
            />
          </div>
          <div className="mc-field">
            <label>MCPHub URL (optional bridge)</label>
            <input
              className="mc-input"
              value={mcphubUrl}
              placeholder="http://10.8.0.1:12009/mcp/smart"
              onChange={(e) => setMcphubUrl(e.target.value)}
            />
          </div>
          <div className="mc-field">
            <label>Public Host Override (blank = auto)</label>
            <input
              className="mc-input"
              value={publicHost}
              placeholder="auto from Tailscale Funnel"
              onChange={(e) => setPublicHost(e.target.value)}
            />
          </div>
        </div>
        <label className="mc-check-row">
          <input
            type="checkbox"
            checked={autoSync}
            onChange={(e) => setAutoSync(e.target.checked)}
          />
          Auto-sync Muse accounts on gateway start and every 6 hours
        </label>
      </div>

      {status?.audit.length ? (
        <div className="mc-card">
          <h2 className="mc-card-title">Recent Tool Audit ({status.audit.length})</h2>
          <table className="mc-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Tool</th>
                <th>Args</th>
                <th>Duration</th>
                <th>Result</th>
              </tr>
            </thead>
            <tbody>
              {status.audit.slice(0, 20).map((row, i) => (
                <tr key={`${row.timestamp}-${i}`}>
                  <td>{row.timestamp}</td>
                  <td>{row.tool}</td>
                  <td>{row.args_summary}</td>
                  <td>{row.duration_ms}ms</td>
                  <td>
                    <span className={row.ok ? "mc-pill mc-pill-ok" : "mc-pill mc-pill-err"}>
                      {row.ok ? "ok" : row.error || "err"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </div>
  );
}

export default definePluginApp((app) => {
  app.slots.navPanel({
    id: "muse-commander",
    title: "Muse Commander",
    icon: "Plug",
    path: "muse-commander",
    component: MuseCommanderPanel,
  });
});
