import {
  PluginCliError,
  cliCommand,
  defineCli,
  type BbPluginApi,
} from "@get-bb/plugin-sdk";
import { z } from "zod";
import { rpcContract } from "./src/contracts/rpc.js";
import { createGatewayService } from "./src/modules/gateway/server/service.js";

export { rpcContract };

export default async function plugin(bb: BbPluginApi) {
  const settings = bb.settings.define({
    mcphubApiKey: {
      type: "string",
      label: "MCPHub Bearer API key (optional bridge)",
      secret: true,
    },
  });

  const service = createGatewayService({
    bb,
    getSecretKey: async () => (await settings.get()).mcphubApiKey ?? "",
  });

  bb.rpc.register(rpcContract, {
    dashboard: (input) => service.getDashboard(input?.hostId),
    start: (input) => service.start(input?.hostId),
    stop: (input) => service.stop(input?.hostId),
    restart: (input) => service.restart(input?.hostId),
    buildRust: (input) => service.buildRust(input?.hostId),
    selfTest: (input) => service.selfTest(input?.hostId),
    getOwnerCode: (input) => service.getOwnerCode(input?.hostId),
    rotateOwnerCode: (input) => service.rotateOwnerCode(input?.hostId),
    rotateConnectorToken: (input) => service.rotateConnectorToken(input?.hostId),
    revokeClient: (input) => service.revokeClient(input.clientId, input.hostId),
    saveConfig: (input) => service.saveConfig(input),
    syncMuseAccounts: (input) => service.syncAccounts(input),
  });

  bb.background.schedule("auto-sync-muse-accounts", "0 */6 * * *", async () => {
    const cfg = await service.loadConfig();
    if (!cfg.autoSyncAccounts) return;
    try {
      const dash = await service.getDashboard();
      if (!dash.status?.running || !dash.status.publicUrl.startsWith("https://")) return;
      await service.syncAccounts({ action: "connect" });
    } catch (err) {
      bb.log.warn(`Scheduled auto-sync-muse-accounts failed: ${String(err)}`);
    }
  });

  bb.cli.register(
    defineCli({
      name: "muse-commander",
      summary: "Manage the Rust MCP + REST + OAuth 2.1 gateway for Meta Muse custom connectors over Tailscale Funnel",
      commands: {
        status: cliCommand({
          summary: "Show Muse Commander gateway status on a BB machine",
          options: {
            host: { type: "string", description: "Target BB host ID" },
            json: { type: "boolean", description: "Emit machine-readable JSON" },
          },
          async run(input) {
            const state = await service.getDashboard(input.options.host);
            if (input.options.json) {
              return { exitCode: 0, stdout: JSON.stringify(state, null, 2) };
            }
            const s = state.status;
            if (!s) {
              return { exitCode: 1, stderr: state.error ?? "Host status unavailable" };
            }
            const lines = [
              `Host: ${state.selectedHostId} (${s.hostname} / ${s.platform}-${s.arch})`,
              `Status: ${s.running ? "RUNNING" : "STOPPED"} | Binary: ${s.binaryVersion ?? "missing"}`,
              `Public MCP URL: ${s.publicUrl}`,
              `Public REST URL: ${s.restToolsUrl}`,
              `Listen URL: ${s.listenUrl} | Tunnel: ${s.tunnelMode}${s.tunnelUrl ? ` (${s.tunnelUrl})` : ""}`,
              `Connector: ${state.config.connectorName} | Muse accounts: ${s.museSignedInCount}/${s.museAccountsCount} signed in`,
              `Tools: ${s.toolsCount} | OAuth clients: ${s.clientsCount} | MCPHub bridge: ${s.mcphubBridge ? "on" : "off"}`,
            ];
            return { exitCode: 0, stdout: lines.join("\n") };
          },
        }),
        start: cliCommand({
          summary: "Start the Rust Muse Commander gateway and Tailscale Funnel",
          options: {
            host: { type: "string", description: "Target BB host ID" },
            json: { type: "boolean", description: "Emit JSON" },
          },
          async run(input) {
            const state = await service.start(input.options.host);
            return {
              exitCode: 0,
              stdout: input.options.json
                ? JSON.stringify(state, null, 2)
                : `Started Muse Commander on ${state.selectedHostId}: ${state.status?.publicUrl ?? ""}`,
            };
          },
        }),
        stop: cliCommand({
          summary: "Stop the Rust Muse Commander gateway",
          options: {
            host: { type: "string", description: "Target BB host ID" },
            json: { type: "boolean", description: "Emit JSON" },
          },
          async run(input) {
            const state = await service.stop(input.options.host);
            return {
              exitCode: 0,
              stdout: input.options.json
                ? JSON.stringify(state, null, 2)
                : `Stopped Muse Commander on ${state.selectedHostId}`,
            };
          },
        }),
        restart: cliCommand({
          summary: "Restart the Rust Muse Commander gateway",
          options: {
            host: { type: "string", description: "Target BB host ID" },
            json: { type: "boolean", description: "Emit JSON" },
          },
          async run(input) {
            const state = await service.restart(input.options.host);
            return {
              exitCode: 0,
              stdout: input.options.json
                ? JSON.stringify(state, null, 2)
                : `Restarted Muse Commander on ${state.selectedHostId}: ${state.status?.publicUrl ?? ""}`,
            };
          },
        }),
        build: cliCommand({
          summary: "Compile and install the Rust bb-muse-mcp binary on the target host",
          options: {
            host: { type: "string", description: "Target BB host ID" },
            json: { type: "boolean", description: "Emit JSON" },
          },
          async run(input) {
            const res = await service.buildRust(input.options.host);
            if (!res.ok) {
              throw new PluginCliError(res.output || "Rust build failed", { code: "build_failed" });
            }
            return {
              exitCode: 0,
              stdout: input.options.json
                ? JSON.stringify(res, null, 2)
                : `Built Rust binary at ${res.binaryPath}`,
            };
          },
        }),
        "self-test": cliCommand({
          summary: "Run the 19-check empirical OAuth 2.1 + Bearer + MCP + REST self-test",
          options: {
            host: { type: "string", description: "Target BB host ID" },
            json: { type: "boolean", description: "Emit JSON" },
          },
          async run(input) {
            const report = await service.selfTest(input.options.host);
            if (input.options.json) {
              return { exitCode: report.ok ? 0 : 1, stdout: JSON.stringify(report, null, 2) };
            }
            const lines = report.checks.map(
              (c) => `${c.ok ? "PASS" : "FAIL"}  ${c.name} — ${c.detail}`,
            );
            lines.push(`Summary: ${report.passed}/${report.checks.length} passed`);
            return { exitCode: report.ok ? 0 : 1, stdout: lines.join("\n") };
          },
        }),
        accounts: cliCommand({
          summary: "Check which Muse accounts have the custom connector registered via authd",
          options: {
            host: { type: "string", description: "Target BB host ID" },
            json: { type: "boolean", description: "Emit JSON" },
          },
          async run(input) {
            const report = await service.syncAccounts({ hostId: input.options.host, action: "list" });
            if (input.options.json) {
              return { exitCode: report.ok ? 0 : 1, stdout: JSON.stringify(report, null, 2) };
            }
            const lines = [
              `Connector: ${report.connectorName} | MCP URL: ${report.mcpUrl}`,
              ...report.accounts.map(
                (a) => `${a.connectorStatus.toUpperCase().padEnd(18)} ${a.label} (${a.id}) — ${a.detail}`,
              ),
            ];
            return { exitCode: report.ok ? 0 : 1, stdout: lines.join("\n") };
          },
        }),
        "connect-accounts": cliCommand({
          summary: "Register and verify the custom connector across all signed-in Muse accounts over Noise XX authd",
          options: {
            host: { type: "string", description: "Target BB host ID" },
            accounts: { type: "string", description: "Comma-separated subset of account IDs or labels" },
            json: { type: "boolean", description: "Emit JSON" },
          },
          async run(input) {
            const onlyAccountIds = input.options.accounts
              ? input.options.accounts.split(",").map((s) => s.trim()).filter(Boolean)
              : undefined;
            const report = await service.syncAccounts({
              hostId: input.options.host,
              action: "connect",
              onlyAccountIds,
            });
            if (input.options.json) {
              return { exitCode: report.ok ? 0 : 1, stdout: JSON.stringify(report, null, 2) };
            }
            const lines = [
              `Connector: ${report.connectorName} -> ${report.publicHostname}`,
              ...report.accounts.map(
                (a) => `${a.connectorStatus.toUpperCase().padEnd(18)} ${a.label} — ${a.detail}`,
              ),
            ];
            if (report.error) lines.push(`Error: ${report.error}`);
            return { exitCode: report.ok ? 0 : 1, stdout: lines.join("\n") };
          },
        }),
        "disconnect-accounts": cliCommand({
          summary: "Remove the custom connector from signed-in Muse accounts",
          options: {
            host: { type: "string", description: "Target BB host ID" },
            accounts: { type: "string", description: "Comma-separated subset of account IDs or labels" },
            json: { type: "boolean", description: "Emit JSON" },
          },
          async run(input) {
            const onlyAccountIds = input.options.accounts
              ? input.options.accounts.split(",").map((s) => s.trim()).filter(Boolean)
              : undefined;
            const report = await service.syncAccounts({
              hostId: input.options.host,
              action: "disconnect",
              onlyAccountIds,
            });
            if (input.options.json) {
              return { exitCode: report.ok ? 0 : 1, stdout: JSON.stringify(report, null, 2) };
            }
            const lines = report.accounts.map(
              (a) => `${a.connectorStatus.toUpperCase().padEnd(18)} ${a.label} — ${a.detail}`,
            );
            return { exitCode: report.ok ? 0 : 1, stdout: lines.join("\n") };
          },
        }),
        "rotate-token": cliCommand({
          summary: "Rotate the Muse connector Bearer token and re-sync all signed-in Muse accounts",
          options: {
            host: { type: "string", description: "Target BB host ID" },
            noSync: { type: "boolean", description: "Skip immediate re-sync of Muse accounts" },
          },
          async run(input) {
            await service.rotateConnectorToken(input.options.host);
            if (!input.options.noSync) {
              const report = await service.syncAccounts({ hostId: input.options.host, action: "connect" });
              return {
                exitCode: report.ok ? 0 : 1,
                stdout: `Rotated connector token and synced ${report.accounts.filter((a) => a.connectorStatus === "connected" || a.connectorStatus === "already_connected").length}/${report.accounts.length} Muse accounts.`,
              };
            }
            return { exitCode: 0, stdout: "Rotated connector_token successfully." };
          },
        }),
        config: cliCommand({
          summary: "Inspect or update Muse Commander plugin configuration",
          options: {
            targetHost: { type: "string", description: "Default BB host ID" },
            port: { type: "string", description: "Listen port (default 8026)" },
            publicHost: { type: "string", description: "Explicit public HTTPS host (blank = auto from Tailscale/tunnel)" },
            pathPrefix: { type: "string", description: "Tailscale Funnel path prefix (default /muse)" },
            connectorName: { type: "string", description: "Muse authd custom connector name (must start with custom.)" },
            tunnelMode: { type: "string", description: "tailscale | cloudflared | none" },
            allowedDirs: { type: "string", description: "Comma-separated allowed root directories" },
            mcphubUrl: { type: "string", description: "Optional MCPHub smart endpoint URL" },
            autoSync: { type: "boolean", description: "Enable 6h auto-sync across Muse accounts" },
            noAutoSync: { type: "boolean", description: "Disable 6h auto-sync across Muse accounts" },
          },
          async run(input) {
            const patch: Record<string, unknown> = {};
            if (input.options.targetHost !== undefined) patch.targetHostId = input.options.targetHost;
            if (input.options.port !== undefined) patch.listenPort = Number(input.options.port);
            if (input.options.publicHost !== undefined) patch.publicHost = input.options.publicHost;
            if (input.options.pathPrefix !== undefined) patch.pathPrefix = input.options.pathPrefix;
            if (input.options.connectorName !== undefined) patch.connectorName = input.options.connectorName;
            if (input.options.tunnelMode !== undefined) {
              if (!["none", "cloudflared", "tailscale"].includes(input.options.tunnelMode)) {
                throw new PluginCliError("tunnelMode must be tailscale, cloudflared, or none", { code: "invalid_arg" });
              }
              patch.tunnelMode = input.options.tunnelMode;
            }
            if (input.options.allowedDirs !== undefined) patch.allowedDirectories = input.options.allowedDirs;
            if (input.options.mcphubUrl !== undefined) patch.mcphubUrl = input.options.mcphubUrl;
            if (input.options.autoSync) patch.autoSyncAccounts = true;
            if (input.options.noAutoSync) patch.autoSyncAccounts = false;

            const updated = Object.keys(patch).length > 0
              ? await service.saveConfig(patch)
              : (await service.getDashboard()).config;
            return { exitCode: 0, stdout: JSON.stringify(updated, null, 2) };
          },
        }),
      },
    }),
  );

  bb.agents.registerTool({
    name: "muse_commander_status",
    description:
      "Inspect the Rust Muse Commander MCP + REST + OAuth 2.1 gateway status, Tailscale Funnel public URL, connected Muse accounts, and recent tool audit log.",
    parameters: z.object({
      hostId: z.string().optional().describe("Optional BB host ID"),
    }),
    async execute(args) {
      const dash = await service.getDashboard(args.hostId);
      const summary = {
        selectedHostId: dash.selectedHostId,
        running: dash.status?.running ?? false,
        publicUrl: dash.status?.publicUrl ?? null,
        restToolsUrl: dash.status?.restToolsUrl ?? null,
        connectorName: dash.config.connectorName,
        museAccountsCount: dash.status?.museAccountsCount ?? 0,
        museSignedInCount: dash.status?.museSignedInCount ?? 0,
        toolsCount: dash.status?.toolsCount ?? 0,
        mcphubBridge: dash.status?.mcphubBridge ?? false,
        lastSelfTestOk: dash.lastSelfTest?.ok ?? null,
        lastAccountSync: dash.lastAccountSync,
        error: dash.error ?? dash.status?.lastError ?? null,
      };
      return { content: [{ type: "text", text: JSON.stringify(summary, null, 2) }] };
    },
  });

  bb.agents.registerTool({
    name: "muse_commander_self_test",
    description:
      "Run the empirical 19-check OAuth 2.1 + Bearer + MCP + REST E2E self-test against the running Muse Commander Rust gateway.",
    parameters: z.object({
      hostId: z.string().optional().describe("Optional BB host ID"),
    }),
    async execute(args) {
      const report = await service.selfTest(args.hostId);
      return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] };
    },
  });

  bb.agents.registerTool({
    name: "muse_commander_connect_accounts",
    description:
      "Register and verify the Muse Commander custom connector across all signed-in Meta Muse accounts in ~/.muse-bridge via Noise XX authd.",
    parameters: z.object({
      hostId: z.string().optional().describe("Optional BB host ID"),
      action: z.enum(["list", "connect", "disconnect"]).optional().describe("Sync action (default connect)"),
      onlyAccountIds: z.array(z.string()).optional().describe("Optional subset of Muse account IDs or labels"),
    }),
    async execute(args) {
      const report = await service.syncAccounts({
        hostId: args.hostId,
        action: args.action ?? "connect",
        onlyAccountIds: args.onlyAccountIds,
      });
      return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] };
    },
  });

  bb.log.info("Muse Commander plugin loaded");
}
