import { defineRpcContract } from "@get-bb/plugin-sdk";
import { z } from "zod";

export const auditEntrySchema = z.object({
  timestamp: z.string(),
  tool: z.string(),
  args_summary: z.string(),
  duration_ms: z.number(),
  ok: z.boolean(),
  error: z.string().nullable().optional(),
});
export type AuditEntry = z.infer<typeof auditEntrySchema>;

export const oauthClientSchema = z.object({
  client_id: z.string(),
  client_name: z.string(),
  redirect_uris: z.array(z.string()),
  created_at: z.number(),
  access_tokens: z.number(),
  refresh_tokens: z.number(),
});
export type OAuthClientInfo = z.infer<typeof oauthClientSchema>;

export const selfTestCheckSchema = z.object({
  name: z.string(),
  ok: z.boolean(),
  detail: z.string(),
});

export const selfTestReportSchema = z.object({
  ok: z.boolean(),
  passed: z.number(),
  failed: z.number(),
  checks: z.array(selfTestCheckSchema),
});
export type SelfTestReport = z.infer<typeof selfTestReportSchema>;

export const museAccountSyncRowSchema = z.object({
  id: z.string(),
  label: z.string(),
  loginStatus: z.string(),
  connectorStatus: z.enum(["connected", "already_connected", "disconnected", "skipped", "error"]),
  connectorName: z.string().nullable(),
  hosts: z.array(z.string()).default([]),
  detail: z.string(),
});
export type MuseAccountSyncRow = z.infer<typeof museAccountSyncRowSchema>;

export const connectAccountsReportSchema = z.object({
  ok: z.boolean(),
  mcpUrl: z.string(),
  connectorName: z.string(),
  publicHostname: z.string(),
  checkedAt: z.string(),
  error: z.string().optional(),
  accounts: z.array(museAccountSyncRowSchema),
});
export type ConnectAccountsReport = z.infer<typeof connectAccountsReportSchema>;

export const gatewayConfigInputSchema = z.object({
  listenHost: z.string().default("127.0.0.1"),
  listenPort: z.number().int().min(1024).max(65535).default(8026),
  publicHost: z.string().default(""),
  pathPrefix: z.string().default("/muse"),
  connectorName: z.string().default("custom.bb_muse_commander"),
  confDir: z.string().default(""),
  museHome: z.string().default(""),
  allowedDirectories: z.string().default(""),
  trustedRedirectHosts: z.string().default("muse.ai,agent.meta.ai,platform.muse.ai"),
  accessTtlDays: z.number().int().min(1).max(365).default(30),
  refreshRotate: z.boolean().default(false),
  tunnelMode: z.enum(["none", "cloudflared", "tailscale"]).default("tailscale"),
  upstreamUrl: z.string().default(""),
  mcphubUrl: z.string().default(""),
  mcphubApiKey: z.string().default(""),
});
export type GatewayConfigInput = z.infer<typeof gatewayConfigInputSchema>;

export const hostStatusSchema = z.object({
  platform: z.string(),
  arch: z.string(),
  hostname: z.string(),
  binaryPath: z.string().nullable(),
  binaryVersion: z.string().nullable(),
  cargoAvailable: z.boolean(),
  cloudflaredAvailable: z.boolean(),
  tailscaleAvailable: z.boolean(),
  museAccountsCount: z.number().default(0),
  museSignedInCount: z.number().default(0),
  running: z.boolean(),
  pid: z.number().nullable(),
  listenUrl: z.string(),
  publicUrl: z.string(),
  restToolsUrl: z.string(),
  skillUrl: z.string(),
  pathPrefix: z.string(),
  tunnelMode: z.enum(["none", "cloudflared", "tailscale"]),
  tunnelUrl: z.string().nullable(),
  tunnelRunning: z.boolean(),
  uptimeSecs: z.number().nullable(),
  clientsCount: z.number(),
  activeAccessTokens: z.number(),
  activeRefreshTokens: z.number(),
  activeSessions: z.number(),
  toolsCount: z.number(),
  allowedDirs: z.array(z.string()),
  mcphubBridge: z.boolean(),
  upstreamProxy: z.boolean(),
  confDir: z.string(),
  ownerCodeExists: z.boolean(),
  connectorTokenExists: z.boolean(),
  audit: z.array(auditEntrySchema),
  lastError: z.string().nullable(),
});
export type HostGatewayStatus = z.infer<typeof hostStatusSchema>;

export const hostContract = defineRpcContract({
  status: {
    input: z.object({
      listenHost: z.string().optional(),
      listenPort: z.number().int().optional(),
      confDir: z.string().optional(),
      museHome: z.string().optional(),
      publicHost: z.string().optional(),
      pathPrefix: z.string().optional(),
      tunnelMode: z.enum(["none", "cloudflared", "tailscale"]).optional(),
    }),
    output: hostStatusSchema,
  },
  start: {
    input: gatewayConfigInputSchema,
    output: hostStatusSchema,
  },
  stop: {
    input: z.object({
      listenHost: z.string().optional(),
      listenPort: z.number().int().optional(),
      confDir: z.string().optional(),
      pathPrefix: z.string().optional(),
    }),
    output: hostStatusSchema,
  },
  buildRust: {
    input: z.object({
      pluginRoot: z.string().optional(),
    }),
    output: z.object({
      ok: z.boolean(),
      binaryPath: z.string().nullable(),
      output: z.string(),
    }),
  },
  selfTest: {
    input: z.object({
      baseUrl: z.string(),
      confDir: z.string().optional(),
    }),
    output: selfTestReportSchema,
  },
  getOwnerCode: {
    input: z.object({ confDir: z.string().optional() }),
    output: z.object({
      exists: z.boolean(),
      ownerCode: z.string().nullable(),
      confDir: z.string(),
    }),
  },
  rotateOwnerCode: {
    input: z.object({
      listenHost: z.string().optional(),
      listenPort: z.number().int().optional(),
      confDir: z.string().optional(),
    }),
    output: z.object({
      ok: z.boolean(),
      ownerCode: z.string(),
    }),
  },
  rotateConnectorToken: {
    input: z.object({
      listenHost: z.string().optional(),
      listenPort: z.number().int().optional(),
      confDir: z.string().optional(),
    }),
    output: z.object({
      ok: z.boolean(),
      rotated: z.boolean(),
    }),
  },
  listClients: {
    input: z.object({
      listenHost: z.string().optional(),
      listenPort: z.number().int().optional(),
      confDir: z.string().optional(),
    }),
    output: z.object({
      clients: z.array(oauthClientSchema),
    }),
  },
  revokeClient: {
    input: z.object({
      clientId: z.string().min(1),
      listenHost: z.string().optional(),
      listenPort: z.number().int().optional(),
      confDir: z.string().optional(),
    }),
    output: z.object({
      ok: z.boolean(),
      removed: z.boolean(),
      clientId: z.string(),
    }),
  },
  syncMuseAccounts: {
    input: z.object({
      action: z.enum(["list", "connect", "disconnect"]),
      mcpUrl: z.string().min(1),
      connectorName: z.string().default("custom.bb_muse_commander"),
      confDir: z.string().optional(),
      museHome: z.string().optional(),
      onlyAccountIds: z.array(z.string()).optional(),
    }),
    output: connectAccountsReportSchema,
  },
});
