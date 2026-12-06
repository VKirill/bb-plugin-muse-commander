import { defineRpcContract } from "@get-bb/plugin-sdk";
import { z } from "zod";
import {
  connectAccountsReportSchema,
  hostStatusSchema,
  oauthClientSchema,
  selfTestReportSchema,
} from "./host.js";

export const hostInfoSchema = z.object({
  id: z.string(),
  name: z.string(),
  connected: z.boolean(),
});
export type HostInfo = z.infer<typeof hostInfoSchema>;

export const pluginConfigViewSchema = z.object({
  targetHostId: z.string(),
  listenHost: z.string(),
  listenPort: z.number().int(),
  publicHost: z.string(),
  pathPrefix: z.string(),
  connectorName: z.string(),
  museHome: z.string(),
  allowedDirectories: z.string(),
  trustedRedirectHosts: z.string(),
  accessTtlDays: z.number().int(),
  refreshRotate: z.boolean(),
  tunnelMode: z.enum(["none", "cloudflared", "tailscale"]),
  upstreamUrl: z.string(),
  mcphubUrl: z.string(),
  hasMcphubApiKey: z.boolean(),
  autoSyncAccounts: z.boolean().default(true),
});
export type PluginConfigView = z.infer<typeof pluginConfigViewSchema>;

export const dashboardStateSchema = z.object({
  hosts: z.array(hostInfoSchema),
  selectedHostId: z.string(),
  config: pluginConfigViewSchema,
  status: hostStatusSchema.nullable(),
  clients: z.array(oauthClientSchema),
  lastSelfTest: selfTestReportSchema.nullable(),
  lastAccountSync: connectAccountsReportSchema.nullable().default(null),
  error: z.string().nullable(),
});
export type DashboardState = z.infer<typeof dashboardStateSchema>;

export const rpcContract = defineRpcContract({
  dashboard: {
    input: z.object({ hostId: z.string().optional() }).optional(),
    output: dashboardStateSchema,
  },
  start: {
    input: z.object({ hostId: z.string().optional() }).optional(),
    output: dashboardStateSchema,
  },
  stop: {
    input: z.object({ hostId: z.string().optional() }).optional(),
    output: dashboardStateSchema,
  },
  restart: {
    input: z.object({ hostId: z.string().optional() }).optional(),
    output: dashboardStateSchema,
  },
  buildRust: {
    input: z.object({ hostId: z.string().optional() }).optional(),
    output: z.object({
      ok: z.boolean(),
      binaryPath: z.string().nullable(),
      output: z.string(),
    }),
  },
  selfTest: {
    input: z.object({ hostId: z.string().optional() }).optional(),
    output: selfTestReportSchema,
  },
  getOwnerCode: {
    input: z.object({ hostId: z.string().optional() }).optional(),
    output: z.object({
      exists: z.boolean(),
      ownerCode: z.string().nullable(),
      confDir: z.string(),
    }),
  },
  rotateOwnerCode: {
    input: z.object({ hostId: z.string().optional() }).optional(),
    output: z.object({
      ok: z.boolean(),
      ownerCode: z.string(),
    }),
  },
  rotateConnectorToken: {
    input: z.object({ hostId: z.string().optional() }).optional(),
    output: z.object({
      ok: z.boolean(),
      rotated: z.boolean(),
    }),
  },
  revokeClient: {
    input: z.object({
      hostId: z.string().optional(),
      clientId: z.string().min(1),
    }),
    output: z.object({
      ok: z.boolean(),
      removed: z.boolean(),
      clientId: z.string(),
    }),
  },
  saveConfig: {
    input: z.object({
      targetHostId: z.string().optional(),
      listenHost: z.string().optional(),
      listenPort: z.number().int().min(1024).max(65535).optional(),
      publicHost: z.string().optional(),
      pathPrefix: z.string().optional(),
      connectorName: z.string().optional(),
      museHome: z.string().optional(),
      allowedDirectories: z.string().optional(),
      trustedRedirectHosts: z.string().optional(),
      accessTtlDays: z.number().int().min(1).max(365).optional(),
      refreshRotate: z.boolean().optional(),
      tunnelMode: z.enum(["none", "cloudflared", "tailscale"]).optional(),
      upstreamUrl: z.string().optional(),
      mcphubUrl: z.string().optional(),
      autoSyncAccounts: z.boolean().optional(),
    }),
    output: pluginConfigViewSchema,
  },
  syncMuseAccounts: {
    input: z
      .object({
        hostId: z.string().optional(),
        action: z.enum(["list", "connect", "disconnect"]).default("connect"),
        onlyAccountIds: z.array(z.string()).optional(),
      })
      .optional(),
    output: connectAccountsReportSchema,
  },
});
