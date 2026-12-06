import type { GatewayConfigInput } from "../../contracts/host.js";
import type { PluginConfigView } from "../../contracts/rpc.js";

export const DEFAULT_TRUSTED_REDIRECT_HOSTS = "muse.ai,agent.meta.ai,platform.muse.ai";
export const DEFAULT_LISTEN_HOST = "127.0.0.1";
export const DEFAULT_LISTEN_PORT = 8026;
export const DEFAULT_PATH_PREFIX = "/muse";
export const DEFAULT_CONNECTOR_NAME = "custom.bb_muse_commander";
export const DEFAULT_ACCESS_TTL_DAYS = 30;

export function normalizePathPrefix(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed || trimmed === "/") return "";
  return trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
}

export function normalizeConnectorName(raw: string): string {
  const trimmed = raw.trim().replace(/[^A-Za-z0-9_.-]/g, "_");
  if (!trimmed) return DEFAULT_CONNECTOR_NAME;
  return trimmed.startsWith("custom.") ? trimmed : `custom.${trimmed}`;
}

export function normalizePublicBase(
  publicHost: string,
  pathPrefix: string,
  listenHost: string,
  listenPort: number,
): string {
  const trimmed = publicHost.trim().replace(/\/+$/, "").replace(/\/mcp$/, "");
  const prefix = normalizePathPrefix(pathPrefix);
  if (!trimmed) {
    return `http://${listenHost}:${listenPort}${prefix}`;
  }
  const withScheme =
    trimmed.startsWith("https://") || trimmed.startsWith("http://")
      ? trimmed
      : `https://${trimmed}`;
  if (prefix && !withScheme.endsWith(prefix)) {
    return `${withScheme}${prefix}`;
  }
  return withScheme;
}

export function normalizePublicUrl(
  publicHost: string,
  pathPrefix: string,
  listenHost: string,
  listenPort: number,
): string {
  return `${normalizePublicBase(publicHost, pathPrefix, listenHost, listenPort)}/mcp`;
}

export function extractPublicHostname(mcpUrl: string): string {
  try {
    return new URL(mcpUrl).hostname.toLowerCase();
  } catch {
    return "";
  }
}

export function normalizePublicHostOnly(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  return trimmed.replace(/\/mcp$/, "");
}

export function maskSecret(value: string | null): string {
  if (!value) return "—";
  if (value.length <= 8) return "••••••••";
  return `${value.slice(0, 4)}••••••••${value.slice(-4)}`;
}

export function formatUptime(secs: number | null): string {
  if (secs === null || !Number.isFinite(secs)) return "—";
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  if (mins < 60) return `${mins}m ${secs % 60}s`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ${mins % 60}m`;
  const days = Math.floor(hrs / 24);
  return `${days}d ${hrs % 24}h`;
}

export function buildGatewayInput(
  cfg: PluginConfigView,
  mcphubApiKey: string,
): GatewayConfigInput {
  return {
    listenHost: cfg.listenHost || DEFAULT_LISTEN_HOST,
    listenPort: cfg.listenPort || DEFAULT_LISTEN_PORT,
    publicHost: normalizePublicHostOnly(cfg.publicHost),
    pathPrefix: normalizePathPrefix(cfg.pathPrefix),
    connectorName: normalizeConnectorName(cfg.connectorName),
    confDir: "",
    museHome: cfg.museHome,
    allowedDirectories: cfg.allowedDirectories,
    trustedRedirectHosts: cfg.trustedRedirectHosts || DEFAULT_TRUSTED_REDIRECT_HOSTS,
    accessTtlDays: cfg.accessTtlDays || DEFAULT_ACCESS_TTL_DAYS,
    refreshRotate: cfg.refreshRotate,
    tunnelMode: cfg.tunnelMode,
    upstreamUrl: cfg.upstreamUrl,
    mcphubUrl: cfg.mcphubUrl,
    mcphubApiKey,
  };
}
