import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  randomUUID,
} from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import WebSocket from "ws";
import type { ConnectAccountsReport, MuseAccountSyncRow } from "../../../contracts/host.js";
import { extractPublicHostname, normalizeConnectorName } from "../../gateway/models.js";

const MUSE_ORIGIN = "https://muse.ai";
const DEFAULT_WS = "wss://hatch.metaaivm.com/v1/noise";
const APP_ID = "hatch-web";
const CHROME_UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const PROTOCOL_NAME = "Noise_XX_25519_AESGCM_SHA256";
const HASHLEN = 32;
const DHLEN = 32;
const PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const ZSTD_MAGIC = 0xfd2fb528;

// Muse Noise TargetService enum (verified empirically against muse.ai production client)
const SERVICE_AUTHD = 3;

export interface LocalMuseAccount {
  id: string;
  label: string;
  status: string;
}

export function defaultMuseHome(): string {
  return process.env.MUSE_BRIDGE_HOME?.trim() || path.join(os.homedir(), ".muse-bridge");
}

export function readLocalMuseAccounts(museHome?: string): LocalMuseAccount[] {
  const dir = museHome?.trim() || defaultMuseHome();
  const file = path.join(dir, "accounts.json");
  try {
    const raw = JSON.parse(fs.readFileSync(file, "utf8")) as { accounts?: unknown[] } | unknown[];
    const list = Array.isArray(raw) ? raw : Array.isArray(raw?.accounts) ? raw.accounts : [];
    const out: LocalMuseAccount[] = [];
    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      const id = typeof rec.id === "string" ? rec.id.trim() : "";
      if (!id) continue;
      out.push({
        id,
        label: typeof rec.label === "string" && rec.label.trim() ? rec.label.trim() : id,
        status: typeof rec.status === "string" ? rec.status : "unknown",
      });
    }
    return out;
  } catch {
    return [];
  }
}

interface StoredCookie {
  name?: string;
  value?: string;
  domain?: string;
  path?: string;
  expires?: number;
  secure?: boolean;
}

function loadAccountCookies(museHome: string, accountId: string): StoredCookie[] {
  const file = path.join(museHome, "accounts", accountId, "cookies.json");
  const raw = JSON.parse(fs.readFileSync(file, "utf8")) as StoredCookie[] | { cookies?: StoredCookie[] };
  return Array.isArray(raw) ? raw : Array.isArray(raw?.cookies) ? raw.cookies : [];
}

function buildCookieHeader(cookies: StoredCookie[], targetUrl: string): string {
  const u = new URL(targetUrl);
  const host = u.hostname.toLowerCase();
  const now = Date.now() / 1000;
  const pairs: string[] = [];
  for (const c of cookies) {
    if (!c.name || c.value == null) continue;
    if (typeof c.expires === "number" && c.expires > 0 && c.expires < now) continue;
    if (c.secure && u.protocol !== "https:") continue;
    const rawDomain = String(c.domain ?? "").toLowerCase();
    const domain = rawDomain.replace(/^\./, "");
    if (!domain) continue;
    const domainOk = host === domain || (rawDomain.startsWith(".") && host.endsWith(`.${domain}`));
    if (!domainOk) continue;
    const p = c.path || "/";
    const pathOk = u.pathname === p || (p.endsWith("/") ? u.pathname.startsWith(p) : u.pathname.startsWith(`${p}/`) || u.pathname.startsWith(p));
    if (!pathOk) continue;
    pairs.push(`${c.name}=${c.value}`);
  }
  return pairs.join("; ");
}

function pick<T = unknown>(obj: Record<string, unknown> | null | undefined, ...keys: string[]): T | undefined {
  if (!obj || typeof obj !== "object") return undefined;
  for (const k of keys) {
    if (obj[k] != null) return obj[k] as T;
  }
  return undefined;
}

function parseJsonAt(text: string, start: number): Record<string, unknown> | null {
  const open = text[start];
  if (open !== "{") return null;
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = start; i < text.length; i++) {
    const c = text[i];
    if (inStr) {
      if (esc) {
        esc = false;
        continue;
      }
      if (c === "\\") {
        esc = true;
        continue;
      }
      if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') {
      inStr = true;
      continue;
    }
    if (c === "{") depth += 1;
    else if (c === "}") {
      depth -= 1;
      if (depth === 0) {
        try {
          const parsed = JSON.parse(text.slice(start, i + 1));
          return parsed && typeof parsed === "object" && !Array.isArray(parsed)
            ? (parsed as Record<string, unknown>)
            : null;
        } catch {
          return null;
        }
      }
    }
  }
  return null;
}

function flightChunks(html: string): string[] {
  const out: string[] = [];
  const re = /self\.__next_f\.push\(\[\s*\d+\s*,\s*"((?:[^"\\]|\\.)*)"\s*\]\)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html))) {
    try {
      out.push(JSON.parse(`"${m[1]}"`) as string);
    } catch {
      // ignore malformed chunk
    }
  }
  return out;
}

function openingBraceBefore(text: string, pos: number): number {
  const stack: Array<{ i: number; c: string }> = [];
  let inStr = false;
  let esc = false;
  for (let i = 0; i < pos; i++) {
    const c = text[i];
    if (inStr) {
      if (esc) {
        esc = false;
        continue;
      }
      if (c === "\\") {
        esc = true;
        continue;
      }
      if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') {
      inStr = true;
      continue;
    }
    if (c === "{" || c === "[") stack.push({ i, c });
    else if ((c === "}" || c === "]") && stack.length) stack.pop();
  }
  for (let j = stack.length - 1; j >= 0; j--) {
    if (stack[j].c === "{") return stack[j].i;
  }
  return -1;
}

function objectsContaining(text: string, needle: string): Record<string, unknown>[] {
  const found: Record<string, unknown>[] = [];
  const seen = new Set<number>();
  let from = 0;
  while (from < text.length) {
    const at = text.indexOf(needle, from);
    if (at < 0) break;
    const start = openingBraceBefore(text, at);
    from = at + needle.length;
    if (start < 0 || seen.has(start)) continue;
    seen.add(start);
    const obj = parseJsonAt(text, start);
    if (obj) found.push(obj);
  }
  return found;
}

interface BootstrapContext {
  vmId: string;
  vmName?: string;
  gatewayUrl: string;
  authToken: string;
  notaryToken?: string;
}

function parseBootstrapFromHtml(html: string): Partial<BootstrapContext> & { backendAuthStatus?: string } | null {
  if (!html) return null;
  const chunks = flightChunks(html);
  const text = chunks.length > 0 ? chunks.join("\n") : String(html).replace(/\\"/g, '"');
  const rawCandidates = [
    ...objectsContaining(text, '"authToken"'),
    ...objectsContaining(text, '"auth_token"'),
    ...objectsContaining(text, '"cvmMigrationInventorySnapshot"'),
  ];
  const withAuth = rawCandidates.filter((obj) => pick(obj, "authToken", "auth_token"));
  const withBoth = withAuth.filter((obj) => pick(obj, "gatewayUrl", "gateway_url"));
  const withGateway = rawCandidates.filter((obj) => pick(obj, "gatewayUrl", "gateway_url"));
  const candidates = [...new Set([...withBoth, ...withAuth, ...withGateway, ...rawCandidates])];
  for (const ctx of candidates) {
    const inv = ctx.cvmMigrationInventorySnapshot as { vms?: Array<Record<string, unknown>> } | undefined;
    const vms = Array.isArray(inv?.vms) ? inv.vms : [];
    const vm = vms.find((v) => v.vmState === "RUNNING") ?? vms[0];
    const gatewayUrl =
      pick<string>(ctx, "gatewayUrl", "gateway_url") ??
      (typeof vm?.gatewayUrl === "string" ? vm.gatewayUrl : undefined);
    const vmIdFromGw = /^wss:\/\/([0-9a-f-]{36})\.metaaivm\.com/i.exec(gatewayUrl ?? "")?.[1];
    const vmId =
      (typeof vm?.vmId === "string" ? vm.vmId : undefined) ??
      pick<string>(ctx, "vmId", "vm_id") ??
      vmIdFromGw;
    if (!vmId || !gatewayUrl) continue;
    return {
      vmId,
      vmName: (typeof ctx.vmName === "string" ? ctx.vmName : undefined) ?? (typeof vm?.vmName === "string" ? vm.vmName : undefined),
      gatewayUrl,
      authToken: pick<string>(ctx, "authToken", "auth_token"),
      notaryToken: pick<string>(ctx, "noiseNotaryToken", "notary_token", "notaryToken"),
      backendAuthStatus: typeof ctx.backendAuthStatus === "string" ? ctx.backendAuthStatus : undefined,
    };
  }
  return null;
}

async function bootstrapMuse(cookies: StoredCookie[], timeoutMs = 15_000): Promise<BootstrapContext> {
  const signal = AbortSignal.timeout(timeoutMs);
  const cookie = buildCookieHeader(cookies, `${MUSE_ORIGIN}/`);
  const pageHeaders: Record<string, string> = {
    Accept: "text/html,application/xhtml+xml",
    "User-Agent": CHROME_UA,
  };
  if (cookie) pageHeaders.Cookie = cookie;

  const pageRes = await fetch(`${MUSE_ORIGIN}/`, { method: "GET", headers: pageHeaders, signal });
  if (pageRes.status === 401 || pageRes.status === 403) {
    throw new Error(`Muse session unauthorized (${pageRes.status})`);
  }
  const html = await pageRes.text();
  let ctx = parseBootstrapFromHtml(html);
  if (ctx?.backendAuthStatus && /unauth|signed.?out|logged.?out|anonymous/i.test(ctx.backendAuthStatus)) {
    throw new Error("Muse account is signed out");
  }

  const apiHeaders: Record<string, string> = {
    Accept: "application/json",
    "Content-Type": "application/json",
    Origin: MUSE_ORIGIN,
    Referer: `${MUSE_ORIGIN}/`,
    "User-Agent": CHROME_UA,
    "sec-fetch-site": "same-origin",
    "sec-fetch-mode": "cors",
    "sec-fetch-dest": "empty",
    "x-app-id": APP_ID,
    ...(cookie ? { Cookie: cookie } : {}),
  };

  if (!ctx?.authToken || (ctx.backendAuthStatus && ctx.backendAuthStatus !== "authenticated")) {
    const tokenBody = ctx?.vmId
      ? { vmAddress: ctx.gatewayUrl ?? `wss://${ctx.vmId}.metaaivm.com/`, vmName: ctx.vmName ?? ctx.vmId, force_refresh: true }
      : {};
    const tokenRes = await fetch(`${MUSE_ORIGIN}/api/hatch/token`, {
      method: "POST",
      headers: apiHeaders,
      body: JSON.stringify(tokenBody),
      signal,
    });
    if (!tokenRes.ok) {
      throw new Error(`Muse token bootstrap failed (${tokenRes.status})`);
    }
    const payload = (await tokenRes.json()) as Record<string, unknown>;
    const inner = (payload.gatewayContext ?? payload.context ?? payload) as Record<string, unknown>;
    const vmAss = inner.vmAssignment as Record<string, unknown> | undefined;
    ctx = {
      vmId: pick<string>(inner, "vmId", "vm_id") ?? pick<string>(vmAss, "vmId", "vm_id") ?? ctx?.vmId,
      gatewayUrl: pick<string>(inner, "gatewayUrl", "gateway_url") ?? ctx?.gatewayUrl ?? DEFAULT_WS,
      authToken: pick<string>(inner, "token", "authToken", "auth_token"),
      notaryToken: pick<string>(inner, "notary_token", "noiseNotaryToken", "notaryToken"),
      vmName: pick<string>(inner, "vmName", "vm_name") ?? ctx?.vmName,
    };
  }

  if (!ctx?.vmId || !ctx?.authToken) {
    throw new Error("Muse bootstrap did not return VM assignment (session may be expired)");
  }

  await fetch(`${MUSE_ORIGIN}/api/hatch/vm/wake`, {
    method: "POST",
    headers: apiHeaders,
    body: JSON.stringify({ vm_id: ctx.vmId, retry_count: 0, connect_attempt_id: randomUUID() }),
    signal,
  });

  return {
    vmId: ctx.vmId,
    vmName: ctx.vmName,
    gatewayUrl: DEFAULT_WS,
    authToken: ctx.authToken,
    notaryToken: ctx.notaryToken,
  };
}

// --- Noise_XX_25519_AESGCM_SHA256 ---
function sha256(data: Buffer): Buffer {
  return createHash("sha256").update(data).digest();
}

function hmacSha256(key: Buffer, data: Buffer): Buffer {
  return createHmac("sha256", key).update(data).digest();
}

function hkdf2(ck: Buffer, ikm: Buffer): [Buffer, Buffer] {
  const temp = hmacSha256(ck, ikm);
  const out1 = hmacSha256(temp, Buffer.from([1]));
  const out2 = hmacSha256(temp, Buffer.concat([out1, Buffer.from([2])]));
  return [out1, out2];
}

function generateX25519(): { priv: Buffer; pub: Buffer } {
  const pair = generateKeyPairSync("x25519");
  return {
    priv: pair.privateKey.export({ type: "pkcs8", format: "der" }).subarray(-DHLEN),
    pub: pair.publicKey.export({ type: "spki", format: "der" }).subarray(-DHLEN),
  };
}

function x25519Dh(privRaw: Buffer, pubRaw: Buffer): Buffer {
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, privRaw]), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey({ key: Buffer.concat([SPKI_PREFIX, pubRaw]), format: "der", type: "spki" });
  return diffieHellman({ privateKey, publicKey });
}

function nonce12(n: bigint): Buffer {
  const b = Buffer.alloc(12);
  b.writeBigUInt64BE(n, 4);
  return b;
}

interface CipherState {
  encrypt(pt: Uint8Array): Buffer;
  decrypt(ct: Buffer): Buffer;
}

function makeCipher(key: Buffer): CipherState {
  let n = 0n;
  return {
    encrypt(pt: Uint8Array): Buffer {
      const c = createCipheriv("aes-256-gcm", key, nonce12(n));
      const out = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
      n += 1n;
      return out;
    },
    decrypt(ct: Buffer): Buffer {
      const tag = ct.subarray(ct.length - 16);
      const enc = ct.subarray(0, ct.length - 16);
      const d = createDecipheriv("aes-256-gcm", key, nonce12(n));
      d.setAuthTag(tag);
      const out = Buffer.concat([d.update(enc), d.final()]);
      n += 1n;
      return out;
    },
  };
}

function createNoiseInitiator() {
  const staticPair = generateX25519();
  const ephemeral = generateX25519();
  const name = Buffer.from(PROTOCOL_NAME, "utf8");
  let h: Buffer = name.length <= HASHLEN ? Buffer.concat([name, Buffer.alloc(HASHLEN - name.length)]) : sha256(name);
  let ck: Buffer = Buffer.from(h);
  h = sha256(Buffer.concat([h, Buffer.alloc(0)]));
  let k: Buffer | null = null;
  let n = 0n;
  let remoteE: Buffer = Buffer.alloc(0);

  const mixHash = (d: Buffer) => {
    h = sha256(Buffer.concat([h, d]));
  };
  const mixKey = (ikm: Buffer) => {
    const [nextCk, nextK] = hkdf2(ck, ikm);
    ck = nextCk;
    k = nextK;
    n = 0n;
  };
  const encAd = (pt: Buffer): Buffer => {
    if (!k) {
      mixHash(pt);
      return pt;
    }
    const c = createCipheriv("aes-256-gcm", k, nonce12(n));
    c.setAAD(h);
    const ct = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
    n += 1n;
    mixHash(ct);
    return ct;
  };
  const decAd = (ct: Buffer): Buffer => {
    if (!k) {
      mixHash(ct);
      return ct;
    }
    const tag = ct.subarray(ct.length - 16);
    const enc = ct.subarray(0, ct.length - 16);
    const d = createDecipheriv("aes-256-gcm", k, nonce12(n));
    d.setAAD(h);
    d.setAuthTag(tag);
    const pt = Buffer.concat([d.update(enc), d.final()]);
    n += 1n;
    mixHash(ct);
    return pt;
  };

  return {
    msg1(): Buffer {
      mixHash(ephemeral.pub);
      return Buffer.concat([ephemeral.pub, encAd(Buffer.alloc(0))]);
    },
    readMsg2(buf: Buffer): void {
      let off = 0;
      remoteE = buf.subarray(off, off + DHLEN);
      off += DHLEN;
      mixHash(remoteE);
      mixKey(x25519Dh(ephemeral.priv, remoteE));
      const sLen = DHLEN + (k ? 16 : 0);
      const remoteS = decAd(buf.subarray(off, off + sLen));
      off += sLen;
      mixKey(x25519Dh(ephemeral.priv, remoteS));
      decAd(buf.subarray(off));
    },
    msg3AndSplit(): [Buffer, CipherState, CipherState] {
      const encS = encAd(staticPair.pub);
      mixKey(x25519Dh(staticPair.priv, remoteE));
      const msg3 = Buffer.concat([encS, encAd(Buffer.alloc(0))]);
      const [k1, k2] = hkdf2(ck, Buffer.alloc(0));
      return [msg3, makeCipher(k1), makeCipher(k2)];
    },
  };
}

// --- Minimal Protobuf Encoder/Decoder for Muse ServiceRequest/ServiceResponse ---
function writeVarint(v: number | bigint): Buffer {
  let n = typeof v === "bigint" ? v : BigInt(v);
  const out: number[] = [];
  while (n >= 0x80n) {
    out.push(Number(n & 0x7fn) | 0x80);
    n >>= 7n;
  }
  out.push(Number(n));
  return Buffer.from(out);
}
const pTag = (f: number, w: number) => writeVarint((BigInt(f) << 3n) | BigInt(w));
const pVarint = (f: number, v: number | bigint) => Buffer.concat([pTag(f, 0), writeVarint(v)]);
const pBytes = (f: number, b: Buffer) => Buffer.concat([pTag(f, 2), writeVarint(b.length), b]);
const pStr = (f: number, s: string) => pBytes(f, Buffer.from(s, "utf8"));

function encodeAuthdRequest(streamId: number, method: string, reqPath: string, body?: unknown): Buffer {
  const frameId = BigInt(Math.floor(Math.random() * 1e15) + 1);
  const payload = body !== undefined ? Buffer.from(JSON.stringify(body), "utf8") : undefined;
  const headers: Array<[string, string]> = [
    ["x-request-id", randomUUID()],
    ["x-app-id", APP_ID],
    ["accept", "application/json"],
  ];
  if (payload) headers.push(["content-type", "application/json"]);
  const hdrBufs = headers.map(([k, v]) => pBytes(3, Buffer.concat([pStr(1, k), pStr(2, v)])));
  const http = Buffer.concat([
    pStr(1, method),
    pStr(2, reqPath),
    ...hdrBufs,
    ...(payload?.length ? [pBytes(4, payload)] : []),
    pVarint(5, 1),
  ]);
  const reqMsg = Buffer.concat([pVarint(1, streamId), pBytes(2, http)]);
  const svcMsg = Buffer.concat([pVarint(1, SERVICE_AUTHD), pBytes(2, reqMsg)]);
  return Buffer.concat([pVarint(1, frameId), pVarint(2, 0), pVarint(3, 1), pBytes(4, svcMsg)]);
}

function readVarint(buf: Buffer, off: number): { value: bigint; off: number } {
  let n = 0n;
  let shift = 0n;
  let i = off;
  while (i < buf.length) {
    const b = buf[i++];
    n |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value: n, off: i };
    shift += 7n;
  }
  throw new Error("truncated varint");
}

function readFields(buf: Buffer): Array<{ field: number; wire: number; value: bigint | Buffer }> {
  const out: Array<{ field: number; wire: number; value: bigint | Buffer }> = [];
  let off = 0;
  while (off < buf.length) {
    const key = readVarint(buf, off);
    const field = Number(key.value >> 3n);
    const wire = Number(key.value & 7n);
    off = key.off;
    if (wire === 0) {
      const v = readVarint(buf, off);
      out.push({ field, wire, value: v.value });
      off = v.off;
    } else if (wire === 2) {
      const len = readVarint(buf, off);
      const start = len.off;
      const end = start + Number(len.value);
      out.push({ field, wire, value: buf.subarray(start, end) });
      off = end;
    } else if (wire === 1) {
      off += 8;
    } else if (wire === 5) {
      off += 4;
    } else {
      break;
    }
  }
  return out;
}

interface DecodedResponse {
  streamId: number;
  status?: number;
  headers: Array<[string, string]>;
  chunk?: Buffer;
  end: boolean;
}

function decodeResponseFrame(plain: Buffer): DecodedResponse | null {
  const outer = readFields(plain);
  const body = outer.find((f) => f.field === 4 && f.wire === 2)?.value as Buffer | undefined;
  if (!body) return null;
  const svc = readFields(body);
  const payload = svc.find((f) => f.field === 1 && f.wire === 2)?.value as Buffer | undefined;
  if (!payload) return null;
  const stream = readFields(payload);
  const streamId = Number(stream.find((f) => f.field === 1 && f.wire === 0)?.value ?? 0n);
  const headBuf = stream.find((f) => f.field === 3 && f.wire === 2)?.value as Buffer | undefined;
  const dataBuf = stream.find((f) => f.field === 4 && f.wire === 2)?.value as Buffer | undefined;

  let status: number | undefined;
  const headers: Array<[string, string]> = [];
  let chunk: Buffer | undefined;
  let end = false;

  if (headBuf) {
    const hf = readFields(headBuf);
    const st = hf.find((f) => f.field === 1 && f.wire === 0)?.value;
    if (st !== undefined) status = Number(st);
    for (const h of hf.filter((f) => f.field === 3 && f.wire === 2)) {
      const pair = readFields(h.value as Buffer);
      const k = (pair.find((x) => x.field === 1)?.value as Buffer | undefined)?.toString("utf8") ?? "";
      const v = (pair.find((x) => x.field === 2)?.value as Buffer | undefined)?.toString("utf8") ?? "";
      if (k) headers.push([k, v]);
    }
    const hBody = hf.find((f) => f.field === 4 && f.wire === 2)?.value as Buffer | undefined;
    if (hBody?.length) chunk = hBody;
    const hEnd = hf.find((f) => f.field === 5 && f.wire === 0)?.value;
    if (hEnd && hEnd !== 0n) end = true;
  }

  if (dataBuf) {
    const df = readFields(dataBuf);
    const dChunk = df.find((f) => f.field === 1 && f.wire === 2)?.value as Buffer | undefined;
    if (dChunk?.length) chunk = chunk ? Buffer.concat([chunk, dChunk]) : dChunk;
    const dEnd = df.find((f) => f.field === 2 && f.wire === 0)?.value;
    if (dEnd && dEnd !== 0n) end = true;
  }

  return { streamId, status, headers, chunk, end };
}

async function openAuthdSession(cookies: StoredCookie[], timeoutMs = 15_000) {
  const ctx = await bootstrapMuse(cookies, timeoutMs);
  const wsUrl = new URL(ctx.gatewayUrl);
  wsUrl.searchParams.set("vm_id", ctx.vmId);
  wsUrl.searchParams.set("auth_token", ctx.authToken);
  wsUrl.searchParams.set("app_id", APP_ID);
  wsUrl.searchParams.set("request_id", randomUUID());
  if (ctx.notaryToken) wsUrl.searchParams.set("notary_token", ctx.notaryToken);

  const ws = new WebSocket(wsUrl.toString(), {
    headers: { Origin: MUSE_ORIGIN, "User-Agent": CHROME_UA },
    perMessageDeflate: false,
  });

  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Muse WebSocket dial timed out")), timeoutMs);
    ws.once("open", () => {
      clearTimeout(timer);
      resolve();
    });
    ws.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });

  const hs = createNoiseInitiator();
  ws.send(hs.msg1());
  const msg2 = await new Promise<Buffer>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Muse Noise handshake timed out")), timeoutMs);
    ws.once("message", (d) => {
      clearTimeout(timer);
      resolve(Buffer.isBuffer(d) ? d : Buffer.from(d as ArrayBuffer));
    });
    ws.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
  hs.readMsg2(msg2);
  const [msg3, sendCipher, recvCipher] = hs.msg3AndSplit();
  ws.send(msg3);

  let nextStream = 1;

  async function rpc(method: string, reqPath: string, body?: unknown): Promise<{ status: number; body: any }> {
    const streamId = nextStream++;
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        ws.off("message", onMsg);
        reject(new Error(`authd RPC timed out: ${reqPath}`));
      }, timeoutMs);
      let status = 0;
      let resHeaders: Array<[string, string]> = [];
      const chunks: Buffer[] = [];
      const onMsg = (raw: WebSocket.RawData) => {
        try {
          const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw as ArrayBuffer);
          const decoded = decodeResponseFrame(recvCipher.decrypt(buf));
          if (!decoded || decoded.streamId !== streamId) return;
          if (decoded.status !== undefined) {
            status = decoded.status;
            resHeaders = decoded.headers;
          }
          if (decoded.chunk) chunks.push(decoded.chunk);
          if (decoded.end) {
            clearTimeout(timer);
            ws.off("message", onMsg);
            const rawBytes = Buffer.concat(chunks);
            const enc = (resHeaders.find(([k]) => k.toLowerCase() === "content-encoding") ?? [])[1] ?? "";
            const plain =
              enc.toLowerCase().includes("zstd") ||
              (rawBytes.length >= 4 && rawBytes.readUInt32LE(0) === ZSTD_MAGIC)
                ? zlib.zstdDecompressSync(rawBytes)
                : rawBytes;
            const txt = plain.toString("utf8");
            let parsed: unknown = txt;
            try {
              parsed = JSON.parse(txt);
            } catch {
              // keep raw string
            }
            resolve({ status, body: parsed });
          }
        } catch (err) {
          clearTimeout(timer);
          ws.off("message", onMsg);
          reject(err);
        }
      };
      ws.on("message", onMsg);
      ws.send(sendCipher.encrypt(encodeAuthdRequest(streamId, method, reqPath, body)));
    });
  }

  return {
    rpc,
    close() {
      try {
        ws.close();
      } catch {
        // ignore
      }
    },
  };
}

interface CustomConnectorEntry {
  name?: string;
  hosts?: string[];
  connected?: boolean;
  mode?: string;
  disabled?: boolean;
}

export async function syncMuseAccounts(opts: {
  action: "list" | "connect" | "disconnect";
  mcpUrl: string;
  connectorName: string;
  connectorToken: string | null;
  museHome?: string;
  onlyAccountIds?: string[];
}): Promise<ConnectAccountsReport> {
  const checkedAt = new Date().toISOString();
  const connectorName = normalizeConnectorName(opts.connectorName);
  const publicHostname = extractPublicHostname(opts.mcpUrl);
  const museHome = opts.museHome?.trim() || defaultMuseHome();
  const allAccounts = readLocalMuseAccounts(museHome);

  const filterSet = opts.onlyAccountIds?.length
    ? new Set(opts.onlyAccountIds.map((s) => s.trim().toLowerCase()).filter(Boolean))
    : null;
  const targets = filterSet
    ? allAccounts.filter((a) => filterSet.has(a.id.toLowerCase()) || filterSet.has(a.label.toLowerCase()))
    : allAccounts;

  if (targets.length === 0) {
    return {
      ok: false,
      mcpUrl: opts.mcpUrl,
      connectorName,
      publicHostname,
      checkedAt,
      error: `No Muse accounts found in ${museHome}/accounts.json`,
      accounts: [],
    };
  }

  if (opts.action === "connect") {
    if (!publicHostname || publicHostname === "127.0.0.1" || publicHostname === "localhost") {
      return {
        ok: false,
        mcpUrl: opts.mcpUrl,
        connectorName,
        publicHostname,
        checkedAt,
        error: "Public HTTPS Tailscale/tunnel hostname is required before connecting Muse accounts.",
        accounts: [],
      };
    }
    if (!opts.connectorToken) {
      return {
        ok: false,
        mcpUrl: opts.mcpUrl,
        connectorName,
        publicHostname,
        checkedAt,
        error: "Gateway connector_token not found. Start the Rust gateway first.",
        accounts: [],
      };
    }
  }

  const results: MuseAccountSyncRow[] = [];

  for (const acct of targets) {
    if (acct.status === "signed_out") {
      results.push({
        id: acct.id,
        label: acct.label,
        loginStatus: acct.status,
        connectorStatus: "skipped",
        connectorName: null,
        hosts: [],
        detail: "Account is signed out in ~/.muse-bridge — sign in again in Muse plugin first.",
      });
      continue;
    }

    let cookies: StoredCookie[];
    try {
      cookies = loadAccountCookies(museHome, acct.id);
    } catch (e: any) {
      results.push({
        id: acct.id,
        label: acct.label,
        loginStatus: acct.status,
        connectorStatus: "error",
        connectorName: null,
        hosts: [],
        detail: `Cookies unreadable: ${String(e?.message || e)}`,
      });
      continue;
    }

    let session: Awaited<ReturnType<typeof openAuthdSession>> | null = null;
    try {
      session = await openAuthdSession(cookies);
      const listBefore = await session.rpc("POST", "/v1/custom-connectors/list", {});
      const existing: CustomConnectorEntry[] = Array.isArray(listBefore.body?.result?.connectors)
        ? listBefore.body.result.connectors
        : [];
      const match = existing.find((c) => c.name === connectorName);

      if (opts.action === "list") {
        results.push({
          id: acct.id,
          label: acct.label,
          loginStatus: acct.status,
          connectorStatus: match?.connected ? "connected" : "disconnected",
          connectorName: match?.name ?? null,
          hosts: Array.isArray(match?.hosts) ? match.hosts : [],
          detail: match?.connected
            ? `Connected to ${(match.hosts ?? []).join(", ")}`
            : `${connectorName} not registered on this account`,
        });
      } else if (opts.action === "disconnect") {
        if (!match) {
          results.push({
            id: acct.id,
            label: acct.label,
            loginStatus: acct.status,
            connectorStatus: "disconnected",
            connectorName: null,
            hosts: [],
            detail: "Already disconnected",
          });
        } else {
          const del = await session.rpc("POST", "/v1/custom-connectors/delete", { name: connectorName });
          const deleted = del.status === 200 && Boolean(del.body?.result?.deleted);
          results.push({
            id: acct.id,
            label: acct.label,
            loginStatus: acct.status,
            connectorStatus: deleted ? "disconnected" : "error",
            connectorName: deleted ? null : connectorName,
            hosts: [],
            detail: deleted ? `Removed ${connectorName}` : `Delete failed (${del.status}): ${JSON.stringify(del.body).slice(0, 160)}`,
          });
        }
      } else {
        // action === "connect"
        const alreadyMatchingHost =
          Boolean(match?.connected) &&
          Array.isArray(match?.hosts) &&
          match.hosts.includes(publicHostname);
        const regPayload = {
          connector: {
            name: connectorName,
            mode: "api_key",
            hosts: [publicHostname],
            token_proxy: [{ field: "key", placement: "bearer_header" }],
          },
          api_key: { key: opts.connectorToken },
          replace_existing: true,
        };
        const reg = await session.rpc("POST", "/v1/custom-connectors/register", regPayload);
        if (reg.status === 200 && reg.body?.ok && reg.body?.result?.connected) {
          results.push({
            id: acct.id,
            label: acct.label,
            loginStatus: acct.status,
            connectorStatus: alreadyMatchingHost ? "already_connected" : "connected",
            connectorName,
            hosts: [publicHostname],
            detail: alreadyMatchingHost
              ? `Updated & verified ${connectorName} -> ${publicHostname}`
              : `Registered & verified ${connectorName} -> ${publicHostname}`,
          });
        } else {
          results.push({
            id: acct.id,
            label: acct.label,
            loginStatus: acct.status,
            connectorStatus: "error",
            connectorName: null,
            hosts: [],
            detail: `Register failed (${reg.status}): ${JSON.stringify(reg.body).slice(0, 200)}`,
          });
        }
      }
    } catch (err: any) {
      results.push({
        id: acct.id,
        label: acct.label,
        loginStatus: acct.status,
        connectorStatus: "error",
        connectorName: null,
        hosts: [],
        detail: String(err?.message || err).slice(0, 220),
      });
    } finally {
      session?.close();
    }
  }

  const anySuccess = results.some(
    (r) =>
      r.connectorStatus === "connected" ||
      r.connectorStatus === "already_connected" ||
      (opts.action !== "connect" && r.connectorStatus === "disconnected"),
  );
  const hasErrors = results.some((r) => r.connectorStatus === "error");

  return {
    ok: anySuccess || !hasErrors,
    mcpUrl: opts.mcpUrl,
    connectorName,
    publicHostname,
    checkedAt,
    accounts: results,
  };
}
