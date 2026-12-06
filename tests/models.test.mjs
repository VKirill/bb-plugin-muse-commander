import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const modelsSrc = fs.readFileSync(path.join(root, "src/modules/gateway/models.ts"), "utf8");
const appCss = fs.readFileSync(path.join(root, "app.css"), "utf8");
const appTsx = fs.readFileSync(path.join(root, "app.tsx"), "utf8");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));

test("package.json carries required bb plugin manifest and keywords", () => {
  assert.ok(pkg.keywords.includes("bb"));
  assert.ok(pkg.keywords.includes("bb-plugin"));
  assert.equal(pkg.bb?.server, "./server.ts");
  assert.equal(pkg.bb?.host, "./host.ts");
  assert.equal(pkg.bb?.app, "./app.tsx");
  assert.ok(pkg.engines?.bb);
  assert.ok(pkg.engines?.bbPluginSdk);
});

test("gateway models define Tailscale-friendly /muse prefix and custom.* connector name", () => {
  assert.match(modelsSrc, /DEFAULT_LISTEN_PORT\s*=\s*8026/);
  assert.match(modelsSrc, /DEFAULT_PATH_PREFIX\s*=\s*"\/muse"/);
  assert.match(modelsSrc, /DEFAULT_CONNECTOR_NAME\s*=\s*"custom\.bb_muse_commander"/);
});

test("app.css has zero hex color literals and uses responsive tile grid for Muse accounts", () => {
  const hex = /#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})\b/;
  assert.equal(appCss.match(hex), null, "app.css must use theme tokens without hex literals");
  assert.match(appCss, /\.mc-accounts-grid\s*\{[^}]*display:\s*grid/);
  assert.match(appCss, /grid-template-columns:\s*repeat\(auto-fill,\s*minmax\(/);
  assert.match(appTsx, /className="mc-accounts-grid"/);
});
