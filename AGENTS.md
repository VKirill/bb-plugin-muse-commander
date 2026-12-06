# AGENTS.md — BB Muse Commander

- **Package:** `bb-plugin-muse-commander` (BB plugin + Rust binary `bb-muse-mcp`)
- **Architecture:** Structured Modules (Technical Layer):
  - Entry points: `server.ts`, `host.ts`, `app.tsx`
  - Contracts: `src/contracts/host.ts`, `src/contracts/rpc.ts`
  - Feature modules: `src/modules/gateway/` (models + hub service), `src/modules/muse-sync/` (Noise XX `SERVICE_AUTHD=3` multi-account sync)
  - Rust core: `rust/src/` (`main.rs`, `config.rs`, `store.rs`, `oauth.rs`, `mcp.rs`, `tools.rs`, `selftest.rs`)
- **Commands:**
  - `npm run typecheck`
  - `npm test`
  - `bb plugin build .`
  - `cd rust && cargo test && cargo build --release`
- **Invariants:**
  - Never log or echo `master_bearer`, `connector_token`, `owner_code`, or Muse cookies.
  - Default Tailscale Funnel path is `/muse` on port `8026` so it coexists cleanly with `bb-plugin-gemini-commander` on `/` (`8025`).
  - Muse custom connector names must always start with `custom.`.
