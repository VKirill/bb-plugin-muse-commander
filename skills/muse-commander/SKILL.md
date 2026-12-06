---
name: muse-commander
description: Manage the Rust Muse Commander MCP + REST + OAuth 2.1 gateway over Tailscale Funnel and sync custom connectors across all Meta Muse accounts in ~/.muse-bridge.
---

# Muse Commander

Use the `bb muse-commander` CLI or registered agent tools (`muse_commander_status`, `muse_commander_self_test`, `muse_commander_connect_accounts`) to operate the Rust MCP + REST + OAuth 2.1 gateway (`bb-muse-mcp`) for Meta Muse.

## Quick Commands

```bash
bb muse-commander status [--host <id>] [--json]
bb muse-commander build [--host <id>]
bb muse-commander config --tunnel-mode tailscale --path-prefix /muse --allowed-dirs "/Users/vechkasov/workspace" --auto-sync
bb muse-commander start [--host <id>]
bb muse-commander self-test [--host <id>]
bb muse-commander accounts [--host <id>]
bb muse-commander connect-accounts [--host <id>]
bb muse-commander disconnect-accounts [--host <id>]
bb muse-commander rotate-token [--host <id>]
```

## How Meta Muse Custom Connectors Work

1. `bb-muse-mcp` runs on `127.0.0.1:8026` and is exposed publicly on standard HTTPS port `443` via `tailscale funnel --bg --set-path /muse 8026` (coexisting cleanly with Gemini Commander on `/`).
2. `bb muse-commander connect-accounts` connects directly to every signed-in Muse account in `~/.muse-bridge/accounts.json` over Muse's Noise XX WebSocket (`SERVICE_AUTHD = 3`) and registers `custom.bb_muse_commander` (`mode: "api_key"`, `token_proxy: [{ field: "key", placement: "bearer_header" }]`) pointing to the Tailscale MagicDNS host.
3. Muse's `authd` proxy automatically injects `Authorization: Bearer <connector_token>` on outbound HTTPS requests to the Tailscale host — secrets are never shown to the LLM.
4. Both Streamable HTTP MCP (`POST /muse/mcp`) and REST tool endpoints (`GET /muse/api/tools`, `POST /muse/api/tools/<name>`, `GET /muse/skill.md`) plus full OAuth 2.1 + PKCE + DCR (for Muse Code CLI) are served by the same Rust binary.
