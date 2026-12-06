# BB Muse Commander

> [!IMPORTANT]
> **Connect Meta Muse (Web, Mobile, and Muse Code CLI) directly to any BB machine over Tailscale Funnel** using a single ~6.5 MB native Rust MCP + REST + OAuth 2.1 gateway (`bb-muse-mcp`) with native multi-account Noise XX `authd` sync.

---

## Architecture

```mermaid
flowchart LR
    M["Meta Muse Accounts<br/>(Web / Mobile / Muse Code)"] -->|"HTTPS :443 Tailscale Funnel<br/>(/muse/mcp & /muse/api/tools)"| R["bb-muse-mcp (Rust)<br/>Bearer + OAuth 2.1 + MCP + REST"]
    R -->|"20 native tools"| FS["Workspace Files, Search<br/>& Persistent Shell"]
    R -->|"5 native BB tools"| BB["BB Hub CLI & Rules<br/>(AGENTS.md, Skills, Threads)"]
    R -->|"2 optional bridge tools"| MH["MCPHub Smart Routing"]
    UI["BB Dashboard, CLI &<br/>6h Auto-Sync"] -->|"Noise XX (SERVICE_AUTHD=3)<br/>custom_connectors.register"| M
```

## Key Features

- **Native Rust Engine (`rust/bb-muse-mcp`):** Single stripped `tokio` + `axum` binary on `127.0.0.1:8026` with all 27 Desktop Commander + BB Hub + MCPHub tools.
- **Tailscale Funnel Coexistence (`/muse` on HTTPS `:443`):** Mounts routes at both `/` and `/muse/*`, so `tailscale funnel --bg --set-path /muse 8026` runs cleanly alongside Gemini Commander (`/` -> `:8025`) on the same Tailscale MagicDNS hostname.
- **Dual Auth (Muse `api_key` Bearer + Full OAuth 2.1 PKCE/DCR):**
  - `connector_token` (`0600` in `~/.config/bb-muse-commander/connector_token`) for zero-click Muse `authd` `token_proxy` (`bearer_header`).
  - Full RFC 9728 / RFC 8414 / RFC 7591 OAuth 2.1 + PKCE `S256` for Muse Code CLI (`muse mcp login`) and `direct_oauth`.
- **Native Multi-Account Sync (Zero Browser Automation):** Reads all signed-in Muse accounts from `~/.muse-bridge/accounts.json` and registers/verifies `custom.bb_muse_commander` directly via Muse's Noise XX WebSocket (`SERVICE_AUTHD = 3` -> `POST /v1/custom-connectors/register`).
- **19-Check Empirical Self-Test (`bb-muse-mcp self-test`):** Verifies OAuth 2.1 discovery, PKCE, tokens, Streamable HTTP MCP, Muse Bearer auth, REST tool API (`/api/tools/<name>`), and `/skill.md`.

## Installation & Quick Start

```bash
bb plugin install 'git:https://github.com/VKirill/bb-plugin-muse-commander.git@semver:^0.1.0'
bb muse-commander build --host <your-host-id>
bb muse-commander config --target-host <your-host-id> --tunnel-mode tailscale --path-prefix /muse --allowed-dirs "/Users/vechkasov/workspace" --auto-sync
bb muse-commander start --host <your-host-id>
bb muse-commander self-test --host <your-host-id>
bb muse-commander connect-accounts --host <your-host-id>
```
