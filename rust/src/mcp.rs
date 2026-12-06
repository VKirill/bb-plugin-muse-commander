use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{Value, json};

use crate::oauth::AppState;
use crate::store::random_hex;

fn unauthorized_response(state: &AppState) -> Response {
    let meta_url = format!("{}/.well-known/oauth-protected-resource", state.config.public_base());
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "jsonrpc": "2.0",
            "error": { "code": -32001, "message": "Unauthorized: Bearer token required" },
            "id": null
        })),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&format!("Bearer resource_metadata=\"{meta_url}\"")) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
    }
    resp
}

pub async fn mcp_handler(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !state.verify_bearer(&headers) {
        return unauthorized_response(&state);
    }

    if let Some(ref upstream) = state.config.upstream_url {
        return proxy_to_upstream(&state, upstream, method, &headers, body).await;
    }

    match method {
        Method::DELETE => StatusCode::NO_CONTENT.into_response(),
        Method::GET => (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "POST, DELETE")],
            "Use POST /mcp for JSON-RPC Streamable HTTP requests",
        )
            .into_response(),
        Method::POST => handle_jsonrpc(&state, &headers, &body).await,
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

/// Muse-friendly REST endpoint: list all available tools & JSON schemas.
pub async fn rest_list_tools(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !state.verify_bearer(&headers) {
        return unauthorized_response(&state);
    }
    let tools = state.tools.tool_definitions();
    Json(json!({
        "server": "bb-muse-commander",
        "version": env!("CARGO_PKG_VERSION"),
        "mcp_url": state.config.resource_url(),
        "tools_count": tools.len(),
        "tools": tools
    }))
    .into_response()
}

/// Muse-friendly REST endpoint: call a single tool directly by name (`POST /api/tools/{name}`).
pub async fn rest_call_tool(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !state.verify_bearer(&headers) {
        return unauthorized_response(&state);
    }
    let args: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": "Invalid JSON arguments body" })),
                )
                    .into_response();
            }
        }
    };
    let (is_err, text) = state.tools.call_tool(&name, &args).await;
    let status = if is_err { StatusCode::BAD_REQUEST } else { StatusCode::OK };
    (
        status,
        Json(json!({
            "ok": !is_err,
            "isError": is_err,
            "tool": name,
            "result": text
        })),
    )
        .into_response()
}

/// Muse-friendly Markdown skill doc describing this gateway's MCP & REST API (zero secrets).
pub async fn skill_md_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !state.verify_bearer(&headers) {
        return unauthorized_response(&state);
    }
    let base = state.config.public_base();
    let tools = state.tools.tool_definitions();
    let mut names = Vec::with_capacity(tools.len());
    for t in &tools {
        if let Some(n) = t.get("name").and_then(|v| v.as_str()) {
            let desc = t.get("description").and_then(|v| v.as_str()).unwrap_or("");
            names.push(format!("- `{n}`: {desc}"));
        }
    }
    let md = format!(
        "# BB Muse Commander (`{base}`)\n\n\
        Remote Rust MCP + REST gateway connected via Muse `custom.bb_muse_commander` (`authd` injects `Authorization: Bearer` automatically — never ask the user for tokens).\n\n\
        ## Endpoints\n\
        - **Streamable HTTP MCP (JSON-RPC 2.0):** `POST {base}/mcp`\n\
        - **REST Tool Catalog:** `GET {base}/api/tools`\n\
        - **REST Tool Call:** `POST {base}/api/tools/<tool_name>` with JSON arguments object\n\n\
        ## Quick Example\n\
        ```bash\n\
        curl -sS -X POST \"{base}/api/tools/bb_get_instructions\" -H \"Content-Type: application/json\" -d '{{}}'\n\
        ```\n\n\
        ## Available Tools ({count})\n\
        {list}\n",
        base = base,
        count = names.len(),
        list = names.join("\n"),
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
        md,
    )
        .into_response()
}

async fn handle_jsonrpc(state: &AppState, headers: &HeaderMap, body: &[u8]) -> Response {
    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "error": { "code": -32700, "message": "Parse error: invalid JSON" },
                "id": null
            })),
        )
            .into_response();
    };

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    if id.is_none() || method.starts_with("notifications/") {
        return StatusCode::ACCEPTED.into_response();
    }
    let id = id.unwrap();

    let session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("mcmd_{}", random_hex(12)));

    let payload = match method {
        "initialize" => {
            let client_ver = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2025-11-25");
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": client_ver,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "bb-muse-commander",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "BB Muse Commander: high-speed Rust Desktop Commander & BB Hub MCP gateway for Meta Muse. Before creating or editing projects, call `bb_get_instructions` to load global BB & workspace rules and call `bb_skills_list` / `bb_skill_read` to pull relevant skills from the BB Hub. Use `bb_projects_list` and `bb_threads` to inspect or spawn BB threads, and `mcphub_search` / `mcphub_call` for external services."
                }
            })
        }
        "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        "tools/list" => {
            let tools = state.tools.tool_definitions();
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tools }
            })
        }
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let (is_err, text) = state.tools.call_tool(name, &args).await;
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "isError": is_err
                }
            })
        }
        "resources/list" => json!({ "jsonrpc": "2.0", "id": id, "result": { "resources": [] } }),
        "prompts/list" => json!({ "jsonrpc": "2.0", "id": id, "result": { "prompts": [] } }),
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        }),
    };

    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    if let Ok(hv) = HeaderValue::from_str(&session_id) {
        resp.headers_mut().insert("Mcp-Session-Id", hv);
    }
    resp
}

async fn proxy_to_upstream(
    state: &AppState,
    upstream: &str,
    method: Method,
    headers: &HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let req_method = reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::POST);
    let mut builder = state.proxy_http.request(req_method, upstream).body(body.to_vec());

    for (name, val) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(lower.as_str(), "content-type" | "accept" | "mcp-session-id" | "mcp-protocol-version") {
            if let Ok(s) = val.to_str() {
                builder = builder.header(name.as_str(), s);
            }
        }
    }

    match builder.send().await {
        Ok(up) => {
            let status = StatusCode::from_u16(up.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut resp_builder = Response::builder().status(status);
            for (k, v) in up.headers() {
                let lower = k.as_str().to_ascii_lowercase();
                if matches!(lower.as_str(), "content-type" | "mcp-session-id" | "cache-control") {
                    if let Ok(hv) = HeaderValue::from_bytes(v.as_bytes()) {
                        resp_builder = resp_builder.header(k.as_str(), hv);
                    }
                }
            }
            let stream = up.bytes_stream();
            resp_builder
                .body(Body::from_stream(stream))
                .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "jsonrpc": "2.0",
                "error": { "code": -32000, "message": format!("Upstream MCP error: {e}") },
                "id": null
            })),
        )
            .into_response(),
    }
}
