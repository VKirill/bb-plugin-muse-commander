use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::{Form, Json};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::config::Config;
use crate::store::{
    AccessTokenRecord, AuthCodeRecord, ClientRecord, PersistedStore, RateLimiter,
    RefreshTokenRecord, SecretFiles, ct_eq, now_unix, prune_expired, random_token, sign_csrf,
    sign_owner_cookie, verify_csrf, verify_owner_cookie, verify_pkce_s256,
};
use crate::tools::ToolEngine;

pub const OWNER_COOKIE_NAME: &str = "mcp_owner";

pub struct AppState {
    pub config: Config,
    pub secrets: SecretFiles,
    pub store: Mutex<PersistedStore>,
    pub limiter: RateLimiter,
    pub tools: ToolEngine,
    pub started_at: Instant,
    pub proxy_http: reqwest::Client,
}

impl AppState {
    pub fn new(config: Config) -> Result<Arc<Self>, String> {
        let secrets = SecretFiles::init(config.conf_dir.clone())?;
        let store = secrets.load_store();
        let tools = ToolEngine::new(config.clone());
        let proxy_http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        Ok(Arc::new(Self {
            config,
            secrets,
            store: Mutex::new(store),
            limiter: RateLimiter::new(),
            tools,
            started_at: Instant::now(),
            proxy_http,
        }))
    }

    pub fn verify_bearer(&self, headers: &HeaderMap) -> bool {
        let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let Some(token) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) else {
            return false;
        };
        let token = token.trim();
        if token.is_empty() {
            return false;
        }
        if let Ok(master) = self.secrets.read_master_bearer() {
            if !master.is_empty() && ct_eq(token.as_bytes(), master.as_bytes()) {
                return true;
            }
        }
        if let Ok(conn_tok) = self.secrets.read_connector_token() {
            if !conn_tok.is_empty() && ct_eq(token.as_bytes(), conn_tok.as_bytes()) {
                return true;
            }
        }
        let mut st = self.store.lock().unwrap();
        let now = now_unix();
        if let Some(rec) = st.access_tokens.get(token) {
            if rec.expires_at > now {
                return true;
            }
        }
        if prune_expired(&mut st) {
            let _ = self.secrets.save_store(&st);
        }
        false
    }

    pub fn verify_admin(&self, headers: &HeaderMap) -> bool {
        let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let Some(token) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) else {
            return false;
        };
        if let Ok(master) = self.secrets.read_master_bearer() {
            return !master.is_empty() && ct_eq(token.trim().as_bytes(), master.as_bytes());
        }
        false
    }
}

pub async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

pub async fn well_known_protected_resource(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let base = state.config.public_base();
    Json(json!({
        "resource": state.config.resource_url(),
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:read", "mcp:write"]
    }))
}

pub async fn well_known_authorization_server(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let base = state.config.public_base();
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "scopes_supported": ["mcp:read", "mcp:write"]
    }))
}

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub client_name: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub token_endpoint_auth_method: Option<String>,
}

pub async fn oauth_register(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegisterRequest>,
) -> Response {
    if !state
        .limiter
        .check_and_record_dcr(state.config.dcr_window_secs, state.config.dcr_max_per_window)
    {
        return oauth_error(StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded", "Too many client registrations");
    }

    let uris = req.redirect_uris.unwrap_or_default();
    if uris.is_empty() || uris.len() > 16 {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", "redirect_uris must contain 1..16 URIs");
    }
    for u in &uris {
        if let Err(msg) = validate_redirect_uri(u) {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", &msg);
        }
    }

    let auth_method = req
        .token_endpoint_auth_method
        .unwrap_or_else(|| "none".to_string());
    if !matches!(auth_method.as_str(), "none" | "client_secret_post" | "client_secret_basic") {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", "Unsupported token_endpoint_auth_method");
    }

    let client_id = format!("cli_{}", random_token(16));
    let client_secret = if auth_method == "none" {
        None
    } else {
        Some(format!("sec_{}", random_token(24)))
    };
    let client_name = req
        .client_name
        .unwrap_or_else(|| "MCP Client".to_string())
        .chars()
        .take(120)
        .collect::<String>();
    let now = now_unix();

    let rec = ClientRecord {
        client_id: client_id.clone(),
        client_secret: client_secret.clone(),
        client_name: client_name.clone(),
        redirect_uris: uris.clone(),
        token_endpoint_auth_method: auth_method.clone(),
        created_at: now,
    };

    {
        let mut st = state.store.lock().unwrap();
        prune_expired(&mut st);
        if st.clients.len() >= state.config.dcr_max_clients {
            evict_oldest_unused_client(&mut st);
        }
        st.clients.insert(client_id.clone(), rec);
        let _ = state.secrets.save_store(&st);
    }

    let mut body = json!({
        "client_id": client_id,
        "client_name": client_name,
        "redirect_uris": uris,
        "token_endpoint_auth_method": auth_method,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "client_id_issued_at": now
    });
    if let Some(sec) = client_secret {
        body["client_secret"] = json!(sec);
        body["client_secret_expires_at"] = json!(0);
    }
    (StatusCode::CREATED, Json(body)).into_response()
}

#[derive(Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub state: Option<String>,
    pub scope: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
}

pub async fn oauth_authorize_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let params = match validate_authorize_params(&state, &q) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let cookie_secret = state.secrets.read_cookie_secret().unwrap_or_default();
    let owner_cookie = extract_cookie(&headers, OWNER_COOKIE_NAME);
    let cookie_valid = owner_cookie
        .as_deref()
        .is_some_and(|c| verify_owner_cookie(&cookie_secret, c));
    let trusted_host = is_trusted_redirect_host(&state.config, &params.redirect_uri);
    let one_click = cookie_valid && trusted_host;

    let csrf = sign_csrf(
        &cookie_secret,
        owner_cookie.as_deref().unwrap_or(""),
        &params.client_id,
        &params.redirect_uri,
        now_unix() + state.config.csrf_ttl_secs,
    );

    let html = render_approve_page(&params, &csrf, one_click, trusted_host, None);
    secure_html_response(StatusCode::OK, html)
}

#[derive(Deserialize)]
pub struct AuthorizeForm {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub scope: Option<String>,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub resource: Option<String>,
    pub owner_code: Option<String>,
    pub csrf_token: Option<String>,
    pub decision: Option<String>,
}

pub async fn oauth_authorize_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<AuthorizeForm>,
) -> Response {
    let q = AuthorizeQuery {
        response_type: Some("code".to_string()),
        client_id: Some(form.client_id.clone()),
        redirect_uri: Some(form.redirect_uri.clone()),
        state: form.state.clone(),
        scope: form.scope.clone(),
        code_challenge: Some(form.code_challenge.clone()),
        code_challenge_method: Some(form.code_challenge_method.clone()),
        resource: form.resource.clone(),
    };
    let params = match validate_authorize_params(&state, &q) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    if form.decision.as_deref() == Some("deny") {
        return redirect_with_query(
            &params.redirect_uri,
            &[("error", "access_denied"), ("state", params.state.as_deref().unwrap_or(""))],
        );
    }

    let cookie_secret = state.secrets.read_cookie_secret().unwrap_or_default();
    let owner_cookie = extract_cookie(&headers, OWNER_COOKIE_NAME);
    let cookie_valid = owner_cookie
        .as_deref()
        .is_some_and(|c| verify_owner_cookie(&cookie_secret, c));
    let trusted_host = is_trusted_redirect_host(&state.config, &params.redirect_uri);
    let one_click = cookie_valid && trusted_host;

    let mut set_new_cookie = false;

    if one_click {
        let csrf_ok = form.csrf_token.as_deref().is_some_and(|t| {
            verify_csrf(
                &cookie_secret,
                t,
                owner_cookie.as_deref().unwrap_or(""),
                &params.client_id,
                &params.redirect_uri,
            )
        });
        if !csrf_ok {
            return oauth_error(StatusCode::FORBIDDEN, "invalid_request", "Invalid or expired CSRF token");
        }
    } else {
        if state
            .limiter
            .is_auth_locked(state.config.auth_fail_window_secs, state.config.auth_fail_max)
        {
            return oauth_error(StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded", "Too many failed owner_code attempts. Wait 5 minutes.");
        }
        let expected_code = state.secrets.read_owner_code().unwrap_or_default();
        let supplied = form.owner_code.as_deref().unwrap_or("").trim();
        if !expected_code.is_empty() && ct_eq(supplied.as_bytes(), expected_code.as_bytes()) {
            set_new_cookie = true;
        } else {
            state.limiter.record_auth_fail();
            let csrf = sign_csrf(
                &cookie_secret,
                owner_cookie.as_deref().unwrap_or(""),
                &params.client_id,
                &params.redirect_uri,
                now_unix() + state.config.csrf_ttl_secs,
            );
            let html = render_approve_page(
                &params,
                &csrf,
                false,
                trusted_host,
                Some("Invalid owner_code. Check your code in BB Gemini Commander."),
            );
            return secure_html_response(StatusCode::UNAUTHORIZED, html);
        }
    }

    let code = format!("ac_{}", random_token(24));
    let rec = AuthCodeRecord {
        code: code.clone(),
        client_id: params.client_id.clone(),
        redirect_uri: params.redirect_uri.clone(),
        code_challenge: params.code_challenge.clone(),
        code_challenge_method: params.code_challenge_method.clone(),
        scope: params.scope.clone(),
        resource: params.resource.clone(),
        expires_at: now_unix() + state.config.code_ttl_secs,
    };

    {
        let mut st = state.store.lock().unwrap();
        prune_expired(&mut st);
        st.codes.insert(code.clone(), rec);
        let _ = state.secrets.save_store(&st);
    }

    let mut resp = redirect_with_query(
        &params.redirect_uri,
        &[("code", &code), ("state", params.state.as_deref().unwrap_or(""))],
    );

    if set_new_cookie {
        let exp = now_unix() + state.config.owner_cookie_ttl_secs;
        let signed = sign_owner_cookie(&cookie_secret, exp);
        let secure_flag = if state.config.public_base().starts_with("https://") {
            "; Secure"
        } else {
            ""
        };
        let cookie_hdr = format!(
            "{OWNER_COOKIE_NAME}={signed}; Max-Age={}; Path=/oauth; HttpOnly; SameSite=Lax{secure_flag}",
            state.config.owner_cookie_ttl_secs
        );
        if let Ok(hv) = HeaderValue::from_str(&cookie_hdr) {
            resp.headers_mut().insert(header::SET_COOKIE, hv);
        }
    }

    resp
}

pub async fn oauth_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let grant_type = form.get("grant_type").map(|s| s.as_str()).unwrap_or("");
    let (basic_cid, basic_sec) = extract_basic_auth(&headers);
    let client_id = form
        .get("client_id")
        .cloned()
        .or(basic_cid)
        .unwrap_or_default();
    let client_secret = form.get("client_secret").cloned().or(basic_sec);

    match grant_type {
        "authorization_code" => {
            let code = form.get("code").map(|s| s.as_str()).unwrap_or("");
            let redirect_uri = form.get("redirect_uri").map(|s| s.as_str()).unwrap_or("");
            let code_verifier = form.get("code_verifier").map(|s| s.as_str()).unwrap_or("");

            let mut st = state.store.lock().unwrap();
            prune_expired(&mut st);
            let Some(code_rec) = st.codes.remove(code) else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "Unknown or expired authorization code");
            };
            let _ = state.secrets.save_store(&st);

            let effective_cid = if client_id.is_empty() {
                code_rec.client_id.clone()
            } else {
                client_id
            };
            if effective_cid != code_rec.client_id {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "client_id mismatch");
            }
            if !redirect_uri.is_empty() && redirect_uri != code_rec.redirect_uri {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "redirect_uri mismatch");
            }
            if let Some(client) = st.clients.get(&effective_cid) {
                if let Some(ref expected_sec) = client.client_secret {
                    let supplied = client_secret.as_deref().unwrap_or("");
                    if !ct_eq(supplied.as_bytes(), expected_sec.as_bytes()) {
                        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "Invalid client_secret");
                    }
                }
            } else {
                return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "Unknown client_id");
            }

            if !verify_pkce_s256(code_verifier, &code_rec.code_challenge) {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "PKCE S256 verification failed");
            }

            let now = now_unix();
            let access_token = format!("gcmd_at_{}", random_token(32));
            let refresh_token = format!("gcmd_rt_{}", random_token(32));
            let refresh_exp = if state.config.refresh_ttl_secs == 0 {
                0
            } else {
                now + state.config.refresh_ttl_secs
            };

            st.access_tokens.insert(
                access_token.clone(),
                AccessTokenRecord {
                    token: access_token.clone(),
                    client_id: effective_cid.clone(),
                    scope: code_rec.scope.clone(),
                    resource: code_rec.resource.clone(),
                    created_at: now,
                    expires_at: now + state.config.access_ttl_secs,
                },
            );
            st.refresh_tokens.insert(
                refresh_token.clone(),
                RefreshTokenRecord {
                    token: refresh_token.clone(),
                    client_id: effective_cid,
                    scope: code_rec.scope.clone(),
                    resource: code_rec.resource,
                    created_at: now,
                    expires_at: refresh_exp,
                },
            );
            let _ = state.secrets.save_store(&st);

            (
                StatusCode::OK,
                [(header::CACHE_CONTROL, "no-store"), (header::PRAGMA, "no-cache")],
                Json(json!({
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": state.config.access_ttl_secs,
                    "refresh_token": refresh_token,
                    "scope": code_rec.scope
                })),
            )
                .into_response()
        }
        "refresh_token" => {
            let rt = form.get("refresh_token").map(|s| s.as_str()).unwrap_or("");
            let mut st = state.store.lock().unwrap();
            prune_expired(&mut st);
            let Some(rt_rec) = st.refresh_tokens.get(rt).cloned() else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "Unknown or expired refresh_token");
            };
            if !client_id.is_empty() && client_id != rt_rec.client_id {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "client_id mismatch");
            }
            if let Some(client) = st.clients.get(&rt_rec.client_id) {
                if let Some(ref expected_sec) = client.client_secret {
                    let supplied = client_secret.as_deref().unwrap_or("");
                    if !ct_eq(supplied.as_bytes(), expected_sec.as_bytes()) {
                        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "Invalid client_secret");
                    }
                }
            }

            let now = now_unix();
            let access_token = format!("gcmd_at_{}", random_token(32));
            let returned_rt = if state.config.refresh_rotate {
                st.refresh_tokens.remove(rt);
                let next_rt = format!("gcmd_rt_{}", random_token(32));
                let next_exp = if state.config.refresh_ttl_secs == 0 {
                    0
                } else {
                    now + state.config.refresh_ttl_secs
                };
                st.refresh_tokens.insert(
                    next_rt.clone(),
                    RefreshTokenRecord {
                        token: next_rt.clone(),
                        client_id: rt_rec.client_id.clone(),
                        scope: rt_rec.scope.clone(),
                        resource: rt_rec.resource.clone(),
                        created_at: now,
                        expires_at: next_exp,
                    },
                );
                next_rt
            } else {
                // Non-rotating refresh token by default so Gemini stays connected reliably!
                rt.to_string()
            };

            st.access_tokens.insert(
                access_token.clone(),
                AccessTokenRecord {
                    token: access_token.clone(),
                    client_id: rt_rec.client_id,
                    scope: rt_rec.scope.clone(),
                    resource: rt_rec.resource,
                    created_at: now,
                    expires_at: now + state.config.access_ttl_secs,
                },
            );
            let _ = state.secrets.save_store(&st);

            (
                StatusCode::OK,
                [(header::CACHE_CONTROL, "no-store"), (header::PRAGMA, "no-cache")],
                Json(json!({
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": state.config.access_ttl_secs,
                    "refresh_token": returned_rt,
                    "scope": rt_rec.scope
                })),
            )
                .into_response()
        }
        _ => oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", "Only authorization_code and refresh_token grants are supported"),
    }
}

pub async fn api_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !state.verify_admin(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "unauthorized"}))).into_response();
    }
    let (clients_count, active_access, active_refresh) = {
        let mut st = state.store.lock().unwrap();
        prune_expired(&mut st);
        (st.clients.len(), st.access_tokens.len(), st.refresh_tokens.len())
    };
    let sessions = state.tools.active_session_count().await;
    let audit = state.tools.audit_entries(50);
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "engine": "rust",
        "uptime_secs": state.started_at.elapsed().as_secs(),
        "listen": format!("{}:{}", state.config.listen_host, state.config.listen_port),
        "public_url": state.config.resource_url(),
        "rest_tools_url": format!("{}/api/tools", state.config.public_base()),
        "skill_url": format!("{}/skill.md", state.config.public_base()),
        "path_prefix": state.config.normalized_prefix(),
        "connector_token_exists": state.secrets.connector_token_file.exists(),
        "clients_count": clients_count,
        "active_access_tokens": active_access,
        "active_refresh_tokens": active_refresh,
        "active_sessions": sessions,
        "tools_count": state.tools.tool_definitions().len(),
        "allowed_dirs": state.config.allowed_dirs.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "upstream_proxy": state.config.upstream_url.is_some(),
        "mcphub_bridge": state.config.mcphub_url.is_some(),
        "access_ttl_secs": state.config.access_ttl_secs,
        "refresh_rotate": state.config.refresh_rotate,
        "audit": audit
    }))
    .into_response()
}

pub async fn api_clients(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !state.verify_admin(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "unauthorized"}))).into_response();
    }
    let st = state.store.lock().unwrap();
    let clients: Vec<Value> = st
        .clients
        .values()
        .map(|c| {
            let at_count = st.access_tokens.values().filter(|t| t.client_id == c.client_id).count();
            let rt_count = st.refresh_tokens.values().filter(|t| t.client_id == c.client_id).count();
            json!({
                "client_id": c.client_id,
                "client_name": c.client_name,
                "redirect_uris": c.redirect_uris,
                "created_at": c.created_at,
                "access_tokens": at_count,
                "refresh_tokens": rt_count,
            })
        })
        .collect();
    Json(json!({ "ok": true, "clients": clients })).into_response()
}

#[derive(Deserialize)]
pub struct RevokeReq {
    pub client_id: String,
}

pub async fn api_revoke(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RevokeReq>,
) -> Response {
    if !state.verify_admin(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "unauthorized"}))).into_response();
    }
    let mut st = state.store.lock().unwrap();
    let removed_client = st.clients.remove(&req.client_id).is_some();
    st.codes.retain(|_, c| c.client_id != req.client_id);
    st.access_tokens.retain(|_, t| t.client_id != req.client_id);
    st.refresh_tokens.retain(|_, r| r.client_id != req.client_id);
    let _ = state.secrets.save_store(&st);
    Json(json!({ "ok": true, "removed": removed_client, "client_id": req.client_id })).into_response()
}

pub async fn api_rotate_owner_code(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !state.verify_admin(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "unauthorized"}))).into_response();
    }
    match state.secrets.rotate_owner_code() {
        Ok(code) => Json(json!({ "ok": true, "owner_code": code })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"ok": false, "error": e}))).into_response(),
    }
}

pub async fn api_rotate_connector_token(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !state.verify_admin(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "unauthorized"}))).into_response();
    }
    match state.secrets.rotate_connector_token() {
        Ok(tok) => Json(json!({ "ok": true, "connector_token": tok })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"ok": false, "error": e}))).into_response(),
    }
}

struct ValidAuthParams {
    client_id: String,
    client_name: String,
    redirect_uri: String,
    state: Option<String>,
    scope: String,
    code_challenge: String,
    code_challenge_method: String,
    resource: Option<String>,
}

fn validate_authorize_params(state: &AppState, q: &AuthorizeQuery) -> Result<ValidAuthParams, Response> {
    if q.response_type.as_deref() != Some("code") {
        return Err(oauth_error(StatusCode::BAD_REQUEST, "unsupported_response_type", "response_type must be code"));
    }
    let client_id = q.client_id.clone().unwrap_or_default();
    let redirect_uri = q.redirect_uri.clone().unwrap_or_default();
    if client_id.is_empty() || redirect_uri.is_empty() {
        return Err(oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "client_id and redirect_uri are required"));
    }
    let st = state.store.lock().unwrap();
    let Some(client) = st.clients.get(&client_id) else {
        return Err(oauth_error(StatusCode::BAD_REQUEST, "invalid_client", "Unregistered client_id"));
    };
    if !client.redirect_uris.iter().any(|u| u == &redirect_uri) {
        return Err(oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", "redirect_uri does not match registered client"));
    }
    let ccm = q.code_challenge_method.as_deref().unwrap_or("");
    let cc = q.code_challenge.clone().unwrap_or_default();
    if ccm != "S256" || cc.len() < 32 {
        return Err(oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "PKCE S256 code_challenge is required"));
    }
    Ok(ValidAuthParams {
        client_id,
        client_name: client.client_name.clone(),
        redirect_uri,
        state: q.state.clone(),
        scope: q.scope.clone().unwrap_or_else(|| "mcp:read mcp:write".to_string()),
        code_challenge: cc,
        code_challenge_method: ccm.to_string(),
        resource: q.resource.clone(),
    })
}

pub fn validate_redirect_uri(raw: &str) -> Result<(), String> {
    let u = Url::parse(raw).map_err(|_| format!("Malformed redirect_uri: {raw}"))?;
    if u.fragment().is_some() {
        return Err("redirect_uri must not contain a fragment".to_string());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("redirect_uri must not contain userinfo".to_string());
    }
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    match u.scheme() {
        "https" if !host.is_empty() => Ok(()),
        "http" if matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") => Ok(()),
        _ => Err("redirect_uri must use https (or http only for localhost/127.0.0.1)".to_string()),
    }
}

fn is_trusted_redirect_host(config: &Config, redirect_uri: &str) -> bool {
    let Ok(u) = Url::parse(redirect_uri) else {
        return false;
    };
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    config.trusted_redirect_hosts.contains(&host)
}

fn evict_oldest_unused_client(st: &mut PersistedStore) {
    let active_cids: std::collections::HashSet<&str> = st
        .access_tokens
        .values()
        .map(|t| t.client_id.as_str())
        .chain(st.refresh_tokens.values().map(|r| r.client_id.as_str()))
        .collect();
    let victim = st
        .clients
        .values()
        .filter(|c| !active_cids.contains(c.client_id.as_str()))
        .min_by_key(|c| c.created_at)
        .or_else(|| st.clients.values().min_by_key(|c| c.created_at))
        .map(|c| c.client_id.clone());
    if let Some(cid) = victim {
        st.clients.remove(&cid);
    }
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn extract_basic_auth(headers: &HeaderMap) -> (Option<String>, Option<String>) {
    use base64::Engine;
    let Some(raw) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return (None, None);
    };
    let Some(b64) = raw.strip_prefix("Basic ").or_else(|| raw.strip_prefix("basic ")) else {
        return (None, None);
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return (None, None);
    };
    let Ok(s) = String::from_utf8(decoded) else {
        return (None, None);
    };
    match s.split_once(':') {
        Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
        None => (None, None),
    }
}

fn redirect_with_query(base_uri: &str, pairs: &[(&str, &str)]) -> Response {
    let Ok(mut u) = Url::parse(base_uri) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", "Invalid redirect URI");
    };
    {
        let mut qp = u.query_pairs_mut();
        for (k, v) in pairs {
            if !v.is_empty() {
                qp.append_pair(k, v);
            }
        }
    }
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(hv) = HeaderValue::from_str(u.as_str()) {
        resp.headers_mut().insert(header::LOCATION, hv);
    }
    resp
}

fn oauth_error(status: StatusCode, error: &str, desc: &str) -> Response {
    (
        status,
        Json(json!({ "error": error, "error_description": desc })),
    )
        .into_response()
}

fn secure_html_response(status: StatusCode, body: String) -> Response {
    let mut resp = (status, Html(body)).into_response();
    let h = resp.headers_mut();
    h.insert("X-Frame-Options", HeaderValue::from_static("DENY"));
    h.insert(
        "Content-Security-Policy",
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"),
    );
    h.insert("Referrer-Policy", HeaderValue::from_static("no-referrer"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn html_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn render_approve_page(
    p: &ValidAuthParams,
    csrf: &str,
    one_click: bool,
    trusted_host: bool,
    error_msg: Option<&str>,
) -> String {
    let warn_box = if !trusted_host {
        "<div class='warn'>Redirect host is NOT in trusted Muse list. Verify redirect_uri carefully before approving.</div>"
    } else {
        ""
    };
    let err_box = match error_msg {
        Some(m) => format!("<div class='err'>{}</div>", html_esc(m)),
        None => String::new(),
    };
    let input_block = if one_click {
        "<div class='ok'>Owner session verified (30-day cookie). Click Approve for instant 1-click connection.</div>".to_string()
    } else {
        "<label>Owner Code<input type='password' name='owner_code' required autofocus placeholder='Paste owner_code from BB Muse Commander' /></label>".to_string()
    };

    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize Muse Commander MCP</title>
<style>
body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#0e1015;color:#eef1f6;font:15px/1.5 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif}}
.card{{width:min(460px,92vw);background:#161a23;border:1px solid #283044;border-radius:14px;padding:26px;box-shadow:0 20px 50px rgba(0,0,0,.45)}}
h1{{margin:0 0 8px;font-size:20px}}
.meta{{background:#0f131b;border:1px solid #242b3c;border-radius:10px;padding:12px;margin:14px 0;font-size:13px;word-break:break-all}}
.meta div{{margin:4px 0}} .k{{color:#8e9ab5}}
.ok{{background:#122a1e;border:1px solid #246b47;color:#9ef0c2;padding:10px 12px;border-radius:9px;margin:12px 0;font-size:13px}}
.warn{{background:#2f2210;border:1px solid #7d5318;color:#ffd08a;padding:10px 12px;border-radius:9px;margin:12px 0;font-size:13px}}
.err{{background:#301418;border:1px solid #8a2935;color:#ffb4be;padding:10px 12px;border-radius:9px;margin:12px 0;font-size:13px}}
label{{display:block;margin:14px 0;font-size:13px;color:#b8c2d8}}
input[type=password]{{width:100%;box-sizing:border-box;margin-top:6px;padding:10px 12px;border-radius:9px;border:1px solid #323c54;background:#0c0f15;color:#fff;font-size:14px}}
.row{{display:flex;gap:10px;margin-top:18px}}
button{{flex:1;padding:11px 14px;border-radius:9px;border:0;font-weight:600;font-size:14px;cursor:pointer}}
.approve{{background:#3b82f6;color:#fff}} .deny{{background:#242b3c;color:#c8d1e5}}
</style></head><body><div class="card">
<h1>Authorize BB Muse Commander</h1>
<div class="meta">
  <div><span class="k">Client:</span> {cname} ({cid})</div>
  <div><span class="k">Redirect URI:</span> {ruri}</div>
  <div><span class="k">Scopes:</span> {scope}</div>
</div>
{warn_box}{err_box}
<form method="POST" action="authorize">
  <input type="hidden" name="client_id" value="{cid}" />
  <input type="hidden" name="redirect_uri" value="{ruri}" />
  <input type="hidden" name="state" value="{st}" />
  <input type="hidden" name="scope" value="{scope}" />
  <input type="hidden" name="code_challenge" value="{cc}" />
  <input type="hidden" name="code_challenge_method" value="{ccm}" />
  <input type="hidden" name="resource" value="{res}" />
  <input type="hidden" name="csrf_token" value="{csrf}" />
  {input_block}
  <div class="row">
    <button type="submit" name="decision" value="approve" class="approve">Approve</button>
    <button type="submit" name="decision" value="deny" class="deny">Deny</button>
  </div>
</form>
</div></body></html>"#,
        cname = html_esc(&p.client_name),
        cid = html_esc(&p.client_id),
        ruri = html_esc(&p.redirect_uri),
        scope = html_esc(&p.scope),
        st = html_esc(p.state.as_deref().unwrap_or("")),
        cc = html_esc(&p.code_challenge),
        ccm = html_esc(&p.code_challenge_method),
        res = html_esc(p.resource.as_deref().unwrap_or("")),
        csrf = html_esc(csrf),
    )
}
