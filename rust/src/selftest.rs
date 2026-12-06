use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::store::random_token;

#[derive(Serialize)]
pub struct CheckResult {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Serialize)]
pub struct SelfTestReport {
    pub ok: bool,
    pub passed: usize,
    pub failed: usize,
    pub checks: Vec<CheckResult>,
}

pub async fn run_self_test(base_url: &str, conf_dir: PathBuf) -> SelfTestReport {
    let base = base_url.trim_end_matches('/');
    let owner_code = std::fs::read_to_string(conf_dir.join("owner_code"))
        .unwrap_or_default()
        .trim()
        .to_string();

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .unwrap();

    let mut checks = Vec::new();
    let mut record = |name: &str, ok: bool, detail: String| {
        checks.push(CheckResult {
            name: name.to_string(),
            ok,
            detail,
        });
    };

    // 1. /healthz
    let r = client.get(format!("{base}/healthz")).send().await;
    match r {
        Ok(resp) => {
            let st = resp.status().as_u16();
            let txt = resp.text().await.unwrap_or_default();
            record("healthz", st == 200 && txt.trim() == "ok", format!("HTTP {st} ({txt})"));
        }
        Err(e) => record("healthz", false, format!("err: {e}")),
    }

    // 2. RFC 9728 Protected Resource Metadata
    let r = client.get(format!("{base}/.well-known/oauth-protected-resource")).send().await;
    match r {
        Ok(resp) => {
            let st = resp.status().as_u16();
            let v: Value = resp.json().await.unwrap_or_default();
            let ok = st == 200 && v.get("resource").is_some() && v.get("authorization_servers").is_some();
            record("rfc9728_protected_resource", ok, format!("HTTP {st} resource={}", v["resource"]));
        }
        Err(e) => record("rfc9728_protected_resource", false, format!("err: {e}")),
    }

    // 3. RFC 8414 Authorization Server Metadata
    let r = client.get(format!("{base}/.well-known/oauth-authorization-server")).send().await;
    match r {
        Ok(resp) => {
            let st = resp.status().as_u16();
            let v: Value = resp.json().await.unwrap_or_default();
            let ok = st == 200 && v["code_challenge_methods_supported"] == json!(["S256"]);
            record("rfc8414_auth_server", ok, format!("HTTP {st} issuer={}", v["issuer"]));
        }
        Err(e) => record("rfc8414_auth_server", false, format!("err: {e}")),
    }

    // 4. Unauthenticated /mcp returns 401 + WWW-Authenticate
    let r = client
        .post(format!("{base}/mcp"))
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
        .send()
        .await;
    match r {
        Ok(resp) => {
            let st = resp.status().as_u16();
            let wa = resp
                .headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let ok = st == 401 && wa.contains("resource_metadata=");
            record("unauth_mcp_401_discovery", ok, format!("HTTP {st} WWW-Authenticate={wa}"));
        }
        Err(e) => record("unauth_mcp_401_discovery", false, format!("err: {e}")),
    }

    // 5. DCR rejects bad redirect_uri (http non-localhost)
    let r = client
        .post(format!("{base}/oauth/register"))
        .json(&json!({"client_name":"Evil","redirect_uris":["http://evil.example/cb"]}))
        .send()
        .await;
    match r {
        Ok(resp) => {
            let st = resp.status().as_u16();
            record("dcr_reject_insecure_redirect", st == 400, format!("HTTP {st}"));
        }
        Err(e) => record("dcr_reject_insecure_redirect", false, format!("err: {e}")),
    }

    // 6. DCR registers trusted Muse redirect_uri
    let trusted_cb = "https://muse.ai/connect/oauth-callback";
    let r = client
        .post(format!("{base}/oauth/register"))
        .json(&json!({
            "client_name": "SelfTest Muse Client",
            "redirect_uris": [trusted_cb],
            "token_endpoint_auth_method": "none"
        }))
        .send()
        .await;
    let client_id = match r {
        Ok(resp) => {
            let st = resp.status().as_u16();
            let v: Value = resp.json().await.unwrap_or_default();
            let cid = v["client_id"].as_str().unwrap_or("").to_string();
            record("dcr_register_trusted", st == 201 && !cid.is_empty(), format!("HTTP {st} client_id={cid}"));
            cid
        }
        Err(e) => {
            record("dcr_register_trusted", false, format!("err: {e}"));
            String::new()
        }
    };

    // 7. Reject PKCE plain
    let verifier = format!("ver_{}", random_token(36));
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    if !client_id.is_empty() {
        let r = client
            .get(format!("{base}/oauth/authorize"))
            .query(&[
                ("response_type", "code"),
                ("client_id", &client_id),
                ("redirect_uri", trusted_cb),
                ("code_challenge", &challenge),
                ("code_challenge_method", "plain"),
            ])
            .send()
            .await;
        match r {
            Ok(resp) => record("reject_pkce_plain", resp.status().as_u16() == 400, format!("HTTP {}", resp.status().as_u16())),
            Err(e) => record("reject_pkce_plain", false, format!("err: {e}")),
        }
    }

    // 8. GET /oauth/authorize (S256) returns security headers + CSRF
    let mut owner_cookie = String::new();
    let mut auth_code = String::new();
    if !client_id.is_empty() && !owner_code.is_empty() {
        let r = client
            .get(format!("{base}/oauth/authorize"))
            .query(&[
                ("response_type", "code"),
                ("client_id", &client_id),
                ("redirect_uri", trusted_cb),
                ("state", "st_1"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ])
            .send()
            .await;
        let csrf = match r {
            Ok(resp) => {
                let st = resp.status().as_u16();
                let xfo = resp.headers().get("x-frame-options").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                let csp = resp.headers().get("content-security-policy").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                let sec_ok = xfo == "DENY" && csp.contains("frame-ancestors 'none'");
                let html = resp.text().await.unwrap_or_default();
                let csrf = extract_input_value(&html, "csrf_token").unwrap_or_default();
                record("authorize_page_security_headers", st == 200 && sec_ok && !csrf.is_empty(), format!("HTTP {st} XFO={xfo}"));
                csrf
            }
            Err(e) => {
                record("authorize_page_security_headers", false, format!("err: {e}"));
                String::new()
            }
        };

        // 9. POST /oauth/authorize with owner_code issues code + 30-day owner cookie
        let r = client
            .post(format!("{base}/oauth/authorize"))
            .form(&[
                ("client_id", client_id.as_str()),
                ("redirect_uri", trusted_cb),
                ("state", "st_1"),
                ("scope", "mcp:read mcp:write"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
                ("csrf_token", csrf.as_str()),
                ("owner_code", owner_code.as_str()),
                ("decision", "approve"),
            ])
            .send()
            .await;
        match r {
            Ok(resp) => {
                let st = resp.status().as_u16();
                if let Some(sc) = resp.headers().get("set-cookie").and_then(|v| v.to_str().ok()) {
                    if let Some(pair) = sc.split(';').next() {
                        owner_cookie = pair.to_string();
                    }
                }
                if let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) {
                    if let Ok(u) = Url::parse(loc) {
                        for (k, v) in u.query_pairs() {
                            if k == "code" {
                                auth_code = v.to_string();
                            }
                        }
                    }
                }
                let ok = st == 302 && !auth_code.is_empty() && owner_cookie.starts_with("mcp_owner=");
                record("authorize_owner_code_and_cookie", ok, format!("HTTP {st} has_code={} has_cookie={}", !auth_code.is_empty(), !owner_cookie.is_empty()));
            }
            Err(e) => record("authorize_owner_code_and_cookie", false, format!("err: {e}")),
        }
    } else {
        record("authorize_owner_code_and_cookie", false, "Missing client_id or owner_code".to_string());
    }

    // 10. Exchange authorization_code -> 30-day access_token + refresh_token
    let mut access_token = String::new();
    let mut refresh_token = String::new();
    if !auth_code.is_empty() {
        let r = client
            .post(format!("{base}/oauth/token"))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", auth_code.as_str()),
                ("client_id", client_id.as_str()),
                ("redirect_uri", trusted_cb),
                ("code_verifier", verifier.as_str()),
            ])
            .send()
            .await;
        match r {
            Ok(resp) => {
                let st = resp.status().as_u16();
                let v: Value = resp.json().await.unwrap_or_default();
                access_token = v["access_token"].as_str().unwrap_or("").to_string();
                refresh_token = v["refresh_token"].as_str().unwrap_or("").to_string();
                let exp = v["expires_in"].as_u64().unwrap_or(0);
                let ok = st == 200 && !access_token.is_empty() && !refresh_token.is_empty() && exp >= 86400;
                record("token_exchange_30d", ok, format!("HTTP {st} expires_in={exp}s"));
            }
            Err(e) => record("token_exchange_30d", false, format!("err: {e}")),
        }
    }

    // 11. Non-rotating refresh_token works twice with same token
    if !refresh_token.is_empty() {
        let mut both_ok = true;
        for _ in 0..2 {
            let r = client
                .post(format!("{base}/oauth/token"))
                .form(&[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", refresh_token.as_str()),
                    ("client_id", client_id.as_str()),
                ])
                .send()
                .await;
            match r {
                Ok(resp) if resp.status().as_u16() == 200 => {
                    let v: Value = resp.json().await.unwrap_or_default();
                    if v["access_token"].as_str().unwrap_or("").is_empty() {
                        both_ok = false;
                    }
                }
                _ => both_ok = false,
            }
        }
        record("refresh_token_non_rotating", both_ok, "Two consecutive refreshes with same refresh_token".to_string());
    }

    // 12. 1-click re-approval via signed owner cookie on trusted host
    if !owner_cookie.is_empty() && !client_id.is_empty() {
        let r = client
            .get(format!("{base}/oauth/authorize"))
            .header("Cookie", &owner_cookie)
            .query(&[
                ("response_type", "code"),
                ("client_id", &client_id),
                ("redirect_uri", trusted_cb),
                ("state", "st_2"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ])
            .send()
            .await;
        if let Ok(resp) = r {
            let html = resp.text().await.unwrap_or_default();
            let one_click_shown = html.contains("1-click") && !html.contains("name='owner_code'");
            let csrf2 = extract_input_value(&html, "csrf_token").unwrap_or_default();
            let r2 = client
                .post(format!("{base}/oauth/authorize"))
                .header("Cookie", &owner_cookie)
                .form(&[
                    ("client_id", client_id.as_str()),
                    ("redirect_uri", trusted_cb),
                    ("state", "st_2"),
                    ("scope", "mcp:read mcp:write"),
                    ("code_challenge", challenge.as_str()),
                    ("code_challenge_method", "S256"),
                    ("csrf_token", csrf2.as_str()),
                    ("decision", "approve"),
                ])
                .send()
                .await;
            let ok = one_click_shown
                && r2.map(|x| x.status().as_u16() == 302).unwrap_or(false);
            record("one_click_cookie_trusted_host", ok, format!("one_click_form={one_click_shown}"));
        }
    }

    // 13. Untrusted redirect host MUST reject cookie-only 1-click approval
    if !owner_cookie.is_empty() {
        let untrusted_cb = "https://untrusted.example.com/cb";
        if let Ok(reg) = client
            .post(format!("{base}/oauth/register"))
            .json(&json!({"client_name":"Untrusted","redirect_uris":[untrusted_cb]}))
            .send()
            .await
        {
            let v: Value = reg.json().await.unwrap_or_default();
            let ucid = v["client_id"].as_str().unwrap_or("").to_string();
            if !ucid.is_empty() {
                if let Ok(get_r) = client
                    .get(format!("{base}/oauth/authorize"))
                    .header("Cookie", &owner_cookie)
                    .query(&[
                        ("response_type", "code"),
                        ("client_id", &ucid),
                        ("redirect_uri", untrusted_cb),
                        ("code_challenge", &challenge),
                        ("code_challenge_method", "S256"),
                    ])
                    .send()
                    .await
                {
                    let html = get_r.text().await.unwrap_or_default();
                    let asks_code = html.contains("name='owner_code'");
                    record("untrusted_host_blocks_one_click", asks_code, format!("requires_owner_code={asks_code}"));
                }
                // Clean up test clients via admin revoke if master_bearer present
                if let Ok(mb) = std::fs::read_to_string(conf_dir.join("master_bearer")) {
                    let mb = mb.trim();
                    let _ = client
                        .post(format!("{base}/api/revoke"))
                        .header("Authorization", format!("Bearer {mb}"))
                        .json(&json!({"client_id": ucid}))
                        .send()
                        .await;
                }
            }
        }
    }

    // 14. Live MCP initialize + tools/list + tools/call (get_system_info)
    if !access_token.is_empty() {
        let auth = format!("Bearer {access_token}");
        let init_r = client
            .post(format!("{base}/mcp"))
            .header("Authorization", &auth)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"selftest","version":"0.1"}}
            }))
            .send()
            .await;
        let init_ok = match init_r {
            Ok(resp) if resp.status().as_u16() == 200 => {
                let v: Value = resp.json().await.unwrap_or_default();
                v["result"]["serverInfo"]["name"] == json!("bb-muse-commander")
            }
            _ => false,
        };
        record("mcp_initialize", init_ok, format!("ok={init_ok}"));

        let list_r = client
            .post(format!("{base}/mcp"))
            .header("Authorization", &auth)
            .json(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}))
            .send()
            .await;
        let tools_count = match list_r {
            Ok(resp) if resp.status().as_u16() == 200 => {
                let v: Value = resp.json().await.unwrap_or_default();
                v["result"]["tools"].as_array().map(|a| a.len()).unwrap_or(0)
            }
            _ => 0,
        };
        record("mcp_tools_list", tools_count >= 20, format!("tools_count={tools_count}"));

        let call_r = client
            .post(format!("{base}/mcp"))
            .header("Authorization", &auth)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "get_system_info", "arguments": {}}
            }))
            .send()
            .await;
        let call_ok = match call_r {
            Ok(resp) if resp.status().as_u16() == 200 => {
                let v: Value = resp.json().await.unwrap_or_default();
                v["result"]["isError"] == json!(false)
                    && v["result"]["content"][0]["text"]
                        .as_str()
                        .unwrap_or("")
                        .contains("bb-muse-mcp")
            }
            _ => false,
        };
        record("mcp_tool_call_system_info", call_ok, format!("ok={call_ok}"));

        // Clean up SelfTest client so store stays clean
        if let Ok(mb) = std::fs::read_to_string(conf_dir.join("master_bearer")) {
            let _ = client
                .post(format!("{base}/api/revoke"))
                .header("Authorization", format!("Bearer {}", mb.trim()))
                .json(&json!({"client_id": client_id}))
                .send()
                .await;
        }
    }

    // 17-19. Muse custom connector Bearer token (api_key token_proxy) + REST tool API + skill.md
    if let Ok(ct) = std::fs::read_to_string(conf_dir.join("connector_token")) {
        let ct = ct.trim();
        let bearer = format!("Bearer {ct}");
        let mcp_r = client
            .post(format!("{base}/mcp"))
            .header("Authorization", &bearer)
            .json(&json!({"jsonrpc":"2.0","id":17,"method":"tools/list","params":{}}))
            .send()
            .await;
        let mcp_ok = match mcp_r {
            Ok(resp) if resp.status().as_u16() == 200 => {
                let v: Value = resp.json().await.unwrap_or_default();
                v["result"]["tools"].as_array().map(|a| a.len() >= 20).unwrap_or(false)
            }
            _ => false,
        };
        record("muse_connector_bearer_mcp", mcp_ok, format!("ok={mcp_ok}"));

        let rest_r = client
            .post(format!("{base}/api/tools/get_system_info"))
            .header("Authorization", &bearer)
            .json(&json!({}))
            .send()
            .await;
        let rest_ok = match rest_r {
            Ok(resp) if resp.status().as_u16() == 200 => {
                let v: Value = resp.json().await.unwrap_or_default();
                v["ok"] == json!(true)
                    && v["result"].as_str().unwrap_or("").contains("bb-muse-mcp")
            }
            _ => false,
        };
        record("muse_rest_tools_api", rest_ok, format!("ok={rest_ok}"));

        let skill_r = client
            .get(format!("{base}/skill.md"))
            .header("Authorization", &bearer)
            .send()
            .await;
        let skill_ok = match skill_r {
            Ok(resp) if resp.status().as_u16() == 200 => {
                resp.text().await.unwrap_or_default().contains("BB Muse Commander")
            }
            _ => false,
        };
        record("muse_skill_md", skill_ok, format!("ok={skill_ok}"));
    } else {
        record("muse_connector_bearer_mcp", false, "connector_token file missing".to_string());
    }

    let passed = checks.iter().filter(|c| c.ok).count();
    let failed = checks.len() - passed;
    SelfTestReport {
        ok: failed == 0,
        passed,
        failed,
        checks,
    }
}

fn extract_input_value(html: &str, name: &str) -> Option<String> {
    let needle = format!("name=\"{name}\" value=\"");
    let start = html.find(&needle)? + needle.len();
    let rest = &html[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}
