use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClientRecord {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthCodeRecord {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub scope: String,
    pub resource: Option<String>,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccessTokenRecord {
    pub token: String,
    pub client_id: String,
    pub scope: String,
    pub resource: Option<String>,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RefreshTokenRecord {
    pub token: String,
    pub client_id: String,
    pub scope: String,
    pub resource: Option<String>,
    pub created_at: u64,
    pub expires_at: u64, // 0 = never expires
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PersistedStore {
    pub clients: HashMap<String, ClientRecord>,
    pub codes: HashMap<String, AuthCodeRecord>,
    pub access_tokens: HashMap<String, AccessTokenRecord>,
    pub refresh_tokens: HashMap<String, RefreshTokenRecord>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub tool: String,
    pub args_summary: String,
    pub duration_ms: u64,
    pub ok: bool,
    pub error: Option<String>,
}

pub struct SecretFiles {
    pub owner_code_file: PathBuf,
    pub master_bearer_file: PathBuf,
    pub connector_token_file: PathBuf,
    pub cookie_secret_file: PathBuf,
    pub store_file: PathBuf,
}

impl SecretFiles {
    pub fn init(conf_dir: PathBuf) -> Result<Self, String> {
        fs::create_dir_all(&conf_dir).map_err(|e| format!("create conf dir: {e}"))?;
        set_dir_perms(&conf_dir);
        let sf = Self {
            owner_code_file: conf_dir.join("owner_code"),
            master_bearer_file: conf_dir.join("master_bearer"),
            connector_token_file: conf_dir.join("connector_token"),
            cookie_secret_file: conf_dir.join("cookie_secret"),
            store_file: conf_dir.join("store.json"),
        };
        if !sf.owner_code_file.exists() {
            let code = random_token(18);
            atomic_write_secret(&sf.owner_code_file, &format!("{code}\n"))?;
        }
        if !sf.master_bearer_file.exists() {
            let bearer = format!("mcmd_adm_{}", random_token(32));
            atomic_write_secret(&sf.master_bearer_file, &format!("{bearer}\n"))?;
        }
        if !sf.connector_token_file.exists() {
            let tok = format!("mcmd_{}", random_token(32));
            atomic_write_secret(&sf.connector_token_file, &format!("{tok}\n"))?;
        }
        if !sf.cookie_secret_file.exists() {
            let sec = random_hex(32);
            atomic_write_secret(&sf.cookie_secret_file, &format!("{sec}\n"))?;
        }
        Ok(sf)
    }

    pub fn read_owner_code(&self) -> Result<String, String> {
        fs::read_to_string(&self.owner_code_file)
            .map(|s| s.trim().to_string())
            .map_err(|e| format!("read owner_code: {e}"))
    }

    pub fn rotate_owner_code(&self) -> Result<String, String> {
        let code = random_token(18);
        atomic_write_secret(&self.owner_code_file, &format!("{code}\n"))?;
        Ok(code)
    }

    pub fn read_master_bearer(&self) -> Result<String, String> {
        fs::read_to_string(&self.master_bearer_file)
            .map(|s| s.trim().to_string())
            .map_err(|e| format!("read master_bearer: {e}"))
    }

    pub fn read_connector_token(&self) -> Result<String, String> {
        fs::read_to_string(&self.connector_token_file)
            .map(|s| s.trim().to_string())
            .map_err(|e| format!("read connector_token: {e}"))
    }

    pub fn rotate_connector_token(&self) -> Result<String, String> {
        let tok = format!("mcmd_{}", random_token(32));
        atomic_write_secret(&self.connector_token_file, &format!("{tok}\n"))?;
        Ok(tok)
    }

    pub fn read_cookie_secret(&self) -> Result<Vec<u8>, String> {
        fs::read_to_string(&self.cookie_secret_file)
            .map(|s| s.trim().as_bytes().to_vec())
            .map_err(|e| format!("read cookie_secret: {e}"))
    }

    pub fn load_store(&self) -> PersistedStore {
        if let Ok(raw) = fs::read_to_string(&self.store_file) {
            if let Ok(mut st) = serde_json::from_str::<PersistedStore>(&raw) {
                prune_expired(&mut st);
                return st;
            }
        }
        PersistedStore::default()
    }

    pub fn save_store(&self, store: &PersistedStore) -> Result<(), String> {
        let json = serde_json::to_string_pretty(store).map_err(|e| format!("serialize store: {e}"))?;
        atomic_write_secret(&self.store_file, &json)
    }
}

pub fn prune_expired(st: &mut PersistedStore) -> bool {
    let now = now_unix();
    let before = st.codes.len() + st.access_tokens.len() + st.refresh_tokens.len();
    st.codes.retain(|_, c| c.expires_at > now);
    st.access_tokens.retain(|_, t| t.expires_at > now);
    st.refresh_tokens.retain(|_, r| r.expires_at == 0 || r.expires_at > now);
    let after = st.codes.len() + st.access_tokens.len() + st.refresh_tokens.len();
    before != after
}

pub fn sign_owner_cookie(secret: &[u8], exp: u64) -> String {
    let msg = exp.to_string();
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC key");
    mac.update(msg.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{exp}.{sig}")
}

pub fn verify_owner_cookie(secret: &[u8], cookie_val: &str) -> bool {
    let Some((exp_str, _sig_hex)) = cookie_val.split_once('.') else {
        return false;
    };
    let Ok(exp) = exp_str.parse::<u64>() else {
        return false;
    };
    if exp <= now_unix() {
        return false;
    }
    let expected = sign_owner_cookie(secret, exp);
    ct_eq(cookie_val.as_bytes(), expected.as_bytes())
}

pub fn sign_csrf(
    secret: &[u8],
    cookie_val: &str,
    client_id: &str,
    redirect_uri: &str,
    exp: u64,
) -> String {
    let cookie_hash = hex::encode(Sha256::digest(cookie_val.as_bytes()));
    let payload = format!("csrf:{exp}:{cookie_hash}:{client_id}:{redirect_uri}");
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC key");
    mac.update(payload.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{exp}.{sig}")
}

pub fn verify_csrf(
    secret: &[u8],
    token: &str,
    cookie_val: &str,
    client_id: &str,
    redirect_uri: &str,
) -> bool {
    let Some((exp_str, _)) = token.split_once('.') else {
        return false;
    };
    let Ok(exp) = exp_str.parse::<u64>() else {
        return false;
    };
    if exp <= now_unix() {
        return false;
    }
    let expected = sign_csrf(secret, cookie_val, client_id, redirect_uri, exp);
    ct_eq(token.as_bytes(), expected.as_bytes())
}

pub fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
    if code_verifier.len() < 43 || code_verifier.len() > 128 {
        return false;
    }
    let digest = Sha256::digest(code_verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(digest);
    ct_eq(computed.as_bytes(), expected_challenge.as_bytes())
}

pub struct RateLimiter {
    auth_fails: Mutex<VecDeque<Instant>>,
    dcr_times: Mutex<VecDeque<Instant>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            auth_fails: Mutex::new(VecDeque::new()),
            dcr_times: Mutex::new(VecDeque::new()),
        }
    }

    pub fn is_auth_locked(&self, window_secs: u64, max_fails: usize) -> bool {
        let mut q = self.auth_fails.lock().unwrap();
        let cutoff = Instant::now() - Duration::from_secs(window_secs);
        while q.front().is_some_and(|&t| t < cutoff) {
            q.pop_front();
        }
        q.len() >= max_fails
    }

    pub fn record_auth_fail(&self) {
        self.auth_fails.lock().unwrap().push_back(Instant::now());
    }

    pub fn check_and_record_dcr(&self, window_secs: u64, max_per_window: usize) -> bool {
        let mut q = self.dcr_times.lock().unwrap();
        let cutoff = Instant::now() - Duration::from_secs(window_secs);
        while q.front().is_some_and(|&t| t < cutoff) {
            q.pop_front();
        }
        if q.len() >= max_per_window {
            return false;
        }
        q.push_back(Instant::now());
        true
    }
}

pub fn atomic_write_secret(path: &Path, content: &str) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    let tmp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
        random_hex(6)
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("open tmp {}: {e}", tmp.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("write tmp: {e}"))?;
        let _ = f.sync_all();
    }

    #[cfg(not(unix))]
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("open tmp {}: {e}", tmp.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("write tmp: {e}"))?;
        let _ = f.sync_all();
    }

    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))
}

fn set_dir_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_works() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk12345";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert!(verify_pkce_s256(verifier, &challenge));
        assert!(!verify_pkce_s256("wrong_verifier_12345678901234567890123456789012345", &challenge));
        assert!(!verify_pkce_s256("short", &challenge));
    }

    #[test]
    fn cookie_and_csrf_roundtrip() {
        let secret = b"super-secret-hmac-key-32-bytes!!";
        let exp = now_unix() + 3600;
        let cookie = sign_owner_cookie(secret, exp);
        assert!(verify_owner_cookie(secret, &cookie));
        assert!(!verify_owner_cookie(secret, "9999999999.deadbeef"));

        let csrf = sign_csrf(secret, &cookie, "cid_1", "https://gemini.google.com/cb", exp);
        assert!(verify_csrf(secret, &csrf, &cookie, "cid_1", "https://gemini.google.com/cb"));
        assert!(!verify_csrf(secret, &csrf, &cookie, "cid_2", "https://gemini.google.com/cb"));
        assert!(!verify_csrf(secret, &csrf, &cookie, "cid_1", "https://evil.example/cb"));
    }
}
