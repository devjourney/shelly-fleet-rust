//! HTTP JSON RPC with Shelly's fixed-user HTTP Digest authentication.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use md5::{Digest as _, Md5};
use rand::RngCore;
use reqwest::{Method, StatusCode};
use serde_json::Value;
use sha2::Sha256;

use crate::constants::{
    RPC_SHELLY_LIST_METHODS_PATH, RPC_SHELLY_LIST_TIMEZONES_PATH, SHELLY_AUTH_USER,
};
use crate::output::vlog;

#[derive(Debug, Clone, Default)]
pub struct RpcCallResult {
    pub payload: Option<Value>,
    pub error: String,
    pub auth_required: bool,
    pub status_code: Option<u16>,
    pub response_text: String,
    pub transport_error: bool,
}

#[derive(Debug, Clone)]
struct DigestChallenge {
    realm: String,
    nonce: String,
    opaque: Option<String>,
    algorithm: String,
    qop: Option<String>,
}

#[derive(Debug, Clone)]
struct DigestState {
    challenge: DigestChallenge,
    nonce_count: u32,
}

/// Caches digest challenges and nonce counts independently for each device.
#[derive(Debug, Clone, Default)]
pub struct DigestAuthManager {
    states: Arc<Mutex<HashMap<String, DigestState>>>,
}

impl DigestAuthManager {
    fn get(&self, device: &str) -> Option<DigestState> {
        self.states.lock().ok()?.get(device).cloned()
    }

    fn put(&self, device: &str, state: DigestState) {
        if let Ok(mut states) = self.states.lock() {
            states.insert(device.to_string(), state);
        }
    }

    pub fn reset(&self, device: &str) {
        if let Ok(mut states) = self.states.lock() {
            states.remove(device);
        }
    }
}

#[derive(Clone)]
pub struct RpcClient {
    pub client: reqwest::Client,
    pub password: Option<String>,
    pub verbose: bool,
    pub auth_manager: Option<DigestAuthManager>,
}

impl RpcClient {
    pub fn new(client: reqwest::Client, password: Option<String>, verbose: bool) -> Self {
        let auth_manager = password.as_ref().map(|_| DigestAuthManager::default());
        Self {
            client,
            password,
            verbose,
            auth_manager,
        }
    }

    pub fn reset_auth(&self, device: &str) {
        if let Some(manager) = &self.auth_manager {
            manager.reset(device);
        }
    }

    pub async fn get(&self, host: &str, path: &str, use_nonce_opt: bool) -> RpcCallResult {
        self.request(Method::GET, host, path, None, use_nonce_opt, true)
            .await
    }

    pub async fn get_quiet(&self, host: &str, path: &str, use_nonce_opt: bool) -> RpcCallResult {
        self.request(Method::GET, host, path, None, use_nonce_opt, false)
            .await
    }

    pub async fn post(
        &self,
        host: &str,
        path: &str,
        body: &Value,
        use_nonce_opt: bool,
    ) -> RpcCallResult {
        self.request(Method::POST, host, path, Some(body), use_nonce_opt, true)
            .await
    }

    pub async fn post_quiet(
        &self,
        host: &str,
        path: &str,
        body: &Value,
        use_nonce_opt: bool,
    ) -> RpcCallResult {
        self.request(Method::POST, host, path, Some(body), use_nonce_opt, false)
            .await
    }

    async fn send(
        &self,
        method: &Method,
        url: &str,
        body: Option<&Value>,
        authorization: Option<String>,
    ) -> reqwest::Result<reqwest::Response> {
        let mut request = self.client.request(method.clone(), url);
        if let Some(body) = body {
            request = request.json(body);
        }
        if let Some(value) = authorization {
            request = request.header(reqwest::header::AUTHORIZATION, value);
        }
        request.send().await
    }

    async fn request(
        &self,
        method: Method,
        host: &str,
        path: &str,
        body: Option<&Value>,
        use_nonce_opt: bool,
        log_request: bool,
    ) -> RpcCallResult {
        let url = format!("http://{host}{path}");
        let device_id = host;
        let do_log = self.verbose && log_request;
        let mut auth_required = false;

        let cached = if use_nonce_opt && self.password.is_some() {
            self.auth_manager.as_ref().and_then(|m| m.get(device_id))
        } else {
            None
        };
        let cached_state = cached.map(|mut state| {
            state.nonce_count = state.nonce_count.saturating_add(1);
            let header = digest_header(
                &method,
                path,
                &state.challenge,
                self.password.as_deref().unwrap_or(""),
                state.nonce_count,
            );
            if let Some(manager) = &self.auth_manager {
                manager.put(device_id, state);
            }
            header
        });

        let mut response = match self.send(&method, &url, body, cached_state).await {
            Ok(response) => response,
            Err(error) => return self.transport_failure(&method, &url, error, false, do_log),
        };

        if response.status() == StatusCode::UNAUTHORIZED {
            auth_required = true;
            self.reset_auth(device_id);
            let Some(password) = self.password.as_deref().filter(|p| !p.is_empty()) else {
                let error =
                    "authentication required but no --password or SHELLY_PWD provided".to_string();
                vlog(do_log, &format!("{method} {url} -> HTTP 401 ({error})"));
                return RpcCallResult {
                    error,
                    auth_required,
                    status_code: Some(401),
                    ..Default::default()
                };
            };
            let Some(challenge) = response
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_digest_challenge)
            else {
                return RpcCallResult {
                    error: "HTTP 401".into(),
                    auth_required,
                    status_code: Some(401),
                    ..Default::default()
                };
            };
            let state = DigestState {
                challenge,
                nonce_count: 1,
            };
            let authorization = digest_header(&method, path, &state.challenge, password, 1);
            if let Some(manager) = &self.auth_manager {
                manager.put(device_id, state);
            }
            response = match self.send(&method, &url, body, Some(authorization)).await {
                Ok(response) => response,
                Err(error) => return self.transport_failure(&method, &url, error, true, do_log),
            };
        } else if use_nonce_opt && self.password.is_some() {
            // A successful preemptive request proves that authentication was used.
            auth_required = self
                .auth_manager
                .as_ref()
                .and_then(|m| m.get(device_id))
                .is_some();
        }

        let status = response.status();
        let headers = response.headers().clone();
        let response_text = match response.text().await {
            Ok(text) => text,
            Err(error) => {
                return self.transport_failure(&method, &url, error, auth_required, do_log)
            }
        };
        if status != StatusCode::OK {
            let error = if self.verbose {
                let challenge = headers
                    .get(reqwest::header::WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                format!(
                    "HTTP {}; www-authenticate={}; body={}",
                    status.as_u16(),
                    crate::json_utils::py_repr(challenge),
                    crate::json_utils::py_repr(&short_text(&response_text))
                )
            } else {
                format!("HTTP {}", status.as_u16())
            };
            vlog(do_log, &format!("{method} {url} -> {error}"));
            return RpcCallResult {
                error,
                auth_required,
                status_code: Some(status.as_u16()),
                response_text,
                ..Default::default()
            };
        }

        let payload = match serde_json::from_str(&response_text) {
            Ok(payload) => payload,
            Err(_) => {
                vlog(do_log, &format!("{method} {url} -> invalid JSON response"));
                return RpcCallResult {
                    error: "invalid JSON response".into(),
                    auth_required,
                    status_code: Some(200),
                    ..Default::default()
                };
            }
        };
        let auth_note = if auth_required { " (digest auth)" } else { "" };
        vlog(do_log, &format!("{method} {url} -> HTTP 200{auth_note}"));
        RpcCallResult {
            payload: Some(payload),
            auth_required,
            status_code: Some(200),
            ..Default::default()
        }
    }

    fn transport_failure(
        &self,
        method: &Method,
        url: &str,
        error: reqwest::Error,
        auth_required: bool,
        do_log: bool,
    ) -> RpcCallResult {
        let prefix = if auth_required {
            "authenticated request failed"
        } else {
            "request failed"
        };
        let message = format!("{prefix}: {error}");
        vlog(do_log, &format!("{method} {url} -> {message}"));
        RpcCallResult {
            error: message,
            auth_required,
            transport_error: true,
            ..Default::default()
        }
    }
}

fn short_text(value: &str) -> String {
    let text = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.chars().count() <= 180 {
        text
    } else {
        format!("{}...", text.chars().take(180).collect::<String>())
    }
}

fn parse_digest_challenge(header: &str) -> Option<DigestChallenge> {
    let header = header.trim();
    let rest = header
        .strip_prefix("Digest ")
        .or_else(|| header.strip_prefix("digest "))?;
    let mut fields = HashMap::new();
    for part in split_challenge(rest) {
        let (key, value) = part.split_once('=')?;
        let value = value.trim();
        let value = if value.starts_with('"') && value.ends_with('"') && value.len() >= 2 {
            value[1..value.len() - 1]
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
        } else {
            value.to_string()
        };
        fields.insert(key.trim().to_ascii_lowercase(), value);
    }
    let qop = fields.get("qop").and_then(|value| {
        value
            .split(',')
            .map(str::trim)
            .find(|item| item.eq_ignore_ascii_case("auth"))
            .map(str::to_string)
    });
    Some(DigestChallenge {
        realm: fields.remove("realm").unwrap_or_default(),
        nonce: fields.remove("nonce")?,
        opaque: fields.remove("opaque"),
        algorithm: fields.remove("algorithm").unwrap_or_else(|| "MD5".into()),
        qop,
    })
}

fn split_challenge(value: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for ch in value.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
        } else if ch == '\\' && quoted {
            current.push(ch);
            escaped = true;
        } else if ch == '"' {
            current.push(ch);
            quoted = !quoted;
        } else if ch == ',' && !quoted {
            parts.push(current.trim().to_string());
            current.clear();
        } else {
            current.push(ch);
        }
    }
    if !current.trim().is_empty() {
        parts.push(current.trim().to_string());
    }
    parts
}

fn hash(algorithm: &str, value: &str) -> Option<String> {
    if algorithm.eq_ignore_ascii_case("MD5") || algorithm.eq_ignore_ascii_case("MD5-sess") {
        Some(format!("{:x}", Md5::digest(value.as_bytes())))
    } else if algorithm.eq_ignore_ascii_case("SHA-256")
        || algorithm.eq_ignore_ascii_case("SHA-256-sess")
    {
        Some(format!("{:x}", Sha256::digest(value.as_bytes())))
    } else {
        None
    }
}

fn digest_header(
    method: &Method,
    uri: &str,
    challenge: &DigestChallenge,
    password: &str,
    nc: u32,
) -> String {
    let cnonce = {
        let mut bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut bytes);
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let ha1 = hash(
        &challenge.algorithm,
        &format!("{SHELLY_AUTH_USER}:{}:{password}", challenge.realm),
    )
    .unwrap_or_default();
    let ha2 = hash(&challenge.algorithm, &format!("{method}:{uri}")).unwrap_or_default();
    let response = if challenge.qop.is_some() {
        hash(
            &challenge.algorithm,
            &format!("{ha1}:{}:{nc:08x}:{cnonce}:auth:{ha2}", challenge.nonce),
        )
        .unwrap_or_default()
    } else {
        hash(
            &challenge.algorithm,
            &format!("{ha1}:{}:{ha2}", challenge.nonce),
        )
        .unwrap_or_default()
    };
    let mut value = format!(
        "Digest username=\"{SHELLY_AUTH_USER}\", realm=\"{}\", nonce=\"{}\", uri=\"{uri}\", response=\"{response}\", algorithm={}",
        challenge.realm, challenge.nonce, challenge.algorithm
    );
    if let Some(opaque) = &challenge.opaque {
        value.push_str(&format!(", opaque=\"{opaque}\""));
    }
    if challenge.qop.is_some() {
        value.push_str(&format!(", qop=auth, nc={nc:08x}, cnonce=\"{cnonce}\""));
    }
    value
}

pub fn is_v2_or_newer_firmware(version: &str) -> bool {
    let bytes = version.as_bytes();
    for start in 0..bytes.len() {
        if !bytes[start].is_ascii_digit() {
            continue;
        }
        let mut major_end = start;
        while major_end < bytes.len() && bytes[major_end].is_ascii_digit() {
            major_end += 1;
        }
        if major_end < bytes.len()
            && bytes[major_end] == b'.'
            && major_end + 1 < bytes.len()
            && bytes[major_end + 1].is_ascii_digit()
        {
            let mut minor_end = major_end + 1;
            while minor_end < bytes.len() && bytes[minor_end].is_ascii_digit() {
                minor_end += 1;
            }
            if let Ok(major) = version[start..major_end].parse::<u32>() {
                return major >= 2;
            }
        }
    }
    false
}

pub fn extract_rpc_error_detail(result: &RpcCallResult) -> String {
    let base = if result.error.is_empty() {
        "unknown RPC error"
    } else {
        &result.error
    };
    let Ok(body) = serde_json::from_str::<Value>(&result.response_text) else {
        return base.to_string();
    };
    let Some(message) = body
        .get("message")
        .and_then(Value::as_str)
        .filter(|m| !m.trim().is_empty())
    else {
        return base.to_string();
    };
    match body.get("code") {
        Some(code) if !code.is_null() => format!(
            "{base} (code={}: {})",
            crate::json_utils::py_value(Some(code)),
            message.trim()
        ),
        _ => format!("{base} ({})", message.trim()),
    }
}

pub async fn fetch_supported_methods(
    client: &RpcClient,
    ip: &str,
    generation: &str,
    use_nonce_opt: bool,
) -> (Option<HashSet<String>>, bool, String) {
    if generation.trim().eq_ignore_ascii_case("gen1") {
        return (Some(HashSet::new()), false, String::new());
    }
    let result = client
        .get(ip, RPC_SHELLY_LIST_METHODS_PATH, use_nonce_opt)
        .await;
    if !result.error.is_empty() {
        if result.status_code == Some(404) {
            return (Some(HashSet::new()), result.auth_required, String::new());
        }
        return (
            None,
            result.auth_required,
            format!("Shelly.ListMethods: {}", result.error),
        );
    }
    let Some(methods) = result
        .payload
        .as_ref()
        .and_then(|p| p.get("methods"))
        .and_then(Value::as_array)
    else {
        return (
            None,
            result.auth_required,
            "Shelly.ListMethods: unexpected JSON response".into(),
        );
    };
    (
        Some(
            methods
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
        ),
        result.auth_required,
        String::new(),
    )
}

pub fn has_rpc_method(methods: &HashSet<String>, method_name: &str) -> bool {
    methods
        .iter()
        .any(|method| method.eq_ignore_ascii_case(method_name))
}

pub async fn fetch_supported_timezones(
    client: &RpcClient,
    ip: &str,
    use_nonce_opt: bool,
) -> (Option<Vec<String>>, bool, String) {
    let mut timezones = Vec::new();
    let mut seen = HashSet::new();
    let mut offset = 0usize;
    let mut auth_required = false;
    let mut pages = 0;
    while pages < 50 {
        pages += 1;
        let path = if offset == 0 {
            RPC_SHELLY_LIST_TIMEZONES_PATH.to_string()
        } else {
            format!("{RPC_SHELLY_LIST_TIMEZONES_PATH}?offset={offset}")
        };
        let result = if pages == 1 {
            client.get(ip, &path, use_nonce_opt).await
        } else {
            client.get_quiet(ip, &path, use_nonce_opt).await
        };
        auth_required |= result.auth_required;
        if !result.error.is_empty() {
            return (
                None,
                auth_required,
                format!("Shelly.ListTimezones: {}", result.error),
            );
        }
        let Some(payload) = result.payload.as_ref().and_then(Value::as_object) else {
            return (
                None,
                auth_required,
                "Shelly.ListTimezones: unexpected JSON response".into(),
            );
        };
        let Some(raw_chunk) = payload.get("timezones").and_then(Value::as_array) else {
            return (
                None,
                auth_required,
                "Shelly.ListTimezones: unexpected JSON response".into(),
            );
        };
        for item in raw_chunk.iter().filter_map(Value::as_str) {
            if seen.insert(item.to_string()) {
                timezones.push(item.to_string());
            }
        }
        let response_offset = payload
            .get("offset")
            .and_then(Value::as_u64)
            .map(|v| v as usize)
            .filter(|v| *v >= offset)
            .unwrap_or(offset);
        let next_offset = response_offset + raw_chunk.len();
        if raw_chunk.is_empty() || next_offset <= offset {
            break;
        }
        if payload
            .get("total")
            .and_then(Value::as_u64)
            .is_some_and(|total| next_offset as u64 >= total)
        {
            break;
        }
        offset = next_offset;
    }
    vlog(
        client.verbose,
        &format!(
            "Fetched {} supported timezone(s) across {pages} page(s) from {ip}",
            timezones.len()
        ),
    );
    (Some(timezones), auth_required, String::new())
}

pub async fn sleep_seconds(value: f64) {
    if value > 0.0 {
        tokio::time::sleep(Duration::from_secs_f64(value)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firmware_detection_matches_embedded_versions() {
        assert!(is_v2_or_newer_firmware("2.0.0"));
        assert!(is_v2_or_newer_firmware("20230913-112003/v2.1.0"));
        assert!(!is_v2_or_newer_firmware("1.14.0"));
        assert!(!is_v2_or_newer_firmware(""));
    }

    #[test]
    fn parses_sha256_digest_challenge() {
        let challenge = parse_digest_challenge("Digest realm=\"abc\", qop=\"auth,auth-int\", nonce=\"n\", opaque=\"o\", algorithm=SHA-256").unwrap();
        assert_eq!(challenge.realm, "abc");
        assert_eq!(challenge.qop.as_deref(), Some("auth"));
        let header = digest_header(&Method::GET, "/shelly", &challenge, "pw", 1);
        assert!(header.contains("username=\"admin\""));
        assert!(header.contains("qop=auth"));
        assert!(header.contains("nc=00000001"));
    }
}
