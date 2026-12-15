//! HTTP JSON RPC with Shelly's fixed-user HTTP Digest authentication.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use md5::{Digest as _, Md5};
use rand::RngCore;
use reqwest::{Method, StatusCode};
use serde_json::Value;
use sha2::Sha256;

use crate::constants::{
    MAX_ERROR_RESPONSE_BYTES, MAX_RPC_RESPONSE_BYTES, RPC_SHELLY_LIST_METHODS_PATH,
    RPC_SHELLY_LIST_TIMEZONES_PATH, SHELLY_AUTH_USER,
};
use crate::output::{sanitize_terminal_text, vlog};
use crate::targets::validate_connect_host;

#[derive(Debug, Clone, Default)]
pub struct RpcCallResult {
    pub payload: Option<Value>,
    pub error: String,
    pub auth_required: bool,
    pub status_code: Option<u16>,
    pub response_text: String,
    pub transport_error: bool,
}

#[derive(Debug)]
pub enum BoundedBodyError {
    Transport(reqwest::Error),
    TooLarge(usize),
}

pub async fn read_bounded_bytes(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedBodyError> {
    if response
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(BoundedBodyError::TooLarge(max_bytes));
    }
    let initial_cap = response
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .unwrap_or(0)
        .min(max_bytes)
        .min(64 * 1024);
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(BoundedBodyError::Transport)?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BoundedBodyError::TooLarge(max_bytes));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn read_truncated_error_text(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<String, reqwest::Error> {
    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= max_bytes {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DigestAlgorithm {
    Sha256,
    Md5,
}

impl DigestAlgorithm {
    fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Md5 => "MD5",
        }
    }

    fn hash(self, value: &str) -> String {
        match self {
            Self::Sha256 => format!("{:x}", Sha256::digest(value.as_bytes())),
            Self::Md5 => format!("{:x}", Md5::digest(value.as_bytes())),
        }
    }
}

#[derive(Debug, Clone)]
struct DigestChallenge {
    realm: String,
    nonce: String,
    opaque: Option<String>,
    algorithm: DigestAlgorithm,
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
    fn canonical_key(device: &str) -> String {
        validate_connect_host(device)
            .map(|endpoint| endpoint.cache_key())
            .unwrap_or_else(|_| device.trim().to_string())
    }

    fn next_challenge(&self, device: &str) -> Option<(DigestChallenge, u32)> {
        let key = Self::canonical_key(device);
        let mut states = self.states.lock().ok()?;
        let state = states.get_mut(&key)?;
        if state.nonce_count == u32::MAX {
            states.remove(&key);
            return None;
        }
        state.nonce_count += 1;
        Some((state.challenge.clone(), state.nonce_count))
    }

    fn put(&self, device: &str, state: DigestState) {
        let key = Self::canonical_key(device);
        if let Ok(mut states) = self.states.lock() {
            states.insert(key, state);
        }
    }

    pub fn reset(&self, device: &str) {
        let key = Self::canonical_key(device);
        if let Ok(mut states) = self.states.lock() {
            states.remove(&key);
        }
    }
}

#[derive(Clone)]
pub struct RpcClient {
    pub client: reqwest::Client,
    pub password: Option<String>,
    pub verbose: bool,
    pub allow_legacy_md5: bool,
    pub auth_manager: Option<DigestAuthManager>,
}

impl RpcClient {
    pub fn new(client: reqwest::Client, password: Option<String>, verbose: bool) -> Self {
        let auth_manager = password.as_ref().map(|_| DigestAuthManager::default());
        Self {
            client,
            password,
            verbose,
            allow_legacy_md5: false,
            auth_manager,
        }
    }

    pub fn with_legacy_md5(mut self, allow_legacy_md5: bool) -> Self {
        self.allow_legacy_md5 = allow_legacy_md5;
        self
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
        let do_log = self.verbose && log_request;
        let endpoint = match validate_connect_host(host) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                vlog(do_log, &format!("{method} {host}{path} -> {error}"));
                return RpcCallResult {
                    error,
                    ..Default::default()
                };
            }
        };
        let url = match endpoint.url_for_path(path) {
            Ok(url) => url,
            Err(error) => {
                vlog(do_log, &format!("{method} {host}{path} -> {error}"));
                return RpcCallResult {
                    error,
                    ..Default::default()
                };
            }
        };
        let device_key = endpoint.cache_key();
        let device_id = device_key.as_str();
        let mut auth_required = false;

        let cached_state = if use_nonce_opt {
            self.password.as_deref().and_then(|password| {
                self.auth_manager
                    .as_ref()?
                    .next_challenge(device_id)
                    .map(|(challenge, nc)| digest_header(&method, path, &challenge, password, nc))
            })
        } else {
            None
        };
        let used_cached_auth = cached_state.is_some();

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
            let challenge = match response
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
            {
                Some(raw) => match parse_digest_challenge(raw, self.allow_legacy_md5) {
                    Ok(challenge) => challenge,
                    Err(error) => {
                        vlog(do_log, &format!("{method} {url} -> {error}"));
                        return RpcCallResult {
                            error,
                            auth_required,
                            status_code: Some(401),
                            ..Default::default()
                        };
                    }
                },
                None => {
                    return RpcCallResult {
                        error: "HTTP 401".into(),
                        auth_required,
                        status_code: Some(401),
                        ..Default::default()
                    };
                }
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
        } else if used_cached_auth {
            // A successful preemptive request proves that authentication was used.
            auth_required = true;
        }

        let status = response.status();
        let headers = response.headers().clone();
        if status != StatusCode::OK {
            let response_text =
                match read_truncated_error_text(response, MAX_ERROR_RESPONSE_BYTES).await {
                    Ok(text) => text,
                    Err(error) => {
                        return self.transport_failure(&method, &url, error, auth_required, do_log)
                    }
                };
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

        let response_bytes = match read_bounded_bytes(response, MAX_RPC_RESPONSE_BYTES).await {
            Ok(bytes) => bytes,
            Err(BoundedBodyError::Transport(error)) => {
                return self.transport_failure(&method, &url, error, auth_required, do_log)
            }
            Err(BoundedBodyError::TooLarge(limit)) => {
                let error = format!("response body exceeds maximum allowed size ({limit} bytes)");
                vlog(do_log, &format!("{method} {url} -> {error}"));
                return RpcCallResult {
                    error,
                    auth_required,
                    status_code: Some(200),
                    ..Default::default()
                };
            }
        };
        let response_text = String::from_utf8_lossy(&response_bytes);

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

fn escape_digest_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

fn parse_digest_challenge(header: &str, allow_legacy_md5: bool) -> Result<DigestChallenge, String> {
    let header = header.trim();
    let Some(rest) = header
        .strip_prefix("Digest ")
        .or_else(|| header.strip_prefix("digest "))
    else {
        return Err("HTTP 401".into());
    };
    let Some(parts) = split_challenge(rest) else {
        return Err("HTTP 401".into());
    };
    let mut fields = HashMap::new();
    for part in parts {
        let Some((key, value)) = part.split_once('=') else {
            return Err("HTTP 401".into());
        };
        let value = value.trim();
        let value = if value.starts_with('"') && value.ends_with('"') && value.len() >= 2 {
            value[1..value.len() - 1]
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
        } else {
            value.to_string()
        };
        if value.chars().any(char::is_control) {
            return Err("HTTP 401 (invalid control characters in digest challenge)".into());
        }
        fields.insert(key.trim().to_ascii_lowercase(), value);
    }
    let has_qop_auth = fields.get("qop").is_some_and(|value| {
        value
            .split(',')
            .map(str::trim)
            .any(|item| item.eq_ignore_ascii_case("auth"))
    });
    if !has_qop_auth {
        return Err("HTTP 401 (digest challenge missing required qop=auth)".into());
    }
    let Some(nonce) = fields.remove("nonce").filter(|n| !n.is_empty()) else {
        return Err("HTTP 401".into());
    };
    let raw_algorithm = fields.remove("algorithm").unwrap_or_else(|| "MD5".into());
    let algorithm = if raw_algorithm.eq_ignore_ascii_case("SHA-256") {
        DigestAlgorithm::Sha256
    } else if raw_algorithm.eq_ignore_ascii_case("MD5") {
        if !allow_legacy_md5 {
            return Err(
                "HTTP 401 (weak MD5 digest challenge rejected; pass --allow-legacy-md5-digest to permit)"
                    .into(),
            );
        }
        DigestAlgorithm::Md5
    } else {
        return Err(format!(
            "HTTP 401 (unsupported digest algorithm {})",
            crate::json_utils::py_repr(&raw_algorithm)
        ));
    };
    Ok(DigestChallenge {
        realm: fields.remove("realm").unwrap_or_default(),
        nonce,
        opaque: fields.remove("opaque"),
        algorithm,
    })
}

fn split_challenge(value: &str) -> Option<Vec<String>> {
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
    if quoted || escaped {
        return None;
    }
    if !current.trim().is_empty() {
        parts.push(current.trim().to_string());
    }
    Some(parts)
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
    let ha1 = challenge.algorithm.hash(&format!(
        "{SHELLY_AUTH_USER}:{}:{password}",
        challenge.realm
    ));
    let ha2 = challenge.algorithm.hash(&format!("{method}:{uri}"));
    let response = challenge.algorithm.hash(&format!(
        "{ha1}:{}:{nc:08x}:{cnonce}:auth:{ha2}",
        challenge.nonce
    ));
    let mut value = format!(
        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{response}\", algorithm={}",
        escape_digest_quoted(SHELLY_AUTH_USER),
        escape_digest_quoted(&challenge.realm),
        escape_digest_quoted(&challenge.nonce),
        escape_digest_quoted(uri),
        challenge.algorithm.as_str(),
    );
    if let Some(opaque) = &challenge.opaque {
        value.push_str(&format!(", opaque=\"{}\"", escape_digest_quoted(opaque)));
    }
    value.push_str(&format!(", qop=auth, nc={nc:08x}, cnonce=\"{cnonce}\""));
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
    let clean_message = sanitize_terminal_text(message.trim());
    match body.get("code") {
        Some(code) if !code.is_null() => format!(
            "{base} (code={}: {clean_message})",
            crate::json_utils::py_value(Some(code)),
        ),
        _ => format!("{base} ({clean_message})"),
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
    let duration = crate::cli::seconds(value);
    if !duration.is_zero() {
        tokio::time::sleep(duration).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn firmware_detection_matches_embedded_versions() {
        assert!(is_v2_or_newer_firmware("2.0.0"));
        assert!(is_v2_or_newer_firmware("20230913-112003/v2.1.0"));
        assert!(!is_v2_or_newer_firmware("1.14.0"));
        assert!(!is_v2_or_newer_firmware(""));
    }

    #[test]
    fn parses_sha256_digest_and_enforces_qop_and_md5_policy() {
        let challenge = parse_digest_challenge(
            "Digest realm=\"abc\", qop=\"auth,auth-int\", nonce=\"n\", opaque=\"o\", algorithm=SHA-256",
            false,
        )
        .unwrap();
        assert_eq!(challenge.realm, "abc");
        assert_eq!(challenge.algorithm, DigestAlgorithm::Sha256);
        let header = digest_header(&Method::GET, "/shelly", &challenge, "pw", 1);
        assert!(header.contains("username=\"admin\""));
        assert!(header.contains("algorithm=SHA-256"));
        assert!(header.contains("qop=auth"));
        assert!(header.contains("nc=00000001"));

        // MD5 rejected by default, accepted only with explicit opt-in
        assert!(parse_digest_challenge(
            "Digest realm=\"r\", qop=\"auth\", nonce=\"n\", algorithm=MD5",
            false
        )
        .unwrap_err()
        .contains("weak MD5"));
        assert!(
            parse_digest_challenge("Digest realm=\"r\", qop=\"auth\", nonce=\"n\"", false)
                .unwrap_err()
                .contains("weak MD5")
        );
        let md5_ok = parse_digest_challenge(
            "Digest realm=\"r\", qop=\"auth\", nonce=\"n\", algorithm=MD5",
            true,
        )
        .unwrap();
        assert_eq!(md5_ok.algorithm, DigestAlgorithm::Md5);

        // Missing qop=auth (legacy RFC 2069 without cnonce) is rejected
        assert!(
            parse_digest_challenge("Digest realm=\"r\", nonce=\"n\", algorithm=SHA-256", true)
                .unwrap_err()
                .contains("qop=auth")
        );

        // Unimplemented *-sess and unknown algorithms are rejected
        for alg in ["SHA-256-sess", "MD5-sess", "SHA-512"] {
            assert!(parse_digest_challenge(
                &format!("Digest realm=\"r\", qop=\"auth\", nonce=\"n\", algorithm={alg}"),
                true
            )
            .unwrap_err()
            .contains("unsupported digest algorithm"));
        }

        // Control characters in challenge parameters are rejected
        assert!(parse_digest_challenge(
            "Digest realm=\"r\x07\", qop=\"auth\", nonce=\"n\", algorithm=SHA-256",
            false
        )
        .is_err());

        // Quotes and backslashes in challenge fields are escaped in Authorization
        let tricky = parse_digest_challenge(
            r#"Digest realm="a\"b\\c", qop="auth", nonce="n\"1", opaque="op\"q", algorithm=SHA-256"#,
            false,
        )
        .unwrap();
        assert_eq!(tricky.realm, r#"a"b\c"#);
        let serialized = digest_header(&Method::GET, "/shelly", &tricky, "pw", 1);
        assert!(serialized.contains(r#"realm="a\"b\\c""#));
        assert!(serialized.contains(r#"nonce="n\"1""#));
        assert!(serialized.contains(r#"opaque="op\"q""#));
    }

    #[tokio::test]
    async fn rejects_oversized_http_response_body() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let oversized = MAX_RPC_RESPONSE_BYTES + 1024;
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let headers = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {oversized}\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(headers.as_bytes());
                let _ = stream.write_all(&[b' '; 4096]);
            }
        });

        let raw_client = crate::cli::build_client(2.0, Some(2.0), Some(2.0)).unwrap();
        let rpc = RpcClient::new(raw_client, None, false);
        let res = rpc
            .get(&format!("127.0.0.1:{port}"), "/shelly", false)
            .await;
        assert!(
            res.error.contains("exceeds maximum allowed size"),
            "unexpected error: {}",
            res.error
        );
    }

    #[tokio::test]
    async fn https_target_initiates_tls_handshake_instead_of_plaintext_http() {
        use std::io::Read;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).unwrap_or(0);
            buf[..n].to_vec()
        });

        let raw_client = crate::cli::build_client(1.0, Some(1.0), Some(1.0)).unwrap();
        let rpc = RpcClient::new(raw_client, Some("secret".into()), false);
        let result = rpc
            .get(&format!("https://127.0.0.1:{port}"), "/shelly", false)
            .await;
        assert!(result.transport_error);

        let initial_bytes = handle.join().unwrap();
        assert!(
            initial_bytes.len() >= 3,
            "expected TLS ClientHello bytes on socket"
        );
        // TLS Handshake record ContentType = 0x16 (22), legacy version 0x03 0x01/0x03.
        assert_eq!(
            initial_bytes[0], 0x16,
            "expected TLS record, not cleartext HTTP"
        );
        assert_eq!(initial_bytes[1], 0x03);
        assert!(!String::from_utf8_lossy(&initial_bytes).contains("GET "));
    }

    #[tokio::test]
    async fn rpc_client_rejects_injected_hosts_before_network_io() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let connected = Arc::new(AtomicBool::new(false));

        let raw_client = crate::cli::build_client(1.0, Some(1.0), Some(1.0)).unwrap();
        let rpc = RpcClient::new(raw_client, Some("secret".into()), false);

        for injected in [
            format!("127.0.0.1:{port}/admin/delete?x="),
            format!("admin:pw@127.0.0.1:{port}"),
            format!("http://127.0.0.1:{port}/evil"),
        ] {
            let res = rpc.get(&injected, "/rpc/Shelly.GetStatus", false).await;
            assert!(!res.error.is_empty());
            assert!(!res.transport_error);
            if listener.accept().is_ok() {
                connected.store(true, Ordering::SeqCst);
            }
        }
        assert!(
            !connected.load(Ordering::SeqCst),
            "injected host must never open a network connection"
        );
    }

    #[test]
    fn digest_auth_manager_increments_nonce_count_atomically_and_resets_at_max() {
        let manager = DigestAuthManager::default();
        let challenge = DigestChallenge {
            realm: "shelly".into(),
            nonce: "nonce-1".into(),
            opaque: None,
            algorithm: DigestAlgorithm::Sha256,
        };
        manager.put(
            "192.168.1.50",
            DigestState {
                challenge: challenge.clone(),
                nonce_count: 1,
            },
        );

        let handles: Vec<_> = (0..16)
            .map(|_| {
                let m = manager.clone();
                std::thread::spawn(move || {
                    let mut counts = Vec::new();
                    for _ in 0..50 {
                        if let Some((_, nc)) = m.next_challenge("192.168.1.50") {
                            counts.push(nc);
                        }
                    }
                    counts
                })
            })
            .collect();

        let mut all_nc: Vec<u32> = handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect();
        all_nc.sort_unstable();
        let expected: Vec<u32> = (2..=(1 + 16 * 50)).collect();
        assert_eq!(all_nc, expected);

        // Overflow guard: u32::MAX resets state instead of saturating/reusing nonce_count
        manager.put(
            "192.168.1.50",
            DigestState {
                challenge,
                nonce_count: u32::MAX,
            },
        );
        assert!(manager.next_challenge("192.168.1.50").is_none());
        assert!(manager.next_challenge("192.168.1.50").is_none());
    }
}
