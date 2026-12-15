use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde_json::Value;
use tokio::net::lookup_host;

use crate::constants::{DEVICE_HEADERS, SHELLY_DISCOVERY_PATH};
use crate::discovery::{parse_shelly_discovery_payload, DiscoveredDeviceRow};
use crate::json_utils::py_repr;
use crate::output::{format_device_label, vlog};
use crate::rpc::{extract_rpc_error_detail, RpcClient};
use crate::types::CsvRow;

#[derive(Debug, Clone)]
pub struct TargetResolutionError(pub String);

impl fmt::Display for TargetResolutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for TargetResolutionError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpScheme {
    #[default]
    Http,
    Https,
}

impl HttpScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEndpoint {
    pub scheme: HttpScheme,
    pub host: String,
    pub is_ipv6: bool,
    pub port: Option<u16>,
}

impl ValidatedEndpoint {
    pub fn from_ip(scheme: HttpScheme, ip: IpAddr, port: Option<u16>) -> Self {
        Self {
            scheme,
            host: ip.to_string(),
            is_ipv6: ip.is_ipv6(),
            port,
        }
    }

    pub fn authority(&self) -> String {
        let base = if self.is_ipv6 {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port {
            Some(port) => format!("{base}:{port}"),
            None => base,
        }
    }

    /// Formats the connection target passed to `RpcClient` and recorded in `ResolvedHost`.
    /// HTTP targets preserve bare `host[:port]` formatting; HTTPS targets preserve `https://`.
    pub fn connect_target(&self) -> String {
        match self.scheme {
            HttpScheme::Http => self.authority(),
            HttpScheme::Https => format!("https://{}", self.authority()),
        }
    }

    pub fn url_for_path(&self, path: &str) -> Result<String, String> {
        if !path.starts_with('/') || path.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            return Err(format!("Invalid RPC path: {}", py_repr(path)));
        }
        Ok(format!(
            "{}://{}{path}",
            self.scheme.as_str(),
            self.authority()
        ))
    }

    pub fn cache_key(&self) -> String {
        format!("{}://{}", self.scheme.as_str(), self.authority())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHost {
    pub input_target: String,
    pub scheme: HttpScheme,
    pub connect_host: String,
    pub ip: String,
    pub port: Option<u16>,
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Csv,
    Device,
}

pub fn classify_target(target: &str) -> Result<TargetKind, TargetResolutionError> {
    let raw = target.trim();
    if raw.is_empty() {
        return Err(TargetResolutionError("Target cannot be empty".into()));
    }
    if raw.starts_with("http://") || raw.starts_with("https://") {
        return Ok(TargetKind::Device);
    }
    let path = Path::new(raw);
    if path.is_dir() {
        return Err(TargetResolutionError(format!(
            "'{raw}' is a directory; expected a CSV file, IP address, or device name"
        )));
    }
    if path.exists() {
        return Ok(TargetKind::Csv);
    }
    if raw.to_ascii_lowercase().ends_with(".csv") {
        return Err(TargetResolutionError(format!("CSV file not found: {raw}")));
    }
    if raw.starts_with("./")
        || raw.starts_with("../")
        || raw.starts_with("~/")
        || raw.starts_with(".\\")
        || raw.starts_with("..\\")
    {
        return Err(TargetResolutionError(format!("CSV file not found: {raw}")));
    }
    if path
        .parent()
        .is_some_and(|parent| !parent.as_os_str().is_empty() && parent.is_dir())
    {
        return Err(TargetResolutionError(format!("CSV file not found: {raw}")));
    }
    Ok(TargetKind::Device)
}

fn is_valid_dns_hostname(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    // Reject all-numeric labels (e.g. malformed IPv4 literals like 192.168.1.999).
    if labels
        .iter()
        .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

fn parse_nonzero_port(port_str: &str, raw_target: &str) -> Result<u16, String> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("Invalid port in target: {}", py_repr(raw_target)));
    }
    port_str
        .parse::<u16>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| format!("Invalid port in target: {}", py_repr(raw_target)))
}

/// Strictly validates a connection host/endpoint from a CSV `ip` column or `RpcClient` target.
/// Accepts IPv4, bracketed or bare IPv6, DNS hostnames (with optional `:port`), and
/// `http://` or `https://` authority-only URLs. Rejects paths, query strings, fragments,
/// userinfo (`@`), backslashes, whitespace, and control characters.
pub fn validate_connect_host(raw: &str) -> Result<ValidatedEndpoint, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("Target host cannot be empty".into());
    }
    if value
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
    {
        return Err(format!(
            "Invalid characters in target host: {}",
            py_repr(raw)
        ));
    }
    if let Some((_, after_scheme)) = value.split_once("://") {
        let authority_part = after_scheme.split('/').next().unwrap_or("");
        if authority_part.contains('@') {
            return Err(format!(
                "Target URL must not contain userinfo: {}",
                py_repr(raw)
            ));
        }
        if authority_part.ends_with(':') {
            return Err(format!("Invalid port in target: {}", py_repr(raw)));
        }
        let parsed = url::Url::parse(value)
            .map_err(|e| format!("Invalid target URL {}: {e}", py_repr(raw)))?;
        let scheme = match parsed.scheme() {
            "http" => HttpScheme::Http,
            "https" => HttpScheme::Https,
            other => {
                return Err(format!(
                    "Unsupported URL scheme {} in target {}",
                    py_repr(other),
                    py_repr(raw)
                ))
            }
        };
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(format!(
                "Target URL must not contain userinfo: {}",
                py_repr(raw)
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(format!(
                "Target URL must not contain a query or fragment: {}",
                py_repr(raw)
            ));
        }
        if !parsed.path().is_empty() && parsed.path() != "/" {
            return Err(format!(
                "Target URL must not contain a path: {}",
                py_repr(raw)
            ));
        }
        if parsed.port() == Some(0) {
            return Err(format!("Invalid port in target: {}", py_repr(raw)));
        }
        let (host, is_ipv6) = match parsed.host() {
            Some(url::Host::Ipv4(ip)) => (ip.to_string(), false),
            Some(url::Host::Ipv6(ip)) => (ip.to_string(), true),
            Some(url::Host::Domain(domain)) if is_valid_dns_hostname(domain) => {
                (domain.to_string(), false)
            }
            _ => return Err(format!("Invalid target URL: {}", py_repr(raw))),
        };
        return Ok(ValidatedEndpoint {
            scheme,
            host,
            is_ipv6,
            port: parsed.port(),
        });
    }

    if value.contains(['/', '?', '#', '@']) {
        return Err(format!(
            "Target host must not contain URL path, query, fragment, or userinfo: {}",
            py_repr(raw)
        ));
    }
    if let Some(inside_and_rest) = value.strip_prefix('[') {
        let Some((inside, rest)) = inside_and_rest.split_once(']') else {
            return Err(format!("Invalid bracketed host: {}", py_repr(raw)));
        };
        let ipv6 = inside
            .parse::<Ipv6Addr>()
            .map_err(|_| format!("Invalid IPv6 address in target: {}", py_repr(raw)))?;
        let port = if rest.is_empty() {
            None
        } else if let Some(port_str) = rest.strip_prefix(':') {
            Some(parse_nonzero_port(port_str, raw)?)
        } else {
            return Err(format!("Invalid port in target: {}", py_repr(raw)));
        };
        return Ok(ValidatedEndpoint {
            scheme: HttpScheme::Http,
            host: ipv6.to_string(),
            is_ipv6: true,
            port,
        });
    }
    if value.contains(']') {
        return Err(format!("Invalid bracketed host: {}", py_repr(raw)));
    }
    let colons = value.matches(':').count();
    if colons > 1 {
        let ipv6 = value
            .parse::<Ipv6Addr>()
            .map_err(|_| format!("Invalid IPv6 address in target: {}", py_repr(raw)))?;
        return Ok(ValidatedEndpoint {
            scheme: HttpScheme::Http,
            host: ipv6.to_string(),
            is_ipv6: true,
            port: None,
        });
    }
    let (host_part, port) = if let Some((h, p)) = value.rsplit_once(':') {
        (h, Some(parse_nonzero_port(p, raw)?))
    } else {
        (value, None)
    };
    if let Ok(ipv4) = host_part.parse::<Ipv4Addr>() {
        return Ok(ValidatedEndpoint {
            scheme: HttpScheme::Http,
            host: ipv4.to_string(),
            is_ipv6: false,
            port,
        });
    }
    if is_valid_dns_hostname(host_part) {
        return Ok(ValidatedEndpoint {
            scheme: HttpScheme::Http,
            host: host_part.to_string(),
            is_ipv6: false,
            port,
        });
    }
    Err(format!("Invalid target host: {}", py_repr(raw)))
}

pub fn format_target_url(host: &str, path: &str) -> Result<String, String> {
    validate_connect_host(host)?.url_for_path(path)
}

fn split_scheme_host_and_port(
    raw_target: &str,
) -> Result<(HttpScheme, String, Option<u16>), TargetResolutionError> {
    let mut value = raw_target.trim().to_string();
    if value.is_empty() {
        return Err(TargetResolutionError(
            "Device target cannot be empty".into(),
        ));
    }
    if value.contains("://") {
        let endpoint = validate_connect_host(&value).map_err(TargetResolutionError)?;
        return Ok((endpoint.scheme, endpoint.host, endpoint.port));
    }
    // Python tolerates a single trailing slash on otherwise host-like input.
    if value.ends_with('/') && !value[..value.len() - 1].contains('/') {
        value.pop();
    }
    if value.starts_with('[') {
        let endpoint = validate_connect_host(&value).map_err(TargetResolutionError)?;
        return Ok((HttpScheme::Http, endpoint.host, endpoint.port));
    }
    if value.matches(':').count() == 1 {
        let (host, port) = value.rsplit_once(':').unwrap();
        if port.bytes().all(|b| b.is_ascii_digit()) && !port.is_empty() {
            let port = parse_nonzero_port(port, raw_target).map_err(TargetResolutionError)?;
            return Ok((HttpScheme::Http, host.to_string(), Some(port)));
        }
    }
    Ok((HttpScheme::Http, value, None))
}

fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    host.parse().ok()
}

fn format_resolved_connect_host(
    scheme: HttpScheme,
    ip: IpAddr,
    hostname: Option<&str>,
    port: Option<u16>,
) -> String {
    if scheme == HttpScheme::Https {
        if let Some(domain) = hostname {
            return ValidatedEndpoint {
                scheme,
                host: domain.to_string(),
                is_ipv6: false,
                port,
            }
            .connect_target();
        }
    }
    ValidatedEndpoint::from_ip(scheme, ip, port).connect_target()
}

pub fn build_hostname_candidates(name: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    fn add(candidates: &mut Vec<String>, candidate: String) {
        let cleaned = candidate.trim_matches('.').to_string();
        if !cleaned.is_empty() && !candidates.contains(&cleaned) {
            candidates.push(cleaned);
        }
    }
    if !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        add(&mut candidates, name.to_string());
    }
    let exact_dash: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' {
                ch
            } else {
                '-'
            }
        })
        .collect();
    let exact_trimmed = exact_dash.trim_matches('-').to_string();
    if !exact_trimmed.is_empty() {
        add(&mut candidates, exact_trimmed);
        add(&mut candidates, exact_dash.clone());
    }
    let mut collapsed = String::new();
    let mut previous_dash = false;
    for ch in exact_dash.chars() {
        if ch == '-' {
            if !previous_dash {
                collapsed.push(ch);
            }
            previous_dash = true;
        } else {
            collapsed.push(ch);
            previous_dash = false;
        }
    }
    let collapsed = collapsed.trim_matches('-').to_string();
    if !collapsed.is_empty() {
        add(&mut candidates, collapsed);
    }
    let bases = candidates.clone();
    for base in bases {
        if !base.contains('.') {
            add(&mut candidates, format!("{base}.local"));
        }
    }
    candidates
}

pub async fn resolve_single_device_host(
    raw_target: &str,
    verbose: bool,
) -> Result<ResolvedHost, TargetResolutionError> {
    let cleaned = raw_target.trim();
    if cleaned.is_empty() {
        return Err(TargetResolutionError(
            "Device target cannot be empty".into(),
        ));
    }
    if !cleaned.starts_with("http://") && !cleaned.starts_with("https://") {
        let path = Path::new(cleaned);
        if path.is_dir() {
            return Err(TargetResolutionError(format!(
                "'{cleaned}' is a directory; expected a device IP address or name"
            )));
        }
        if cleaned.to_ascii_lowercase().ends_with(".csv") || path.is_file() {
            return Err(TargetResolutionError(format!(
                "Expected a single device IP address or name, not a file: {cleaned}"
            )));
        }
    }
    let (scheme, host_only, port) = split_scheme_host_and_port(cleaned)?;
    if let Some(ip) = parse_ip_literal(&host_only) {
        vlog(
            verbose,
            &format!("Target {} is IP literal {ip}", py_repr(cleaned)),
        );
        return Ok(ResolvedHost {
            input_target: cleaned.to_string(),
            scheme,
            connect_host: format_resolved_connect_host(scheme, ip, None, port),
            ip: ip.to_string(),
            port,
            hostname: None,
        });
    }
    let candidates = build_hostname_candidates(&host_only);
    if candidates.is_empty() {
        return Err(TargetResolutionError(format!(
            "Invalid device name or hostname: {}",
            py_repr(raw_target)
        )));
    }
    let lookup_port = port.unwrap_or(scheme.default_port());
    for candidate in &candidates {
        if let Ok(addresses) = lookup_host((candidate.as_str(), lookup_port)).await {
            let mut addresses: Vec<_> = addresses.collect();
            addresses.sort_by_key(|addr| if addr.is_ipv4() { 0 } else { 1 });
            if let Some(address) = addresses.into_iter().find(|addr| addr.is_ipv4()) {
                let ip_addr = address.ip();
                let ip = ip_addr.to_string();
                let via = if candidate != cleaned {
                    format!(" (via hostname {})", py_repr(candidate))
                } else {
                    String::new()
                };
                vlog(
                    verbose,
                    &format!("Resolved target {} -> {ip}{via}", py_repr(cleaned)),
                );
                return Ok(ResolvedHost {
                    input_target: cleaned.to_string(),
                    scheme,
                    connect_host: format_resolved_connect_host(
                        scheme,
                        ip_addr,
                        Some(candidate.as_str()),
                        port,
                    ),
                    ip,
                    port,
                    hostname: Some(candidate.clone()),
                });
            }
        }
    }
    for candidate in &candidates {
        if let Ok(addresses) = lookup_host((candidate.as_str(), lookup_port)).await {
            if let Some(address) = addresses.into_iter().next() {
                let ip_addr = address.ip();
                let ip = ip_addr.to_string();
                let via = if candidate != cleaned {
                    format!(" (via hostname {})", py_repr(candidate))
                } else {
                    String::new()
                };
                vlog(
                    verbose,
                    &format!("Resolved target {} -> {ip}{via}", py_repr(cleaned)),
                );
                return Ok(ResolvedHost {
                    input_target: cleaned.to_string(),
                    scheme,
                    connect_host: format_resolved_connect_host(
                        scheme,
                        ip_addr,
                        Some(candidate.as_str()),
                        port,
                    ),
                    ip,
                    port,
                    hostname: Some(candidate.clone()),
                });
            }
        }
    }
    Err(TargetResolutionError(format!(
        "Could not resolve device {} via DNS/mDNS (tried: {}). Specify a valid CSV file, device IP address, or resolvable device name/hostname.",
        py_repr(cleaned), candidates.join(", ")
    )))
}

pub fn discovered_row_to_csv_row(row: &DiscoveredDeviceRow) -> CsvRow {
    let mut out = CsvRow::new();
    out.insert("ip".into(), row.ip.clone());
    out.insert("generation".into(), row.generation.clone());
    out.insert(
        "model_or_type".into(),
        row.model_or_type.clone().unwrap_or_default(),
    );
    out.insert("app".into(), row.app.clone().unwrap_or_default());
    out.insert(
        "id_or_mac".into(),
        row.id_or_mac.clone().unwrap_or_default(),
    );
    out.insert("version".into(), row.version.clone().unwrap_or_default());
    out.insert(
        "auth_enabled".into(),
        crate::csvio::py_opt_bool(&row.auth_enabled),
    );
    out.insert("name".into(), row.name.clone().unwrap_or_default());
    out
}

pub fn read_csv_rows(path: &str) -> Result<(Vec<String>, Vec<CsvRow>), TargetResolutionError> {
    let mut reader = csv::Reader::from_path(path)
        .map_err(|e| TargetResolutionError(format!("Failed to read CSV file {path}: {e}")))?;
    let headers = reader
        .headers()
        .map_err(|e| TargetResolutionError(format!("Failed to read CSV file {path}: {e}")))?
        .iter()
        .map(str::to_string)
        .collect::<Vec<_>>();
    let mut rows = Vec::new();
    for (row_index, record) in reader.records().enumerate() {
        let record = record
            .map_err(|e| TargetResolutionError(format!("Failed to read CSV file {path}: {e}")))?;
        let row = headers
            .iter()
            .enumerate()
            .map(|(index, key)| (key.clone(), record.get(index).unwrap_or("").to_string()))
            .collect::<BTreeMap<_, _>>();
        if let Some(raw_ip) = row.get("ip").map(|s| s.trim()).filter(|s| !s.is_empty()) {
            validate_connect_host(raw_ip).map_err(|reason| {
                TargetResolutionError(format!(
                    "Invalid device host/IP in CSV file {path} (row {}): {reason}",
                    row_index + 2
                ))
            })?;
        }
        rows.push(row);
    }
    Ok((headers, rows))
}

pub async fn probe_live_device_row(
    client: &RpcClient,
    ip: &str,
    fallback_row: Option<&CsvRow>,
) -> (Option<CsvRow>, String) {
    let result = client.get(ip, SHELLY_DISCOVERY_PATH, false).await;
    if !result.error.is_empty() {
        return (None, extract_rpc_error_detail(&result));
    }
    let Some(payload) = result.payload.as_ref() else {
        return (None, format!("unexpected {SHELLY_DISCOVERY_PATH} payload"));
    };
    let Some(discovered) = parse_shelly_discovery_payload(ip, payload) else {
        return (None, format!("unexpected {SHELLY_DISCOVERY_PATH} payload"));
    };
    let mut row = discovered_row_to_csv_row(&discovered);
    if row.get("name").is_some_and(String::is_empty) {
        if let Some(name) = fallback_row
            .and_then(|r| r.get("name"))
            .map(|n| n.trim())
            .filter(|n| !n.is_empty())
        {
            row.insert("name".into(), name.to_string());
        }
    }
    (Some(row), String::new())
}

pub async fn load_target_devices(
    target: &str,
    client: &RpcClient,
) -> Result<(Vec<String>, Vec<CsvRow>, bool), TargetResolutionError> {
    if classify_target(target)? == TargetKind::Csv {
        let (headers, rows) = read_csv_rows(target.trim())?;
        vlog(
            client.verbose,
            &format!("Loaded {} device(s) from {}", rows.len(), target.trim()),
        );
        return Ok((headers, rows, true));
    }
    let resolved = resolve_single_device_host(target, client.verbose).await?;
    let result = client
        .get(&resolved.connect_host, SHELLY_DISCOVERY_PATH, false)
        .await;
    if !result.error.is_empty() {
        return Err(TargetResolutionError(format!(
            "Failed to reach Shelly device {} ({}): {}",
            py_repr(target.trim()),
            resolved.connect_host,
            extract_rpc_error_detail(&result)
        )));
    }
    let discovered = result
        .payload
        .as_ref()
        .and_then(|p| parse_shelly_discovery_payload(&resolved.connect_host, p))
        .ok_or_else(|| {
            TargetResolutionError(format!(
                "Host {} did not return a recognized Shelly payload at {SHELLY_DISCOVERY_PATH}",
                resolved.connect_host
            ))
        })?;
    let row = discovered_row_to_csv_row(&discovered);
    vlog(
        client.verbose,
        &format!(
            "Identified {}: {} {} (fw={}, auth_enabled={})",
            format_device_label(
                row.get("ip").map(String::as_str),
                row.get("name").map(String::as_str)
            ),
            row.get("generation").map_or("", String::as_str),
            row.get("model_or_type")
                .filter(|v| !v.is_empty())
                .map_or("unknown", String::as_str),
            row.get("version")
                .filter(|v| !v.is_empty())
                .map_or("unknown", String::as_str),
            row.get("auth_enabled")
                .filter(|v| !v.is_empty())
                .map_or("unknown", String::as_str),
        ),
    );
    Ok((
        DEVICE_HEADERS.iter().map(|s| s.to_string()).collect(),
        vec![row],
        false,
    ))
}

pub fn row_value<'a>(row: &'a CsvRow, key: &str) -> &'a str {
    row.get(key).map_or("", String::as_str)
}

pub fn json_string(value: Option<&Value>) -> String {
    value
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn friendly_name_candidates_match_python_order() {
        let candidates = build_hostname_candidates("Shed Radio & Vacuum");
        assert_eq!(candidates[0], "Shed-Radio---Vacuum");
        assert!(candidates.contains(&"Shed-Radio-Vacuum".to_string()));
        assert!(candidates.contains(&"Shed-Radio---Vacuum.local".to_string()));
        let local = build_hostname_candidates("shellyplug.local");
        assert_eq!(local[0], "shellyplug.local");
        assert!(!local.contains(&"shellyplug.local.local".to_string()));
    }

    #[tokio::test]
    async fn resolves_ip_url_and_bracketed_ipv6_without_dns() {
        let ip = resolve_single_device_host("192.168.50.34", false)
            .await
            .unwrap();
        assert_eq!(ip.connect_host, "192.168.50.34");
        let url = resolve_single_device_host("http://192.168.50.34:8080/", false)
            .await
            .unwrap();
        assert_eq!(url.connect_host, "192.168.50.34:8080");
        let v6 = resolve_single_device_host("[fd00::1]:8080", false)
            .await
            .unwrap();
        assert_eq!(v6.connect_host, "[fd00::1]:8080");
    }

    #[test]
    fn missing_csv_is_not_treated_as_hostname() {
        assert!(classify_target("missing.csv")
            .unwrap_err()
            .0
            .contains("CSV file not found"));
        assert!(classify_target("./missing_list").is_err());
    }

    #[tokio::test]
    async fn preserves_https_scheme_and_ports_without_downgrade() {
        let https_default = resolve_single_device_host("https://192.168.50.34/", false)
            .await
            .unwrap();
        assert_eq!(https_default.scheme, HttpScheme::Https);
        assert_eq!(https_default.connect_host, "https://192.168.50.34");
        assert_eq!(
            format_target_url(&https_default.connect_host, "/shelly").unwrap(),
            "https://192.168.50.34/shelly"
        );

        let https_port = resolve_single_device_host("https://192.168.50.34:8443/", false)
            .await
            .unwrap();
        assert_eq!(https_port.scheme, HttpScheme::Https);
        assert_eq!(https_port.connect_host, "https://192.168.50.34:8443");

        let https_v6 = resolve_single_device_host("https://[fd00::1]:8443/", false)
            .await
            .unwrap();
        assert_eq!(https_v6.scheme, HttpScheme::Https);
        assert_eq!(https_v6.connect_host, "https://[fd00::1]:8443");

        let https_localhost = resolve_single_device_host("https://localhost:8443", false)
            .await
            .unwrap();
        assert_eq!(https_localhost.scheme, HttpScheme::Https);
        assert_eq!(https_localhost.connect_host, "https://localhost:8443");
    }

    #[test]
    fn validate_connect_host_accepts_valid_endpoints_and_rejects_injection() {
        assert_eq!(
            validate_connect_host("fd00::1")
                .unwrap()
                .url_for_path("/shelly")
                .unwrap(),
            "http://[fd00::1]/shelly"
        );
        assert_eq!(
            validate_connect_host("shelly_plug-01.local:8080")
                .unwrap()
                .url_for_path("/rpc/Shelly.GetStatus")
                .unwrap(),
            "http://shelly_plug-01.local:8080/rpc/Shelly.GetStatus"
        );
        assert_eq!(
            validate_connect_host("https://shelly.iot.lan:8443/")
                .unwrap()
                .url_for_path("/shelly")
                .unwrap(),
            "https://shelly.iot.lan:8443/shelly"
        );

        for bad in [
            "",
            "192.168.1.50/admin",
            "192.168.1.50:8080/admin?x=",
            "192.168.1.50?stage=beta",
            "192.168.1.50#frag",
            "admin:secret@192.168.1.50",
            "http://admin:secret@192.168.1.50",
            "http://@192.168.1.50",
            "http://192.168.1.50/rpc/Shelly.Reboot",
            "https://192.168.1.50/?x=1",
            "https://192.168.1.50/#frag",
            "http://192.168.1.50\\",
            "ftp://192.168.1.50",
            "192.168.1.50:0",
            "http://192.168.1.50:0",
            "192.168.1.50:70000",
            "192.168.1.50:abc",
            "192.168.1.999",
            "[::1%/../../evil]:8080",
            "bad host",
            "192.168.1.50\r\nX-Injected: 1",
        ] {
            assert!(
                validate_connect_host(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn read_csv_rows_validates_ip_column_against_ssrf_injection() {
        let dir = tempfile::tempdir().unwrap();
        let valid_csv = dir.path().join("valid.csv");
        std::fs::write(
            &valid_csv,
            "ip,name\n192.168.1.10,Plug\nfd00::1,IPv6Plug\nhttps://shelly.local:8443,TlsPlug\n,MissingIp\n",
        )
        .unwrap();
        let (_, rows) = read_csv_rows(valid_csv.to_str().unwrap()).unwrap();
        assert_eq!(rows.len(), 4);

        let poisoned_csv = dir.path().join("poisoned.csv");
        std::fs::write(
            &poisoned_csv,
            "ip,name\n192.168.1.10,Ok\ninternal.lan:8080/admin/delete?x=,Injected\n",
        )
        .unwrap();
        let err = read_csv_rows(poisoned_csv.to_str().unwrap()).unwrap_err();
        assert!(err.0.contains("row 3"), "unexpected error: {}", err.0);
    }
}
