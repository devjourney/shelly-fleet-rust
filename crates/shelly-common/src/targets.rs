use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHost {
    pub input_target: String,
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

fn split_host_and_port(raw_target: &str) -> Result<(String, Option<u16>), TargetResolutionError> {
    let mut value = raw_target.trim().to_string();
    if value.is_empty() {
        return Err(TargetResolutionError(
            "Device target cannot be empty".into(),
        ));
    }
    if value.contains("://") {
        let parsed = url::Url::parse(&value).map_err(|e| {
            TargetResolutionError(format!("Invalid target URL {}: {e}", py_repr(raw_target)))
        })?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(TargetResolutionError(format!(
                "Unsupported URL scheme {} in target {}",
                py_repr(parsed.scheme()),
                py_repr(raw_target)
            )));
        }
        let host = parsed.host_str().filter(|h| !h.is_empty()).ok_or_else(|| {
            TargetResolutionError(format!("Invalid target URL: {}", py_repr(raw_target)))
        })?;
        return Ok((host.trim_matches(['[', ']']).to_string(), parsed.port()));
    }
    // Python tolerates a single trailing slash on otherwise host-like input.
    if value.ends_with('/') && !value[..value.len() - 1].contains('/') {
        value.pop();
    }
    if value.starts_with('[') {
        let closing = value.find(']').ok_or_else(|| {
            TargetResolutionError(format!("Invalid bracketed host: {}", py_repr(raw_target)))
        })?;
        let host = value[1..closing].to_string();
        let rest = &value[closing + 1..];
        if rest.is_empty() {
            return Ok((host, None));
        }
        if let Some(port) = rest
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p > 0)
        {
            return Ok((host, Some(port)));
        }
        return Err(TargetResolutionError(format!(
            "Invalid port in target: {}",
            py_repr(raw_target)
        )));
    }
    if value.matches(':').count() == 1 {
        let (host, port) = value.rsplit_once(':').unwrap();
        if port.bytes().all(|b| b.is_ascii_digit()) && !port.is_empty() {
            let port = port.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| {
                TargetResolutionError(format!("Invalid port in target: {}", py_repr(raw_target)))
            })?;
            return Ok((host.to_string(), Some(port)));
        }
    }
    Ok((value, None))
}

fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    host.split('%').next()?.parse().ok()
}

fn format_connect_host(host_or_ip: &str, port: Option<u16>) -> String {
    let base = if host_or_ip.contains(':') && !host_or_ip.starts_with('[') {
        format!("[{host_or_ip}]")
    } else {
        host_or_ip.to_string()
    };
    port.map_or(base.clone(), |port| format!("{base}:{port}"))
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
    let (host_only, port) = split_host_and_port(cleaned)?;
    if let Some(ip) = parse_ip_literal(&host_only) {
        vlog(
            verbose,
            &format!("Target {} is IP literal {ip}", py_repr(cleaned)),
        );
        return Ok(ResolvedHost {
            input_target: cleaned.to_string(),
            connect_host: format_connect_host(&host_only, port),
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
    let lookup_port = port.unwrap_or(80);
    for candidate in &candidates {
        if let Ok(addresses) = lookup_host((candidate.as_str(), lookup_port)).await {
            let mut addresses: Vec<_> = addresses.collect();
            addresses.sort_by_key(|addr| if addr.is_ipv4() { 0 } else { 1 });
            if let Some(address) = addresses.into_iter().find(|addr| addr.is_ipv4()) {
                let ip = address.ip().to_string();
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
                    connect_host: format_connect_host(&ip, port),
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
                let ip = address.ip().to_string();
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
                    connect_host: format_connect_host(&ip, port),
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
    for record in reader.records() {
        let record = record
            .map_err(|e| TargetResolutionError(format!("Failed to read CSV file {path}: {e}")))?;
        let row = headers
            .iter()
            .enumerate()
            .map(|(index, key)| (key.clone(), record.get(index).unwrap_or("").to_string()))
            .collect::<BTreeMap<_, _>>();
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
}
