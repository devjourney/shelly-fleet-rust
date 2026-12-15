//! Library guts of scan-subnet, split out so integration tests can drive
//! `probe` against a loopback stub server. `main.rs` is a thin CLI on top.

use std::net::IpAddr;
use std::time::Duration;

use shelly_common::constants::{MAX_DISCOVERY_RESPONSE_BYTES, SHELLY_DISCOVERY_PATH};
use shelly_common::discovery::{parse_shelly_discovery_payload, DiscoveredDeviceRow};
use shelly_common::output::{format_device_label, vlog};
use shelly_common::rpc::read_bounded_bytes;

pub fn shelly_url(ip: &IpAddr, port: Option<u16>) -> String {
    let host = match ip {
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) => format!("[{a}]"),
    };
    match port {
        Some(p) => format!("http://{host}:{p}{SHELLY_DISCOVERY_PATH}"),
        None => format!("http://{host}{SHELLY_DISCOVERY_PATH}"),
    }
}

pub fn build_client(connect_timeout: Duration, read_timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        // Python's httpx client does not follow redirects by default; neither do we.
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout)
        .timeout(connect_timeout.saturating_add(read_timeout))
        .build()
        .expect("failed to build HTTP client")
}

/// Probe a single host for `/shelly`. Returns `None` when the host does not
/// answer with a 200 + parseable Shelly discovery payload (silently skipped,
/// exactly like the Python original).
pub async fn probe(
    client: &reqwest::Client,
    ip: IpAddr,
    url: &str,
    verbose: bool,
) -> Option<DiscoveredDeviceRow> {
    let response = client.get(url).send().await.ok()?;
    if response.status() != reqwest::StatusCode::OK {
        return None;
    }
    let bytes = read_bounded_bytes(response, MAX_DISCOVERY_RESPONSE_BYTES)
        .await
        .ok()?;
    let payload: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let row = parse_shelly_discovery_payload(&ip.to_string(), &payload)?;
    vlog(
        verbose,
        &format!(
            "Discovered {}: {} {} (fw={}, auth_enabled={})",
            format_device_label(Some(&row.ip), row.name.as_deref()),
            row.generation,
            row.model_or_type.as_deref().unwrap_or("unknown"),
            row.version.as_deref().unwrap_or("unknown"),
            row.auth_enabled_py(),
        ),
    );
    Some(row)
}

/// Count rows with auth explicitly enabled == false (Python: `r["auth_enabled"] is False`).
pub fn auth_disabled_count(rows: &[DiscoveredDeviceRow]) -> usize {
    rows.iter()
        .filter(|r| r.auth_enabled == Some(false))
        .count()
}

/// The final stderr summary line, matching Python's f-string exactly.
pub fn summary_line(
    network: &str,
    rows: &[DiscoveredDeviceRow],
    output_csv: Option<&str>,
) -> String {
    let dest = output_csv
        .map(|p| format!("; wrote {p}"))
        .unwrap_or_default();
    format!(
        "Discovered {} Shelly device(s) on {} ({} with auth disabled){dest}",
        rows.len(),
        network,
        auth_disabled_count(rows),
    )
}
