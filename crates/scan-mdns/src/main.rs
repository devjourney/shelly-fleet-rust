use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::process::ExitCode;
use std::time::Instant;

use clap::Parser;
use mdns_sd::{ServiceDaemon, ServiceEvent};
use shelly_common::cli::{parse_positive_duration_secs, seconds, TimeoutArgs};
use shelly_common::concurrency::gather_limited;
use shelly_common::constants::{
    DEFAULT_MDNS_BROWSE_TIME, DEFAULT_MDNS_RESOLVE_TIMEOUT, DEFAULT_SCAN_CONCURRENCY,
    DEVICE_HEADERS, MAX_DISCOVERY_RESPONSE_BYTES, SHELLY_DISCOVERY_PATH, SHELLY_MDNS_SERVICE_TYPE,
};
use shelly_common::csvio::{enable_csv_sanitization, write_csv_rows, write_stdout_csv};
use shelly_common::discovery::{parse_shelly_discovery_payload, DiscoveredDeviceRow};
use shelly_common::output::{
    format_device_label, print_device_errors, print_error, print_status, vlog,
};
use shelly_common::rpc::{read_bounded_bytes, BoundedBodyError};

#[derive(Parser)]
#[command(
    name = "scan-mdns",
    version,
    about = "Discover Shelly devices by browsing mDNS _shelly._tcp services and probing /shelly."
)]
struct Cli {
    /// Output CSV file (writes to stdout if omitted)
    output_csv: Option<String>,
    /// Seconds to browse for mDNS service announcements
    #[arg(long, default_value_t = DEFAULT_MDNS_BROWSE_TIME, value_parser = parse_positive_duration_secs)]
    browse_time: f64,
    #[command(flatten)]
    timeouts: TimeoutArgs,
    /// Prefix formula-triggering CSV cells (=, +, @, tab/CR/LF, non-numeric -) with '\''
    #[arg(long)]
    sanitize_csv: bool,
    /// Print detailed mDNS and HTTP diagnostics to stderr
    #[arg(short, long)]
    verbose: bool,
}

#[derive(Debug, Default)]
struct MdnsHost {
    ip: String,
    port: Option<u16>,
    instances: Vec<String>,
    hostnames: Vec<String>,
    txt: BTreeMap<String, String>,
}

impl MdnsHost {
    fn label_name(&self) -> &str {
        self.instances
            .iter()
            .find(|name| name.contains(' ') || !name.to_ascii_lowercase().starts_with("shelly"))
            .map_or_else(
                || self.instances.first().map_or("", String::as_str),
                String::as_str,
            )
    }
}

fn is_valid_mdns_unicast_ipv4(addr: &Ipv4Addr) -> bool {
    !(addr.is_loopback() || addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast())
}

fn instance_label(fullname: &str) -> String {
    fullname
        .strip_suffix(&format!(".{SHELLY_MDNS_SERVICE_TYPE}"))
        .unwrap_or(fullname)
        .to_string()
}

async fn browse_shelly_services(
    browse_time: f64,
    verbose: bool,
) -> Result<(BTreeMap<String, MdnsHost>, Vec<String>), String> {
    let daemon = ServiceDaemon::new().map_err(|e| format!("unable to open mDNS socket: {e}"))?;
    let receiver = daemon
        .browse(SHELLY_MDNS_SERVICE_TYPE)
        .map_err(|e| format!("unable to browse mDNS: {e}"))?;
    let mut hosts = BTreeMap::<String, MdnsHost>::new();
    let mut found = HashMap::<String, String>::new();
    let mut resolved = HashSet::<String>::new();
    let mut unresolved = Vec::<String>::new();
    vlog(
        verbose,
        &format!("Browsing mDNS for {SHELLY_MDNS_SERVICE_TYPE} for {browse_time}s..."),
    );
    let browse_deadline = Instant::now() + seconds(browse_time);
    let mut grace_deadline = None;
    loop {
        let now = Instant::now();
        if now >= browse_deadline && grace_deadline.is_none() {
            let _ = daemon.stop_browse(SHELLY_MDNS_SERVICE_TYPE);
            grace_deadline = Some(now + seconds(DEFAULT_MDNS_RESOLVE_TIMEOUT));
        }
        if let Some(deadline) = grace_deadline {
            if Instant::now() >= deadline
                || found.keys().all(|name| {
                    resolved.contains(name) || unresolved.contains(found.get(name).unwrap())
                })
            {
                break;
            }
        }
        let deadline = grace_deadline.unwrap_or(browse_deadline);
        let remaining = deadline.saturating_duration_since(Instant::now());
        let event = match tokio::time::timeout(remaining, receiver.recv_async()).await {
            Ok(Ok(event)) => event,
            Ok(Err(_)) | Err(_) if grace_deadline.is_some() => break,
            Ok(Err(_)) => return Err("mDNS browser channel closed unexpectedly".into()),
            Err(_) => continue,
        };
        match event {
            ServiceEvent::ServiceFound(_, fullname) => {
                found
                    .entry(fullname.clone())
                    .or_insert_with(|| instance_label(&fullname));
            }
            ServiceEvent::ServiceResolved(info) => {
                let fullname = info.get_fullname().to_string();
                let label = instance_label(&fullname);
                found
                    .entry(fullname.clone())
                    .or_insert_with(|| label.clone());
                let mut rejected_addresses = Vec::new();
                let mut addresses = info
                    .get_addresses_v4()
                    .into_iter()
                    .copied()
                    .filter(|addr| {
                        if is_valid_mdns_unicast_ipv4(addr) {
                            true
                        } else {
                            rejected_addresses.push(*addr);
                            false
                        }
                    })
                    .collect::<Vec<Ipv4Addr>>();
                rejected_addresses.sort();
                if !rejected_addresses.is_empty() {
                    vlog(
                        verbose,
                        &format!(
                            "mDNS instance {label:?} ignored non-unicast IPv4 address(es): {}",
                            rejected_addresses
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    );
                }
                addresses.sort();
                if addresses.is_empty() {
                    vlog(
                        verbose,
                        &format!("mDNS instance {label:?} did not resolve to an IPv4 address"),
                    );
                    if !unresolved.contains(&label) {
                        unresolved.push(label);
                    }
                    continue;
                }
                resolved.insert(fullname);
                let hostname = info.get_hostname().trim_end_matches('.').to_string();
                let txt = info
                    .get_properties()
                    .iter()
                    .map(|property| (property.key().to_string(), property.val_str().to_string()))
                    .collect::<BTreeMap<_, _>>();
                let port = (info.get_port() > 0).then_some(info.get_port());
                for address in &addresses {
                    let ip = address.to_string();
                    let host = hosts.entry(ip.clone()).or_insert_with(|| MdnsHost {
                        ip,
                        port,
                        ..Default::default()
                    });
                    if !host.instances.contains(&label) {
                        host.instances.push(label.clone());
                    }
                    if !hostname.is_empty() && !host.hostnames.contains(&hostname) {
                        host.hostnames.push(hostname.clone());
                    }
                    host.txt.extend(txt.clone());
                }
                vlog(
                    verbose,
                    &format!(
                        "mDNS resolved {label:?} -> {} (host={}, port={}, txt={})",
                        addresses
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", "),
                        if hostname.is_empty() {
                            "unknown"
                        } else {
                            &hostname
                        },
                        info.get_port(),
                        if txt.is_empty() {
                            "none".into()
                        } else {
                            txt.iter()
                                .map(|(k, v)| format!("{k}={v}"))
                                .collect::<Vec<_>>()
                                .join(" ")
                        }
                    ),
                );
            }
            _ => {}
        }
    }
    for (fullname, label) in &found {
        if !resolved.contains(fullname) && !unresolved.contains(label) {
            unresolved.push(label.clone());
        }
    }
    unresolved.sort();
    let _ = daemon.shutdown();
    vlog(
        verbose,
        &format!(
            "mDNS browse found {} service instance(s) on {} unique IPv4 address(es)",
            found.len(),
            hosts.len()
        ),
    );
    Ok((hosts, unresolved))
}

async fn probe(
    client: &reqwest::Client,
    host: &MdnsHost,
    verbose: bool,
) -> (Option<DiscoveredDeviceRow>, String) {
    let connect_host = if let Some(port) = host.port.filter(|&port| port != 80) {
        format!("{}:{}", host.ip, port)
    } else {
        host.ip.clone()
    };
    let url = format!("http://{connect_host}{SHELLY_DISCOVERY_PATH}");
    let response = match client.get(&url).send().await {
        Ok(response) => response,
        Err(error) => return (None, format!("{SHELLY_DISCOVERY_PATH}: {error}")),
    };
    if response.status() != reqwest::StatusCode::OK {
        return (
            None,
            format!(
                "{SHELLY_DISCOVERY_PATH}: HTTP {}",
                response.status().as_u16()
            ),
        );
    }
    let bytes = match read_bounded_bytes(response, MAX_DISCOVERY_RESPONSE_BYTES).await {
        Ok(bytes) => bytes,
        Err(BoundedBodyError::Transport(error)) => {
            return (None, format!("{SHELLY_DISCOVERY_PATH}: {error}"))
        }
        Err(BoundedBodyError::TooLarge(limit)) => {
            return (
                None,
                format!(
                    "{SHELLY_DISCOVERY_PATH}: response body exceeds maximum allowed size ({limit} bytes)"
                ),
            )
        }
    };
    let payload = match serde_json::from_slice::<serde_json::Value>(&bytes) {
        Ok(payload) => payload,
        Err(_) => {
            return (
                None,
                format!("{SHELLY_DISCOVERY_PATH}: invalid JSON response"),
            )
        }
    };
    let Some(row) = parse_shelly_discovery_payload(&host.ip, &payload) else {
        return (None, format!("unexpected {SHELLY_DISCOVERY_PATH} payload"));
    };
    vlog(
        verbose,
        &format!(
            "Discovered {}: {} {} (fw={}, auth_enabled={})",
            format_device_label(Some(&row.ip), row.name.as_deref()),
            row.generation,
            row.model_or_type.as_deref().unwrap_or("unknown"),
            row.version.as_deref().unwrap_or("unknown"),
            row.auth_enabled_py()
        ),
    );
    (Some(row), String::new())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.sanitize_csv {
        enable_csv_sanitization();
    }
    let start = Instant::now();
    let (hosts, unresolved) = match browse_shelly_services(cli.browse_time, cli.verbose).await {
        Ok(result) => result,
        Err(error) => {
            print_error(&error);
            return ExitCode::FAILURE;
        }
    };
    let mut host_list = hosts.into_values().collect::<Vec<_>>();
    host_list.sort_by_key(|host| {
        host.ip
            .parse::<IpAddr>()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    });
    vlog(cli.verbose, &format!("Probing {SHELLY_DISCOVERY_PATH} on {} host(s) (timeout={}s, connect_timeout={:?}s, concurrency={DEFAULT_SCAN_CONCURRENCY})...", host_list.len(), cli.timeouts.timeout, cli.timeouts.connect_timeout));
    let client = match cli.timeouts.build_client() {
        Ok(c) => c,
        Err(e) => {
            print_error(&e.to_string());
            return ExitCode::FAILURE;
        }
    };
    let results = gather_limited(host_list.iter(), DEFAULT_SCAN_CONCURRENCY, |host| {
        let client = &client;
        async move { probe(client, host, cli.verbose).await }
    })
    .await;
    let mut rows = Vec::new();
    let mut errors = Vec::new();
    for (host, (row, error)) in host_list.iter().zip(results) {
        if let Some(row) = row {
            rows.push(row);
        } else {
            errors.push((
                Some(host.ip.clone()),
                Some(host.label_name().to_string()),
                error,
            ));
        }
    }
    for name in unresolved {
        errors.push((
            None,
            Some(name),
            "mDNS service instance did not resolve to an IPv4 address".into(),
        ));
    }
    let csv_rows = rows
        .iter()
        .map(DiscoveredDeviceRow::to_csv_fields)
        .collect::<Vec<_>>();
    let write_result = if let Some(path) = &cli.output_csv {
        write_csv_rows(path, &DEVICE_HEADERS, &csv_rows)
    } else {
        write_stdout_csv(&DEVICE_HEADERS, &csv_rows)
    };
    if let Err(error) = write_result {
        print_error(&error.to_string());
        return ExitCode::FAILURE;
    }
    let auth_disabled = rows
        .iter()
        .filter(|row| row.auth_enabled == Some(false))
        .count();
    let dest = cli
        .output_csv
        .as_ref()
        .map(|p| format!("; wrote {p}"))
        .unwrap_or_default();
    print_status(&format!("Discovered {} Shelly device(s) via mDNS in {:.1}s ({auth_disabled} with auth disabled, {} error(s)){dest}", rows.len(), start.elapsed().as_secs_f64(), errors.len()));
    print_device_errors(&errors);
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_loopback_unspecified_multicast_and_broadcast_mdns_ipv4() {
        assert!(!is_valid_mdns_unicast_ipv4(&Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_valid_mdns_unicast_ipv4(&Ipv4Addr::new(127, 1, 2, 3)));
        assert!(!is_valid_mdns_unicast_ipv4(&Ipv4Addr::UNSPECIFIED));
        assert!(!is_valid_mdns_unicast_ipv4(&Ipv4Addr::new(224, 0, 0, 251)));
        assert!(!is_valid_mdns_unicast_ipv4(&Ipv4Addr::BROADCAST));

        assert!(is_valid_mdns_unicast_ipv4(&Ipv4Addr::new(192, 168, 1, 50)));
        assert!(is_valid_mdns_unicast_ipv4(&Ipv4Addr::new(10, 0, 0, 5)));
        assert!(is_valid_mdns_unicast_ipv4(&Ipv4Addr::new(172, 16, 0, 1)));
    }
}
