//! scan-subnet: discover Shelly devices by probing `http://<ip>/shelly`
//! across an IPv4/IPv6 subnet and write an inventory CSV.
//!
//! Rust port of `scan-subnet.py`. Behavior (CLI ambiguity rules, defaults,
//! stdout=CSV / stderr=status, field formatting) is kept byte-compatible
//! with the Python original; see rust/README.md for the parity contract.

use std::net::IpAddr;
use std::process::ExitCode;

use clap::Parser;
use scan_subnet::{build_client, probe, shelly_url, summary_line};
use shelly_common::cli::{parse_positive_duration_secs, seconds};
use shelly_common::concurrency::gather_limited;
use shelly_common::constants::{
    DEFAULT_MAX_SCAN_HOSTS, DEFAULT_SCAN_CONCURRENCY, DEFAULT_SCAN_CONNECT_TIMEOUT,
    DEFAULT_SCAN_TIMEOUT, DEFAULT_SUBNET, DEVICE_HEADERS,
};
use shelly_common::csvio::{enable_csv_sanitization, write_csv_rows, write_stdout_csv};
use shelly_common::discovery::DiscoveredDeviceRow;
use shelly_common::output::{print_error, print_status, sanitize_terminal_text};

#[derive(Parser)]
#[command(
    name = "scan-subnet",
    version,
    about = "Discover Shelly devices by probing /shelly across an IPv4/IPv6 subnet and write inventory CSV to a file or stdout."
)]
struct Cli {
    /// Subnet in CIDR notation (default: 192.168.1.0/24); if only one argument
    /// is given and it is not a subnet, it is treated as output_csv
    #[arg(value_name = "subnet")]
    arg1: Option<String>,

    /// Output CSV file when subnet is specified (writes to stdout if omitted)
    #[arg(value_name = "output_csv")]
    arg2: Option<String>,

    /// Default HTTP timeout in seconds
    #[arg(long, default_value_t = DEFAULT_SCAN_TIMEOUT, value_parser = parse_positive_duration_secs)]
    timeout: f64,

    /// Connect timeout in seconds
    #[arg(long, default_value_t = DEFAULT_SCAN_CONNECT_TIMEOUT, value_parser = parse_positive_duration_secs)]
    connect_timeout: f64,

    /// Read timeout in seconds (default: same as --timeout)
    #[arg(long, value_parser = parse_positive_duration_secs)]
    read_timeout: Option<f64>,

    /// Maximum number of hosts allowed in a single subnet scan (0 to disable limit)
    #[arg(long, default_value_t = DEFAULT_MAX_SCAN_HOSTS)]
    max_hosts: u64,

    /// Prefix formula-triggering CSV cells (=, +, @, tab/CR/LF, non-numeric -) with '\''
    #[arg(long)]
    sanitize_csv: bool,

    /// Print detailed progress and HTTP/auth diagnostics to stderr
    #[arg(short, long)]
    verbose: bool,
}

/// A parsed CIDR network with host-bits cleared (Python `ip_network(..., strict=False)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Network {
    network: IpAddr,
    prefix: u8,
}

impl Network {
    fn bits(&self) -> u8 {
        match self.network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        }
    }

    fn masked(addr: IpAddr, prefix: u8) -> IpAddr {
        match addr {
            IpAddr::V4(a) => {
                let mask: u32 = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                IpAddr::V4(std::net::Ipv4Addr::from(u32::from(a) & mask))
            }
            IpAddr::V6(a) => {
                let mask: u128 = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                IpAddr::V6(std::net::Ipv6Addr::from(u128::from(a) & mask))
            }
        }
    }

    fn parse(input: &str) -> Result<Network, String> {
        let (addr_str, prefix_str) = match input.split_once('/') {
            Some((a, p)) => {
                if p.contains('/') {
                    return Err(format!("invalid subnet {input:?}"));
                }
                (a, Some(p))
            }
            None => (input, None),
        };
        let addr: IpAddr = addr_str
            .parse()
            .map_err(|_| format!("invalid subnet {input:?}"))?;
        let bits = match addr {
            IpAddr::V4(_) => 32u8,
            IpAddr::V6(_) => 128u8,
        };
        let prefix: u8 = match prefix_str {
            None => bits,
            Some(p) => {
                let parsed: u8 = p.parse().map_err(|_| format!("invalid subnet {input:?}"))?;
                if parsed > bits {
                    return Err(format!("invalid subnet {input:?}"));
                }
                parsed
            }
        };
        Ok(Network {
            network: Self::masked(addr, prefix),
            prefix,
        })
    }

    fn host_count(&self) -> u128 {
        match self.bits().checked_sub(self.prefix) {
            Some(exp) if exp < 128 => 1u128 << exp,
            Some(_) => u128::MAX, // IPv6 /0: cannot be represented; cap instead of overflowing
            None => 1,
        }
    }

    fn host_range(&self) -> (bool, Option<u128>, u128) {
        let total = self.host_count();
        match self.network {
            IpAddr::V4(base) => {
                let base = u128::from(u32::from(base));
                if total == 1 {
                    (false, Some(base), base)
                } else if self.prefix >= 31 {
                    (false, Some(base), base + total - 1)
                } else {
                    // Exclude both network and broadcast addresses.
                    (false, Some(base + 1), base + total - 2)
                }
            }
            IpAddr::V6(base) => {
                let base = u128::from(base);
                if total == 1 {
                    (true, Some(base), base)
                } else if self.prefix >= 127 {
                    (true, Some(base), base + total - 1)
                } else if self.prefix == 0 {
                    // 2^128 addresses: network address 0 excluded; 1..=u128::MAX
                    (true, Some(1), u128::MAX)
                } else {
                    // IPv6 has no broadcast; exclude only the network address.
                    (true, Some(base + 1), base + total - 1)
                }
            }
        }
    }

    fn probed_host_count(&self) -> u128 {
        let (_, start, end) = self.host_range();
        match start {
            None => 0,
            Some(s) if s == 0 && end == u128::MAX => u128::MAX,
            Some(s) => (end - s).saturating_add(1),
        }
    }

    /// Lazy host address iterator matching Python's `net.hosts()` semantics:
    /// for /31 and /32 (IPv4) and /127 and /128 (IPv6) every address is a
    /// host; otherwise the network address (IPv4: and broadcast) is excluded.
    fn hosts(&self) -> HostIter {
        let (is_v6, next, end) = self.host_range();
        HostIter { is_v6, next, end }
    }
}

struct HostIter {
    is_v6: bool,
    next: Option<u128>,
    end: u128,
}

impl Iterator for HostIter {
    type Item = IpAddr;

    fn next(&mut self) -> Option<Self::Item> {
        let current = self.next?;
        self.next = if current >= self.end {
            None
        } else {
            Some(current + 1)
        };
        if self.is_v6 {
            Some(IpAddr::V6(std::net::Ipv6Addr::from(current)))
        } else {
            Some(IpAddr::V4(std::net::Ipv4Addr::from(current as u32)))
        }
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// Port of `_looks_like_cidr_or_ip_attempt`:
/// fullmatch `[0-9A-Fa-f:.]+(/[0-9]+)?`.
fn looks_like_cidr_or_ip_attempt(value: &str) -> bool {
    let value = value.trim();
    let (head, tail_ok) = match value.split_once('/') {
        Some((h, t)) => (
            h,
            !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) && !t.contains('/'),
        ),
        None => (value, true),
    };
    tail_ok
        && !head.is_empty()
        && head
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
}

struct ResolvedArgs {
    network: Network,
    output_csv: Option<String>,
}

fn usage_error(message: &str) -> ! {
    eprintln!("usage: scan-subnet [OPTIONS] [subnet] [output_csv]");
    eprintln!("scan-subnet: error: {}", sanitize_terminal_text(message));
    std::process::exit(2);
}

fn resolve_args(cli: &Cli) -> ResolvedArgs {
    let (Some(arg1), arg2) = (cli.arg1.as_deref(), cli.arg2.as_deref()) else {
        usage_error("specify an output CSV file, a subnet, or both: [subnet] [output_csv]");
    };

    if let Some(arg2) = arg2 {
        match Network::parse(arg1) {
            Ok(network) => ResolvedArgs {
                network,
                output_csv: Some(arg2.to_string()),
            },
            Err(_) => usage_error(&format!("invalid subnet {arg1:?}")),
        }
    } else {
        match Network::parse(arg1) {
            Ok(network) => ResolvedArgs {
                network,
                output_csv: None,
            },
            Err(_) => {
                if looks_like_cidr_or_ip_attempt(arg1) {
                    usage_error(&format!("invalid subnet {arg1:?}"));
                }
                ResolvedArgs {
                    network: Network::parse(DEFAULT_SUBNET).expect("default subnet must parse"),
                    output_csv: Some(arg1.to_string()),
                }
            }
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.sanitize_csv {
        enable_csv_sanitization();
    }
    let args = resolve_args(&cli);

    let host_count = args.network.probed_host_count();
    if cli.max_hosts > 0 && host_count > u128::from(cli.max_hosts) {
        print_error(&format!(
            "subnet {} contains {} host(s), exceeding --max-hosts {} (specify a narrower prefix or raise --max-hosts)",
            args.network, host_count, cli.max_hosts
        ));
        return ExitCode::from(1);
    }

    shelly_common::output::vlog(
        cli.verbose,
        &format!(
            "Scanning {} host(s) in {} (timeout={:?}s, connect_timeout={:?}s, concurrency={})...",
            host_count, args.network, cli.timeout, cli.connect_timeout, DEFAULT_SCAN_CONCURRENCY,
        ),
    );

    let connect = seconds(cli.connect_timeout);
    let read = seconds(cli.read_timeout.unwrap_or(cli.timeout));
    let client = build_client(connect, read);

    let mut rows: Vec<DiscoveredDeviceRow> =
        gather_limited(args.network.hosts(), DEFAULT_SCAN_CONCURRENCY, |ip| {
            let client = &client;
            let url = shelly_url(&ip, None);
            async move { probe(client, ip, &url, cli.verbose).await }
        })
        .await
        .into_iter()
        .flatten()
        .collect();

    rows.sort_by_key(|row| {
        row.ip
            .parse::<IpAddr>()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    });

    let csv_rows: Vec<Vec<String>> = rows.iter().map(|row| row.to_csv_fields()).collect();
    if let Some(path) = args.output_csv.as_deref() {
        if let Err(e) = write_csv_rows(path, &DEVICE_HEADERS, &csv_rows) {
            print_error(&format!("could not write {path}: {e}"));
            return ExitCode::from(1);
        }
    } else if let Err(e) = write_stdout_csv(&DEVICE_HEADERS, &csv_rows) {
        print_error(&format!("could not write CSV to stdout: {e}"));
        return ExitCode::from(1);
    }

    print_status(&summary_line(
        &args.network.to_string(),
        &rows,
        args.output_csv.as_deref(),
    ));

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn parses_and_masks_cidr() {
        // strict=False semantics: host bits are cleared
        let n = Network::parse("192.168.1.77/24").unwrap();
        assert_eq!(n.network, v4(192, 168, 1, 0));
        assert_eq!(n.prefix, 24);
        assert_eq!(n.probed_host_count(), 254);
        let hosts: Vec<IpAddr> = n.hosts().collect();
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], v4(192, 168, 1, 1));
        assert_eq!(*hosts.last().unwrap(), v4(192, 168, 1, 254));
    }

    #[test]
    fn single_address_networks_probe_the_address() {
        let n = Network::parse("192.168.1.7").unwrap(); // bare IP => /32
        assert_eq!(n.prefix, 32);
        assert_eq!(n.hosts().collect::<Vec<_>>(), vec![v4(192, 168, 1, 7)]);
        let n = Network::parse("192.168.1.7/32").unwrap();
        assert_eq!(n.hosts().collect::<Vec<_>>(), vec![v4(192, 168, 1, 7)]);
    }

    #[test]
    fn point_to_point_and_six() {
        let n31 = Network::parse("10.0.0.0/31").unwrap();
        assert_eq!(
            n31.hosts().collect::<Vec<_>>(),
            vec![v4(10, 0, 0, 0), v4(10, 0, 0, 1)]
        );
        let n6 = Network::parse("10.0.0.1/30").unwrap();
        assert_eq!(
            n6.hosts().collect::<Vec<_>>(),
            vec![v4(10, 0, 0, 1), v4(10, 0, 0, 2)]
        );
    }

    #[test]
    fn ipv6_network_address_only_and_lazy_large_prefix() {
        let n = Network::parse("fd00::/126").unwrap();
        assert_eq!(n.probed_host_count(), 3);
        assert_eq!(n.hosts().count(), 3); // Python IPv6: excludes only the network address
        let n128 = Network::parse("fd00::1").unwrap();
        assert_eq!(n128.hosts().count(), 1);

        // A /64 must compute host count and yield initial hosts lazily in O(1) memory.
        let n64 = Network::parse("fd00::/64").unwrap();
        assert_eq!(n64.probed_host_count(), (1u128 << 64) - 1);
        let first_two: Vec<IpAddr> = n64.hosts().take(2).collect();
        assert_eq!(
            first_two,
            vec![
                "fd00::1".parse::<IpAddr>().unwrap(),
                "fd00::2".parse::<IpAddr>().unwrap()
            ]
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(Network::parse("192.168.1.300/24").is_err());
        assert!(Network::parse("192.168.1.1/33").is_err());
        assert!(Network::parse("192.168.1.1/24/extra").is_err());
        assert!(Network::parse("hello").is_err());
    }

    #[test]
    fn looks_like_cidr_or_ip_attempt_rules() {
        assert!(looks_like_cidr_or_ip_attempt("192.168.1.300/24"));
        assert!(looks_like_cidr_or_ip_attempt("192.168.1.5"));
        assert!(looks_like_cidr_or_ip_attempt("::1"));
        assert!(!looks_like_cidr_or_ip_attempt("devices.csv"));
        assert!(!looks_like_cidr_or_ip_attempt("192.168.1.5/33/x"));
        assert!(!looks_like_cidr_or_ip_attempt(""));
    }

    #[test]
    fn default_subnet_parses() {
        assert_eq!(Network::parse(DEFAULT_SUBNET).unwrap().prefix, 24);
    }
}
