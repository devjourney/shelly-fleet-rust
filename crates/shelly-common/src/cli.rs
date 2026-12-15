use std::path::PathBuf;
use std::time::Duration;

use clap::Args;

use crate::constants::{DEFAULT_RPC_TIMEOUT, MAX_DURATION_SECS, SHELLY_PWD_ENV_VAR};
use crate::rpc::RpcClient;

pub fn parse_positive_duration_secs(value: &str) -> Result<f64, String> {
    let parsed = value
        .parse::<f64>()
        .map_err(|_| format!("invalid number: {value:?}"))?;
    if !parsed.is_finite() || parsed <= 0.0 || parsed > MAX_DURATION_SECS {
        Err(format!(
            "must be a finite number > 0 and <= {MAX_DURATION_SECS} (got {value})"
        ))
    } else {
        Ok(parsed)
    }
}

pub fn parse_non_negative_duration_secs(value: &str) -> Result<f64, String> {
    let parsed = value
        .parse::<f64>()
        .map_err(|_| format!("invalid number: {value:?}"))?;
    if !parsed.is_finite() || parsed < 0.0 || parsed > MAX_DURATION_SECS {
        Err(format!(
            "must be a finite number >= 0 and <= {MAX_DURATION_SECS} (got {value})"
        ))
    } else {
        Ok(parsed)
    }
}

fn clamp_timeout_duration(value: f64) -> Duration {
    let clamped = if !value.is_finite() {
        DEFAULT_RPC_TIMEOUT
    } else {
        value.clamp(0.001, MAX_DURATION_SECS)
    };
    Duration::from_secs_f64(clamped)
}

#[derive(Debug, Clone, Default, Args)]
pub struct TlsArgs {
    /// Custom CA certificate PEM file to trust for https:// targets
    #[arg(long, value_name = "PEM_PATH")]
    pub tls_ca: Option<PathBuf>,

    /// Skip TLS certificate verification for https:// targets (self-signed device certs)
    #[arg(long)]
    pub insecure: bool,
}

#[derive(Debug, Clone, Args)]
pub struct TimeoutArgs {
    /// Default HTTP timeout in seconds
    #[arg(long, default_value_t = DEFAULT_RPC_TIMEOUT, value_parser = parse_positive_duration_secs)]
    pub timeout: f64,
    /// Connect timeout in seconds (default: same as --timeout)
    #[arg(long, value_parser = parse_positive_duration_secs)]
    pub connect_timeout: Option<f64>,
    /// Read timeout in seconds (default: same as --timeout)
    #[arg(long, value_parser = parse_positive_duration_secs)]
    pub read_timeout: Option<f64>,
}

impl TimeoutArgs {
    pub fn build_client(&self) -> Result<reqwest::Client, reqwest::Error> {
        build_client(self.timeout, self.connect_timeout, self.read_timeout)
    }

    pub fn relaxed(&self, minimum: f64) -> Self {
        Self {
            timeout: self.timeout.max(minimum),
            connect_timeout: Some(self.connect_timeout.unwrap_or(self.timeout).max(minimum)),
            read_timeout: Some(self.read_timeout.unwrap_or(self.timeout).max(minimum)),
        }
    }
}

#[derive(Clone, Args)]
pub struct FleetArgs {
    /// Device CSV file, single IP address, or device name/hostname
    pub target: String,

    /// Digest auth password (falls back to SHELLY_PWD if omitted)
    #[arg(long)]
    pub password: Option<String>,

    /// Permit legacy HTTP Digest MD5 challenges (default requires SHA-256 with qop=auth)
    #[arg(long)]
    pub allow_legacy_md5_digest: bool,

    /// Prefix formula-triggering CSV cells (=, +, @, tab/CR/LF, non-numeric -) with '\''
    #[arg(long)]
    pub sanitize_csv: bool,

    #[command(flatten)]
    pub timeouts: TimeoutArgs,

    #[command(flatten)]
    pub tls: TlsArgs,

    /// Print detailed progress and HTTP/auth diagnostics to stderr
    #[arg(short, long)]
    pub verbose: bool,
}

impl FleetArgs {
    pub fn resolved_password(&self) -> Option<String> {
        resolve_password(self.password.clone())
    }

    pub fn rpc_client(&self) -> Result<RpcClient, String> {
        if self.sanitize_csv {
            crate::csvio::enable_csv_sanitization();
        }
        Ok(RpcClient::new(
            build_client_with_tls(
                self.timeouts.timeout,
                self.timeouts.connect_timeout,
                self.timeouts.read_timeout,
                &self.tls,
            )?,
            self.resolved_password(),
            self.verbose,
        )
        .with_legacy_md5(self.allow_legacy_md5_digest))
    }

    pub fn relaxed_rpc_client(&self, minimum: f64) -> Result<RpcClient, String> {
        if self.sanitize_csv {
            crate::csvio::enable_csv_sanitization();
        }
        let relaxed = self.timeouts.relaxed(minimum);
        Ok(RpcClient::new(
            build_client_with_tls(
                relaxed.timeout,
                relaxed.connect_timeout,
                relaxed.read_timeout,
                &self.tls,
            )?,
            self.resolved_password(),
            self.verbose,
        )
        .with_legacy_md5(self.allow_legacy_md5_digest))
    }
}

#[derive(Debug, Clone, Args)]
pub struct BackupTimeoutArgs {
    /// Default HTTP timeout in seconds
    #[arg(long, default_value_t = crate::constants::DEFAULT_BACKUP_RPC_TIMEOUT, value_parser = parse_positive_duration_secs)]
    pub timeout: f64,
    /// Connect timeout in seconds (default: same as --timeout)
    #[arg(long, value_parser = parse_positive_duration_secs)]
    pub connect_timeout: Option<f64>,
    /// Read timeout in seconds (default: same as --timeout)
    #[arg(long, value_parser = parse_positive_duration_secs)]
    pub read_timeout: Option<f64>,
}

impl BackupTimeoutArgs {
    pub fn build_client(&self) -> Result<reqwest::Client, reqwest::Error> {
        build_client(self.timeout, self.connect_timeout, self.read_timeout)
    }
}

#[derive(Clone, Args)]
pub struct DeviceArgs {
    /// IP address or device name/hostname of the Shelly device
    pub target: String,

    /// Digest auth password (falls back to SHELLY_PWD if omitted)
    #[arg(long)]
    pub password: Option<String>,

    /// Permit legacy HTTP Digest MD5 challenges (default requires SHA-256 with qop=auth)
    #[arg(long)]
    pub allow_legacy_md5_digest: bool,

    #[command(flatten)]
    pub timeouts: BackupTimeoutArgs,

    #[command(flatten)]
    pub tls: TlsArgs,

    /// Print detailed progress and HTTP/auth diagnostics to stderr
    #[arg(short, long)]
    pub verbose: bool,
}

impl DeviceArgs {
    pub fn resolved_password(&self) -> Option<String> {
        resolve_password(self.password.clone())
    }

    pub fn rpc_client(&self) -> Result<RpcClient, String> {
        Ok(RpcClient::new(
            build_client_with_tls(
                self.timeouts.timeout,
                self.timeouts.connect_timeout,
                self.timeouts.read_timeout,
                &self.tls,
            )?,
            self.resolved_password(),
            self.verbose,
        )
        .with_legacy_md5(self.allow_legacy_md5_digest))
    }
}

pub fn resolve_password(password: Option<String>) -> Option<String> {
    password.or_else(|| std::env::var(SHELLY_PWD_ENV_VAR).ok())
}

pub fn build_client(
    default: f64,
    connect: Option<f64>,
    read: Option<f64>,
) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(clamp_timeout_duration(connect.unwrap_or(default)))
        .timeout(clamp_timeout_duration(read.unwrap_or(default)))
        .build()
}

pub fn build_client_with_tls(
    default: f64,
    connect: Option<f64>,
    read: Option<f64>,
    tls: &TlsArgs,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(clamp_timeout_duration(connect.unwrap_or(default)))
        .timeout(clamp_timeout_duration(read.unwrap_or(default)));

    if tls.insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }

    if let Some(ca_path) = &tls.tls_ca {
        let pem = std::fs::read(ca_path).map_err(|e| {
            format!(
                "Failed to read TLS CA certificate '{}': {e}",
                ca_path.display()
            )
        })?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|e| format!("Invalid PEM certificate in '{}': {e}", ca_path.display()))?;
        if certs.is_empty() {
            return Err(format!(
                "No PEM certificates found in '{}'",
                ca_path.display()
            ));
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }

    builder.build().map_err(|e| e.to_string())
}

pub fn seconds(value: f64) -> Duration {
    if !value.is_finite() || value <= 0.0 {
        Duration::ZERO
    } else {
        Duration::from_secs_f64(value.min(MAX_DURATION_SECS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_client_builder_validates_ca_bundle_and_insecure_flag() {
        let insecure = TlsArgs {
            tls_ca: None,
            insecure: true,
        };
        assert!(build_client_with_tls(4.0, None, None, &insecure).is_ok());

        let missing = TlsArgs {
            tls_ca: Some(PathBuf::from("/nonexistent/shelly-ca.pem")),
            insecure: false,
        };
        assert!(build_client_with_tls(4.0, None, None, &missing)
            .unwrap_err()
            .contains("Failed to read TLS CA certificate"));

        let dir = tempfile::tempdir().unwrap();
        let empty_pem = dir.path().join("empty.pem");
        std::fs::write(&empty_pem, "not a certificate\n").unwrap();
        let bad_ca = TlsArgs {
            tls_ca: Some(empty_pem),
            insecure: false,
        };
        assert!(build_client_with_tls(4.0, None, None, &bad_ca).is_err());
    }

    #[test]
    fn duration_parsers_and_seconds_helper_reject_or_clamp_non_finite_values() {
        assert!(parse_positive_duration_secs("1.5").is_ok());
        assert!(parse_positive_duration_secs("0").is_err());
        assert!(parse_positive_duration_secs("-1").is_err());
        assert!(parse_positive_duration_secs("nan").is_err());
        assert!(parse_positive_duration_secs("inf").is_err());
        assert!(parse_positive_duration_secs("999999").is_err());

        assert!(parse_non_negative_duration_secs("0").is_ok());
        assert!(parse_non_negative_duration_secs("-0.1").is_err());
        assert!(parse_non_negative_duration_secs("inf").is_err());

        assert_eq!(seconds(f64::NAN), Duration::ZERO);
        assert_eq!(seconds(f64::INFINITY), Duration::ZERO);
        assert_eq!(seconds(f64::NEG_INFINITY), Duration::ZERO);
        assert_eq!(seconds(-5.0), Duration::ZERO);
        assert!(build_client(f64::INFINITY, Some(f64::NAN), Some(-1.0)).is_ok());
    }
}
