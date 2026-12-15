use std::time::Duration;

use clap::Args;

use crate::constants::{DEFAULT_RPC_TIMEOUT, SHELLY_PWD_ENV_VAR};
use crate::rpc::RpcClient;

#[derive(Debug, Clone, Args)]
pub struct TimeoutArgs {
    /// Default HTTP timeout in seconds
    #[arg(long, default_value_t = DEFAULT_RPC_TIMEOUT)]
    pub timeout: f64,
    /// Connect timeout in seconds (default: same as --timeout)
    #[arg(long)]
    pub connect_timeout: Option<f64>,
    /// Read timeout in seconds (default: same as --timeout)
    #[arg(long)]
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

    #[command(flatten)]
    pub timeouts: TimeoutArgs,

    /// Print detailed progress and HTTP/auth diagnostics to stderr
    #[arg(short, long)]
    pub verbose: bool,
}

impl FleetArgs {
    pub fn resolved_password(&self) -> Option<String> {
        resolve_password(self.password.clone())
    }

    pub fn rpc_client(&self) -> Result<RpcClient, reqwest::Error> {
        Ok(RpcClient::new(
            self.timeouts.build_client()?,
            self.resolved_password(),
            self.verbose,
        ))
    }
}

#[derive(Debug, Clone, Args)]
pub struct BackupTimeoutArgs {
    /// Default HTTP timeout in seconds
    #[arg(long, default_value_t = crate::constants::DEFAULT_BACKUP_RPC_TIMEOUT)]
    pub timeout: f64,
    /// Connect timeout in seconds (default: same as --timeout)
    #[arg(long)]
    pub connect_timeout: Option<f64>,
    /// Read timeout in seconds (default: same as --timeout)
    #[arg(long)]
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

    #[command(flatten)]
    pub timeouts: BackupTimeoutArgs,

    /// Print detailed progress and HTTP/auth diagnostics to stderr
    #[arg(short, long)]
    pub verbose: bool,
}

impl DeviceArgs {
    pub fn resolved_password(&self) -> Option<String> {
        resolve_password(self.password.clone())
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
        .connect_timeout(Duration::from_secs_f64(
            connect.unwrap_or(default).max(0.001),
        ))
        .timeout(Duration::from_secs_f64(read.unwrap_or(default).max(0.001)))
        .build()
}

pub fn seconds(value: f64) -> Duration {
    Duration::from_secs_f64(value.max(0.0))
}
