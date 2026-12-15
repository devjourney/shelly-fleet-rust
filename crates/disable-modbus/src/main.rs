use clap::{error::ErrorKind, CommandFactory, Parser};
use serde_json::Value;
use shelly_common::cli::{
    parse_non_negative_duration_secs, parse_positive_duration_secs, FleetArgs,
};
use shelly_common::concurrency::gather_limited;
use shelly_common::configuration::{disable_component, DisableKind, RebootOptions};
use shelly_common::constants::{DEFAULT_BACKUP_RPC_TIMEOUT, DEFAULT_RPC_CONCURRENCY};
use shelly_common::csvio::write_flat_stdout;
use shelly_common::output::{
    flat_device_errors, format_device_label, print_device_errors, print_error, print_status, vlog,
};
use shelly_common::targets::load_target_devices;
use std::process::ExitCode;

const HEADERS: &[&str] = &[
    "ip",
    "name",
    "modbus_enabled_before",
    "modbus_enabled_after",
    "set_called",
    "changed",
    "restart_required",
    "rebooted",
    "auth_required",
    "error",
];

#[derive(Parser)]
#[command(
    name = "disable-modbus",
    version,
    about = "Disable Modbus-TCP using Modbus.GetConfig, Modbus.SetConfig, and Shelly.Reboot when required."
)]
struct Cli {
    #[command(flatten)]
    common: FleetArgs,
    #[arg(long, default_value_t = shelly_common::constants::DEFAULT_BACKUP_REBOOT_DELAY_MS)]
    reboot_delay_ms: u64,
    #[arg(long, default_value_t = shelly_common::constants::DEFAULT_BACKUP_INITIAL_WAIT, value_parser = parse_non_negative_duration_secs)]
    reboot_initial_wait: f64,
    #[arg(long, default_value_t = shelly_common::constants::DEFAULT_BACKUP_POLL_INTERVAL, value_parser = parse_positive_duration_secs)]
    reboot_poll_interval: f64,
    #[arg(long, default_value_t = shelly_common::constants::DEFAULT_BACKUP_WAIT_TIMEOUT, value_parser = parse_positive_duration_secs)]
    reboot_wait_timeout: f64,
}

fn validate(cli: &Cli) {
    let error = if !cli.reboot_initial_wait.is_finite() || cli.reboot_initial_wait < 0.0 {
        Some("--reboot-initial-wait must be >= 0")
    } else if !cli.reboot_poll_interval.is_finite() || cli.reboot_poll_interval <= 0.0 {
        Some("--reboot-poll-interval must be > 0")
    } else if !cli.reboot_wait_timeout.is_finite() || cli.reboot_wait_timeout <= 0.0 {
        Some("--reboot-wait-timeout must be > 0")
    } else {
        None
    };
    if let Some(error) = error {
        Cli::command()
            .error(ErrorKind::ValueValidation, error)
            .exit();
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    validate(&cli);
    let client = match cli.common.rpc_client() {
        Ok(c) => c,
        Err(e) => {
            print_error(&e.to_string());
            return ExitCode::FAILURE;
        }
    };
    let reboot_client = match cli.common.relaxed_rpc_client(DEFAULT_BACKUP_RPC_TIMEOUT) {
        Ok(c) => c,
        Err(e) => {
            print_error(&e);
            return ExitCode::FAILURE;
        }
    };
    let (_, rows, _) = match load_target_devices(&cli.common.target, &client).await {
        Ok(r) => r,
        Err(e) => {
            print_error(&e.to_string());
            return ExitCode::FAILURE;
        }
    };
    if rows.is_empty() {
        if let Err(e) = write_flat_stdout(HEADERS, &[]) {
            print_error(&e.to_string());
            return ExitCode::FAILURE;
        }
        print_status(&format!("No devices found in {}", cli.common.target));
        return ExitCode::SUCCESS;
    }
    let options = RebootOptions {
        delay_ms: cli.reboot_delay_ms,
        initial_wait: cli.reboot_initial_wait,
        poll_interval: cli.reboot_poll_interval,
        wait_timeout: cli.reboot_wait_timeout,
    };
    let total = rows.len();
    let results = gather_limited(
        rows.into_iter().enumerate(),
        DEFAULT_RPC_CONCURRENCY,
        |(index, row)| {
            let client = &client;
            let reboot_client = &reboot_client;
            async move {
                let result =
                    disable_component(client, reboot_client, &row, DisableKind::Modbus, options)
                        .await;
                let label = format_device_label(
                    result.get("ip").and_then(Value::as_str),
                    result.get("name").and_then(Value::as_str),
                );
                let error = result.get("error").and_then(Value::as_str).unwrap_or("");
                if error == "Modbus not supported" {
                    vlog(
                        client.verbose,
                        &format!("[{}/{}] {label}: {error}", index + 1, total),
                    );
                } else if !error.is_empty() {
                    vlog(
                        client.verbose,
                        &format!("[{}/{}] {label}: error ({error})", index + 1, total),
                    );
                } else if result.get("changed").and_then(Value::as_bool) == Some(true) {
                    let note = if result.get("rebooted").and_then(Value::as_bool) == Some(true) {
                        " (rebooted)"
                    } else {
                        ""
                    };
                    vlog(
                        client.verbose,
                        &format!("[{}/{}] {label}: disabled Modbus{note}", index + 1, total),
                    );
                } else {
                    vlog(
                        client.verbose,
                        &format!("[{}/{}] {label}: already disabled", index + 1, total),
                    );
                }
                result
            }
        },
    )
    .await;
    if let Err(e) = write_flat_stdout(HEADERS, &results) {
        print_error(&e.to_string());
        return ExitCode::FAILURE;
    }
    let errors = flat_device_errors(&results, "Modbus not supported");
    let unsupported = results
        .iter()
        .filter(|r| r.get("error").and_then(Value::as_str) == Some("Modbus not supported"))
        .count();
    let disabled = results
        .iter()
        .filter(|r| {
            r.get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
                && r.get("changed").and_then(Value::as_bool) == Some(true)
        })
        .count();
    let rebooted = results
        .iter()
        .filter(|r| {
            r.get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
                && r.get("rebooted").and_then(Value::as_bool) == Some(true)
        })
        .count();
    let already = results.len() - disabled - unsupported - errors.len();
    let note = if rebooted > 0 {
        format!(" ({rebooted} rebooted)")
    } else {
        String::new()
    };
    print_status(&format!("Checked {} device(s): {disabled} disabled{note}, {already} already disabled, {unsupported} unsupported, {} error(s)", results.len(), errors.len()));
    print_device_errors(&errors);
    ExitCode::SUCCESS
}
