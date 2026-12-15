use clap::{error::ErrorKind, CommandFactory, Parser};
use serde_json::Value;
use shelly_common::cli::{
    parse_non_negative_duration_secs, parse_positive_duration_secs, FleetArgs,
};
use shelly_common::concurrency::gather_limited;
use shelly_common::constants::{DEFAULT_RPC_CONCURRENCY, UPDATE_OUTPUT_HEADERS};
use shelly_common::csvio::write_flat_stdout;
use shelly_common::output::{flat_device_errors, print_device_errors, print_error, print_status};
use shelly_common::targets::load_target_devices;
use shelly_common::types::FlatRow;
use shelly_common::updates::{fetch_update_info, progress_line, UpdateOptions};
use std::process::ExitCode;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

#[derive(Parser)]
#[command(
    name = "check-for-update",
    version,
    about = "Check stable firmware updates and optionally apply them for a device CSV or single device."
)]
struct Cli {
    #[command(flatten)]
    common: FleetArgs,
    /// Authorize and trigger Shelly.Update(stage=stable) when an update is available
    #[arg(long)]
    apply_update: bool,
    #[arg(long, default_value_t = 10.0, value_parser = parse_non_negative_duration_secs)]
    update_initial_wait: f64,
    #[arg(long, default_value_t = 5.0, value_parser = parse_positive_duration_secs)]
    update_poll_interval: f64,
    #[arg(long, default_value_t = 300.0, value_parser = parse_positive_duration_secs)]
    update_wait_timeout: f64,
}

fn validate(cli: &Cli) {
    let error = if !cli.update_initial_wait.is_finite() || cli.update_initial_wait < 0.0 {
        Some("--update-initial-wait must be >= 0")
    } else if !cli.update_poll_interval.is_finite() || cli.update_poll_interval <= 0.0 {
        Some("--update-poll-interval must be > 0")
    } else if !cli.update_wait_timeout.is_finite() || cli.update_wait_timeout <= 0.0 {
        Some("--update-wait-timeout must be > 0")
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
    let (_, rows, is_csv) = match load_target_devices(&cli.common.target, &client).await {
        Ok(r) => r,
        Err(e) => {
            print_error(&e.to_string());
            return ExitCode::FAILURE;
        }
    };
    if rows.is_empty() {
        if let Err(e) = write_flat_stdout(&UPDATE_OUTPUT_HEADERS, &[]) {
            print_error(&e.to_string());
            return ExitCode::FAILURE;
        }
        print_status(&format!("No devices found in {}", cli.common.target));
        return ExitCode::SUCCESS;
    }
    let options = UpdateOptions {
        apply: cli.apply_update,
        initial_wait: cli.update_initial_wait,
        poll_interval: cli.update_poll_interval,
        wait_timeout: cli.update_wait_timeout,
    };
    let total = rows.len();
    let completed = Arc::new(AtomicUsize::new(0));
    let results = gather_limited(rows.into_iter(), DEFAULT_RPC_CONCURRENCY, |row| {
        let client = &client;
        let completed = completed.clone();
        async move {
            let result = fetch_update_info(client, &row, options, !is_csv).await;
            let number = completed.fetch_add(1, Ordering::SeqCst) + 1;
            print_status(&format!("[{number}/{total}] {}", progress_line(&result)));
            result
        }
    })
    .await;
    let errors = flat_device_errors(&results, "\u{0}");
    let updates = results
        .iter()
        .filter(|r| {
            r.get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
                && r.get("up_to_date").and_then(Value::as_bool) != Some(true)
        })
        .collect::<Vec<_>>();
    let output = updates
        .iter()
        .map(|row| {
            UPDATE_OUTPUT_HEADERS
                .iter()
                .map(|key| {
                    (
                        (*key).to_string(),
                        row.get(*key)
                            .cloned()
                            .unwrap_or(Value::String(String::new())),
                    )
                })
                .collect::<FlatRow>()
        })
        .collect::<Vec<_>>();
    if let Err(e) = write_flat_stdout(&UPDATE_OUTPUT_HEADERS, &output) {
        print_error(&e.to_string());
        return ExitCode::FAILURE;
    }
    if cli.apply_update {
        let updated = results
            .iter()
            .filter(|r| r.get("update_applied").and_then(Value::as_bool) == Some(true))
            .count();
        let current = results
            .iter()
            .filter(|r| {
                r.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty()
                    && r.get("up_to_date").and_then(Value::as_bool) == Some(true)
                    && r.get("update_applied").and_then(Value::as_bool) != Some(true)
            })
            .count();
        print_status(&format!("Checked {} device(s): {updated} updated, {current} up-to-date, {} remaining, {} error(s)", results.len(), updates.len(), errors.len()));
    } else {
        let current = results
            .iter()
            .filter(|r| {
                r.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty()
                    && r.get("up_to_date").and_then(Value::as_bool) == Some(true)
            })
            .count();
        print_status(&format!(
            "Checked {} device(s): {current} up-to-date, {} update(s) available, {} error(s)",
            results.len(),
            updates.len(),
            errors.len()
        ));
    }
    print_device_errors(&errors);
    ExitCode::SUCCESS
}
