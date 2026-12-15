use clap::Parser;
use serde_json::Value;
use shelly_common::cli::FleetArgs;
use shelly_common::concurrency::gather_limited;
use shelly_common::constants::DEFAULT_RPC_CONCURRENCY;
use shelly_common::csvio::write_flat_stdout;
use shelly_common::json_utils::{py_repr_value, py_value};
use shelly_common::output::{
    flat_device_errors, format_device_label, print_device_errors, print_error, print_status, vlog,
};
use shelly_common::reports::{fetch_cloud_report_row, row_is_true, CLOUD_UNSUPPORTED_ERROR};
use shelly_common::targets::load_target_devices;
use std::process::ExitCode;

const HEADERS: &[&str] = &[
    "ip",
    "name",
    "cloud.enable",
    "cloud.server",
    "cloud.connected",
    "auth_required",
    "error",
];

#[derive(Parser)]
#[command(
    name = "cloud-report",
    version,
    about = "Check Cloud support and collect Cloud.GetConfig and Cloud.GetStatus as CSV."
)]
struct Cli {
    #[command(flatten)]
    common: FleetArgs,
    /// Only output rows where Cloud is enabled per Cloud.GetStatus, with config fallback
    #[arg(long)]
    status_enabled_only: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let client = match cli.common.rpc_client() {
        Ok(c) => c,
        Err(e) => {
            print_error(&e.to_string());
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
    let total = rows.len();
    let results = gather_limited(
        rows.into_iter().enumerate(),
        DEFAULT_RPC_CONCURRENCY,
        |(index, row)| {
            let client = &client;
            async move {
                let result = fetch_cloud_report_row(client, &row).await;
                let label = format_device_label(
                    result.get("ip").and_then(Value::as_str),
                    result.get("name").and_then(Value::as_str),
                );
                let error = result.get("error").and_then(Value::as_str).unwrap_or("");
                if error == CLOUD_UNSUPPORTED_ERROR {
                    vlog(
                        client.verbose,
                        &format!("[{}/{}] {label}: {error}", index + 1, total),
                    );
                } else if !error.is_empty() {
                    vlog(
                        client.verbose,
                        &format!("[{}/{}] {label}: error ({error})", index + 1, total),
                    );
                } else {
                    vlog(
                        client.verbose,
                        &format!(
                            "[{}/{}] {label}: cloud.enable={}, cloud.connected={}, server={}",
                            index + 1,
                            total,
                            py_value(result.get("cloud.enable")),
                            py_value(result.get("cloud.connected")),
                            py_repr_value(result.get("cloud.server"))
                        ),
                    );
                }
                result
            }
        },
    )
    .await;
    let unsupported = results
        .iter()
        .filter(|r| r.get("error").and_then(Value::as_str) == Some(CLOUD_UNSUPPORTED_ERROR))
        .count();
    let errors = flat_device_errors(&results, CLOUD_UNSUPPORTED_ERROR);
    let ok = results.len() - unsupported - errors.len();
    let enabled = results
        .iter()
        .filter(|r| {
            r.get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
                && row_is_true(r, "_cloud_status_enabled")
        })
        .count();
    let connected = results
        .iter()
        .filter(|r| {
            r.get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
                && row_is_true(r, "cloud.connected")
        })
        .count();
    let mut output = results
        .iter()
        .filter(|r| !cli.status_enabled_only || row_is_true(r, "_cloud_status_enabled"))
        .cloned()
        .collect::<Vec<_>>();
    for row in &mut output {
        row.remove("_cloud_status_enabled");
    }
    if let Err(e) = write_flat_stdout(HEADERS, &output) {
        print_error(&e.to_string());
        return ExitCode::FAILURE;
    }
    let note = if cli.status_enabled_only {
        format!("; wrote {} enabled row(s)", output.len())
    } else {
        String::new()
    };
    print_status(&format!("Checked {} device(s): {ok} ok ({enabled} cloud enabled, {connected} connected), {unsupported} unsupported, {} error(s){note}", results.len(), errors.len()));
    print_device_errors(&errors);
    ExitCode::SUCCESS
}
