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
use shelly_common::reports::{fetch_wifi_report_row, row_is_true, WIFI_UNSUPPORTED_ERROR};
use shelly_common::targets::load_target_devices;
use std::process::ExitCode;

const HEADERS: &[&str] = &[
    "ip",
    "name",
    "ap.enable",
    "sta.enable",
    "sta.ssid",
    "sta1.enable",
    "sta1.ssid",
    "auth_required",
    "error",
];

#[derive(Parser)]
#[command(
    name = "wifi-report",
    version,
    about = "Check WiFi support and call /rpc/WiFi.GetConfig, outputting selected WiFi configuration fields as CSV."
)]
struct Cli {
    #[command(flatten)]
    common: FleetArgs,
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
    let results = gather_limited(rows.into_iter().enumerate(), DEFAULT_RPC_CONCURRENCY, |(index, row)| {
        let client = &client;
        async move {
            let result = fetch_wifi_report_row(client, &row).await;
            let label = format_device_label(result.get("ip").and_then(Value::as_str), result.get("name").and_then(Value::as_str));
            let error = result.get("error").and_then(Value::as_str).unwrap_or("");
            if error == WIFI_UNSUPPORTED_ERROR { vlog(client.verbose, &format!("[{}/{}] {label}: {error}", index + 1, total)); }
            else if !error.is_empty() { vlog(client.verbose, &format!("[{}/{}] {label}: error ({error})", index + 1, total)); }
            else { vlog(client.verbose, &format!("[{}/{}] {label}: ap.enable={}, sta.enable={} (ssid={}), sta1.enable={} (ssid={})", index + 1, total, py_value(result.get("ap.enable")), py_value(result.get("sta.enable")), py_repr_value(result.get("sta.ssid")), py_value(result.get("sta1.enable")), py_repr_value(result.get("sta1.ssid")))); }
            result
        }
    }).await;
    if let Err(e) = write_flat_stdout(HEADERS, &results) {
        print_error(&e.to_string());
        return ExitCode::FAILURE;
    }
    let unsupported = results
        .iter()
        .filter(|r| r.get("error").and_then(Value::as_str) == Some(WIFI_UNSUPPORTED_ERROR))
        .count();
    let errors = flat_device_errors(&results, WIFI_UNSUPPORTED_ERROR);
    let ok = results.len() - unsupported - errors.len();
    let ap = results
        .iter()
        .filter(|r| {
            r.get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
                && row_is_true(r, "ap.enable")
        })
        .count();
    print_status(&format!(
        "Checked {} device(s): {ok} ok ({ap} AP enabled), {unsupported} unsupported, {} error(s)",
        results.len(),
        errors.len()
    ));
    print_device_errors(&errors);
    ExitCode::SUCCESS
}
