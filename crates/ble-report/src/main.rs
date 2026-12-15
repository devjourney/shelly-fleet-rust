use clap::Parser;
use serde_json::Value;
use shelly_common::ble::{fetch_ble_report_row, BLE_UNSUPPORTED_ERROR};
use shelly_common::cli::FleetArgs;
use shelly_common::concurrency::gather_limited;
use shelly_common::constants::DEFAULT_RPC_CONCURRENCY;
use shelly_common::csvio::write_flat_stdout;
use shelly_common::json_utils::py_repr_value;
use shelly_common::output::{
    flat_device_errors, format_device_label, print_device_errors, print_error, print_status, vlog,
};
use shelly_common::reports::row_is_false;
use shelly_common::targets::load_target_devices;
use std::process::ExitCode;

const HEADERS: &[&str] = &[
    "ip",
    "name",
    "ble.enable",
    "ble.rpc.enable",
    "ble.observer.enable",
    "ble.addr",
    "ble.flags",
    "ble_script.installed",
    "ble_script.running",
    "ble_script.names",
    "ble_proxy.exception_key",
    "ble_proxy.exception_value",
    "ble_proxy.compliant",
    "auth_required",
    "error",
];

#[derive(Parser)]
#[command(
    name = "ble-report",
    version,
    about = "Collect BLE configuration, status, proxy script state, and optional KVS compliance exceptions as CSV."
)]
struct Cli {
    #[command(flatten)]
    common: FleetArgs,
    /// KVS key indicating permission to operate as a Bluetooth proxy
    #[arg(long)]
    proxy_exception_key: Option<String>,
    /// Only output rows where ble_proxy.compliant is False
    #[arg(long)]
    non_compliant_only: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut cli = Cli::parse();
    cli.proxy_exception_key = cli.proxy_exception_key.take().and_then(|key| {
        let key = key.trim().to_string();
        if key.is_empty() {
            None
        } else {
            Some(key)
        }
    });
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
    let key = cli.proxy_exception_key.clone();
    let results = gather_limited(rows.into_iter().enumerate(), DEFAULT_RPC_CONCURRENCY, |(index, row)| {
        let client = &client; let key = key.clone();
        async move {
            let result = fetch_ble_report_row(client, &row, key.as_deref()).await;
            let label = format_device_label(result.get("ip").and_then(Value::as_str), result.get("name").and_then(Value::as_str));
            let error = result.get("error").and_then(Value::as_str).unwrap_or("");
            if error == BLE_UNSUPPORTED_ERROR { vlog(client.verbose, &format!("[{}/{}] {label}: {error}", index + 1, total)); }
            else if !error.is_empty() { vlog(client.verbose, &format!("[{}/{}] {label}: error ({error})", index + 1, total)); }
            else { vlog(client.verbose, &format!("[{}/{}] {label}: ble.enable={}, ble.rpc.enable={}, ble.flags={}, ble_script.running={}, ble_proxy.compliant={}", index + 1, total, py_repr_value(result.get("ble.enable")), py_repr_value(result.get("ble.rpc.enable")), py_repr_value(result.get("ble.flags")), py_repr_value(result.get("ble_script.running")), py_repr_value(result.get("ble_proxy.compliant")))); }
            result
        }
    }).await;
    let unsupported = results
        .iter()
        .filter(|r| r.get("error").and_then(Value::as_str) == Some(BLE_UNSUPPORTED_ERROR))
        .count();
    let errors = flat_device_errors(&results, BLE_UNSUPPORTED_ERROR);
    let ok = results.len() - unsupported - errors.len();
    let running = results
        .iter()
        .filter(|r| {
            r.get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
                && r.get("ble_script.running").and_then(Value::as_bool) == Some(true)
        })
        .count();
    let non_compliant = results
        .iter()
        .filter(|r| {
            r.get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
                && row_is_false(r, "ble_proxy.compliant")
        })
        .count();
    let output = results
        .iter()
        .filter(|r| !cli.non_compliant_only || row_is_false(r, "ble_proxy.compliant"))
        .cloned()
        .collect::<Vec<_>>();
    if let Err(e) = write_flat_stdout(HEADERS, &output) {
        print_error(&e.to_string());
        return ExitCode::FAILURE;
    }
    let note = if cli.non_compliant_only {
        format!("; wrote {} non-compliant row(s)", output.len())
    } else {
        String::new()
    };
    print_status(&format!("Checked {} device(s): {ok} ok ({running} BLE proxy running, {non_compliant} non-compliant), {unsupported} unsupported, {} error(s){note}", results.len(), errors.len()));
    print_device_errors(&errors);
    ExitCode::SUCCESS
}
