use clap::Parser;
use serde_json::Value;
use shelly_common::cli::FleetArgs;
use shelly_common::concurrency::gather_limited;
use shelly_common::constants::DEFAULT_RPC_CONCURRENCY;
use shelly_common::csvio::write_flat_stdout;
use shelly_common::json_utils::py_repr_value;
use shelly_common::output::{
    flat_device_errors, format_device_label, print_device_errors, print_error, print_status, vlog,
};
use shelly_common::reports::{fetch_mqtt_report_row, row_is_true, MQTT_UNSUPPORTED_ERROR};
use shelly_common::targets::load_target_devices;
use std::process::ExitCode;

const HEADERS: &[&str] = &[
    "ip",
    "name",
    "mqtt.enable",
    "mqtt.connected",
    "mqtt.server",
    "mqtt.client_id",
    "mqtt.user",
    "mqtt.topic_prefix",
    "mqtt.ssl_ca",
    "mqtt.use_client_cert",
    "mqtt.rpc_ntf",
    "mqtt.status_ntf",
    "mqtt.enable_rpc",
    "mqtt.enable_control",
    "auth_required",
    "error",
];

#[derive(Parser)]
#[command(
    name = "mqtt-report",
    version,
    about = "Check MQTT support and collect MQTT.GetConfig and MQTT.GetStatus as CSV."
)]
struct Cli {
    #[command(flatten)]
    common: FleetArgs,
    /// Only output rows where MQTT is disabled
    #[arg(long)]
    status_disabled_only: bool,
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
            let result = fetch_mqtt_report_row(client, &row).await;
            let label = format_device_label(result.get("ip").and_then(Value::as_str), result.get("name").and_then(Value::as_str));
            let error = result.get("error").and_then(Value::as_str).unwrap_or("");
            if error == MQTT_UNSUPPORTED_ERROR { vlog(client.verbose, &format!("[{}/{}] {label}: {error}", index + 1, total)); }
            else if !error.is_empty() { vlog(client.verbose, &format!("[{}/{}] {label}: error ({error})", index + 1, total)); }
            else { vlog(client.verbose, &format!("[{}/{}] {label}: mqtt.enable={}, mqtt.connected={}, server={}, topic_prefix={}", index + 1, total, py_repr_value(result.get("mqtt.enable")), py_repr_value(result.get("mqtt.connected")), py_repr_value(result.get("mqtt.server")), py_repr_value(result.get("mqtt.topic_prefix")))); }
            result
        }
    }).await;
    let unsupported = results
        .iter()
        .filter(|r| r.get("error").and_then(Value::as_str) == Some(MQTT_UNSUPPORTED_ERROR))
        .count();
    let errors = flat_device_errors(&results, MQTT_UNSUPPORTED_ERROR);
    let ok = results.len() - unsupported - errors.len();
    let enabled = results
        .iter()
        .filter(|r| {
            r.get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
                && row_is_true(r, "mqtt.enable")
        })
        .count();
    let connected = results
        .iter()
        .filter(|r| {
            r.get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
                && row_is_true(r, "mqtt.connected")
        })
        .count();
    let output = if cli.status_disabled_only {
        results
            .iter()
            .filter(|r| {
                r.get("mqtt.enable").is_some_and(|v| !empty(v)) && !row_is_true(r, "mqtt.enable")
            })
            .cloned()
            .collect::<Vec<_>>()
    } else {
        results.clone()
    };
    if let Err(e) = write_flat_stdout(HEADERS, &output) {
        print_error(&e.to_string());
        return ExitCode::FAILURE;
    }
    let note = if cli.status_disabled_only {
        format!("; wrote {} disabled row(s)", output.len())
    } else {
        String::new()
    };
    print_status(&format!("Checked {} device(s): {ok} ok ({enabled} mqtt enabled, {connected} connected), {unsupported} unsupported, {} error(s){note}", results.len(), errors.len()));
    print_device_errors(&errors);
    ExitCode::SUCCESS
}

fn empty(value: &Value) -> bool {
    matches!(value, Value::String(s) if s.is_empty())
}
