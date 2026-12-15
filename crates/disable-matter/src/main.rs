use clap::Parser;
use serde_json::Value;
use shelly_common::cli::FleetArgs;
use shelly_common::concurrency::gather_limited;
use shelly_common::configuration::{disable_component, DisableKind, RebootOptions};
use shelly_common::constants::DEFAULT_RPC_CONCURRENCY;
use shelly_common::csvio::write_flat_stdout;
use shelly_common::output::{
    flat_device_errors, format_device_label, print_device_errors, print_error, print_status, vlog,
};
use shelly_common::targets::load_target_devices;
use std::process::ExitCode;

const HEADERS: &[&str] = &[
    "ip",
    "name",
    "matter_enabled_before",
    "matter_enabled_after",
    "set_called",
    "changed",
    "auth_required",
    "error",
];

#[derive(Parser)]
#[command(
    name = "disable-matter",
    version,
    about = "Disable Matter using Matter.GetConfig and Matter.SetConfig."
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
    let results = gather_limited(
        rows.into_iter().enumerate(),
        DEFAULT_RPC_CONCURRENCY,
        |(index, row)| {
            let client = &client;
            async move {
                let result = disable_component(
                    client,
                    client,
                    &row,
                    DisableKind::Matter,
                    RebootOptions::default(),
                )
                .await;
                let label = format_device_label(
                    result.get("ip").and_then(Value::as_str),
                    result.get("name").and_then(Value::as_str),
                );
                let error = result.get("error").and_then(Value::as_str).unwrap_or("");
                if error == "Matter not supported" {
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
                    vlog(
                        client.verbose,
                        &format!("[{}/{}] {label}: disabled Matter", index + 1, total),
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
    let errors = flat_device_errors(&results, "Matter not supported");
    let unsupported = results
        .iter()
        .filter(|r| r.get("error").and_then(Value::as_str) == Some("Matter not supported"))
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
    let already = results.len() - disabled - unsupported - errors.len();
    print_status(&format!("Checked {} device(s): {disabled} disabled, {already} already disabled, {unsupported} unsupported, {} error(s)", results.len(), errors.len()));
    print_device_errors(&errors);
    ExitCode::SUCCESS
}
