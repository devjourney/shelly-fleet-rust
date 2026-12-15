use std::collections::BTreeSet;
use std::process::ExitCode;

use clap::Parser;
use serde_json::Value;
use shelly_common::cli::FleetArgs;
use shelly_common::concurrency::gather_limited;
use shelly_common::constants::DEFAULT_RPC_CONCURRENCY;
use shelly_common::csvio::{write_flat_csv, write_flat_stdout};
use shelly_common::output::{
    flat_device_errors, format_device_label, print_device_errors, print_error, print_status, vlog,
};
use shelly_common::status::fetch_status;
use shelly_common::targets::load_target_devices;

#[derive(Parser)]
#[command(
    name = "get-status",
    version,
    about = "Fetch /rpc/Shelly.GetStatus from a device CSV file or a single device and write flattened results as CSV."
)]
struct Cli {
    #[command(flatten)]
    common: FleetArgs,
    /// Output CSV file (writes to stdout if omitted)
    output_csv: Option<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let client = match cli.common.rpc_client() {
        Ok(client) => client,
        Err(error) => {
            print_error(&error.to_string());
            return ExitCode::FAILURE;
        }
    };
    let (input_headers, rows, is_csv) = match load_target_devices(&cli.common.target, &client).await
    {
        Ok(target) => target,
        Err(error) => {
            print_error(&error.to_string());
            return ExitCode::FAILURE;
        }
    };
    fn header_refs(headers: &[String]) -> Vec<&str> {
        headers.iter().map(String::as_str).collect()
    }
    if rows.is_empty() {
        let mut headers = input_headers.clone();
        if !headers.iter().any(|h| h == "error") {
            headers.push("error".into());
        }
        let result = if let Some(path) = &cli.output_csv {
            write_flat_csv(path, &header_refs(&headers), &[])
        } else {
            write_flat_stdout(&header_refs(&headers), &[])
        };
        if let Err(error) = result {
            print_error(&error.to_string());
            return ExitCode::FAILURE;
        }
        let dest = cli
            .output_csv
            .as_ref()
            .map(|p| format!("; wrote empty {p}"))
            .unwrap_or_default();
        print_status(&format!("No devices found in {}{dest}", cli.common.target));
        return ExitCode::SUCCESS;
    }
    let total = rows.len();
    let indexed = rows.into_iter().enumerate().collect::<Vec<_>>();
    let results = gather_limited(indexed, DEFAULT_RPC_CONCURRENCY, |(index, row)| {
        let client = &client;
        async move {
            let (result, auth) = fetch_status(client, &row, !is_csv).await;
            let label = format_device_label(
                result.get("ip").and_then(Value::as_str),
                result.get("name").and_then(Value::as_str),
            );
            if let Some(error) = result
                .get("error")
                .and_then(Value::as_str)
                .filter(|e| !e.is_empty())
            {
                vlog(
                    client.verbose,
                    &format!("[{}/{}] {label}: error ({error})", index + 1, total),
                );
            } else {
                let count = result
                    .keys()
                    .filter(|key| key.starts_with("status."))
                    .count();
                vlog(
                    client.verbose,
                    &format!(
                        "[{}/{}] {label}: ok ({count} status fields, auth_required={})",
                        index + 1,
                        total,
                        if auth { "True" } else { "False" }
                    ),
                );
            }
            result
        }
    })
    .await;

    let mut all_keys = BTreeSet::new();
    for result in &results {
        all_keys.extend(result.keys().cloned());
    }
    let mut headers = input_headers
        .iter()
        .filter(|h| all_keys.contains(*h))
        .cloned()
        .collect::<Vec<_>>();
    headers.extend(
        all_keys
            .into_iter()
            .filter(|key| !input_headers.contains(key)),
    );
    let refs = header_refs(&headers);
    let write_result = if let Some(path) = &cli.output_csv {
        write_flat_csv(path, &refs, &results)
    } else {
        write_flat_stdout(&refs, &results)
    };
    if let Err(error) = write_result {
        print_error(&error.to_string());
        return ExitCode::FAILURE;
    }
    let errors = flat_device_errors(&results, "\u{0}");
    let ok = results.len() - errors.len();
    let dest = cli
        .output_csv
        .as_ref()
        .map(|p| format!("; wrote {p}"))
        .unwrap_or_default();
    print_status(&format!(
        "Checked {} device(s): {ok} ok, {} error(s){dest}",
        results.len(),
        errors.len()
    ));
    print_device_errors(&errors);
    ExitCode::SUCCESS
}
