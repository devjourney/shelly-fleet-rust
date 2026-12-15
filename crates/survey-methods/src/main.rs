use clap::Parser;
use serde_json::json;
use shelly_common::cli::FleetArgs;
use shelly_common::concurrency::gather_limited;
use shelly_common::constants::DEFAULT_RPC_CONCURRENCY;
use shelly_common::csvio::{write_flat_csv, write_flat_stdout};
use shelly_common::output::{
    format_device_label, print_device_errors, print_error, print_status, vlog,
};
use shelly_common::rpc::{fetch_supported_methods, is_v2_or_newer_firmware};
use shelly_common::targets::{load_target_devices, row_value};
use shelly_common::types::FlatRow;
use std::collections::{BTreeMap, HashSet};
use std::process::ExitCode;

const HEADERS: &[&str] = &["MethodName", "InstanceCount"];
const UNSUPPORTED: &str = "Shelly.ListMethods not supported";

#[derive(Parser)]
#[command(
    name = "survey-methods",
    version,
    about = "Call Shelly.ListMethods and output a CSV tally of device support for each RPC method."
)]
struct Cli {
    #[command(flatten)]
    common: FleetArgs,
    /// Output CSV file (writes to stdout if omitted)
    output_csv: Option<String>,
}

struct DeviceMethods {
    ip: String,
    name: String,
    methods: HashSet<String>,
    error: String,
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
    let write_empty = || -> std::io::Result<()> {
        if let Some(path) = &cli.output_csv {
            write_flat_csv(path, HEADERS, &[])
        } else {
            write_flat_stdout(HEADERS, &[])
        }
    };
    if rows.is_empty() {
        if let Err(e) = write_empty() {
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
                let ip = row_value(&row, "ip").trim().to_string();
                let name = row_value(&row, "name").trim().to_string();
                let mut result = DeviceMethods {
                    ip,
                    name,
                    methods: HashSet::new(),
                    error: String::new(),
                };
                if result.ip.is_empty() {
                    result.error = "missing ip".into();
                } else {
                    let nonce = is_v2_or_newer_firmware(row_value(&row, "version"));
                    let (methods, _, error) = fetch_supported_methods(
                        client,
                        &result.ip,
                        row_value(&row, "generation"),
                        nonce,
                    )
                    .await;
                    if !error.is_empty() {
                        result.error = error;
                    } else {
                        result.methods = methods.unwrap_or_default();
                        if result.methods.is_empty() {
                            result.error = UNSUPPORTED.into();
                        }
                    }
                }
                let label = format_device_label(Some(&result.ip), Some(&result.name));
                if !result.error.is_empty() {
                    vlog(
                        client.verbose,
                        &format!("[{}/{}] {label}: {}", index + 1, total, result.error),
                    );
                } else {
                    vlog(
                        client.verbose,
                        &format!(
                            "[{}/{}] {label}: {} method(s)",
                            index + 1,
                            total,
                            result.methods.len()
                        ),
                    );
                }
                result
            }
        },
    )
    .await;
    let mut counts = BTreeMap::<String, usize>::new();
    for result in &results {
        for method in &result.methods {
            *counts.entry(method.clone()).or_default() += 1;
        }
    }
    let mut tally = counts.into_iter().collect::<Vec<_>>();
    tally.sort_by(|(a_method, a_count), (b_method, b_count)| {
        b_count.cmp(a_count).then_with(|| {
            a_method
                .to_ascii_lowercase()
                .cmp(&b_method.to_ascii_lowercase())
        })
    });
    let output = tally
        .iter()
        .map(|(method, count)| {
            FlatRow::from([
                ("MethodName".into(), json!(method)),
                ("InstanceCount".into(), json!(count)),
            ])
        })
        .collect::<Vec<_>>();
    let write_result = if let Some(path) = &cli.output_csv {
        write_flat_csv(path, HEADERS, &output)
    } else {
        write_flat_stdout(HEADERS, &output)
    };
    if let Err(e) = write_result {
        print_error(&e.to_string());
        return ExitCode::FAILURE;
    }
    let unsupported = results.iter().filter(|r| r.error == UNSUPPORTED).count();
    let errors = results
        .iter()
        .filter(|r| !r.error.is_empty() && r.error != UNSUPPORTED)
        .map(|r| (Some(r.ip.clone()), Some(r.name.clone()), r.error.clone()))
        .collect::<Vec<_>>();
    let ok = results.len() - unsupported - errors.len();
    let dest = cli
        .output_csv
        .as_ref()
        .map(|p| format!("; wrote {p}"))
        .unwrap_or_default();
    print_status(&format!("Checked {} device(s): {ok} ok, {unsupported} unsupported, {} error(s); {} distinct method(s){dest}", results.len(), errors.len(), tally.len()));
    print_device_errors(&errors);
    ExitCode::SUCCESS
}
