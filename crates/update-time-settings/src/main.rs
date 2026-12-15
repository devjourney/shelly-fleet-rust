use clap::{error::ErrorKind, CommandFactory, Parser};
use serde_json::Value;
use shelly_common::cli::FleetArgs;
use shelly_common::concurrency::gather_limited;
use shelly_common::constants::DEFAULT_RPC_CONCURRENCY;
use shelly_common::csvio::write_flat_stdout;
use shelly_common::json_utils::{py_repr_value, py_value};
use shelly_common::output::{
    flat_device_errors, format_device_label, print_device_errors, print_error, print_status,
    sanitize_terminal_text, vlog,
};
use shelly_common::targets::load_target_devices;
use shelly_common::time_settings::{
    list_timezones, update_device_time_settings, TimezoneCache, TIME_UNSUPPORTED_ERROR,
};
use std::process::ExitCode;

const HEADERS: &[&str] = &[
    "ip",
    "name",
    "tz_before",
    "tz_after",
    "lat_before",
    "lat_after",
    "lon_before",
    "lon_after",
    "sntp_server_before",
    "sntp_server_after",
    "set_called",
    "changed",
    "restart_required",
    "auth_required",
    "error",
];

#[derive(Parser)]
#[command(
    name = "update-time-settings",
    version,
    about = "Audit or standardize timezone, coordinates, and SNTP server using Sys.GetConfig and Sys.SetConfig."
)]
struct Cli {
    #[command(flatten)]
    common: FleetArgs,
    /// IANA timezone name validated via Shelly.ListTimezones
    #[arg(long)]
    tz: Option<String>,
    /// Location latitude in degrees (-90 to 90)
    #[arg(long, allow_negative_numbers = true)]
    lat: Option<f64>,
    /// Location longitude in degrees (-180 to 180)
    #[arg(long, allow_negative_numbers = true)]
    lon: Option<f64>,
    /// SNTP/NTP server hostname or IP (empty string to disable)
    #[arg(long)]
    sntp_server: Option<String>,
    /// Print supported timezone names to stdout and exit
    #[arg(long)]
    list_timezones: bool,
}

fn validate(cli: &Cli) {
    let error = if cli
        .lat
        .is_some_and(|v| v.is_nan() || !(-90.0..=90.0).contains(&v))
    {
        Some("--lat must be between -90 and 90")
    } else if cli
        .lon
        .is_some_and(|v| v.is_nan() || !(-180.0..=180.0).contains(&v))
    {
        Some("--lon must be between -180 and 180")
    } else if cli.list_timezones
        && (cli.tz.is_some() || cli.lat.is_some() || cli.lon.is_some() || cli.sntp_server.is_some())
    {
        Some("--list-timezones cannot be combined with --tz, --lat, --lon, or --sntp-server")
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
    let audit =
        cli.tz.is_none() && cli.lat.is_none() && cli.lon.is_none() && cli.sntp_server.is_none();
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
        if !cli.list_timezones {
            if let Err(e) = write_flat_stdout(HEADERS, &[]) {
                print_error(&e.to_string());
                return ExitCode::FAILURE;
            }
        }
        print_status(&format!("No devices found in {}", cli.common.target));
        return ExitCode::SUCCESS;
    }
    if cli.list_timezones {
        return match list_timezones(&client, &rows).await {
            Ok((list, label)) => {
                for timezone in &list {
                    println!("{}", sanitize_terminal_text(timezone));
                }
                print_status(&format!(
                    "Listed {} supported timezone(s) from {label}",
                    list.len()
                ));
                ExitCode::SUCCESS
            }
            Err(error) => {
                print_error(&format!("Could not list timezones ({error})"));
                ExitCode::FAILURE
            }
        };
    }
    let cache = TimezoneCache::default();
    let total = rows.len();
    let results = gather_limited(
        rows.into_iter().enumerate(),
        DEFAULT_RPC_CONCURRENCY,
        |(index, row)| {
            let client = &client;
            let cache = &cache;
            let tz = cli.tz.clone();
            let sntp_server = cli.sntp_server.clone();
            async move {
                let result = update_device_time_settings(
                    client,
                    &row,
                    cache,
                    tz.as_deref(),
                    cli.lat,
                    cli.lon,
                    sntp_server.as_deref(),
                )
                .await;
                let label = format_device_label(
                    result.get("ip").and_then(Value::as_str),
                    result.get("name").and_then(Value::as_str),
                );
                let error = result.get("error").and_then(Value::as_str).unwrap_or("");
                if error == TIME_UNSUPPORTED_ERROR {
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
                    let state = if audit {
                        "ok"
                    } else if result.get("changed").and_then(Value::as_bool) == Some(true) {
                        "updated"
                    } else {
                        "unchanged"
                    };
                    vlog(
                        client.verbose,
                        &format!(
                            "[{}/{}] {label}: {state} (tz={}, lat={}, lon={}, sntp={})",
                            index + 1,
                            total,
                            py_repr_value(result.get("tz_after")),
                            py_value(result.get("lat_after")),
                            py_value(result.get("lon_after")),
                            py_repr_value(result.get("sntp_server_after"))
                        ),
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
    let unsupported = results
        .iter()
        .filter(|r| r.get("error").and_then(Value::as_str) == Some(TIME_UNSUPPORTED_ERROR))
        .count();
    let errors = flat_device_errors(&results, TIME_UNSUPPORTED_ERROR);
    if audit {
        let ok = results.len() - unsupported - errors.len();
        print_status(&format!(
            "Checked {} device(s): {ok} ok, {unsupported} unsupported, {} error(s)",
            results.len(),
            errors.len()
        ));
    } else {
        let changed = results
            .iter()
            .filter(|r| {
                r.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty()
                    && r.get("changed").and_then(Value::as_bool) == Some(true)
            })
            .count();
        let unchanged = results
            .iter()
            .filter(|r| {
                r.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty()
                    && r.get("changed").and_then(Value::as_bool) != Some(true)
            })
            .count();
        let restarts = results
            .iter()
            .filter(|r| {
                r.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty()
                    && r.get("restart_required").and_then(Value::as_bool) == Some(true)
            })
            .count();
        let note = if restarts > 0 {
            format!(" ({restarts} restart required)")
        } else {
            String::new()
        };
        print_status(&format!("Checked {} device(s): {changed} updated{note}, {unchanged} unchanged, {unsupported} unsupported, {} error(s)", results.len(), errors.len()));
    }
    print_device_errors(&errors);
    ExitCode::SUCCESS
}
