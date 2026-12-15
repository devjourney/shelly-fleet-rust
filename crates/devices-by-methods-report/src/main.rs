use clap::{error::ErrorKind, CommandFactory, Parser};
use serde_json::{json, Map, Value};
use shelly_common::cli::FleetArgs;
use shelly_common::concurrency::gather_limited;
use shelly_common::constants::{DEFAULT_RPC_CONCURRENCY, DEVICE_HEADERS};
use shelly_common::csvio::{write_flat_csv, write_flat_stdout};
use shelly_common::output::{
    format_device_label, print_device_errors, print_error, print_status, vlog,
};
use shelly_common::rpc::{fetch_supported_methods, has_rpc_method, is_v2_or_newer_firmware};
use shelly_common::targets::{load_target_devices, row_value};
use shelly_common::types::{CsvRow, FlatRow};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const UNSUPPORTED: &str = "Shelly.ListMethods not supported";
type Cache = BTreeMap<String, Value>;

#[derive(Parser)]
#[command(
    name = "devices-by-methods-report",
    version,
    about = "List devices implementing a given RPC method, optionally using a JSON Shelly.ListMethods cache."
)]
struct Cli {
    #[command(flatten)]
    common: FleetArgs,
    /// RPC method name to match case-insensitively
    method: String,
    /// Output CSV file (writes to stdout if omitted)
    output_csv: Option<String>,
    /// JSON file used to read and save per-device method results
    #[arg(long, value_name = "PATH")]
    cache: Option<PathBuf>,
    /// Re-query devices even when present in the cache
    #[arg(long)]
    refresh_cache: bool,
}

struct CheckResult {
    row: FlatRow,
    ip: String,
    name: String,
    matched: bool,
    from_cache: bool,
    methods: Option<HashSet<String>>,
    error: String,
}

fn load_cache(path: &Path, verbose: bool) -> Result<Cache, String> {
    if !path.exists() {
        vlog(
            verbose,
            &format!(
                "Cache file {} does not exist yet; will query live and create it",
                path.display()
            ),
        );
        return Ok(Cache::new());
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read methods cache {}: {e}", path.display()))?;
    let raw = serde_json::from_str::<Value>(&text)
        .map_err(|e| format!("Failed to read methods cache {}: {e}", path.display()))?;
    let object = raw.as_object().ok_or_else(|| {
        format!(
            "Invalid methods cache format in {}: expected a JSON object",
            path.display()
        )
    })?;
    let mut cache = Cache::new();
    for (ip, entry) in object {
        if entry.is_object()
            && entry
                .get("methods")
                .and_then(Value::as_array)
                .is_some_and(|methods| methods.iter().all(Value::is_string))
        {
            cache.insert(ip.clone(), entry.clone());
        }
    }
    vlog(
        verbose,
        &format!(
            "Loaded {} cached device entry(ies) from {}",
            cache.len(),
            path.display()
        ),
    );
    Ok(cache)
}

fn cached_methods(
    cache: &Cache,
    ip: &str,
    version: &str,
    refresh: bool,
) -> Option<HashSet<String>> {
    if refresh {
        return None;
    }
    let entry = cache.get(ip)?;
    let cached_version = entry
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !version.is_empty() && !cached_version.is_empty() && cached_version != version {
        return None;
    }
    entry
        .get("methods")
        .and_then(Value::as_array)
        .map(|methods| {
            methods
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
}

fn normalized(row: &CsvRow) -> FlatRow {
    DEVICE_HEADERS
        .iter()
        .map(|key| ((*key).to_string(), json!(row_value(row, key).trim())))
        .collect()
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut cli = Cli::parse();
    cli.method = cli.method.trim().to_string();
    if cli.method.is_empty() {
        Cli::command()
            .error(ErrorKind::ValueValidation, "method cannot be empty")
            .exit();
    }
    let mut cache = match cli
        .cache
        .as_deref()
        .map(|path| load_cache(path, cli.common.verbose))
        .transpose()
    {
        Ok(cache) => cache,
        Err(error) => {
            print_error(&error);
            return ExitCode::FAILURE;
        }
    };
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
    let write_rows = |rows: &[FlatRow]| -> std::io::Result<()> {
        if let Some(path) = &cli.output_csv {
            write_flat_csv(path, &DEVICE_HEADERS, rows)
        } else {
            write_flat_stdout(&DEVICE_HEADERS, rows)
        }
    };
    if rows.is_empty() {
        if let Err(e) = write_rows(&[]) {
            print_error(&e.to_string());
            return ExitCode::FAILURE;
        }
        print_status(&format!("No devices found in {}", cli.common.target));
        return ExitCode::SUCCESS;
    }
    let total = rows.len();
    let method = cli.method.clone();
    let shared_cache = cache.clone();
    let results = gather_limited(
        rows.into_iter().enumerate(),
        DEFAULT_RPC_CONCURRENCY,
        |(index, row)| {
            let client = &client;
            let method = method.clone();
            let cache = shared_cache.clone();
            async move {
                let normalized = normalized(&row);
                let ip = row_value(&row, "ip").trim().to_string();
                let name = row_value(&row, "name").trim().to_string();
                let version = row_value(&row, "version").trim();
                let mut result = CheckResult {
                    row: normalized,
                    ip,
                    name,
                    matched: false,
                    from_cache: false,
                    methods: None,
                    error: String::new(),
                };
                if result.ip.is_empty() {
                    result.error = "missing ip".into();
                } else if let Some(methods) = cache
                    .as_ref()
                    .and_then(|cache| cached_methods(cache, &result.ip, version, cli.refresh_cache))
                {
                    result.from_cache = true;
                    if methods.is_empty() {
                        result.error = UNSUPPORTED.into();
                    } else {
                        result.matched = has_rpc_method(&methods, &method);
                    }
                    result.methods = Some(methods);
                } else {
                    let nonce = is_v2_or_newer_firmware(version);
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
                        let methods = methods.unwrap_or_default();
                        if methods.is_empty() {
                            result.error = UNSUPPORTED.into();
                        } else {
                            result.matched = has_rpc_method(&methods, &method);
                        }
                        result.methods = Some(methods);
                    }
                }
                let label = format_device_label(Some(&result.ip), Some(&result.name));
                let source = if result.from_cache { " (cached)" } else { "" };
                if result.error == UNSUPPORTED {
                    vlog(
                        client.verbose,
                        &format!("[{}/{}] {label}: {UNSUPPORTED}{source}", index + 1, total),
                    );
                } else if !result.error.is_empty() {
                    vlog(
                        client.verbose,
                        &format!(
                            "[{}/{}] {label}: error ({}){source}",
                            index + 1,
                            total,
                            result.error
                        ),
                    );
                } else if result.matched {
                    vlog(
                        client.verbose,
                        &format!(
                            "[{}/{}] {label}: implements {method}{source}",
                            index + 1,
                            total
                        ),
                    );
                } else {
                    vlog(
                        client.verbose,
                        &format!(
                            "[{}/{}] {label}: does not implement {method}{source}",
                            index + 1,
                            total
                        ),
                    );
                }
                result
            }
        },
    )
    .await;

    if let (Some(cache), Some(path)) = (&mut cache, cli.cache.as_deref()) {
        let mut updated = false;
        for result in &results {
            if !result.from_cache && !result.ip.is_empty() {
                if let Some(methods) = &result.methods {
                    let mut methods = methods.iter().cloned().collect::<Vec<_>>();
                    methods.sort();
                    cache.insert(result.ip.clone(), json!({
                        "name": result.row.get("name").and_then(Value::as_str).unwrap_or(""),
                        "generation": result.row.get("generation").and_then(Value::as_str).unwrap_or(""),
                        "model_or_type": result.row.get("model_or_type").and_then(Value::as_str).unwrap_or(""),
                        "version": result.row.get("version").and_then(Value::as_str).unwrap_or(""),
                        "methods": methods,
                    }));
                    updated = true;
                }
            }
        }
        if updated || !path.exists() {
            let save = (|| -> Result<(), String> {
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                let mut object = Map::new();
                for (key, value) in cache.iter() {
                    object.insert(key.clone(), value.clone());
                }
                let text = serde_json::to_string_pretty(&Value::Object(object))
                    .map_err(|e| e.to_string())?
                    + "\n";
                std::fs::write(path, text).map_err(|e| e.to_string())
            })();
            if let Err(error) = save {
                print_error(&format!(
                    "Failed to write methods cache {}: {error}",
                    path.display()
                ));
            } else {
                vlog(
                    cli.common.verbose,
                    &format!(
                        "Saved {} device entry(ies) to cache {}",
                        cache.len(),
                        path.display()
                    ),
                );
            }
        }
    }
    let matched_rows = results
        .iter()
        .filter(|r| r.matched)
        .map(|r| r.row.clone())
        .collect::<Vec<_>>();
    if let Err(e) = write_rows(&matched_rows) {
        print_error(&e.to_string());
        return ExitCode::FAILURE;
    }
    let unsupported = results.iter().filter(|r| r.error == UNSUPPORTED).count();
    let errors = results
        .iter()
        .filter(|r| !r.error.is_empty() && r.error != UNSUPPORTED)
        .map(|r| (Some(r.ip.clone()), Some(r.name.clone()), r.error.clone()))
        .collect::<Vec<_>>();
    let not_matched = results.len() - matched_rows.len() - unsupported - errors.len();
    let cached = results.iter().filter(|r| r.from_cache).count();
    let cache_note = if cli.cache.is_some() {
        format!(", {cached} cached")
    } else {
        String::new()
    };
    let dest = cli
        .output_csv
        .as_ref()
        .map(|p| format!("; wrote {p}"))
        .unwrap_or_default();
    print_status(&format!("Checked {} device(s) for '{}': {} matched, {not_matched} not matched, {unsupported} unsupported, {} error(s){cache_note}{dest}", results.len(), cli.method, matched_rows.len(), errors.len()));
    print_device_errors(&errors);
    ExitCode::SUCCESS
}
