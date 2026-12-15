use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{error::ErrorKind, CommandFactory, Parser};
use serde_json::{json, Value};
use shelly_common::backup::{
    build_backup_filename, download_backup_chunks, ensure_safe_backup_output_path,
    fetch_device_metadata, required_methods, resolve_device_ip, validate_backup_zip,
    wait_for_post_reboot_backup,
};
use shelly_common::cli::{
    parse_non_negative_duration_secs, parse_positive_duration_secs, DeviceArgs,
};
use shelly_common::configuration::RebootOptions;
use shelly_common::constants::*;
use shelly_common::output::{format_device_label, print_error, print_status};
use shelly_common::rpc::{
    extract_rpc_error_detail, fetch_supported_methods, is_v2_or_newer_firmware,
};
use shelly_common::targets::resolve_single_device_host;

#[derive(Parser)]
#[command(
    name = "backup-device",
    version,
    about = "Create, generate via reboot, and download a configuration backup archive from a single Gen2+ Shelly device."
)]
struct Cli {
    #[command(flatten)]
    common: DeviceArgs,
    /// Directory path where the backup .zip file will be saved
    output_dir: PathBuf,
    /// Request an AES-128 encrypted backup at rest and save its key alongside the archive (note: over http://, the device returns the key in plaintext in transit; use https:// on untrusted networks)
    #[arg(long)]
    encrypt: bool,
    #[arg(long, default_value_t = DEFAULT_BACKUP_REBOOT_DELAY_MS)]
    reboot_delay_ms: u64,
    #[arg(long, default_value_t = DEFAULT_BACKUP_INITIAL_WAIT, value_parser = parse_non_negative_duration_secs)]
    reboot_initial_wait: f64,
    #[arg(long, default_value_t = DEFAULT_BACKUP_POLL_INTERVAL, value_parser = parse_positive_duration_secs)]
    reboot_poll_interval: f64,
    #[arg(long, default_value_t = DEFAULT_BACKUP_WAIT_TIMEOUT, value_parser = parse_positive_duration_secs)]
    reboot_wait_timeout: f64,
    #[arg(long, default_value_t = DEFAULT_BACKUP_CHUNK_SIZE)]
    chunk_size: usize,
}

fn validate(cli: &Cli) {
    let error = if cli.chunk_size == 0 || cli.chunk_size > MAX_BACKUP_CHUNK_SIZE {
        Some("--chunk-size must be between 1 and 1048576")
    } else if !cli.reboot_poll_interval.is_finite() || cli.reboot_poll_interval <= 0.0 {
        Some("--reboot-poll-interval must be > 0")
    } else if !cli.reboot_wait_timeout.is_finite() || cli.reboot_wait_timeout <= 0.0 {
        Some("--reboot-wait-timeout must be > 0")
    } else if !cli.reboot_initial_wait.is_finite() || cli.reboot_initial_wait < 0.0 {
        Some("--reboot-initial-wait must be >= 0")
    } else {
        None
    };
    if let Some(error) = error {
        Cli::command()
            .error(ErrorKind::ValueValidation, error)
            .exit();
    }
}

async fn backup(cli: &Cli) -> Result<PathBuf, String> {
    let resolved = resolve_single_device_host(&cli.common.target, cli.common.verbose)
        .await
        .map_err(|e| e.to_string())?;
    let host = resolved.connect_host;
    std::fs::create_dir_all(&cli.output_dir).map_err(|e| {
        format!(
            "Failed to create output directory '{}': {e}",
            cli.output_dir.display()
        )
    })?;
    let client = cli.common.rpc_client()?;
    print_status(&format!("Connecting to {host}..."));
    let metadata = fetch_device_metadata(&client, &host).await?;
    let nonce = is_v2_or_newer_firmware(&metadata.version);
    let device_ip = resolve_device_ip(&client, &host, nonce).await;
    print_status(&format!(
        "Identified device {} (fw={})",
        format_device_label(Some(&device_ip), Some(&metadata.friendly_name)),
        if metadata.version.is_empty() {
            "unknown"
        } else {
            &metadata.version
        }
    ));

    let (methods, _, error) = fetch_supported_methods(&client, &host, "", nonce).await;
    if !error.is_empty() {
        return Err(error);
    }
    let methods = methods.unwrap_or_default();
    let missing = required_methods(
        &methods,
        &["Sys.CreateBackup", "Sys.DownloadBackup", "Shelly.Reboot"],
    );
    if !missing.is_empty() {
        return Err(format!("Backup RPCs ({}) are not supported on this device/firmware (fw={}); Shelly firmware 2.0+ is required", missing.join(", "), if metadata.version.is_empty() { "unknown" } else { &metadata.version }));
    }
    let pre_status = client.get(&host, RPC_SYS_GET_STATUS_PATH, nonce).await;
    if !pre_status.error.is_empty() {
        return Err(format!(
            "Sys.GetStatus failed: {}",
            extract_rpc_error_detail(&pre_status)
        ));
    }
    let empty = json!({});
    let status = pre_status.payload.as_ref().unwrap_or(&empty);
    let previous_created = status.get("backup").and_then(|b| b.get("created")).cloned();
    let previous_uptime = status.get("uptime").and_then(Value::as_f64);

    let create_path = if cli.encrypt {
        format!("{RPC_SYS_CREATE_BACKUP_PATH}?encrypt=true")
    } else {
        RPC_SYS_CREATE_BACKUP_PATH.to_string()
    };
    print_status("Requesting backup via Sys.CreateBackup...");
    let created = client.get(&host, &create_path, nonce).await;
    if !created.error.is_empty() {
        return Err(format!(
            "Sys.CreateBackup failed: {}",
            extract_rpc_error_detail(&created)
        ));
    }
    let encryption_key = if cli.encrypt {
        let key = created
            .payload
            .as_ref()
            .and_then(|p| p.get("key"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if key.is_empty() {
            return Err(
                "Encrypted backup was requested, but Sys.CreateBackup did not return a 'key'"
                    .into(),
            );
        }
        Some(key.to_string())
    } else {
        None
    };

    let reboot_path = format!("{RPC_SHELLY_REBOOT_PATH}?delay_ms={}", cli.reboot_delay_ms);
    print_status(&format!(
        "Rebooting device via Shelly.Reboot (delay_ms={})...",
        cli.reboot_delay_ms
    ));
    let rebooted = client.get(&host, &reboot_path, nonce).await;
    if !rebooted.error.is_empty() {
        return Err(format!(
            "Shelly.Reboot failed: {}",
            extract_rpc_error_detail(&rebooted)
        ));
    }
    client.reset_auth(&host);
    print_status("Waiting for device to reboot and generate backup...");
    let options = RebootOptions {
        delay_ms: cli.reboot_delay_ms,
        initial_wait: cli.reboot_initial_wait,
        poll_interval: cli.reboot_poll_interval,
        wait_timeout: cli.reboot_wait_timeout,
    };
    wait_for_post_reboot_backup(
        &client,
        &host,
        nonce,
        previous_created,
        previous_uptime,
        options,
    )
    .await?;
    print_status("Downloading backup chunks via Sys.DownloadBackup...");
    let archive = download_backup_chunks(&client, &host, nonce, cli.chunk_size).await?;
    validate_backup_zip(&archive)?;

    let filename = build_backup_filename(&device_ip, &metadata.friendly_name, &metadata.version);
    let path = ensure_safe_backup_output_path(&cli.output_dir, &filename)?;
    std::fs::write(&path, archive)
        .map_err(|e| format!("Failed to save backup '{}': {e}", path.display()))?;
    if let Some(key) = encryption_key {
        let key_path = PathBuf::from(format!("{}.key", path.display()));
        write_key_file(&key_path, &key)?;
        print_status(&format!("Saved encryption key to {}", key_path.display()));
    }
    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    print_status(&format!(
        "Saved backup to {} ({size} bytes)",
        path.display()
    ));
    Ok(path)
}

#[cfg(unix)]
fn write_key_file(path: &Path, key: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| std::io::Write::write_all(&mut file, format!("{key}\n").as_bytes()))
        .map_err(|e| format!("Failed to save encryption key '{}': {e}", path.display()))
}

#[cfg(not(unix))]
fn write_key_file(path: &Path, key: &str) -> Result<(), String> {
    std::fs::write(path, format!("{key}\n"))
        .map_err(|e| format!("Failed to save encryption key '{}': {e}", path.display()))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    validate(&cli);
    match backup(&cli).await {
        Ok(path) => {
            println!("{}", path.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            print_error(&error);
            ExitCode::FAILURE
        }
    }
}
