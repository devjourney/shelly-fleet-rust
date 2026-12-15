use std::path::PathBuf;
use std::process::ExitCode;

use clap::{error::ErrorKind, CommandFactory, Parser};
use serde_json::{json, Map, Value};
use shelly_common::backup::{
    fetch_target_shelly_info, inspect_local_backup, required_methods, sha256_hex,
    upload_backup_archive, verify_backup_compatibility,
};
use shelly_common::cli::{
    parse_non_negative_duration_secs, parse_positive_duration_secs, seconds, DeviceArgs,
};
use shelly_common::constants::*;
use shelly_common::output::{format_device_label, print_error, print_status, vlog};
use shelly_common::rpc::{
    extract_rpc_error_detail, fetch_supported_methods, is_v2_or_newer_firmware, RpcClient,
};
use shelly_common::targets::resolve_single_device_host;
use tokio::time::{sleep, Instant};

#[derive(Parser)]
#[command(
    name = "restore-device",
    version,
    about = "Validate, upload, and restore a Shelly Gen2+ backup .zip archive to a target device."
)]
struct Cli {
    #[command(flatten)]
    common: DeviceArgs,
    /// Path to the backup .zip archive (<backup_zip>.key is inferred when encrypted)
    backup_zip: PathBuf,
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

async fn wait_for_post_restore_online(
    client: &RpcClient,
    host: &str,
    nonce: bool,
    previous_uptime: Option<f64>,
    initial_wait: f64,
    poll_interval: f64,
    wait_timeout: f64,
) -> Result<Map<String, Value>, String> {
    if initial_wait > 0.0 {
        vlog(
            client.verbose,
            &format!("Waiting {initial_wait:.1}s for device to wipe, restore, and reboot..."),
        );
        sleep(seconds(initial_wait)).await;
    }
    let deadline = Instant::now() + seconds(wait_timeout);
    let mut last_error = String::new();
    while Instant::now() < deadline {
        let shelly = client.get_quiet(host, SHELLY_DISCOVERY_PATH, false).await;
        let info = shelly.payload.as_ref().and_then(Value::as_object).cloned();
        if !shelly.error.is_empty() || info.is_none() {
            last_error = if shelly.error.is_empty() {
                "invalid /shelly response".into()
            } else {
                extract_rpc_error_detail(&shelly)
            };
            vlog(
                client.verbose,
                &format!("Device not back online yet ({last_error}); retrying..."),
            );
            sleep(seconds(poll_interval)).await;
            continue;
        }
        let status = client.get_quiet(host, RPC_SYS_GET_STATUS_PATH, nonce).await;
        if !status.error.is_empty() {
            if status.status_code == Some(401) {
                print_status("Note: Device is back online, but restored credentials differ from supplied password.");
                return Ok(info.unwrap());
            }
            last_error = extract_rpc_error_detail(&status);
            vlog(
                client.verbose,
                &format!("Sys.GetStatus not ready yet ({last_error}); retrying..."),
            );
            sleep(seconds(poll_interval)).await;
            continue;
        }
        let uptime = status
            .payload
            .as_ref()
            .and_then(|p| p.get("uptime"))
            .and_then(Value::as_f64);
        if previous_uptime.is_some_and(|old| old > 20.0)
            && uptime.is_some_and(|new| new >= previous_uptime.unwrap())
        {
            last_error = format!(
                "device uptime ({}s) has not reset from pre-restore ({}s) yet",
                status.payload.as_ref().unwrap().get("uptime").unwrap(),
                previous_uptime.unwrap()
            );
            vlog(client.verbose, &format!("{last_error}; retrying..."));
            sleep(seconds(poll_interval)).await;
            continue;
        }
        return Ok(info.unwrap());
    }
    let detail = if last_error.is_empty() {
        String::new()
    } else {
        format!(" ({last_error})")
    };
    Err(format!(
        "Timed out after {wait_timeout:.0}s waiting for device after restore{detail}"
    ))
}

async fn reconcile_auth_domain(
    client: &RpcClient,
    host: &str,
    info: Map<String, Value>,
    nonce: bool,
) -> Result<(Map<String, Value>, bool), String> {
    let device_id = info
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let auth_enabled = info
        .get("auth_en")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let auth_domain = info
        .get("auth_domain")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if !auth_enabled || device_id.is_empty() || auth_domain.is_empty() || auth_domain == device_id {
        return Ok((info, false));
    }
    print_status(&format!("Detected cross-device auth_domain mismatch (auth_domain='{auth_domain}' != id='{device_id}'); re-keying authentication realm via Shelly.SetAuth..."));
    let Some(password) = client.password.as_deref().filter(|p| !p.is_empty()) else {
        return Err(format!("Restored device has auth_domain='{auth_domain}' != id='{device_id}', but no --password or SHELLY_PWD is available to re-key Shelly.SetAuth"));
    };
    let ha1 = sha256_hex(&format!("{SHELLY_AUTH_USER}:{device_id}:{password}"));
    let body = json!({"user": SHELLY_AUTH_USER, "realm": device_id, "ha1": ha1});
    let result = client
        .post(host, RPC_SHELLY_SET_AUTH_PATH, &body, nonce)
        .await;
    if !result.error.is_empty() {
        if result.status_code == Some(401) {
            return Err(format!("Restored backup has auth_domain='{auth_domain}' != id='{device_id}', and supplied --password / SHELLY_PWD was rejected when calling Shelly.SetAuth"));
        }
        return Err(format!(
            "Shelly.SetAuth failed while updating auth_domain: {}",
            extract_rpc_error_detail(&result)
        ));
    }
    client.reset_auth(host);
    let refreshed = fetch_target_shelly_info(client, host).await?;
    let updated = refreshed
        .get("auth_domain")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if updated != device_id {
        return Err(format!("Shelly.SetAuth completed, but /shelly still reports auth_domain='{updated}' (expected '{device_id}')"));
    }
    let verify = client.get(host, RPC_SYS_GET_STATUS_PATH, nonce).await;
    if !verify.error.is_empty() {
        return Err(format!(
            "Failed to verify authenticated RPC access after Shelly.SetAuth: {}",
            extract_rpc_error_detail(&verify)
        ));
    }
    print_status(&format!(
        "Updated auth_domain to match target device id '{device_id}'"
    ));
    Ok((refreshed, true))
}

struct RestoreSummary {
    host: String,
    backup_zip: String,
    restored_name: String,
}

async fn restore(cli: &Cli) -> Result<RestoreSummary, String> {
    let bundle = inspect_local_backup(&cli.backup_zip)?;
    let manifest_value = |key: &str, default: &str| {
        bundle
            .manifest
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or(default)
            .trim()
            .to_string()
    };
    let manifest_name = manifest_value("device_name", "");
    let manifest_model = manifest_value("model", "unknown");
    let manifest_app = manifest_value("app_name", "unknown");
    let manifest_fw = manifest_value("fw_ver", "unknown");
    let encryption = if bundle.encrypted {
        format!("encrypted (key: {})", bundle.key_path.display())
    } else {
        "unencrypted".into()
    };
    print_status(&format!("Validated local backup '{}' ({} bytes, {encryption}; source name='{manifest_name}', model={manifest_model}, app={manifest_app}, fw={manifest_fw})", bundle.zip_path.display(), bundle.archive_bytes.len()));

    let resolved = resolve_single_device_host(&cli.common.target, cli.common.verbose)
        .await
        .map_err(|e| e.to_string())?;
    let host = resolved.connect_host;
    let client = cli.common.rpc_client()?;
    print_status(&format!("Connecting to target device {host}..."));
    let target_info = fetch_target_shelly_info(&client, &host).await?;
    verify_backup_compatibility(&bundle.manifest, &target_info, "pre-upload")?;
    let target_id = target_info
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let target_version = target_info
        .get("ver")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let target_name = target_info
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&target_id)
        .trim()
        .to_string();
    let nonce = is_v2_or_newer_firmware(&target_version);
    let password = client.password.clone().unwrap_or_default();
    if bundle.has_auth {
        if password.is_empty() {
            return Err("Backup archive has authentication enabled ('passwd256' present); provide --password or set SHELLY_PWD so post-restore access and cross-device auth_domain re-keying can succeed".into());
        }
        if let (Some(realm), Some(ha1)) = (&bundle.source_auth_realm, &bundle.source_auth_ha1) {
            if !target_id.is_empty() && realm != &target_id {
                let expected = sha256_hex(&format!("{SHELLY_AUTH_USER}:{realm}:{password}"));
                if !expected.eq_ignore_ascii_case(ha1) {
                    return Err(format!("Cross-device restore detected (source='{realm}', target='{target_id}'), and supplied password does not match the backup's authentication credentials; aborting to prevent Web UI lockout"));
                }
            }
        }
    }
    print_status(&format!(
        "Target device {} is compatible (model={}, app={}, fw={target_version})",
        format_device_label(Some(&host), Some(&target_name)),
        target_info
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or(""),
        target_info.get("app").and_then(Value::as_str).unwrap_or("")
    ));

    let (methods, _, error) = fetch_supported_methods(&client, &host, "", nonce).await;
    if !error.is_empty() {
        return Err(error);
    }
    let methods = methods.unwrap_or_default();
    let mut required = vec!["Sys.UploadBackup", "Sys.RestoreBackup"];
    if bundle.has_auth
        && bundle
            .source_auth_realm
            .as_ref()
            .is_some_and(|realm| !target_id.is_empty() && realm != &target_id)
    {
        required.push("Shelly.SetAuth");
    }
    let missing = required_methods(&methods, &required);
    if !missing.is_empty() {
        return Err(format!("Restore RPCs ({}) are not supported on target device/firmware (fw={}); Shelly firmware 2.0+ is required", missing.join(", "), if target_version.is_empty() { "unknown" } else { &target_version }));
    }
    let pre_status = client.get(&host, RPC_SYS_GET_STATUS_PATH, nonce).await;
    if !pre_status.error.is_empty() {
        return Err(format!(
            "Sys.GetStatus failed: {}",
            extract_rpc_error_detail(&pre_status)
        ));
    }
    let previous_uptime = pre_status
        .payload
        .as_ref()
        .and_then(|p| p.get("uptime"))
        .and_then(Value::as_f64);

    print_status(&format!(
        "Uploading backup archive via Sys.UploadBackup ({} bytes)...",
        bundle.archive_bytes.len()
    ));
    let uploaded_manifest =
        upload_backup_archive(&client, &host, &bundle.archive_bytes, cli.chunk_size, nonce).await?;
    verify_backup_compatibility(&uploaded_manifest, &target_info, "post-upload")?;
    let server_requires_key = uploaded_manifest
        .get("encrypt")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if server_requires_key && bundle.decryption_key.is_none() {
        return Err(format!(
            "Device reported uploaded archive as encrypted, but key file '{}' was not loaded",
            bundle.key_path.display()
        ));
    }
    let restore_body = if server_requires_key || bundle.encrypted {
        json!({"key": bundle.decryption_key})
    } else {
        json!({})
    };
    print_status("Triggering Sys.RestoreBackup (device will reboot immediately)...");
    let restored = client
        .post(&host, RPC_SYS_RESTORE_BACKUP_PATH, &restore_body, nonce)
        .await;
    if !restored.error.is_empty() {
        if restored.transport_error {
            vlog(
                client.verbose,
                "Connection closed by device during Sys.RestoreBackup (expected immediate reboot).",
            );
        } else {
            return Err(format!(
                "Sys.RestoreBackup failed: {}",
                extract_rpc_error_detail(&restored)
            ));
        }
    }
    client.reset_auth(&host);
    print_status("Waiting for device to complete restoration and come back online...");
    let mut post_info = wait_for_post_restore_online(
        &client,
        &host,
        nonce,
        previous_uptime,
        cli.reboot_initial_wait,
        cli.reboot_poll_interval,
        cli.reboot_wait_timeout,
    )
    .await?;
    let (refreshed, _) = reconcile_auth_domain(&client, &host, post_info, nonce).await?;
    post_info = refreshed;
    let mut restored_name = post_info
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if restored_name.trim().is_empty() {
        let config = client.get(&host, RPC_SYS_GET_CONFIG_PATH, nonce).await;
        if config.error.is_empty() {
            restored_name = config
                .payload
                .as_ref()
                .and_then(|p| p.get("device"))
                .and_then(|d| d.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
        }
    }
    if restored_name.is_empty() {
        restored_name = post_info
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
    }
    print_status(&format!(
        "Restore complete on {}: model={}, fw={}",
        format_device_label(Some(&host), Some(&restored_name)),
        post_info.get("model").and_then(Value::as_str).unwrap_or(""),
        post_info.get("ver").and_then(Value::as_str).unwrap_or("")
    ));
    Ok(RestoreSummary {
        host,
        backup_zip: bundle.zip_path.display().to_string(),
        restored_name,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    validate(&cli);
    match restore(&cli).await {
        Ok(summary) => {
            println!(
                "{}: restored {} (name={})",
                summary.host,
                summary.backup_zip,
                shelly_common::json_utils::py_repr(&summary.restored_name)
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            print_error(&error);
            ExitCode::FAILURE
        }
    }
}
