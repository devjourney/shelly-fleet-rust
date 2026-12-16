//! Backup archive validation, compatibility checks, and chunked transfer.

use std::io::{Cursor, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::Local;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::time::{sleep, Instant};
use zip::ZipArchive;

use crate::cli::seconds;
use crate::configuration::RebootOptions;
use crate::constants::*;
use crate::output::{print_status, vlog};
use crate::rpc::{extract_rpc_error_detail, has_rpc_method, is_v2_or_newer_firmware, RpcClient};
use crate::targets::{format_target_url, validate_connect_host};

pub type BackupResult<T> = Result<T, String>;

#[derive(Debug, Clone)]
pub struct DeviceMetadata {
    pub device_id: String,
    pub friendly_name: String,
    pub version: String,
    pub gen: Option<Value>,
}

fn truncate_component(value: &str, trim_chars: &[char], fallback: &str) -> String {
    let trimmed = value.trim_matches(trim_chars);
    let capped: String = trimmed
        .chars()
        .take(MAX_BACKUP_FILENAME_COMPONENT_CHARS)
        .collect();
    let final_trimmed = capped.trim_matches(trim_chars);
    if final_trimmed.is_empty() {
        fallback.into()
    } else {
        final_trimmed.into()
    }
}

fn encode_ip_for_filename(ip: &str) -> String {
    let cleaned = ip.split('%').next().unwrap_or(ip).trim();
    let mut encoded = String::new();
    let mut separator = false;
    for ch in cleaned.chars() {
        if ch == '.' || ch == ':' {
            if !separator {
                encoded.push('-');
            }
            separator = true;
        } else {
            encoded.push(if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch
            } else {
                '-'
            });
            separator = false;
        }
    }
    truncate_component(&encoded, &['-', ' '], "unknown-ip")
}

fn encode_name_for_filename(name: &str) -> String {
    let mut encoded = name.trim().replace(' ', "_");
    encoded = encoded
        .chars()
        .map(|ch| {
            if ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
            {
                '_'
            } else {
                ch
            }
        })
        .collect();
    truncate_component(&encoded, &['.', '_', ' '], "unnamed")
}

fn encode_firmware_for_filename(firmware: &str) -> String {
    let encoded: String = firmware
        .trim()
        .chars()
        .map(|ch| {
            if ch == '.' {
                '-'
            } else if ch == ' ' {
                '_'
            } else if ch.is_control()
                || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
            {
                '-'
            } else {
                ch
            }
        })
        .collect();
    truncate_component(&encoded, &['.', '_', '-', ' '], "unknown-firmware")
}

pub fn ensure_safe_backup_output_path(output_dir: &Path, filename: &str) -> BackupResult<PathBuf> {
    let mut components = Path::new(filename).components();
    if !matches!(components.next(), Some(std::path::Component::Normal(_)))
        || components.next().is_some()
    {
        return Err(format!("Refusing unsafe backup filename: {filename:?}"));
    }
    let path = output_dir.join(filename);
    if path.parent() != Some(output_dir) {
        return Err(format!(
            "Resolved backup path '{}' escaped output directory '{}'",
            path.display(),
            output_dir.display()
        ));
    }
    Ok(path)
}

pub fn build_backup_filename(ip: &str, name: &str, firmware: &str) -> String {
    build_backup_filename_at(
        ip,
        name,
        firmware,
        &Local::now().format("%Y%m%d-%H%M%S").to_string(),
    )
}

pub fn build_backup_filename_at(ip: &str, name: &str, firmware: &str, timestamp: &str) -> String {
    let safe_timestamp = encode_firmware_for_filename(timestamp);
    format!(
        "{safe_timestamp}_{}_{}_{}.zip",
        encode_ip_for_filename(ip),
        encode_name_for_filename(name),
        encode_firmware_for_filename(firmware),
    )
}

pub async fn fetch_device_metadata(client: &RpcClient, host: &str) -> BackupResult<DeviceMetadata> {
    let url = format_target_url(host, SHELLY_DISCOVERY_PATH)?;
    let result = client.get(host, SHELLY_DISCOVERY_PATH, false).await;
    if !result.error.is_empty() {
        return Err(format!(
            "Failed to query {url}: {}",
            extract_rpc_error_detail(&result)
        ));
    }
    let Some(info) = result.payload.as_ref().and_then(Value::as_object) else {
        return Err(format!("Unexpected response from {url}"));
    };
    if !info.contains_key("gen") && info.contains_key("type") {
        return Err(
            "Gen1 Shelly devices do not support Sys.CreateBackup / Sys.DownloadBackup".into(),
        );
    }
    if info
        .get("provision")
        .and_then(Value::as_str)
        .is_some_and(|state| matches!(state, "pending" | "confirmed"))
    {
        return Err(format!("Device provisioning state is '{}'; backup RPCs are only permitted once provisioning is 'complete' or 'locked'", info.get("provision").and_then(Value::as_str).unwrap()));
    }
    let version = info
        .get("ver")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let device_id = info
        .get("id")
        .or_else(|| info.get("mac"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let mut friendly_name = info
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if friendly_name.is_empty() {
        let config = client
            .get(
                host,
                RPC_SYS_GET_CONFIG_PATH,
                is_v2_or_newer_firmware(&version),
            )
            .await;
        if config.error.is_empty() {
            friendly_name = config
                .payload
                .as_ref()
                .and_then(|p| p.get("device"))
                .and_then(|d| d.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
        }
    }
    if friendly_name.is_empty() {
        friendly_name = if device_id.is_empty() {
            "unnamed".into()
        } else {
            device_id.clone()
        };
    }
    Ok(DeviceMetadata {
        device_id,
        friendly_name,
        version,
        gen: info.get("gen").cloned(),
    })
}

pub async fn resolve_device_ip(client: &RpcClient, host: &str, nonce: bool) -> String {
    let (host_only, lookup_port) = match validate_connect_host(host) {
        Ok(endpoint) => {
            let port = endpoint.port.unwrap_or(endpoint.scheme.default_port());
            (endpoint.host, port)
        }
        Err(_) => (host.to_string(), 80),
    };
    if let Ok(ip) = host_only.parse::<IpAddr>() {
        return ip.to_string();
    }
    if let Ok(addresses) = tokio::net::lookup_host((host_only.as_str(), lookup_port)).await {
        if let Some(ip) = addresses
            .into_iter()
            .find(|addr| addr.is_ipv4())
            .map(|addr| addr.ip().to_string())
        {
            return ip;
        }
    }
    let status = client.get(host, RPC_GET_STATUS_PATH, nonce).await;
    if status.error.is_empty() {
        if let Some(payload) = status.payload.as_ref() {
            for (section, key) in [("eth", "ip"), ("wifi", "sta_ip")] {
                if let Some(ip) = payload
                    .get(section)
                    .and_then(|s| s.get(key))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                {
                    return ip.to_string();
                }
            }
        }
    }
    if let Ok(addresses) = tokio::net::lookup_host((host_only.as_str(), lookup_port)).await {
        if let Some(ip) = addresses
            .into_iter()
            .next()
            .map(|addr| addr.ip().to_string())
        {
            return ip;
        }
    }
    host_only
}

pub async fn wait_for_post_reboot_backup(
    client: &RpcClient,
    host: &str,
    nonce: bool,
    previous_created: Option<Value>,
    previous_uptime: Option<f64>,
    options: RebootOptions,
) -> BackupResult<Map<String, Value>> {
    if options.initial_wait > 0.0 {
        vlog(
            client.verbose,
            &format!(
                "Waiting {:.1}s before polling post-reboot status...",
                options.initial_wait
            ),
        );
        sleep(seconds(options.initial_wait)).await;
    }
    let deadline = Instant::now() + seconds(options.wait_timeout);
    let mut last_error = String::new();
    while Instant::now() < deadline {
        let result = client.get_quiet(host, RPC_SYS_GET_STATUS_PATH, nonce).await;
        if !result.error.is_empty() {
            last_error = extract_rpc_error_detail(&result);
            vlog(
                client.verbose,
                &format!("Device not ready yet ({last_error}); retrying..."),
            );
            sleep(seconds(options.poll_interval)).await;
            continue;
        }
        let Some(status) = result.payload.as_ref().and_then(Value::as_object) else {
            last_error = "invalid Sys.GetStatus payload".into();
            sleep(seconds(options.poll_interval)).await;
            continue;
        };
        if status
            .get("restart_required")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            last_error = "device has not completed reboot yet (restart_required=true)".into();
            vlog(client.verbose, &format!("{last_error}; retrying..."));
            sleep(seconds(options.poll_interval)).await;
            continue;
        }
        if let Some(backup) = status.get("backup").and_then(Value::as_object) {
            if let Some(error) = backup
                .get("error")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                return Err(format!("Device failed to generate backup on boot: {error}"));
            }
            let created = backup.get("created");
            let has_backup = created.is_some()
                || backup
                    .get("href")
                    .and_then(Value::as_str)
                    .is_some_and(|v| !v.is_empty());
            if has_backup {
                let same_created =
                    previous_created.is_some() && created == previous_created.as_ref();
                let uptime = status.get("uptime").and_then(Value::as_f64);
                let uptime_not_reset = match (uptime, previous_uptime) {
                    (Some(new), Some(old)) => new >= old,
                    _ => false,
                };
                if same_created && uptime_not_reset {
                    last_error = "waiting for new backup timestamp after reboot".into();
                } else {
                    return Ok(backup.clone());
                }
            } else {
                last_error = "Sys.GetStatus backup object is still empty after reboot".into();
            }
        } else {
            last_error = "Sys.GetStatus did not report a backup object".into();
        }
        vlog(
            client.verbose,
            &format!("Post-reboot check pending ({last_error}); retrying..."),
        );
        sleep(seconds(options.poll_interval)).await;
    }
    let detail = if last_error.is_empty() {
        String::new()
    } else {
        format!(" ({last_error})")
    };
    Err(format!(
        "Timed out after {:.0}s waiting for device reboot and backup readiness{detail}",
        options.wait_timeout
    ))
}

pub async fn download_backup_chunks(
    client: &RpcClient,
    host: &str,
    nonce: bool,
    chunk_size: usize,
) -> BackupResult<Vec<u8>> {
    let mut offset = 0usize;
    let mut archive = Vec::new();
    loop {
        let path = format!("{RPC_SYS_DOWNLOAD_BACKUP_PATH}?offset={offset}&len={chunk_size}");
        let mut result = None;
        for attempt in 1..=3 {
            let current = client.get_quiet(host, &path, nonce).await;
            if current.error.is_empty() {
                result = Some(current);
                break;
            }
            if attempt < 3 {
                vlog(client.verbose, &format!("Chunk download at offset={offset} failed (attempt {attempt}/3: {}); retrying...", extract_rpc_error_detail(&current)));
                sleep(seconds(1.5 * attempt as f64)).await;
            }
            result = Some(current);
        }
        let result = result.unwrap();
        if !result.error.is_empty() {
            return Err(format!(
                "Sys.DownloadBackup failed at offset={offset}: {}",
                extract_rpc_error_detail(&result)
            ));
        }
        let Some(payload) = result.payload.as_ref().and_then(Value::as_object) else {
            return Err(format!(
                "Sys.DownloadBackup returned unexpected JSON at offset={offset}"
            ));
        };
        let data = payload.get("data").and_then(Value::as_str);
        let left = payload.get("left").and_then(Value::as_i64);
        let (Some(data), Some(left)) = (data, left) else {
            return Err(format!("Sys.DownloadBackup response missing 'data' or 'left' at offset={offset}: {result:?}"));
        };
        let chunk = BASE64.decode(data).map_err(|e| {
            format!("Invalid base64 data in Sys.DownloadBackup at offset={offset}: {e}")
        })?;
        if archive.len().saturating_add(chunk.len()) > MAX_BACKUP_ARCHIVE_BYTES as usize {
            return Err(format!(
                "Downloaded backup exceeds maximum allowed archive size ({MAX_BACKUP_ARCHIVE_BYTES} bytes)"
            ));
        }
        archive.extend_from_slice(&chunk);
        offset += chunk.len();
        vlog(
            client.verbose,
            &format!(
                "Downloaded chunk: {} bytes (total={}, left={left})",
                chunk.len(),
                archive.len()
            ),
        );
        if left <= 0 {
            break;
        }
        if chunk.is_empty() {
            return Err(format!(
                "Sys.DownloadBackup returned 0 bytes with {left} bytes still remaining"
            ));
        }
    }
    Ok(archive)
}

pub fn validate_backup_zip(bytes: &[u8]) -> BackupResult<()> {
    if bytes.is_empty() {
        return Err("Downloaded backup archive is empty".into());
    }
    if bytes.len() as u64 > MAX_BACKUP_ARCHIVE_BYTES {
        return Err(format!(
            "Downloaded backup archive exceeds maximum allowed size ({MAX_BACKUP_ARCHIVE_BYTES} bytes)"
        ));
    }
    let archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|_| "Downloaded backup data is not a valid ZIP archive".to_string())?;
    if archive.len() > MAX_BACKUP_ZIP_ENTRIES {
        return Err(format!(
            "Downloaded backup archive contains too many entries ({} > {MAX_BACKUP_ZIP_ENTRIES})",
            archive.len()
        ));
    }
    Ok(())
}

fn read_limited_bytes<R: Read>(
    reader: R,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, std::io::Error> {
    let mut buf = Vec::new();
    reader.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        Ok(None)
    } else {
        Ok(Some(buf))
    }
}

#[derive(Clone)]
pub struct LocalBackupBundle {
    pub zip_path: PathBuf,
    pub archive_bytes: Vec<u8>,
    pub manifest: Map<String, Value>,
    pub encrypted: bool,
    pub key_path: PathBuf,
    pub decryption_key: Option<String>,
    pub has_auth: bool,
    pub source_auth_realm: Option<String>,
    pub source_auth_ha1: Option<String>,
}

pub fn infer_key_file_path(zip_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.key", zip_path.display()))
}

pub fn inspect_local_backup(zip_path: &Path) -> BackupResult<LocalBackupBundle> {
    if !zip_path.exists() {
        return Err(format!("Backup ZIP file not found: {}", zip_path.display()));
    }
    if !zip_path.is_file() {
        return Err(format!(
            "Backup path is not a regular file: {}",
            zip_path.display()
        ));
    }
    let metadata = std::fs::metadata(zip_path)
        .map_err(|e| format!("Failed to inspect backup ZIP {}: {e}", zip_path.display()))?;
    if metadata.len() > MAX_BACKUP_ARCHIVE_BYTES {
        return Err(format!(
            "Backup ZIP file '{}' exceeds maximum allowed size ({} bytes > {MAX_BACKUP_ARCHIVE_BYTES} bytes)",
            zip_path.display(),
            metadata.len()
        ));
    }
    let bytes = std::fs::read(zip_path)
        .map_err(|e| format!("Failed to read backup ZIP {}: {e}", zip_path.display()))?;
    if bytes.is_empty() {
        return Err(format!("Backup ZIP file is empty: {}", zip_path.display()));
    }
    let mut archive = ZipArchive::new(Cursor::new(&bytes))
        .map_err(|e| format!("File is not a valid ZIP archive: {e}"))?;
    if archive.is_empty() {
        return Err(format!(
            "Backup ZIP archive contains no files: {}",
            zip_path.display()
        ));
    }
    if archive.len() > MAX_BACKUP_ZIP_ENTRIES {
        return Err(format!(
            "Backup ZIP archive '{}' contains too many entries ({} > {MAX_BACKUP_ZIP_ENTRIES})",
            zip_path.display(),
            archive.len()
        ));
    }
    let mut manifest = None;
    let mut entries_encrypted = false;
    let mut has_auth = false;
    let mut declared_uncompressed_total: u64 = 0;
    for index in 0..archive.len() {
        let entry = archive
            .by_index_raw(index)
            .map_err(|e| format!("Corrupted ZIP archive '{}': {e}", zip_path.display()))?;
        declared_uncompressed_total = declared_uncompressed_total
            .checked_add(entry.size())
            .filter(|total| *total <= MAX_BACKUP_UNCOMPRESSED_TOTAL_BYTES)
            .ok_or_else(|| {
                format!(
                    "Backup ZIP archive '{}' exceeds maximum allowed uncompressed size ({MAX_BACKUP_UNCOMPRESSED_TOTAL_BYTES} bytes)",
                    zip_path.display()
                )
            })?;
        let name = entry
            .name()
            .map_err(|e| format!("Corrupted ZIP archive '{}': {e}", zip_path.display()))?;
        if name == "manifest.json" {
            manifest = Some(());
        } else if entry.encrypted() {
            entries_encrypted = true;
        }
        if name == "passwd256" && entry.size() > 0 {
            has_auth = true;
        }
    }
    if manifest.is_none() {
        return Err(format!(
            "Archive '{}' is missing 'manifest.json' and does not appear to be a Shelly backup",
            zip_path.display()
        ));
    }
    let manifest = {
        let entry = archive.by_name("manifest.json").map_err(|e| {
            format!(
                "Failed to read 'manifest.json' from '{}': {e}",
                zip_path.display()
            )
        })?;
        let raw_bytes = read_limited_bytes(entry, MAX_BACKUP_MANIFEST_BYTES)
            .map_err(|e| {
                format!(
                    "Failed to read 'manifest.json' from '{}': {e}",
                    zip_path.display()
                )
            })?
            .ok_or_else(|| {
                format!(
                    "'manifest.json' in '{}' exceeds maximum allowed size ({MAX_BACKUP_MANIFEST_BYTES} bytes)",
                    zip_path.display()
                )
            })?;
        let text = String::from_utf8(raw_bytes).map_err(|e| {
            format!(
                "Failed to read 'manifest.json' from '{}': {e}",
                zip_path.display()
            )
        })?;
        serde_json::from_str::<Value>(&text).map_err(|e| {
            format!(
                "Failed to read 'manifest.json' from '{}': {e}",
                zip_path.display()
            )
        })?
    };
    let manifest = manifest.as_object().cloned().ok_or_else(|| {
        format!(
            "Invalid 'manifest.json' structure in '{}'",
            zip_path.display()
        )
    })?;
    let encrypted = manifest
        .get("encrypt")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || entries_encrypted;
    let mut source_auth_realm = None;
    let mut source_auth_ha1 = None;
    if !encrypted {
        let mut total_uncompressed: u64 = 0;
        for index in 0..archive.len() {
            let name = archive
                .by_index_raw(index)
                .map_err(|e| e.to_string())?
                .name()
                .map_err(|e| format!("Corrupted ZIP archive '{}': {e}", zip_path.display()))?
                .into_owned();
            let remaining_budget =
                MAX_BACKUP_UNCOMPRESSED_TOTAL_BYTES.saturating_sub(total_uncompressed);
            if name == "passwd256" && has_auth {
                let entry = archive.by_index(index).map_err(|e| e.to_string())?;
                let cap = remaining_budget.min(MAX_BACKUP_KEY_FILE_BYTES);
                let raw_bytes = read_limited_bytes(entry, cap)
                    .map_err(|e| {
                        format!(
                            "Corrupted entry '{name}' in backup archive '{}': {e}",
                            zip_path.display()
                        )
                    })?
                    .ok_or_else(|| {
                        format!(
                            "Entry '{name}' in backup archive '{}' exceeds maximum allowed uncompressed size",
                            zip_path.display()
                        )
                    })?;
                total_uncompressed += raw_bytes.len() as u64;
                if let Ok(text) = String::from_utf8(raw_bytes) {
                    let parts = text.trim().split(':').collect::<Vec<_>>();
                    if parts.len() >= 3 && !parts[1].is_empty() && !parts[2].is_empty() {
                        source_auth_realm = Some(parts[1].to_string());
                        source_auth_ha1 = Some(parts[2].to_string());
                    }
                }
            } else {
                let entry = archive.by_index(index).map_err(|e| {
                    format!(
                        "Corrupted entry '{name}' in backup archive '{}': {e}",
                        zip_path.display()
                    )
                })?;
                let entry_cap = remaining_budget.min(MAX_BACKUP_ENTRY_UNCOMPRESSED_BYTES);
                let mut limited = entry.take(entry_cap + 1);
                let copied = std::io::copy(&mut limited, &mut std::io::sink()).map_err(|e| {
                    format!(
                        "Corrupted entry '{name}' in backup archive '{}': {e}",
                        zip_path.display()
                    )
                })?;
                if copied > entry_cap {
                    return Err(format!(
                        "Entry '{name}' in backup archive '{}' exceeds maximum allowed uncompressed size",
                        zip_path.display()
                    ));
                }
                total_uncompressed += copied;
            }
        }
    }
    let key_path = infer_key_file_path(zip_path);
    let mut decryption_key = None;
    if encrypted {
        if !key_path.exists() {
            return Err(format!("Backup archive '{}' is encrypted, so decryption key file '{}' must exist, but it was not found", zip_path.display(), key_path.display()));
        }
        if !key_path.is_file() {
            return Err(format!(
                "Expected key file '{}' is not a regular file",
                key_path.display()
            ));
        }
        let key_meta = std::fs::metadata(&key_path).map_err(|e| {
            format!(
                "Failed to inspect decryption key file '{}': {e}",
                key_path.display()
            )
        })?;
        if key_meta.len() > MAX_BACKUP_KEY_FILE_BYTES {
            return Err(format!(
                "Decryption key file '{}' exceeds maximum allowed size ({MAX_BACKUP_KEY_FILE_BYTES} bytes)",
                key_path.display()
            ));
        }
        let key = std::fs::read_to_string(&key_path)
            .map_err(|e| {
                format!(
                    "Failed to read decryption key file '{}': {e}",
                    key_path.display()
                )
            })?
            .trim()
            .to_string();
        if key.is_empty() {
            return Err(format!(
                "Backup archive '{}' is encrypted, but key file '{}' is empty",
                zip_path.display(),
                key_path.display()
            ));
        }
        decryption_key = Some(key);
    } else if key_path.exists() {
        print_status(&format!(
            "Note: Backup '{}' is unencrypted; ignoring existing '{}'",
            zip_path.display(),
            key_path.display()
        ));
    }
    Ok(LocalBackupBundle {
        zip_path: zip_path.to_path_buf(),
        archive_bytes: bytes,
        manifest,
        encrypted,
        key_path,
        decryption_key,
        has_auth,
        source_auth_realm,
        source_auth_ha1,
    })
}

pub fn parse_semver_tuple(version: &str) -> Option<(u64, u64, u64)> {
    let version = version.trim_start();
    let mut parts = version.splitn(3, '.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch_text = parts.next().unwrap_or("0");
    let digits = patch_text
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>();
    let patch = if digits.is_empty() {
        0
    } else {
        digits.parse().ok()?
    };
    Some((major, minor, patch))
}

pub fn verify_backup_compatibility(
    manifest: &Map<String, Value>,
    target: &Map<String, Value>,
    stage: &str,
) -> BackupResult<()> {
    if !target.contains_key("gen") && target.contains_key("type") {
        return Err(
            "Gen1 Shelly devices do not support Sys.UploadBackup / Sys.RestoreBackup".into(),
        );
    }
    let string = |map: &Map<String, Value>, key: &str| {
        map.get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let backup_model = string(manifest, "model");
    let target_model = string(target, "model");
    let backup_app = string(manifest, "app_name");
    let target_app = string(target, "app");
    let backup_fw = string(manifest, "fw_ver");
    let target_fw = string(target, "ver");
    if !backup_model.is_empty() && !target_model.is_empty() && backup_model != target_model {
        return Err(format!("Incompatible device model ({stage}): backup is for model '{backup_model}' (app='{}'), but target device is model '{target_model}' (app='{}')", if backup_app.is_empty() { "unknown" } else { &backup_app }, if target_app.is_empty() { "unknown" } else { &target_app }));
    }
    if !backup_app.is_empty() && !target_app.is_empty() && backup_app != target_app {
        return Err(format!("Incompatible firmware application ({stage}): backup is from app '{backup_app}', but target device runs app '{target_app}'"));
    }
    if let (Some(backup), Some(target_version)) = (
        parse_semver_tuple(&backup_fw),
        parse_semver_tuple(&target_fw),
    ) {
        if target_version < backup {
            return Err(format!("Incompatible firmware version ({stage}): backup was created on firmware '{backup_fw}', which is newer than target device firmware '{target_fw}'. Update the target device firmware before restoring."));
        }
        if stage == "pre-upload" && target_version > backup {
            print_status(&format!("Note: Backup firmware version ({backup_fw}) is older than target firmware ({target_fw}); continuing with compatible forward restore."));
        }
    }
    Ok(())
}

pub async fn fetch_target_shelly_info(
    client: &RpcClient,
    host: &str,
) -> BackupResult<Map<String, Value>> {
    let url = format_target_url(host, SHELLY_DISCOVERY_PATH)?;
    let result = client.get(host, SHELLY_DISCOVERY_PATH, false).await;
    if !result.error.is_empty() {
        return Err(format!(
            "Failed to query {url}: {}",
            extract_rpc_error_detail(&result)
        ));
    }
    result
        .payload
        .and_then(|p| p.as_object().cloned())
        .ok_or_else(|| format!("Unexpected response from {url}"))
}

pub async fn upload_backup_archive(
    client: &RpcClient,
    host: &str,
    bytes: &[u8],
    chunk_size: usize,
    nonce: bool,
) -> BackupResult<Map<String, Value>> {
    for session_attempt in 1..=2 {
        let mut offset = 0usize;
        let mut transient = None;
        while offset < bytes.len() {
            let end = (offset + chunk_size).min(bytes.len());
            let final_chunk = end == bytes.len();
            let body = json!({"offset": offset, "data": BASE64.encode(&bytes[offset..end]), "final": final_chunk});
            let result = client
                .post_quiet(host, RPC_SYS_UPLOAD_BACKUP_PATH, &body, nonce)
                .await;
            if !result.error.is_empty() {
                if matches!(result.status_code, Some(400 | 401 | 403 | 412)) {
                    return Err(format!(
                        "Sys.UploadBackup rejected at offset={offset}: {}",
                        extract_rpc_error_detail(&result)
                    ));
                }
                transient = Some(result);
                break;
            }
            vlog(client.verbose, &format!("Uploaded chunk: {} bytes (offset={offset}, sent={end}/{}, final={final_chunk})", end - offset, bytes.len()));
            if final_chunk {
                return result.payload.as_ref().and_then(|p| p.get("manifest").and_then(Value::as_object).cloned()).ok_or_else(|| format!("Sys.UploadBackup final chunk did not return a manifest object: {result:?}"));
            }
            offset = end;
        }
        let failure =
            transient.ok_or_else(|| "Sys.UploadBackup failed unexpectedly".to_string())?;
        if session_attempt < 2 {
            print_status(&format!(
                "Upload interrupted ({}); restarting Sys.UploadBackup session from offset=0...",
                extract_rpc_error_detail(&failure)
            ));
            sleep(seconds(2.0)).await;
        } else {
            return Err(format!(
                "Sys.UploadBackup failed: {}",
                extract_rpc_error_detail(&failure)
            ));
        }
    }
    Err("Sys.UploadBackup failed unexpectedly".into())
}

pub fn sha256_hex(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

pub fn required_methods(
    methods: &std::collections::HashSet<String>,
    required: &[&str],
) -> Vec<String> {
    required
        .iter()
        .filter(|method| !has_rpc_method(methods, method))
        .map(|method| (*method).to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::{write::SimpleFileOptions, ZipWriter};

    #[test]
    fn backup_filenames_are_sanitized() {
        assert_eq!(
            build_backup_filename_at(
                "192.168.1.50",
                "Living Room Plug",
                "1.7.1",
                "20261128-083000"
            ),
            "20261128-083000_192-168-1-50_Living_Room_Plug_1-7-1.zip"
        );
        assert_eq!(
            build_backup_filename_at("fd00::1", "", "", "x"),
            "x_fd00-1_unnamed_unknown-firmware.zip"
        );
        // Embedded/malicious firmware strings with slashes, colons, control chars, or huge lengths
        let embedded = build_backup_filename_at(
            "192.168.1.50",
            "Plug",
            "20230913-112003/v2.1.0",
            "20261128-083000",
        );
        assert_eq!(
            embedded,
            "20261128-083000_192-168-1-50_Plug_20230913-112003-v2-1-0.zip"
        );
        let hostile = build_backup_filename_at(
            "192.168.1.50",
            &"A".repeat(300),
            "2.0.0/../../etc:stream\x1b[31m",
            "20261128-083000",
        );
        assert!(!hostile.contains('/'));
        assert!(!hostile.contains('\\'));
        assert!(!hostile.contains(':'));
        assert!(!hostile.chars().any(char::is_control));
        assert!(hostile.len() <= 255);
        assert!(ensure_safe_backup_output_path(Path::new("output/backup/"), &hostile).is_ok());
        assert!(ensure_safe_backup_output_path(Path::new("output"), "../escape.zip").is_err());
        assert!(ensure_safe_backup_output_path(Path::new("output"), "sub/escape.zip").is_err());
    }

    #[test]
    fn rejects_zip_with_oversized_decompressed_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bomb.zip");
        let file = std::fs::File::create(&path).unwrap();
        let mut writer = ZipWriter::new(file);
        writer
            .start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        writer
            .write_all(br#"{"model":"M","app_name":"A","fw_ver":"2.0.0","encrypt":false}"#)
            .unwrap();
        writer
            .start_file("huge.bin", SimpleFileOptions::default())
            .unwrap();
        // Highly compressible zeroes exceeding MAX_BACKUP_ENTRY_UNCOMPRESSED_BYTES (16 MiB)
        let block = vec![0u8; 1024 * 1024];
        for _ in 0..17 {
            writer.write_all(&block).unwrap();
        }
        writer.finish().unwrap();
        let err = inspect_local_backup(&path).err().unwrap();
        assert!(
            err.contains("exceeds maximum allowed uncompressed size"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn compatibility_checks_models_apps_and_versions() {
        let manifest = json!({"model": "M", "app_name": "A", "fw_ver": "2.0.0"})
            .as_object()
            .unwrap()
            .clone();
        assert!(verify_backup_compatibility(
            &manifest,
            json!({"gen": 2, "model": "M", "app": "A", "ver": "2.1.0"})
                .as_object()
                .unwrap(),
            "pre-upload"
        )
        .is_ok());
        assert!(verify_backup_compatibility(
            &manifest,
            json!({"gen": 2, "model": "X", "app": "A", "ver": "2.1.0"})
                .as_object()
                .unwrap(),
            "pre-upload"
        )
        .is_err());
        assert!(verify_backup_compatibility(
            &manifest,
            json!({"gen": 2, "model": "M", "app": "A", "ver": "1.9.0"})
                .as_object()
                .unwrap(),
            "pre-upload"
        )
        .is_err());
    }

    #[test]
    fn local_zip_validation_requires_manifest_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("backup.zip");
        let file = std::fs::File::create(&path).unwrap();
        let mut writer = ZipWriter::new(file);
        writer
            .start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        writer
            .write_all(br#"{"model":"M","app_name":"A","fw_ver":"2.0.0","encrypt":true}"#)
            .unwrap();
        writer
            .start_file("config.json", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"{}").unwrap();
        writer.finish().unwrap();
        assert!(inspect_local_backup(&path)
            .err()
            .expect("encrypted archive should require a key")
            .contains("decryption key"));
        std::fs::write(infer_key_file_path(&path), "secret\n").unwrap();
        let bundle = inspect_local_backup(&path).unwrap();
        assert!(bundle.encrypted);
        assert_eq!(bundle.decryption_key.as_deref(), Some("secret"));
    }
}
