use serde_json::{json, Value};
use tokio::time::{sleep, Instant};

use crate::cli::seconds;
use crate::constants::{RPC_CHECK_UPDATE_STABLE_PATH, RPC_UPDATE_STABLE_PATH};
use crate::output::{format_device_label, vlog};
use crate::rpc::{is_v2_or_newer_firmware, RpcClient};
use crate::targets::{probe_live_device_row, row_value};
use crate::types::{CsvRow, FlatRow};

#[derive(Debug, Clone, Copy)]
pub struct UpdateOptions {
    pub apply: bool,
    pub initial_wait: f64,
    pub poll_interval: f64,
    pub wait_timeout: f64,
}

impl Default for UpdateOptions {
    fn default() -> Self {
        Self {
            apply: false,
            initial_wait: 10.0,
            poll_interval: 5.0,
            wait_timeout: 300.0,
        }
    }
}

pub fn pick_available_version(payload: &Value, current_version: &str) -> Option<String> {
    if payload.get("has_update") == Some(&json!(false)) {
        return None;
    }
    if let Some(candidate) = payload
        .get("stable")
        .and_then(|v| v.get("version"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        return if !current_version.is_empty() && candidate == current_version {
            None
        } else {
            Some(candidate.to_string())
        };
    }
    for key in ["new_version", "available_version", "version"] {
        if let Some(candidate) = payload
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            return if !current_version.is_empty() && candidate == current_version {
                None
            } else {
                Some(candidate.to_string())
            };
        }
    }
    if payload.get("has_update") == Some(&json!(true)) {
        return Some("unknown".into());
    }
    None
}

async fn wait_until_post_update_checked(
    client: &RpcClient,
    ip: &str,
    name: &str,
    current_version: &str,
    options: UpdateOptions,
) -> (bool, Option<String>, bool, String) {
    let label = format_device_label(Some(ip), Some(name));
    if options.initial_wait > 0.0 {
        vlog(
            client.verbose,
            &format!(
                "{label}: waiting {:.1}s before polling post-update status...",
                options.initial_wait
            ),
        );
        sleep(seconds(options.initial_wait)).await;
    }
    let deadline = Instant::now() + seconds(options.wait_timeout);
    let mut auth_seen = false;
    let mut last_error = String::new();
    let mut last_available = None;
    while Instant::now() < deadline {
        let result = client
            .get_quiet(
                ip,
                RPC_CHECK_UPDATE_STABLE_PATH,
                is_v2_or_newer_firmware(current_version),
            )
            .await;
        auth_seen |= result.auth_required;
        if !result.error.is_empty() {
            last_error = result.error;
        } else if let Some(payload) = result.payload.as_ref().filter(|p| p.is_object()) {
            if let Some(available) = pick_available_version(payload, current_version) {
                last_available = Some(available.clone());
                last_error = format!("stable={available} still reported as available");
            } else {
                vlog(
                    client.verbose,
                    &format!("{label}: post-update check confirmed no remaining stable update"),
                );
                return (true, None, auth_seen, String::new());
            }
        } else {
            last_error = "unexpected JSON response type".into();
        }
        vlog(
            client.verbose,
            &format!("{label}: post-update check pending ({last_error}); retrying..."),
        );
        sleep(seconds(options.poll_interval)).await;
    }
    if last_available.is_some() {
        return (
            false,
            last_available,
            auth_seen,
            "update still reported as available".into(),
        );
    }
    if !last_error.is_empty() {
        return (
            false,
            None,
            auth_seen,
            format!("timed out waiting for device after update ({last_error})"),
        );
    }
    (
        false,
        None,
        auth_seen,
        "timed out waiting for device after update".into(),
    )
}

pub async fn fetch_update_info(
    client: &RpcClient,
    row: &CsvRow,
    options: UpdateOptions,
    already_probed: bool,
) -> FlatRow {
    let ip = row_value(row, "ip").trim();
    let csv_name = row_value(row, "name").trim();
    let mut out = FlatRow::from([
        ("ip".into(), json!(ip)),
        ("name".into(), json!(csv_name)),
        ("previous_firmware_version".into(), json!("")),
        ("current_firmware_version".into(), json!("")),
        ("available_firmware_version".into(), json!("")),
        ("auth_required".into(), json!(false)),
        ("error".into(), json!("")),
        ("update_requested".into(), json!(false)),
        ("update_applied".into(), json!(false)),
        ("status".into(), json!("")),
    ]);
    if ip.is_empty() {
        out.insert("error".into(), json!("missing ip"));
        out.insert("status".into(), json!("error"));
        return out;
    }
    let live = if already_probed {
        row.clone()
    } else {
        let (live, error) = probe_live_device_row(client, ip, Some(row)).await;
        let Some(live) = live else {
            out.insert("error".into(), json!(error));
            out.insert("status".into(), json!("error"));
            return out;
        };
        live
    };
    let name = {
        let live_name = row_value(&live, "name").trim();
        if live_name.is_empty() {
            csv_name
        } else {
            live_name
        }
    };
    let current_version = row_value(&live, "version").trim();
    out.insert("name".into(), json!(name));
    out.insert("current_firmware_version".into(), json!(current_version));
    if row_value(&live, "generation")
        .trim()
        .eq_ignore_ascii_case("gen1")
    {
        out.insert(
            "error".into(),
            json!("Shelly.CheckForUpdate not supported on Gen1 devices"),
        );
        out.insert("status".into(), json!("error"));
        return out;
    }
    let nonce = is_v2_or_newer_firmware(current_version);
    let check = client.get(ip, RPC_CHECK_UPDATE_STABLE_PATH, nonce).await;
    out.insert("auth_required".into(), json!(check.auth_required));
    if !check.error.is_empty() {
        out.insert("error".into(), json!(check.error));
        out.insert("status".into(), json!("error"));
        return out;
    }
    let Some(payload) = check.payload.as_ref().filter(|p| p.is_object()) else {
        out.insert("error".into(), json!("unexpected JSON response type"));
        out.insert("status".into(), json!("error"));
        return out;
    };
    let Some(available) = pick_available_version(payload, current_version) else {
        out.insert("up_to_date".into(), json!(true));
        out.insert("status".into(), json!("up-to-date"));
        return out;
    };
    out.insert("available_firmware_version".into(), json!(available));
    out.insert("up_to_date".into(), json!(false));
    if !options.apply {
        out.insert("status".into(), json!("update-available"));
        return out;
    }
    out.insert("update_requested".into(), json!(true));
    let update = client.get(ip, RPC_UPDATE_STABLE_PATH, nonce).await;
    out.insert(
        "auth_required".into(),
        json!(check.auth_required || update.auth_required),
    );
    if !update.error.is_empty() {
        out.insert(
            "error".into(),
            json!(format!("update call failed: {}", update.error)),
        );
        out.insert("status".into(), json!("update-failed"));
        return out;
    }
    client.reset_auth(ip);
    let (verified, remaining, wait_auth, wait_error) =
        wait_until_post_update_checked(client, ip, name, current_version, options).await;
    out.insert(
        "auth_required".into(),
        json!(check.auth_required || update.auth_required || wait_auth),
    );
    if verified {
        out.insert("previous_firmware_version".into(), json!(current_version));
        let (post, post_error) = probe_live_device_row(client, ip, Some(&live)).await;
        let post_version = post
            .as_ref()
            .and_then(|row| row.get("version"))
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .map(str::to_string);
        if let Some(version) = &post_version {
            out.insert("current_firmware_version".into(), json!(version));
        }
        if !current_version.is_empty() && available != "unknown" {
            match post_version.as_deref() {
                None => {
                    let detail = if post_error.is_empty() {
                        "unable to verify post-update firmware version via /shelly".to_string()
                    } else {
                        format!(
                            "unable to verify post-update firmware version via /shelly ({post_error})"
                        )
                    };
                    out.insert("previous_firmware_version".into(), json!(""));
                    out.insert("up_to_date".into(), json!(false));
                    out.insert("available_firmware_version".into(), json!(available));
                    out.insert("error".into(), json!(detail));
                    out.insert("status".into(), json!("update-unconfirmed"));
                    return out;
                }
                Some(new_version) if new_version == current_version => {
                    out.insert("previous_firmware_version".into(), json!(""));
                    out.insert("up_to_date".into(), json!(false));
                    out.insert("available_firmware_version".into(), json!(available));
                    out.insert(
                        "error".into(),
                        json!(format!(
                            "firmware version remained {current_version} after update (expected {available})"
                        )),
                    );
                    out.insert("status".into(), json!("update-unconfirmed"));
                    return out;
                }
                _ => {}
            }
        }
        out.insert("up_to_date".into(), json!(true));
        out.insert("update_applied".into(), json!(true));
        out.insert("available_firmware_version".into(), json!(""));
        out.insert("status".into(), json!("updated"));
        return out;
    }
    out.insert("up_to_date".into(), json!(false));
    if let Some(remaining) = remaining {
        out.insert("available_firmware_version".into(), json!(remaining));
    }
    out.insert("error".into(), json!(wait_error));
    out.insert("status".into(), json!("update-unconfirmed"));
    out
}

pub fn progress_line(result: &FlatRow) -> String {
    let value = |key: &str| result.get(key).and_then(Value::as_str).unwrap_or("");
    let boolean = |key: &str| result.get(key).and_then(Value::as_bool).unwrap_or(false);
    let label = format_device_label(Some(value("ip")), Some(value("name")));
    let status = value("status");
    let error = value("error");
    let previous = value("previous_firmware_version");
    let current = value("current_firmware_version");
    let available = value("available_firmware_version");
    if !error.is_empty() {
        return format!("{label}: {status} ({error})");
    }
    if status == "updated" {
        if !previous.is_empty() && !current.is_empty() && previous != current {
            return format!("{label}: {status} ({previous} -> {current})");
        }
        return if current.is_empty() {
            format!("{label}: {status}")
        } else {
            format!("{label}: {status} (fw={current})")
        };
    }
    if !available.is_empty() {
        return if current.is_empty() {
            format!("{label}: {status} (stable={available})")
        } else {
            format!("{label}: {status} ({current} -> {available})")
        };
    }
    if !current.is_empty() {
        return format!("{label}: {status} (fw={current})");
    }
    let _ = boolean;
    format!("{label}: {status}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn available_versions_cover_firmware_response_variants() {
        assert_eq!(
            pick_available_version(&json!({"stable": {"version": "2.1.0"}}), "2.0.0").as_deref(),
            Some("2.1.0")
        );
        assert_eq!(
            pick_available_version(&json!({"stable": {"version": "2.0.0"}}), "2.0.0"),
            None
        );
        assert_eq!(
            pick_available_version(&json!({"has_update": true}), "").as_deref(),
            Some("unknown")
        );
        assert_eq!(
            pick_available_version(&json!({"has_update": false, "version": "9"}), ""),
            None
        );
    }

    #[tokio::test]
    async fn rejects_false_positive_update_when_firmware_version_unchanged() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let update_called = Arc::new(AtomicBool::new(false));
        let update_called_bg = update_called.clone();
        std::thread::spawn(move || {
            for _ in 0..8 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let body = if path.starts_with("/shelly") {
                    // Firmware remains 2.0.0 even after Shelly.Update was triggered
                    r#"{"gen":2,"model":"M","app":"A","id":"mock","ver":"2.0.0","auth_en":false,"name":"Plug"}"#
                } else if path.starts_with("/rpc/Shelly.CheckForUpdate") {
                    if update_called_bg.load(Ordering::SeqCst) {
                        r#"{"has_update":false}"#
                    } else {
                        r#"{"stable":{"version":"2.0.1"}}"#
                    }
                } else if path.starts_with("/rpc/Shelly.Update") {
                    update_called_bg.store(true, Ordering::SeqCst);
                    r#"{}"#
                } else {
                    r#"{}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let raw_client = crate::cli::build_client(2.0, Some(2.0), Some(2.0)).unwrap();
        let client = RpcClient::new(raw_client, None, false);
        let row = CsvRow::from([
            ("ip".into(), format!("127.0.0.1:{port}")),
            ("name".into(), "Plug".into()),
            ("version".into(), "2.0.0".into()),
            ("generation".into(), "Gen2".into()),
        ]);
        let opts = UpdateOptions {
            apply: true,
            initial_wait: 0.0,
            poll_interval: 0.01,
            wait_timeout: 2.0,
        };
        let result = fetch_update_info(&client, &row, opts, false).await;
        assert_eq!(result.get("update_applied"), Some(&json!(false)));
        assert_eq!(result.get("status"), Some(&json!("update-unconfirmed")));
        assert!(result
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("")
            .contains("remained 2.0.0"));
    }
}
