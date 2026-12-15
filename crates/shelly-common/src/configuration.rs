//! Configuration-changing operations and reboot readiness polling.

use serde_json::{json, Value};
use tokio::time::{sleep, Instant};

use crate::cli::seconds;
use crate::constants::*;
use crate::json_utils::{as_dict, is_true_like};
use crate::output::{format_device_label, print_status, vlog};
use crate::rpc::{
    extract_rpc_error_detail, fetch_supported_methods, has_rpc_method, is_v2_or_newer_firmware,
    RpcClient,
};
use crate::targets::row_value;
use crate::types::{CsvRow, FlatRow};

#[derive(Debug, Clone, Copy)]
pub enum DisableKind {
    Cloud,
    Matter,
    Modbus,
}

impl DisableKind {
    fn component(self) -> &'static str {
        match self {
            Self::Cloud => "Cloud",
            Self::Matter => "Matter",
            Self::Modbus => "Modbus",
        }
    }
    fn prefix(self) -> &'static str {
        match self {
            Self::Cloud => "cloud",
            Self::Matter => "matter",
            Self::Modbus => "modbus",
        }
    }
    fn unsupported(self) -> &'static str {
        match self {
            Self::Cloud => "Cloud not supported",
            Self::Matter => "Matter not supported",
            Self::Modbus => "Modbus not supported",
        }
    }
    fn paths(self) -> (&'static str, &'static str) {
        match self {
            Self::Cloud => (RPC_CLOUD_GET_CONFIG_PATH, RPC_CLOUD_SET_CONFIG_PATH),
            Self::Matter => (RPC_MATTER_GET_CONFIG_PATH, RPC_MATTER_SET_CONFIG_PATH),
            Self::Modbus => (RPC_MODBUS_GET_CONFIG_PATH, RPC_MODBUS_SET_CONFIG_PATH),
        }
    }
    fn reboots(self) -> bool {
        !matches!(self, Self::Matter)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RebootOptions {
    pub delay_ms: u64,
    pub initial_wait: f64,
    pub poll_interval: f64,
    pub wait_timeout: f64,
}

impl Default for RebootOptions {
    fn default() -> Self {
        Self {
            delay_ms: DEFAULT_BACKUP_REBOOT_DELAY_MS,
            initial_wait: DEFAULT_BACKUP_INITIAL_WAIT,
            poll_interval: DEFAULT_BACKUP_POLL_INTERVAL,
            wait_timeout: DEFAULT_BACKUP_WAIT_TIMEOUT,
        }
    }
}

/// urllib.parse.quote(value, safe="") equivalent for UTF-8 input.
pub fn quote(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'_' | b'.' | b'-' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn set_config_url(path: &str, patch: &Value) -> String {
    format!("{path}?config={}", quote(&patch.to_string()))
}

fn extract_enabled(kind: DisableKind, payload: Option<&Value>) -> Value {
    let data = as_dict(payload);
    if data.contains_key("enable") {
        return data.get("enable").cloned().unwrap_or(json!(""));
    }
    as_dict(data.get(kind.prefix()))
        .get("enable")
        .cloned()
        .unwrap_or(json!(""))
}

pub async fn wait_for_post_reboot_ready(
    client: &RpcClient,
    ip: &str,
    name: &str,
    nonce: bool,
    prev_uptime: Option<f64>,
    options: RebootOptions,
) -> (bool, bool, String) {
    let label = format_device_label(Some(ip), Some(name));
    if options.initial_wait > 0.0 {
        vlog(
            client.verbose,
            &format!(
                "{label}: waiting {:.1}s before polling post-reboot status...",
                options.initial_wait
            ),
        );
        sleep(seconds(options.initial_wait)).await;
    }
    let deadline = Instant::now() + seconds(options.wait_timeout);
    let mut auth_seen = false;
    let mut last_error = String::new();
    while Instant::now() < deadline {
        let result = client.get_quiet(ip, RPC_SYS_GET_STATUS_PATH, nonce).await;
        auth_seen |= result.auth_required;
        if !result.error.is_empty() {
            last_error = extract_rpc_error_detail(&result);
            vlog(
                client.verbose,
                &format!("{label}: device not ready yet ({last_error}); retrying..."),
            );
            sleep(seconds(options.poll_interval)).await;
            continue;
        }
        let Some(status) = result.payload.as_ref().and_then(Value::as_object) else {
            last_error = "invalid Sys.GetStatus payload".into();
            vlog(
                client.verbose,
                &format!("{label}: {last_error}; retrying..."),
            );
            sleep(seconds(options.poll_interval)).await;
            continue;
        };
        if status
            .get("restart_required")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            last_error = "device has not completed reboot yet (restart_required=true)".into();
            vlog(
                client.verbose,
                &format!("{label}: {last_error}; retrying..."),
            );
            sleep(seconds(options.poll_interval)).await;
            continue;
        }
        let uptime = status.get("uptime").and_then(Value::as_f64);
        if prev_uptime.is_some_and(|old| old > 20.0)
            && uptime.is_some_and(|new| new >= prev_uptime.unwrap())
        {
            last_error = format!(
                "device uptime ({}s) has not reset from pre-reboot ({}s) yet",
                crate::json_utils::py_value(status.get("uptime")),
                prev_uptime.unwrap()
            );
            vlog(
                client.verbose,
                &format!("{label}: {last_error}; retrying..."),
            );
            sleep(seconds(options.poll_interval)).await;
            continue;
        }
        vlog(
            client.verbose,
            &format!(
                "{label}: device back online after reboot (uptime={}s)",
                crate::json_utils::py_value(status.get("uptime"))
            ),
        );
        return (true, auth_seen, String::new());
    }
    let detail = if last_error.is_empty() {
        String::new()
    } else {
        format!(" ({last_error})")
    };
    (
        false,
        auth_seen,
        format!(
            "timed out after {:.0}s waiting for reboot{detail}",
            options.wait_timeout
        ),
    )
}

pub async fn disable_component(
    client: &RpcClient,
    reboot_client: &RpcClient,
    row: &CsvRow,
    kind: DisableKind,
    options: RebootOptions,
) -> FlatRow {
    let component = kind.component();
    let prefix = kind.prefix();
    let ip = row_value(row, "ip").trim();
    let name = row_value(row, "name").trim();
    let label = format_device_label(Some(ip), Some(name));
    let mut out = FlatRow::new();
    out.insert("ip".into(), json!(ip));
    out.insert("name".into(), json!(name));
    out.insert(format!("{prefix}_enabled_before"), json!(""));
    out.insert(format!("{prefix}_enabled_after"), json!(""));
    out.insert("set_called".into(), json!(false));
    out.insert("changed".into(), json!(false));
    if kind.reboots() {
        out.insert("restart_required".into(), json!(false));
        out.insert("rebooted".into(), json!(false));
    }
    out.insert("auth_required".into(), json!(false));
    out.insert("error".into(), json!(""));
    if ip.is_empty() {
        out.insert("error".into(), json!("missing ip"));
        return out;
    }
    let nonce = is_v2_or_newer_firmware(row_value(row, "version"));
    let generation = if matches!(kind, DisableKind::Modbus) {
        ""
    } else {
        row_value(row, "generation")
    };
    let (methods, auth, error) = fetch_supported_methods(client, ip, generation, nonce).await;
    out.insert("auth_required".into(), json!(auth));
    if !error.is_empty() {
        out.insert("error".into(), json!(error));
        return out;
    }
    let methods = methods.unwrap_or_default();
    if !has_rpc_method(&methods, &format!("{component}.GetConfig"))
        || !has_rpc_method(&methods, &format!("{component}.SetConfig"))
    {
        out.insert("error".into(), json!(kind.unsupported()));
        return out;
    }
    let (get_path, set_path) = kind.paths();
    let before_result = client.get(ip, get_path, nonce).await;
    let mut auth_seen = auth || before_result.auth_required;
    if !before_result.error.is_empty() {
        out.insert(
            "error".into(),
            json!(format!(
                "{component}.GetConfig (before): {}",
                before_result.error
            )),
        );
        out.insert("auth_required".into(), json!(auth_seen));
        return out;
    }
    let before = extract_enabled(kind, before_result.payload.as_ref());
    out.insert(format!("{prefix}_enabled_before"), before.clone());
    if !is_true_like(Some(&before)) {
        out.insert(format!("{prefix}_enabled_after"), before);
        out.insert("auth_required".into(), json!(auth_seen));
        return out;
    }

    let mut prev_uptime = None;
    if kind.reboots() {
        let result = client.get(ip, RPC_SYS_GET_STATUS_PATH, nonce).await;
        auth_seen |= result.auth_required;
        if result.error.is_empty() {
            prev_uptime = result
                .payload
                .as_ref()
                .and_then(|p| p.get("uptime"))
                .and_then(Value::as_f64);
        }
    }
    out.insert("set_called".into(), json!(true));
    let set_path = set_config_url(set_path, &json!({"enable": false}));
    let set_result = client.get(ip, &set_path, nonce).await;
    auth_seen |= set_result.auth_required;
    if !set_result.error.is_empty() {
        out.insert(
            "error".into(),
            json!(format!("{component}.SetConfig: {}", set_result.error)),
        );
        out.insert("auth_required".into(), json!(auth_seen));
        return out;
    }
    let restart_required = as_dict(set_result.payload.as_ref())
        .get("restart_required")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if kind.reboots() {
        out.insert("restart_required".into(), json!(restart_required));
    }

    if restart_required && kind.reboots() {
        print_status(&format!(
            "{label}: restart required after {component}.SetConfig; rebooting device..."
        ));
        let reboot_path = format!("{RPC_SHELLY_REBOOT_PATH}?delay_ms={}", options.delay_ms);
        let result = reboot_client.get(ip, &reboot_path, nonce).await;
        auth_seen |= result.auth_required;
        if !result.error.is_empty() {
            if result.transport_error {
                vlog(client.verbose, &format!("{label}: connection closed during Shelly.Reboot (expected immediate reboot)"));
            } else {
                out.insert(
                    "error".into(),
                    json!(format!("Shelly.Reboot: {}", result.error)),
                );
                out.insert("auth_required".into(), json!(auth_seen));
                return out;
            }
        }
        client.reset_auth(ip);
        reboot_client.reset_auth(ip);
        let (ready, wait_auth, wait_error) =
            wait_for_post_reboot_ready(reboot_client, ip, name, nonce, prev_uptime, options).await;
        auth_seen |= wait_auth;
        if !ready {
            out.insert("error".into(), json!(wait_error));
            out.insert("auth_required".into(), json!(auth_seen));
            return out;
        }
        out.insert("rebooted".into(), json!(true));
    }

    let verify_client = if restart_required && kind.reboots() {
        reboot_client
    } else {
        client
    };
    let after_result = verify_client.get(ip, get_path, nonce).await;
    auth_seen |= after_result.auth_required;
    out.insert("auth_required".into(), json!(auth_seen));
    if !after_result.error.is_empty() {
        out.insert(
            "error".into(),
            json!(format!(
                "{component}.GetConfig (after): {}",
                after_result.error
            )),
        );
        return out;
    }
    let after = extract_enabled(kind, after_result.payload.as_ref());
    out.insert(format!("{prefix}_enabled_after"), after.clone());
    let changed = is_true_like(Some(&before)) && !is_true_like(Some(&after));
    out.insert("changed".into(), json!(changed));
    if !changed {
        let message = if matches!(kind, DisableKind::Matter) {
            "Matter still enabled after SetConfig".to_string()
        } else {
            format!("{component} still enabled after {component}.SetConfig")
        };
        out.insert("error".into(), json!(message));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_quoting_matches_python() {
        assert_eq!(quote("America/New_York"), "America%2FNew_York");
        assert_eq!(
            set_config_url("/rpc/X", &json!({"enable": false})),
            "/rpc/X?config=%7B%22enable%22%3Afalse%7D"
        );
    }
}
