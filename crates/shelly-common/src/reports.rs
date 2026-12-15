//! Read-only component reports shared by their corresponding CLI binaries.

use serde_json::{json, Value};

use crate::constants::*;
use crate::json_utils::{as_dict, is_true_like, value_or_empty};
use crate::rpc::{fetch_supported_methods, has_rpc_method, is_v2_or_newer_firmware, RpcClient};
use crate::targets::row_value;
use crate::types::{CsvRow, FlatRow};

pub const WIFI_UNSUPPORTED_ERROR: &str = "WiFi not supported";
pub const CLOUD_UNSUPPORTED_ERROR: &str = "Cloud not supported";
pub const MATTER_UNSUPPORTED_ERROR: &str = "Matter not supported";
pub const MODBUS_UNSUPPORTED_ERROR: &str = "Modbus not supported";
pub const MQTT_UNSUPPORTED_ERROR: &str = "MQTT not supported";

fn base_row(row: &CsvRow, fields: &[&str]) -> FlatRow {
    let mut out = FlatRow::new();
    out.insert("ip".into(), json!(row_value(row, "ip").trim()));
    out.insert("name".into(), json!(row_value(row, "name").trim()));
    for field in fields {
        out.insert((*field).into(), json!(""));
    }
    out.insert("auth_required".into(), json!(false));
    out.insert("error".into(), json!(""));
    out
}

fn set_error(out: &mut FlatRow, error: impl Into<String>) {
    out.insert("error".into(), json!(error.into()));
}

fn merge_auth(out: &mut FlatRow, required: bool) {
    let previous = out
        .get("auth_required")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    out.insert("auth_required".into(), json!(previous || required));
}

fn error_text(out: &FlatRow) -> &str {
    out.get("error").and_then(Value::as_str).unwrap_or("")
}

pub async fn fetch_wifi_report_row(client: &RpcClient, row: &CsvRow) -> FlatRow {
    let mut out = base_row(
        row,
        &[
            "ap.enable",
            "sta.enable",
            "sta.ssid",
            "sta1.enable",
            "sta1.ssid",
        ],
    );
    let ip = row_value(row, "ip").trim();
    if ip.is_empty() {
        set_error(&mut out, "missing ip");
        return out;
    }
    let nonce = is_v2_or_newer_firmware(row_value(row, "version"));
    let (methods, auth, error) =
        fetch_supported_methods(client, ip, row_value(row, "generation"), nonce).await;
    merge_auth(&mut out, auth);
    if !error.is_empty() {
        set_error(&mut out, error);
        return out;
    }
    let methods = methods.unwrap_or_default();
    if !has_rpc_method(&methods, "WiFi.GetConfig") {
        set_error(&mut out, WIFI_UNSUPPORTED_ERROR);
        return out;
    }
    let result = client.get(ip, RPC_WIFI_GET_CONFIG_PATH, nonce).await;
    merge_auth(&mut out, result.auth_required);
    if !result.error.is_empty() {
        set_error(&mut out, format!("WiFi.GetConfig: {}", result.error));
        return out;
    }
    let payload = as_dict(result.payload.as_ref());
    for (section, prefix) in [("ap", "ap"), ("sta", "sta"), ("sta1", "sta1")] {
        let values = as_dict(payload.get(section));
        out.insert(
            format!("{prefix}.enable"),
            value_or_empty(values.get("enable")),
        );
        if section != "ap" {
            out.insert(format!("{prefix}.ssid"), value_or_empty(values.get("ssid")));
        }
    }
    out
}

#[derive(Clone, Copy)]
enum DualReportKind {
    Cloud,
    Matter,
    Modbus,
}

impl DualReportKind {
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
            Self::Cloud => CLOUD_UNSUPPORTED_ERROR,
            Self::Matter => MATTER_UNSUPPORTED_ERROR,
            Self::Modbus => MODBUS_UNSUPPORTED_ERROR,
        }
    }
    fn paths(self) -> (&'static str, &'static str) {
        match self {
            Self::Cloud => (RPC_CLOUD_GET_CONFIG_PATH, RPC_CLOUD_GET_STATUS_PATH),
            Self::Matter => (RPC_MATTER_GET_CONFIG_PATH, RPC_MATTER_GET_STATUS_PATH),
            Self::Modbus => (RPC_MODBUS_GET_CONFIG_PATH, RPC_MODBUS_GET_STATUS_PATH),
        }
    }
}

fn status_enabled(kind: DualReportKind, status: &serde_json::Map<String, Value>) -> Option<Value> {
    let nested_name = kind.prefix();
    match kind {
        DualReportKind::Cloud => status.get("enabled").cloned().or_else(|| {
            status
                .get(nested_name)
                .and_then(Value::as_object)
                .and_then(|v| v.get("enabled"))
                .cloned()
        }),
        _ => status
            .get("enabled")
            .cloned()
            .or_else(|| status.get("enable").cloned())
            .or_else(|| {
                status
                    .get(nested_name)
                    .and_then(Value::as_object)
                    .and_then(|v| v.get("enabled").or_else(|| v.get("enable")))
                    .cloned()
            }),
    }
}

async fn fetch_dual_report(client: &RpcClient, row: &CsvRow, kind: DualReportKind) -> FlatRow {
    let (config_field, status_fields, hidden) = match kind {
        DualReportKind::Cloud => (
            "cloud.enable",
            vec!["cloud.server", "cloud.connected"],
            "_cloud_status_enabled",
        ),
        DualReportKind::Matter => (
            "matter.enable",
            vec!["matter.commissionable", "matter.num_fabrics"],
            "_matter_status_enabled",
        ),
        DualReportKind::Modbus => (
            "modbus.enable",
            vec!["modbus.enabled"],
            "_modbus_status_enabled",
        ),
    };
    let mut fields = vec![config_field];
    fields.extend(status_fields.iter().copied());
    let mut out = base_row(row, &fields);
    out.insert(hidden.into(), json!(""));
    let ip = row_value(row, "ip").trim();
    if ip.is_empty() {
        set_error(&mut out, "missing ip");
        return out;
    }
    let nonce = is_v2_or_newer_firmware(row_value(row, "version"));
    let generation = if matches!(kind, DualReportKind::Modbus) {
        ""
    } else {
        row_value(row, "generation")
    };
    let (methods, auth, error) = fetch_supported_methods(client, ip, generation, nonce).await;
    merge_auth(&mut out, auth);
    if !error.is_empty() {
        set_error(&mut out, error);
        return out;
    }
    let methods = methods.unwrap_or_default();
    let component = kind.component();
    if !has_rpc_method(&methods, &format!("{component}.GetConfig")) {
        set_error(&mut out, kind.unsupported());
        return out;
    }
    let (config_path, status_path) = kind.paths();
    let config_result = client.get(ip, config_path, nonce).await;
    merge_auth(&mut out, config_result.auth_required);
    let mut errors = Vec::new();
    let mut config_enabled = json!("");
    if !config_result.error.is_empty() {
        errors.push(format!("{component}.GetConfig: {}", config_result.error));
    } else {
        let config = as_dict(config_result.payload.as_ref());
        config_enabled = value_or_empty(config.get("enable"));
        out.insert(config_field.into(), config_enabled.clone());
        if matches!(kind, DualReportKind::Cloud) {
            out.insert("cloud.server".into(), value_or_empty(config.get("server")));
        }
    }
    let mut status_enabled_value = None;
    if has_rpc_method(&methods, &format!("{component}.GetStatus")) {
        let status_result = client.get(ip, status_path, nonce).await;
        merge_auth(&mut out, status_result.auth_required);
        if !status_result.error.is_empty() {
            errors.push(format!("{component}.GetStatus: {}", status_result.error));
        } else {
            let status = as_dict(status_result.payload.as_ref());
            match kind {
                DualReportKind::Cloud => {
                    out.insert(
                        "cloud.connected".into(),
                        value_or_empty(status.get("connected")),
                    );
                }
                DualReportKind::Matter => {
                    out.insert(
                        "matter.commissionable".into(),
                        value_or_empty(status.get("commissionable")),
                    );
                    out.insert(
                        "matter.num_fabrics".into(),
                        value_or_empty(status.get("num_fabrics")),
                    );
                }
                DualReportKind::Modbus => {}
            }
            status_enabled_value = status_enabled(kind, &status);
            if matches!(kind, DualReportKind::Modbus) {
                if let Some(enabled) = &status_enabled_value {
                    out.insert("modbus.enabled".into(), enabled.clone());
                }
            }
        }
    }
    let filter_value = match kind {
        DualReportKind::Modbus => json!(
            is_true_like(Some(&config_enabled)) || is_true_like(status_enabled_value.as_ref())
        ),
        _ => status_enabled_value.unwrap_or(config_enabled),
    };
    out.insert(hidden.into(), filter_value);
    if !errors.is_empty() {
        set_error(&mut out, errors.join(" | "));
    }
    out
}

pub async fn fetch_cloud_report_row(client: &RpcClient, row: &CsvRow) -> FlatRow {
    fetch_dual_report(client, row, DualReportKind::Cloud).await
}
pub async fn fetch_matter_report_row(client: &RpcClient, row: &CsvRow) -> FlatRow {
    fetch_dual_report(client, row, DualReportKind::Matter).await
}
pub async fn fetch_modbus_report_row(client: &RpcClient, row: &CsvRow) -> FlatRow {
    fetch_dual_report(client, row, DualReportKind::Modbus).await
}

pub async fn fetch_mqtt_report_row(client: &RpcClient, row: &CsvRow) -> FlatRow {
    const CONFIG_FIELDS: &[&str] = &[
        "enable",
        "server",
        "client_id",
        "user",
        "topic_prefix",
        "ssl_ca",
        "use_client_cert",
        "rpc_ntf",
        "status_ntf",
        "enable_rpc",
        "enable_control",
    ];
    let mut fields = CONFIG_FIELDS
        .iter()
        .map(|field| format!("mqtt.{field}"))
        .collect::<Vec<_>>();
    fields.push("mqtt.connected".into());
    let field_refs = fields.iter().map(String::as_str).collect::<Vec<_>>();
    let mut out = base_row(row, &field_refs);
    let ip = row_value(row, "ip").trim();
    if ip.is_empty() {
        set_error(&mut out, "missing ip");
        return out;
    }
    let nonce = is_v2_or_newer_firmware(row_value(row, "version"));
    let (methods, auth, error) =
        fetch_supported_methods(client, ip, row_value(row, "generation"), nonce).await;
    merge_auth(&mut out, auth);
    if !error.is_empty() {
        set_error(&mut out, error);
        return out;
    }
    let methods = methods.unwrap_or_default();
    if !has_rpc_method(&methods, "MQTT.GetConfig") {
        set_error(&mut out, MQTT_UNSUPPORTED_ERROR);
        return out;
    }
    let mut errors = Vec::new();
    let config_result = client.get(ip, RPC_MQTT_GET_CONFIG_PATH, nonce).await;
    merge_auth(&mut out, config_result.auth_required);
    if !config_result.error.is_empty() {
        errors.push(format!("MQTT.GetConfig: {}", config_result.error));
    } else {
        let config = as_dict(config_result.payload.as_ref());
        for field in CONFIG_FIELDS {
            out.insert(format!("mqtt.{field}"), value_or_empty(config.get(*field)));
        }
    }
    if has_rpc_method(&methods, "MQTT.GetStatus") {
        let status_result = client.get(ip, RPC_MQTT_GET_STATUS_PATH, nonce).await;
        merge_auth(&mut out, status_result.auth_required);
        if !status_result.error.is_empty() {
            errors.push(format!("MQTT.GetStatus: {}", status_result.error));
        } else {
            let status = as_dict(status_result.payload.as_ref());
            out.insert(
                "mqtt.connected".into(),
                value_or_empty(status.get("connected")),
            );
        }
    }
    if !errors.is_empty() {
        set_error(&mut out, errors.join(" | "));
    }
    out
}

pub fn row_is_true(row: &FlatRow, key: &str) -> bool {
    is_true_like(row.get(key))
}

pub fn row_is_false(row: &FlatRow, key: &str) -> bool {
    matches!(row.get(key), Some(Value::Bool(false)))
}

pub fn row_error(row: &FlatRow) -> &str {
    error_text(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_rows_have_python_bool_values() {
        let row = CsvRow::from([
            ("ip".into(), "192.168.1.2".into()),
            ("name".into(), " Plug ".into()),
        ]);
        let out = base_row(&row, &["x"]);
        assert_eq!(out.get("auth_required"), Some(&json!(false)));
        assert_eq!(out.get("name"), Some(&json!("Plug")));
    }
}
