use serde_json::{json, Value};

use crate::constants::*;
use crate::json_utils::{as_dict, is_true_like};
use crate::output::vlog;
use crate::rpc::{
    fetch_supported_methods, has_rpc_method, is_v2_or_newer_firmware, RpcCallResult, RpcClient,
};
use crate::targets::row_value;
use crate::types::{CsvRow, FlatRow};

pub const BLE_UNSUPPORTED_ERROR: &str = "BLE not supported";

pub fn is_ble_script_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let bytes = lower.as_bytes();
    bytes.windows(3).enumerate().any(|(index, window)| {
        window == b"ble"
            && (index == 0 || !bytes[index - 1].is_ascii_alphanumeric())
            && (index + 3 == bytes.len() || !bytes[index + 3].is_ascii_alphanumeric())
    })
}

fn proxy_exception_enabled(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(v)) => *v,
        Some(Value::Number(v)) => v.as_i64() == Some(1),
        Some(Value::String(v)) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"),
        _ => false,
    }
}

fn kvs_key_not_found(result: &RpcCallResult) -> bool {
    result.status_code == Some(404)
        || serde_json::from_str::<Value>(&result.response_text)
            .ok()
            .and_then(|body| body.get("code").and_then(Value::as_i64))
            == Some(-105)
}

fn format_kvs_value(value: Option<&Value>) -> Value {
    match value {
        None | Some(Value::Null) => json!(""),
        Some(v @ (Value::Object(_) | Value::Array(_))) => json!(v.to_string()),
        Some(v) => v.clone(),
    }
}

pub async fn fetch_ble_report_row(
    client: &RpcClient,
    row: &CsvRow,
    proxy_exception_key: Option<&str>,
) -> FlatRow {
    fetch_ble_report_row_with_options(client, row, proxy_exception_key, false).await
}

pub async fn fetch_ble_report_row_with_options(
    client: &RpcClient,
    row: &CsvRow,
    proxy_exception_key: Option<&str>,
    flag_observer: bool,
) -> FlatRow {
    let mut out = FlatRow::new();
    for (key, value) in [
        ("ip", json!(row_value(row, "ip").trim())),
        ("name", json!(row_value(row, "name").trim())),
        ("ble.enable", json!("")),
        ("ble.rpc.enable", json!("")),
        ("ble.observer.enable", json!("")),
        ("ble.addr", json!("")),
        ("ble.flags", json!("")),
        ("ble_script.installed", json!("")),
        ("ble_script.running", json!("")),
        ("ble_script.names", json!("")),
        (
            "ble_proxy.exception_key",
            json!(proxy_exception_key.unwrap_or("")),
        ),
        ("ble_proxy.exception_value", json!("")),
        ("ble_proxy.compliant", json!("")),
        ("auth_required", json!(false)),
        ("error", json!("")),
    ] {
        out.insert(key.into(), value);
    }
    let ip = row_value(row, "ip").trim();
    if ip.is_empty() {
        out.insert("error".into(), json!("missing ip"));
        return out;
    }
    let nonce = is_v2_or_newer_firmware(row_value(row, "version"));
    let (methods, auth, error) =
        fetch_supported_methods(client, ip, row_value(row, "generation"), nonce).await;
    out.insert("auth_required".into(), json!(auth));
    if !error.is_empty() {
        out.insert("error".into(), json!(error));
        return out;
    }
    let methods = methods.unwrap_or_default();
    if !has_rpc_method(&methods, "BLE.GetConfig") {
        out.insert("error".into(), json!(BLE_UNSUPPORTED_ERROR));
        return out;
    }
    let mut errors = Vec::new();
    let config_result = client.get(ip, RPC_BLE_GET_CONFIG_PATH, nonce).await;
    out.insert(
        "auth_required".into(),
        json!(auth || config_result.auth_required),
    );
    let mut observer_enabled = false;
    let mut config_check_ok = true;
    if !config_result.error.is_empty() {
        config_check_ok = false;
        errors.push(format!("BLE.GetConfig: {}", config_result.error));
    } else {
        let config = as_dict(config_result.payload.as_ref());
        if config.contains_key("enable") {
            out.insert(
                "ble.enable".into(),
                config.get("enable").cloned().unwrap_or(json!("")),
            );
        }
        let rpc = as_dict(config.get("rpc"));
        if rpc.contains_key("enable") {
            out.insert(
                "ble.rpc.enable".into(),
                rpc.get("enable").cloned().unwrap_or(json!("")),
            );
        }
        let observer = as_dict(config.get("observer"));
        if observer.contains_key("enable") {
            let value = observer.get("enable").cloned().unwrap_or(json!(""));
            observer_enabled = is_true_like(Some(&value));
            out.insert("ble.observer.enable".into(), value);
        }
    }
    let mut auth_seen = auth || config_result.auth_required;
    if has_rpc_method(&methods, "BLE.GetStatus") {
        let result = client.get(ip, RPC_BLE_GET_STATUS_PATH, nonce).await;
        auth_seen |= result.auth_required;
        if !result.error.is_empty() {
            errors.push(format!("BLE.GetStatus: {}", result.error));
        } else {
            let status = as_dict(result.payload.as_ref());
            if status.contains_key("addr") {
                out.insert(
                    "ble.addr".into(),
                    status.get("addr").cloned().unwrap_or(json!("")),
                );
            }
            if let Some(flags) = status.get("flags").and_then(Value::as_array) {
                out.insert(
                    "ble.flags".into(),
                    json!(flags
                        .iter()
                        .map(|value| crate::json_utils::py_value(Some(value)))
                        .collect::<Vec<_>>()
                        .join(",")),
                );
            }
        }
    }

    let mut script_check_ok = true;
    let mut ble_script_running = false;
    if has_rpc_method(&methods, "Script.List") {
        let result = client.get(ip, RPC_SCRIPT_LIST_PATH, nonce).await;
        auth_seen |= result.auth_required;
        if !result.error.is_empty() {
            script_check_ok = false;
            errors.push(format!("Script.List: {}", result.error));
        } else {
            let payload = as_dict(result.payload.as_ref());
            let scripts = payload
                .get("scripts")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let ble_scripts = scripts
                .iter()
                .filter(|item| {
                    item.get("name")
                        .and_then(Value::as_str)
                        .is_some_and(is_ble_script_name)
                })
                .collect::<Vec<_>>();
            out.insert(
                "ble_script.installed".into(),
                json!(!ble_scripts.is_empty()),
            );
            out.insert(
                "ble_script.names".into(),
                json!(ble_scripts
                    .iter()
                    .filter_map(|item| item.get("name").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("; ")),
            );
            let mut states = Vec::new();
            for item in ble_scripts {
                if item.get("running").is_some() {
                    states.push(is_true_like(item.get("running")));
                } else if has_rpc_method(&methods, "Script.GetStatus")
                    && item.get("id").and_then(Value::as_i64).is_some()
                {
                    let id = item.get("id").and_then(Value::as_i64).unwrap();
                    let path = format!("{RPC_SCRIPT_GET_STATUS_PATH}?id={id}");
                    let status = client.get(ip, &path, nonce).await;
                    auth_seen |= status.auth_required;
                    if !status.error.is_empty() {
                        script_check_ok = false;
                        errors.push(format!("Script.GetStatus(id={id}): {}", status.error));
                    } else {
                        states.push(is_true_like(
                            as_dict(status.payload.as_ref()).get("running"),
                        ));
                    }
                } else {
                    script_check_ok = false;
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                    errors.push(format!(
                        "Script.List: missing running flag for script {}",
                        crate::json_utils::py_repr(name)
                    ));
                }
            }
            if script_check_ok {
                ble_script_running = states.into_iter().any(|state| state);
                out.insert("ble_script.running".into(), json!(ble_script_running));
            }
        }
    } else {
        out.insert("ble_script.installed".into(), json!(false));
        out.insert("ble_script.running".into(), json!(false));
    }

    let mut kvs_check_ok = true;
    let mut exception_granted = false;
    if let Some(key) = proxy_exception_key.filter(|key| !key.is_empty()) {
        if has_rpc_method(&methods, "KVS.Get") {
            let path = format!(
                "{RPC_KVS_GET_PATH}?key={}",
                crate::configuration::quote(key)
            );
            let result = client.get(ip, &path, nonce).await;
            auth_seen |= result.auth_required;
            if !result.error.is_empty() {
                if kvs_key_not_found(&result) {
                    vlog(
                        client.verbose,
                        &format!(
                            "{ip}: KVS key {} not found",
                            crate::json_utils::py_repr(key)
                        ),
                    );
                } else {
                    kvs_check_ok = false;
                    errors.push(format!("KVS.Get({key}): {}", result.error));
                }
            } else {
                let value = as_dict(result.payload.as_ref()).get("value").cloned();
                out.insert(
                    "ble_proxy.exception_value".into(),
                    format_kvs_value(value.as_ref()),
                );
                exception_granted = proxy_exception_enabled(value.as_ref());
            }
        } else {
            vlog(
                client.verbose,
                &format!(
                    "{ip}: KVS.Get not supported; key {} treated as not found",
                    crate::json_utils::py_repr(key)
                ),
            );
        }
    }
    let proxy_active = ble_script_running || (flag_observer && observer_enabled);
    let compliance_inputs_ok = script_check_ok && (!flag_observer || config_check_ok);
    if compliance_inputs_ok {
        if !proxy_active {
            out.insert("ble_proxy.compliant".into(), json!(true));
        } else if proxy_exception_key.is_none() {
            out.insert("ble_proxy.compliant".into(), json!(false));
        } else if kvs_check_ok {
            out.insert("ble_proxy.compliant".into(), json!(exception_granted));
        }
    }
    out.insert("auth_required".into(), json!(auth_seen));
    if !errors.is_empty() {
        out.insert("error".into(), json!(errors.join(" | ")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_names_require_a_standalone_ble_token() {
        assert!(is_ble_script_name("aioshelly_ble_integration"));
        assert!(is_ble_script_name("BLE proxy"));
        assert!(!is_ble_script_name("troublesome"));
        assert!(!is_ble_script_name("bleproxy"));
    }

    #[tokio::test]
    async fn flag_observer_marks_active_ble_observer_non_compliant_without_exception() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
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
                let body = if path.starts_with("/rpc/Shelly.ListMethods") {
                    r#"{"methods":["Shelly.ListMethods","BLE.GetConfig","Script.List"]}"#
                } else if path.starts_with("/rpc/BLE.GetConfig") {
                    r#"{"enable":true,"rpc":{"enable":false},"observer":{"enable":true}}"#
                } else if path.starts_with("/rpc/Script.List") {
                    r#"{"scripts":[{"id":1,"name":"bleproxy","running":true}]}"#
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

        let default_res = fetch_ble_report_row(&client, &row, None).await;
        assert_eq!(default_res.get("ble.observer.enable"), Some(&json!(true)));
        assert_eq!(default_res.get("ble_proxy.compliant"), Some(&json!(true)));

        let strict_res = fetch_ble_report_row_with_options(&client, &row, None, true).await;
        assert_eq!(strict_res.get("ble_proxy.compliant"), Some(&json!(false)));
    }
}
