use serde_json::{json, Value};

use crate::constants::RPC_GET_STATUS_PATH;
use crate::csvio::csv_to_flat;
use crate::json_utils::flatten_json;
use crate::rpc::{is_v2_or_newer_firmware, RpcClient};
use crate::targets::{probe_live_device_row, row_value};
use crate::types::{CsvRow, FlatRow};

pub async fn fetch_status(
    client: &RpcClient,
    row: &CsvRow,
    already_probed: bool,
) -> (FlatRow, bool) {
    let mut out = csv_to_flat(row);
    let ip = row_value(row, "ip").trim();
    if ip.is_empty() {
        out.insert("error".into(), json!("missing ip"));
        return (out, false);
    }
    let mut live_version = row_value(row, "version").trim().to_string();
    if !already_probed {
        let (live, error) = probe_live_device_row(client, ip, Some(row)).await;
        let Some(live) = live else {
            out.insert("error".into(), json!(error));
            return (out, false);
        };
        live_version = row_value(&live, "version").to_string();
        for (key, value) in live {
            if out.contains_key(&key) {
                out.insert(key, Value::String(value));
            }
        }
    }
    let result = client
        .get(
            ip,
            RPC_GET_STATUS_PATH,
            is_v2_or_newer_firmware(&live_version),
        )
        .await;
    if !result.error.is_empty() {
        out.insert("error".into(), json!(result.error));
        return (out, result.auth_required);
    }
    if let Some(payload) = result.payload {
        out.extend(flatten_json(&payload, "status"));
    }
    (out, result.auth_required)
}
