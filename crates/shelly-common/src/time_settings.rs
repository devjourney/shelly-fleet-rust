use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{json, Map, Value};
use tokio::sync::Mutex;

use crate::configuration::{quote, set_config_url};
use crate::constants::*;
use crate::json_utils::as_dict;
use crate::output::format_device_label;
use crate::rpc::{
    fetch_supported_methods, fetch_supported_timezones, has_rpc_method, is_v2_or_newer_firmware,
    RpcClient,
};
use crate::targets::row_value;
use crate::types::{CsvRow, FlatRow};

pub const TIME_UNSUPPORTED_ERROR: &str = "Time settings not supported";

type TimezoneEntries = HashMap<(String, String), Vec<String>>;

#[derive(Debug, Clone, Default)]
pub struct TimezoneCache {
    data: Arc<Mutex<TimezoneEntries>>,
}

impl TimezoneCache {
    async fn get(
        &self,
        client: &RpcClient,
        row: &CsvRow,
        ip: &str,
        nonce: bool,
    ) -> (Option<Vec<String>>, bool, String) {
        let model = row_value(row, "model_or_type").trim();
        let version = row_value(row, "version").trim();
        let key = if !model.is_empty() && !version.is_empty() {
            (model.to_string(), version.to_string())
        } else {
            ("ip".into(), ip.to_string())
        };
        let mut data = self.data.lock().await;
        if let Some(cached) = data.get(&key) {
            return (Some(cached.clone()), false, String::new());
        }
        let (list, auth, error) = fetch_supported_timezones(client, ip, nonce).await;
        if let Some(list) = &list {
            data.insert(key, list.clone());
        }
        (list, auth, error)
    }
}

#[derive(Debug, Clone, Default)]
struct TimeSettings {
    tz: Option<Value>,
    lat: Option<Value>,
    lon: Option<Value>,
    sntp_server: Option<Value>,
}

fn extract_time_settings(payload: Option<&Value>) -> TimeSettings {
    let data = as_dict(payload);
    let location = as_dict(data.get("location"));
    let sntp = as_dict(data.get("sntp"));
    TimeSettings {
        tz: location.get("tz").cloned(),
        lat: location.get("lat").cloned(),
        lon: location.get("lon").cloned(),
        sntp_server: sntp.get("server").cloned(),
    }
}

fn csv_val(value: &Option<Value>) -> Value {
    value.clone().unwrap_or(json!(""))
}

fn floats_equal(current: Option<&Value>, target: f64) -> bool {
    match current {
        None | Some(Value::Null) | Some(Value::Bool(_)) => false,
        Some(Value::Number(value)) => value.as_f64().is_some_and(|v| (v - target).abs() <= 1e-6),
        Some(Value::String(value)) => value
            .parse::<f64>()
            .ok()
            .is_some_and(|v| (v - target).abs() <= 1e-6),
        _ => false,
    }
}

fn levenshtein(a: &str, b: &str) -> usize {
    let mut previous = (0..=b.chars().count()).collect::<Vec<_>>();
    let mut current = vec![0; previous.len()];
    for (i, ca) in a.chars().enumerate() {
        current[0] = i + 1;
        for (j, cb) in b.chars().enumerate() {
            current[j + 1] = (previous[j + 1] + 1)
                .min(current[j] + 1)
                .min(previous[j] + usize::from(ca != cb));
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[b.chars().count()]
}

pub fn format_invalid_tz_error(tz: &str, supported: &[String], context: &str) -> String {
    let cleaned = tz.trim();
    let lower = cleaned.to_ascii_lowercase();
    let normalized = lower.replace(' ', "_");
    let mut suggestions = supported
        .iter()
        .filter(|item| {
            let item = item.to_ascii_lowercase();
            item == lower || item == normalized
        })
        .take(3)
        .cloned()
        .collect::<Vec<_>>();
    if suggestions.is_empty() {
        let mut ranked = supported
            .iter()
            .map(|item| {
                let distance = levenshtein(&normalized, &item.to_ascii_lowercase());
                (distance, item)
            })
            .collect::<Vec<_>>();
        ranked.sort_by_key(|(distance, item)| (*distance, item.to_ascii_lowercase()));
        let threshold = (normalized.len().max(3) * 3) / 10;
        suggestions = ranked
            .into_iter()
            .filter(|(distance, _)| *distance <= threshold)
            .take(3)
            .map(|(_, item)| item.clone())
            .collect();
    }
    if suggestions.is_empty() && normalized.len() >= 3 {
        suggestions = supported
            .iter()
            .filter(|item| item.to_ascii_lowercase().contains(&normalized))
            .take(3)
            .cloned()
            .collect();
    }
    if suggestions.is_empty() {
        format!(
            "{context} {} (not in Shelly.ListTimezones)",
            crate::json_utils::py_repr(tz)
        )
    } else {
        format!(
            "{context} {} (not in Shelly.ListTimezones; did you mean: {}?)",
            crate::json_utils::py_repr(tz),
            suggestions.join(", ")
        )
    }
}

fn build_config_patch(
    current: &TimeSettings,
    tz: Option<&str>,
    lat: Option<f64>,
    lon: Option<f64>,
    sntp_server: Option<&str>,
) -> Value {
    let mut patch = Map::new();
    let mut location = Map::new();
    if let Some(tz) = tz.filter(|tz| current.tz.as_ref().and_then(Value::as_str) != Some(*tz)) {
        location.insert("tz".into(), json!(tz));
    }
    if let Some(lat) = lat.filter(|lat| !floats_equal(current.lat.as_ref(), *lat)) {
        location.insert("lat".into(), json!(lat));
    }
    if let Some(lon) = lon.filter(|lon| !floats_equal(current.lon.as_ref(), *lon)) {
        location.insert("lon".into(), json!(lon));
    }
    if !location.is_empty() {
        patch.insert("location".into(), Value::Object(location));
    }
    if let Some(server) = sntp_server
        .filter(|server| current.sntp_server.as_ref().and_then(Value::as_str) != Some(*server))
    {
        patch.insert("sntp".into(), json!({"server": server}));
    }
    Value::Object(patch)
}

fn settings_differ(before: &TimeSettings, after: &TimeSettings) -> bool {
    if before.tz != after.tz || before.sntp_server != after.sntp_server {
        return true;
    }
    for (a, b) in [(&before.lat, &after.lat), (&before.lon, &after.lon)] {
        match (a, b) {
            (None, None) | (Some(Value::Null), Some(Value::Null)) => {}
            (Some(a), Some(b)) => {
                let Some(target) = b
                    .as_f64()
                    .or_else(|| b.as_str().and_then(|v| v.parse().ok()))
                else {
                    return true;
                };
                if !floats_equal(Some(a), target) {
                    return true;
                }
            }
            _ => return true,
        }
    }
    false
}

pub async fn list_timezones(
    client: &RpcClient,
    rows: &[CsvRow],
) -> Result<(Vec<String>, String), String> {
    let mut last_error = String::new();
    for row in rows {
        let ip = row_value(row, "ip").trim();
        if ip.is_empty() {
            continue;
        }
        let name = row_value(row, "name").trim();
        let nonce = is_v2_or_newer_firmware(row_value(row, "version"));
        let label = format_device_label(Some(ip), Some(name));
        let (methods, _, error) =
            fetch_supported_methods(client, ip, row_value(row, "generation"), nonce).await;
        if !error.is_empty() {
            last_error = format!("{label}: {error}");
            continue;
        }
        let methods = methods.unwrap_or_default();
        if methods.is_empty() || !has_rpc_method(&methods, "Shelly.ListTimezones") {
            last_error = format!("{label}: Shelly.ListTimezones is not supported");
            continue;
        }
        let (list, _, error) = fetch_supported_timezones(client, ip, nonce).await;
        if !error.is_empty() || list.is_none() {
            last_error = format!("{label}: {error}");
            continue;
        }
        return Ok((list.unwrap_or_default(), label));
    }
    Err(if last_error.is_empty() {
        "no reachable device supporting Shelly.ListTimezones found".into()
    } else {
        last_error
    })
}

pub async fn update_device_time_settings(
    client: &RpcClient,
    row: &CsvRow,
    cache: &TimezoneCache,
    tz: Option<&str>,
    lat: Option<f64>,
    lon: Option<f64>,
    sntp_server: Option<&str>,
) -> FlatRow {
    let ip = row_value(row, "ip").trim();
    let name = row_value(row, "name").trim();
    let wants_update = tz.is_some() || lat.is_some() || lon.is_some() || sntp_server.is_some();
    let mut out = FlatRow::new();
    for (key, value) in [
        ("ip", json!(ip)),
        ("name", json!(name)),
        ("tz_before", json!("")),
        ("tz_after", json!("")),
        ("lat_before", json!("")),
        ("lat_after", json!("")),
        ("lon_before", json!("")),
        ("lon_after", json!("")),
        ("sntp_server_before", json!("")),
        ("sntp_server_after", json!("")),
        ("set_called", json!(false)),
        ("changed", json!(false)),
        ("restart_required", json!(false)),
        ("auth_required", json!(false)),
        ("error", json!("")),
    ] {
        out.insert(key.into(), value);
    }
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
    if !has_rpc_method(&methods, "Sys.GetConfig")
        || (wants_update && !has_rpc_method(&methods, "Sys.SetConfig"))
    {
        out.insert("error".into(), json!(TIME_UNSUPPORTED_ERROR));
        return out;
    }
    let before_result = client.get(ip, RPC_SYS_GET_CONFIG_PATH, nonce).await;
    let mut auth_seen = auth || before_result.auth_required;
    if !before_result.error.is_empty() {
        out.insert(
            "error".into(),
            json!(format!("Sys.GetConfig (before): {}", before_result.error)),
        );
        out.insert("auth_required".into(), json!(auth_seen));
        return out;
    }
    let before = extract_time_settings(before_result.payload.as_ref());
    out.insert("tz_before".into(), csv_val(&before.tz));
    out.insert("lat_before".into(), csv_val(&before.lat));
    out.insert("lon_before".into(), csv_val(&before.lon));
    out.insert("sntp_server_before".into(), csv_val(&before.sntp_server));
    let supports_list = has_rpc_method(&methods, "Shelly.ListTimezones");
    let need_list = supports_list
        && (tz.is_some()
            || (!wants_update
                && before
                    .tz
                    .as_ref()
                    .and_then(Value::as_str)
                    .is_some_and(|v| !v.trim().is_empty())));
    let mut supported = None;
    if need_list {
        let (list, tz_auth, error) = cache.get(client, row, ip, nonce).await;
        auth_seen |= tz_auth;
        if !error.is_empty() || list.is_none() {
            copy_before_to_after(&mut out);
            out.insert("error".into(), json!(error));
            out.insert("auth_required".into(), json!(auth_seen));
            return out;
        }
        supported = list;
    }
    if let (Some(requested), Some(supported)) = (tz, supported.as_ref()) {
        if !supported.iter().any(|item| item == requested) {
            copy_before_to_after(&mut out);
            out.insert(
                "error".into(),
                json!(format_invalid_tz_error(
                    requested,
                    supported,
                    "invalid timezone"
                )),
            );
            out.insert("auth_required".into(), json!(auth_seen));
            return out;
        }
    }
    if !wants_update {
        if let (Some(current), Some(supported)) = (
            before
                .tz
                .as_ref()
                .and_then(Value::as_str)
                .filter(|v| !v.trim().is_empty()),
            supported.as_ref(),
        ) {
            if !supported.iter().any(|item| item == current) {
                copy_before_to_after(&mut out);
                out.insert(
                    "error".into(),
                    json!(format_invalid_tz_error(
                        current,
                        supported,
                        "configured timezone"
                    )),
                );
                out.insert("auth_required".into(), json!(auth_seen));
                return out;
            }
        }
    }
    let patch = build_config_patch(&before, tz, lat, lon, sntp_server);
    if patch == json!({}) {
        copy_before_to_after(&mut out);
        out.insert("auth_required".into(), json!(auth_seen));
        return out;
    }
    out.insert("set_called".into(), json!(true));
    let set_path = set_config_url(RPC_SYS_SET_CONFIG_PATH, &patch);
    let set_result = client.get(ip, &set_path, nonce).await;
    auth_seen |= set_result.auth_required;
    if !set_result.error.is_empty() {
        out.insert(
            "error".into(),
            json!(format!("Sys.SetConfig: {}", set_result.error)),
        );
        out.insert("auth_required".into(), json!(auth_seen));
        return out;
    }
    out.insert(
        "restart_required".into(),
        as_dict(set_result.payload.as_ref())
            .get("restart_required")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            .into(),
    );
    let after_result = client.get(ip, RPC_SYS_GET_CONFIG_PATH, nonce).await;
    auth_seen |= after_result.auth_required;
    out.insert("auth_required".into(), json!(auth_seen));
    if !after_result.error.is_empty() {
        out.insert(
            "error".into(),
            json!(format!("Sys.GetConfig (after): {}", after_result.error)),
        );
        return out;
    }
    let after = extract_time_settings(after_result.payload.as_ref());
    out.insert("tz_after".into(), csv_val(&after.tz));
    out.insert("lat_after".into(), csv_val(&after.lat));
    out.insert("lon_after".into(), csv_val(&after.lon));
    out.insert("sntp_server_after".into(), csv_val(&after.sntp_server));
    out.insert("changed".into(), json!(settings_differ(&before, &after)));
    let remaining = build_config_patch(&after, tz, lat, lon, sntp_server);
    if remaining != json!({}) {
        out.insert(
            "error".into(),
            json!(format!(
                "settings did not match after Sys.SetConfig: {remaining}"
            )),
        );
    }
    out
}

fn copy_before_to_after(out: &mut FlatRow) {
    for (before, after) in [
        ("tz_before", "tz_after"),
        ("lat_before", "lat_after"),
        ("lon_before", "lon_after"),
        ("sntp_server_before", "sntp_server_after"),
    ] {
        out.insert(after.into(), out.get(before).cloned().unwrap_or(json!("")));
    }
}

pub fn timezone_query_key(key: &str) -> String {
    quote(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patches_only_changed_values() {
        let current = TimeSettings {
            tz: Some(json!("America/New_York")),
            lat: Some(json!(40.0)),
            lon: Some(json!(-74.0)),
            sntp_server: Some(json!("pool")),
        };
        assert_eq!(
            build_config_patch(&current, Some("America/New_York"), Some(40.0), None, None),
            json!({})
        );
        assert_eq!(
            build_config_patch(&current, None, Some(41.0), None, Some("")),
            json!({"location": {"lat": 41.0}, "sntp": {"server": ""}})
        );
    }

    #[test]
    fn suggests_normalized_timezone_names() {
        let supported = vec!["America/New_York".into(), "America/Chicago".into()];
        assert!(
            format_invalid_tz_error("america/new_york", &supported, "invalid timezone")
                .contains("did you mean")
        );
    }
}
