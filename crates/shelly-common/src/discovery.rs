//! Minimal port of the `/shelly` discovery payload parsing from
//! `common/targets.py::parse_shelly_discovery_payload` and the
//! `DiscoveredDeviceRow` type from `common/types.py`.

use serde_json::Value;

/// Row shape matching Python's `DiscoveredDeviceRow` TypedDict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredDeviceRow {
    pub ip: String,
    pub generation: String,
    pub model_or_type: Option<String>,
    pub app: Option<String>,
    pub id_or_mac: Option<String>,
    pub version: Option<String>,
    pub auth_enabled: Option<bool>,
    pub name: Option<String>,
}

impl DiscoveredDeviceRow {
    /// Field order matches `DEVICE_HEADERS` / Python's `csv.DictWriter`.
    pub fn to_csv_fields(&self) -> Vec<String> {
        vec![
            self.ip.clone(),
            self.generation.clone(),
            crate::csvio::py_opt_str(&self.model_or_type),
            crate::csvio::py_opt_str(&self.app),
            crate::csvio::py_opt_str(&self.id_or_mac),
            crate::csvio::py_opt_str(&self.version),
            crate::csvio::py_opt_bool(&self.auth_enabled),
            crate::csvio::py_opt_str(&self.name),
        ]
    }

    /// Python `str()` of the auth_enabled field, used in verbose logs.
    pub fn auth_enabled_py(&self) -> &'static str {
        match self.auth_enabled {
            Some(true) => "True",
            Some(false) => "False",
            None => "None",
        }
    }
}

/// Port of `parse_shelly_discovery_payload`. Returns `None` when the payload
/// does not look like a Shelly `/shelly` response.
pub fn parse_shelly_discovery_payload(ip: &str, payload: &Value) -> Option<DiscoveredDeviceRow> {
    let obj = payload.as_object()?;

    if let Some(gen) = obj.get("gen") {
        return Some(DiscoveredDeviceRow {
            ip: ip.to_string(),
            generation: format!("Gen{}", py_json_scalar(gen)),
            model_or_type: json_opt_string(obj.get("model")),
            app: json_opt_string(obj.get("app")),
            id_or_mac: json_opt_string(obj.get("id")),
            version: json_opt_string(obj.get("ver")),
            auth_enabled: json_opt_bool(obj.get("auth_en")),
            name: json_opt_string(obj.get("name")),
        });
    }

    if obj.contains_key("type") && obj.contains_key("mac") {
        return Some(DiscoveredDeviceRow {
            ip: ip.to_string(),
            generation: "Gen1".to_string(),
            model_or_type: json_opt_string(obj.get("type")),
            app: None,
            id_or_mac: json_opt_string(obj.get("mac")),
            version: json_opt_string(obj.get("fw")),
            auth_enabled: json_opt_bool(obj.get("auth")),
            name: None,
        });
    }

    None
}

/// Render a JSON scalar the way Python's f-string `{value}` would for the
/// `gen` field (ints stay bare, strings stay unquoted).
fn py_json_scalar(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        Value::Null => "None".to_string(),
        other => other.to_string(),
    }
}

/// Mirror `payload.get(key)` + implicit `str()` coercion: strings pass through,
/// numbers/bools are stringified; null/missing -> None.
fn json_opt_string(value: Option<&Value>) -> Option<String> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Bool(b)) => Some(if *b { "True" } else { "False" }.to_string()),
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(other) => Some(other.to_string()),
    }
}

/// Mirror `payload.get("auth_en")` used as a Python bool: JSON bools map
/// directly; anything else is passed through `bool()`-ish truthiness.
fn json_opt_bool(value: Option<&Value>) -> Option<bool> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::Number(n)) => Some(n.as_f64().map(|f| f != 0.0).unwrap_or(false)),
        Some(Value::String(s)) => Some(!s.is_empty()),
        Some(_) => Some(true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_gen2_payload() {
        let payload = json!({
            "gen": 2, "model": "SNSW-001P16EU", "app": "switch", "id": "abc123",
            "ver": "1.0.0", "auth_en": true, "name": "Kettle"
        });
        let row = parse_shelly_discovery_payload("192.168.1.5", &payload).unwrap();
        assert_eq!(row.generation, "Gen2");
        assert_eq!(row.model_or_type.as_deref(), Some("SNSW-001P16EU"));
        assert_eq!(row.auth_enabled, Some(true));
        assert_eq!(row.name.as_deref(), Some("Kettle"));
        assert_eq!(row.ip, "192.168.1.5");
    }

    #[test]
    fn parses_gen1_payload() {
        let payload = json!({"type": "SHSW-1", "mac": "AABBCC", "fw": "20230913", "auth": false});
        let row = parse_shelly_discovery_payload("10.0.0.9", &payload).unwrap();
        assert_eq!(row.generation, "Gen1");
        assert_eq!(row.model_or_type.as_deref(), Some("SHSW-1"));
        assert_eq!(row.id_or_mac.as_deref(), Some("AABBCC"));
        assert_eq!(row.version.as_deref(), Some("20230913"));
        assert_eq!(row.auth_enabled, Some(false));
        assert_eq!(row.name, None);
        assert_eq!(row.app, None);
    }

    #[test]
    fn rejects_unknown_payloads() {
        assert!(parse_shelly_discovery_payload("10.0.0.9", &json!({"hello": "world"})).is_none());
        assert!(parse_shelly_discovery_payload("10.0.0.9", &json!([1, 2, 3])).is_none());
        assert!(parse_shelly_discovery_payload("10.0.0.9", &json!("str")).is_none());
    }

    #[test]
    fn csv_fields_match_python_bool_and_none_formatting() {
        let row = DiscoveredDeviceRow {
            ip: "192.168.1.5".into(),
            generation: "Gen2".into(),
            model_or_type: Some("M".into()),
            app: None,
            id_or_mac: None,
            version: Some("1.0".into()),
            auth_enabled: Some(false),
            name: None,
        };
        assert_eq!(
            row.to_csv_fields(),
            vec!["192.168.1.5", "Gen2", "M", "", "", "1.0", "False", ""]
        );
    }
}
