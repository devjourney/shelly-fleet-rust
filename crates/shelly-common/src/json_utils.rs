use serde_json::{Map, Value};

use crate::types::FlatRow;

pub fn as_dict(value: Option<&Value>) -> Map<String, Value> {
    value
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

pub fn is_true_like(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(v)) => *v,
        Some(Value::String(v)) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "on"
        ),
        Some(Value::Number(v)) => v.as_f64() == Some(1.0),
        _ => false,
    }
}

/// Flatten nested objects with dotted keys. Arrays and empty objects retain
/// compact JSON representations, matching common/json_utils.py.
pub fn flatten_json(value: &Value, prefix: &str) -> FlatRow {
    fn walk(value: &Value, key: String, out: &mut FlatRow) {
        match value {
            Value::Object(map) if map.is_empty() => {
                out.insert(key, Value::String("{}".into()));
            }
            Value::Object(map) => {
                for (child_key, item) in map {
                    let next = if key.is_empty() {
                        child_key.clone()
                    } else {
                        format!("{key}.{child_key}")
                    };
                    walk(item, next, out);
                }
            }
            Value::Array(_) => {
                out.insert(key, Value::String(value.to_string()));
            }
            _ => {
                out.insert(key, value.clone());
            }
        }
    }
    let mut out = FlatRow::new();
    walk(value, prefix.to_string(), &mut out);
    out
}

/// Python str()-like rendering used by csv.DictWriter.
pub fn py_value(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::Bool(true)) => "True".into(),
        Some(Value::Bool(false)) => "False".into(),
        Some(Value::String(v)) => v.clone(),
        Some(Value::Number(v)) => v.to_string(),
        Some(v @ (Value::Array(_) | Value::Object(_))) => v.to_string(),
    }
}

pub fn value_or_empty(value: Option<&Value>) -> Value {
    match value {
        None | Some(Value::Null) => Value::String(String::new()),
        Some(value) => value.clone(),
    }
}

pub fn py_repr_value(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => py_repr(text),
        None | Some(Value::Null) => "None".into(),
        _ => py_value(value),
    }
}

/// Python repr() for the string values used in diagnostics. Python prefers
/// single quotes unless the string contains a single quote but no double quote.
pub fn py_repr(value: &str) -> String {
    let quote = if value.contains('\'') && !value.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch == quote => {
                out.push('\\');
                out.push(ch);
            }
            ch if ch.is_control() => out.push_str(&format!("\\x{:02x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push(quote);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn flatten_and_render_like_python() {
        let value = json!({"sys": {"uptime": 12, "empty": {}}, "items": [1, true]});
        let row = flatten_json(&value, "status");
        assert_eq!(py_value(row.get("status.sys.uptime")), "12");
        assert_eq!(py_value(row.get("status.sys.empty")), "{}");
        assert_eq!(py_value(row.get("status.items")), "[1,true]");
        assert_eq!(py_value(Some(&Value::Bool(false))), "False");
        assert_eq!(py_value(Some(&Value::Null)), "");
        assert_eq!(py_repr("Mock Device"), "'Mock Device'");
        assert_eq!(py_repr("Donna's Lamp"), "\"Donna's Lamp\"");
    }
}
