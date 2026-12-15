use std::collections::BTreeMap;

use serde_json::Value;

/// String-valued rows read from an inventory CSV.
pub type CsvRow = BTreeMap<String, String>;
/// JSON-valued output rows. JSON scalars preserve Python CSV rendering rules.
pub type FlatRow = BTreeMap<String, Value>;

pub fn csv_value(row: &CsvRow, key: &str) -> String {
    row.get(key).map_or("", String::as_str).trim().to_string()
}

pub fn flat_string(row: &FlatRow, key: &str) -> String {
    row.get(key)
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string()
}
