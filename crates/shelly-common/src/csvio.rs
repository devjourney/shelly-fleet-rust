//! Port of `common/csvio.py`, matching CPython's `csv` module byte-for-byte:
//! `\r\n` line terminators, minimal quoting, empty field for missing values.

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::constants::SHELLY_SANITIZE_CSV_ENV_VAR;
use crate::json_utils::py_value;
use crate::types::{CsvRow, FlatRow};

static SANITIZE_CSV_ENABLED: AtomicBool = AtomicBool::new(false);

pub fn enable_csv_sanitization() {
    SANITIZE_CSV_ENABLED.store(true, Ordering::Relaxed);
}

pub fn is_csv_sanitization_enabled() -> bool {
    SANITIZE_CSV_ENABLED.load(Ordering::Relaxed)
        || std::env::var(SHELLY_SANITIZE_CSV_ENV_VAR)
            .ok()
            .is_some_and(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
}

/// Prefixes spreadsheet formula-triggering cells (`=`, `+`, `@`, `\t`, `\r`, `\n`,
/// and non-numeric `-`) with `'` to mitigate CSV formula injection (CWE-1236).
pub fn sanitize_csv_field(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let trimmed = value.trim_start_matches(' ');
    let needs_prefix = if value.starts_with(['=', '+', '@', '\t', '\r', '\n'])
        || trimmed.starts_with(['=', '+', '@', '\t', '\r', '\n'])
    {
        true
    } else if trimmed.starts_with('-') {
        trimmed
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|n| n.is_finite())
            .is_none()
    } else {
        false
    };
    if needs_prefix {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

fn write_rows_with_options<W: Write>(
    mut w: csv::Writer<W>,
    headers: &[&str],
    rows: &[Vec<String>],
    sanitize: bool,
) -> io::Result<()> {
    if sanitize {
        let safe_headers: Vec<String> = headers.iter().map(|h| sanitize_csv_field(h)).collect();
        w.write_record(&safe_headers).map_err(csv_err)?;
        for row in rows {
            let safe_row: Vec<String> = row.iter().map(|cell| sanitize_csv_field(cell)).collect();
            w.write_record(&safe_row).map_err(csv_err)?;
        }
    } else {
        w.write_record(headers).map_err(csv_err)?;
        for row in rows {
            w.write_record(row).map_err(csv_err)?;
        }
    }
    w.flush()?;
    Ok(())
}

fn write_rows<W: Write>(
    w: csv::Writer<W>,
    headers: &[&str],
    rows: &[Vec<String>],
) -> io::Result<()> {
    write_rows_with_options(w, headers, rows, is_csv_sanitization_enabled())
}

fn csv_err(e: csv::Error) -> io::Error {
    io::Error::other(e)
}

fn new_writer<W: Write>(w: W) -> csv::Writer<W> {
    csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_writer(w)
}

/// Write rows to `path`, truncating any existing file (like Python's `open(path, "w")`).
pub fn write_csv_rows(path: &str, headers: &[&str], rows: &[Vec<String>]) -> io::Result<()> {
    let file = File::create(Path::new(path))?;
    let buf = io::BufWriter::new(file);
    write_rows(new_writer(buf), headers, rows)
}

/// Write rows to stdout.
pub fn write_stdout_csv(headers: &[&str], rows: &[Vec<String>]) -> io::Result<()> {
    let stdout = io::stdout();
    let locked = stdout.lock();
    write_rows(new_writer(locked), headers, rows)
}

/// Python-style rendering of `None`/`bool`/string scalars, as produced by
/// `csv.DictWriter` when handed the raw `DiscoveredDeviceRow` dict:
/// `None` -> "", `True` -> "True", `False` -> "False".
pub fn py_opt_str(value: &Option<String>) -> String {
    value.clone().unwrap_or_default()
}

pub fn py_opt_bool(value: &Option<bool>) -> String {
    match value {
        Some(true) => "True".to_string(),
        Some(false) => "False".to_string(),
        None => String::new(),
    }
}

pub fn flat_fields<'a>(headers: impl IntoIterator<Item = &'a str>, row: &FlatRow) -> Vec<String> {
    headers
        .into_iter()
        .map(|header| py_value(row.get(header)))
        .collect()
}

pub fn write_flat_stdout(headers: &[&str], rows: &[FlatRow]) -> io::Result<()> {
    let rows = rows
        .iter()
        .map(|row| flat_fields(headers.iter().copied(), row))
        .collect::<Vec<_>>();
    write_stdout_csv(headers, &rows)
}

pub fn write_flat_csv(path: &str, headers: &[&str], rows: &[FlatRow]) -> io::Result<()> {
    let rows = rows
        .iter()
        .map(|row| flat_fields(headers.iter().copied(), row))
        .collect::<Vec<_>>();
    write_csv_rows(path, headers, &rows)
}

pub fn csv_to_flat(row: &CsvRow) -> FlatRow {
    row.iter()
        .map(|(key, value)| (key.clone(), serde_json::Value::String(value.clone())))
        .collect()
}

/// Render CSV to a `String` (same bytes that would be written to a file/stdout).
pub fn render_csv(headers: &[&str], rows: &[Vec<String>]) -> String {
    render_csv_with_options(headers, rows, is_csv_sanitization_enabled())
}

pub fn render_csv_with_options(headers: &[&str], rows: &[Vec<String>], sanitize: bool) -> String {
    let mut buf = Vec::new();
    write_rows_with_options(new_writer(&mut buf), headers, rows, sanitize)
        .expect("writing to a Vec cannot fail");
    String::from_utf8(buf).expect("csv output is utf-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(rows: Vec<Vec<String>>) -> String {
        render_csv_with_options(&["a", "b"], &rows, false)
    }

    #[test]
    fn matches_python_csv_output() {
        assert_eq!(
            render(vec![
                vec!["plain".into(), "x".into()],
                vec!["with,comma".into(), "with\"quote".into()],
                vec!["".into(), "multi\nline".into()],
                vec!["True".into(), "".into()],
            ]),
            "a,b\r\nplain,x\r\n\"with,comma\",\"with\"\"quote\"\r\n,\"multi\nline\"\r\nTrue,\r\n"
        );
    }

    #[test]
    fn sanitizes_csv_formulas_while_preserving_negative_numbers() {
        assert_eq!(
            sanitize_csv_field("=CMD|' /C calc'!A0"),
            "'=CMD|' /C calc'!A0"
        );
        assert_eq!(sanitize_csv_field("+SUM(A1:A2)"), "'+SUM(A1:A2)");
        assert_eq!(
            sanitize_csv_field("@HYPERLINK(\"http://x\")"),
            "'@HYPERLINK(\"http://x\")"
        );
        assert_eq!(sanitize_csv_field("\t=1+1"), "'\t=1+1");
        assert_eq!(sanitize_csv_field(" =1+1"), "' =1+1");
        assert_eq!(sanitize_csv_field("-cmd|calc"), "'-cmd|calc");
        assert_eq!(sanitize_csv_field("-1+2"), "'-1+2");
        assert_eq!(sanitize_csv_field("-74.006"), "-74.006");
        assert_eq!(sanitize_csv_field("-62"), "-62");
        assert_eq!(sanitize_csv_field("Living Room"), "Living Room");

        let rendered = render_csv_with_options(
            &["name", "=bad_header", "lon"],
            &[vec!["=1+1".into(), "ok".into(), "-74.0".into()]],
            true,
        );
        assert_eq!(rendered, "name,'=bad_header,lon\r\n'=1+1,ok,-74.0\r\n");
    }
}
