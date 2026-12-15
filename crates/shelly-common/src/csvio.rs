//! Port of `common/csvio.py`, matching CPython's `csv` module byte-for-byte:
//! `\r\n` line terminators, minimal quoting, empty field for missing values.

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

use crate::json_utils::py_value;
use crate::types::{CsvRow, FlatRow};

fn write_rows<W: Write>(
    mut w: csv::Writer<W>,
    headers: &[&str],
    rows: &[Vec<String>],
) -> io::Result<()> {
    w.write_record(headers).map_err(csv_err)?;
    for row in rows {
        w.write_record(row).map_err(csv_err)?;
    }
    w.flush()?;
    Ok(())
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
    let mut buf = Vec::new();
    write_rows(new_writer(&mut buf), headers, rows).expect("writing to a Vec cannot fail");
    String::from_utf8(buf).expect("csv output is utf-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(rows: Vec<Vec<String>>) -> String {
        let mut buf = Vec::new();
        let headers = ["a", "b"];
        write_rows(new_writer(&mut buf), &headers, &rows).unwrap();
        String::from_utf8(buf).unwrap()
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
}
