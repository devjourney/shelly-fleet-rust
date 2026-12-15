//! Port of `common/output.py`. All human-facing diagnostics go to stderr;
//! stdout is reserved for primary data (CSV).

use std::io::Write;

/// Escapes C0/C1 control characters (ANSI/OSC terminal escapes, CR/LF, BEL, BS)
/// and Unicode bidirectional overrides while preserving all printable UTF-8.
pub fn sanitize_terminal_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_control() || matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}') {
            let code = ch as u32;
            if code <= 0xFF {
                out.push_str(&format!("\\x{code:02x}"));
            } else {
                out.push_str(&format!("\\u{{{code:04x}}}"));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// `[verbose]` diagnostics, printed only when `verbose` is set.
pub fn vlog(verbose: bool, message: &str) {
    if verbose {
        eprintln!("[verbose] {}", sanitize_terminal_text(message));
        let _ = std::io::stderr().flush();
    }
}

/// Status summary line (stderr).
pub fn print_status(message: &str) {
    eprintln!("{}", sanitize_terminal_text(message));
    let _ = std::io::stderr().flush();
}

/// Error line (stderr, `Error: ` prefix).
pub fn print_error(message: &str) {
    eprintln!("Error: {}", sanitize_terminal_text(message));
    let _ = std::io::stderr().flush();
}

/// `"ip (name)"`, matching `format_device_label` in `common/output.py`.
pub fn flat_device_errors(
    rows: &[crate::types::FlatRow],
    unsupported: &str,
) -> Vec<(Option<String>, Option<String>, String)> {
    rows.iter()
        .filter_map(|row| {
            let error = row
                .get("error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if error.is_empty() || error == unsupported {
                return None;
            }
            Some((
                row.get("ip")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string),
                row.get("name")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string),
                error.to_string(),
            ))
        })
        .collect()
}

pub fn print_device_errors(errors: &[(Option<String>, Option<String>, String)]) {
    if errors.is_empty() {
        return;
    }
    eprintln!("Encountered errors for {} device(s):", errors.len());
    for (ip, name, error) in errors {
        eprintln!(
            "  {}: {}",
            format_device_label(ip.as_deref(), name.as_deref()),
            sanitize_terminal_text(error)
        );
    }
}

pub fn format_device_label(ip: Option<&str>, name: Option<&str>) -> String {
    let ip_clean = sanitize_terminal_text(ip.unwrap_or("").trim());
    let name_clean = sanitize_terminal_text(name.unwrap_or("").trim());
    if !ip_clean.is_empty() && !name_clean.is_empty() && name_clean != ip_clean {
        return format!("{ip_clean} ({name_clean})");
    }
    if !ip_clean.is_empty() {
        return ip_clean;
    }
    if !name_clean.is_empty() {
        return format!("(missing ip) ({name_clean})");
    }
    "(missing ip)".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_prefers_ip_and_name() {
        assert_eq!(
            format_device_label(Some("192.168.1.5"), Some("Kettle")),
            "192.168.1.5 (Kettle)"
        );
        assert_eq!(
            format_device_label(Some("192.168.1.5"), Some("192.168.1.5")),
            "192.168.1.5"
        );
        assert_eq!(
            format_device_label(Some("192.168.1.5"), None),
            "192.168.1.5"
        );
        assert_eq!(
            format_device_label(None, Some("Kettle")),
            "(missing ip) (Kettle)"
        );
        assert_eq!(format_device_label(None, None), "(missing ip)");
        assert_eq!(format_device_label(Some("  "), Some("  ")), "(missing ip)");
    }

    #[test]
    fn sanitizes_terminal_escape_sequences_idempotently() {
        let malicious = "Plug\x1b]52;c;evil\x07\r\nFake line\u{009b}2J\u{202e}spoof";
        let sanitized = format_device_label(Some("192.168.1.5"), Some(malicious));
        assert_eq!(
            sanitized,
            "192.168.1.5 (Plug\\x1b]52;c;evil\\x07\\x0d\\x0aFake line\\x9b2J\\u{202e}spoof)"
        );
        assert_eq!(sanitize_terminal_text(&sanitized), sanitized);
        assert_eq!(sanitize_terminal_text("Küche — Lamp"), "Küche — Lamp");
    }
}
