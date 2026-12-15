//! Golden-file parity test against the Python `scan-subnet.py`.
//!
//! The fixture (six fake devices on 192.168.50.56/29) and the golden files
//! were produced from the Python implementation via tests/make_golden.py.
//! The Rust implementation must reproduce the same CSV byte-for-byte.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::thread;
use std::time::Duration;

use scan_subnet::{auth_disabled_count, build_client, probe, summary_line};
use shelly_common::constants::DEVICE_HEADERS;
use shelly_common::csvio::render_csv;

/// (ip last octet, http status, body)
const FIXTURES: &[(u8, u16, &str)] = &[
    (57, 404, "not found"),
    (58, 200, "this is not json"),
    (
        59,
        200,
        r#"{"gen": 2, "model": "SNSW-001P16EU", "app": "switch", "id": "shellyplus1pm-59", "ver": "1.3.0", "auth_en": true, "name": "Kitchen, Big"}"#,
    ),
    (
        60,
        200,
        r#"{"type": "SHSW-1", "mac": "112233445566", "fw": "20241002", "auth": false}"#,
    ),
    (
        61,
        200,
        r#"{"gen": 4, "model": "S4SW-001P16EU", "app": "switch", "id": "shellypro4-61", "ver": "1.4.0", "auth_en": true}"#,
    ),
    (
        62,
        200,
        r#"{"gen": 2, "model": "SNPL-00112UK", "app": "plug"}"#,
    ),
];

fn spawn_stub(status: u16, body: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub");
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = [0u8; 8192];
        let _ = stream.read(&mut buf);
        let reason = if status == 200 { "OK" } else { "Not Found" };
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
    });
    port
}

#[tokio::test]
async fn rust_output_matches_python_golden() {
    // Spawn one loopback stub per fixture host. Host ports differ, so the
    // probe URL is injected per host; device identity comes from the `ip`
    // argument, exactly like the Python fixture's MockTransport keyed by URL.
    let mut ports = HashMap::new();
    for (octet, status, body) in FIXTURES {
        ports.insert(*octet, spawn_stub(*status, body));
    }

    let client = build_client(Duration::from_secs(2), Duration::from_secs(2));

    let mut rows = Vec::new();
    for (octet, _, _) in FIXTURES {
        let ip = std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 50, *octet));
        let url = format!("http://127.0.0.1:{}/shelly", ports[octet]);
        if let Some(row) = probe(&client, ip, &url, false).await {
            rows.push(row);
        }
    }
    rows.sort_by_key(|row| row.ip.parse::<std::net::IpAddr>().unwrap());

    let csv_rows: Vec<Vec<String>> = rows.iter().map(|r| r.to_csv_fields()).collect();
    let rendered = render_csv(&DEVICE_HEADERS, &csv_rows);

    let golden = include_str!("golden/scan_subnet_quiet.stdout");
    assert_eq!(
        rendered, golden,
        "CSV output diverged from Python golden file"
    );

    // Python: "Discovered 4 Shelly device(s) on 192.168.50.56/29 (1 with auth disabled)"
    let golden_stderr = include_str!("golden/scan_subnet_quiet.stderr");
    let expected_summary = golden_stderr.trim_end_matches('\n');
    assert_eq!(
        summary_line("192.168.50.56/29", &rows, None),
        expected_summary
    );
    assert_eq!(auth_disabled_count(&rows), 1);
}
