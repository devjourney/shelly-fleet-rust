# Python → Rust parity

All 18 utilities from the Python project have Rust binary crates with the same names (without the `.py` suffix). The Python implementation remains the behavioral reference.

## Common contract

Every applicable utility preserves:

- CSV file, IP literal, friendly device name, hostname, URL, `host:port`, and bracketed IPv6 target handling.
- Friendly-name DHCP/mDNS candidate normalization and live `/shelly` metadata discovery.
- Fixed-user (`admin`) HTTP Digest authentication, `--password`, `SHELLY_PWD`, nonce reuse, and MD5/SHA-256 challenges.
- Bounded fleet concurrency (32 RPC workers, 64 scan workers), split connect/read timeouts, and stable input-order CSV results.
- Python-style CSV values (`True`, `False`, empty nulls), CRLF records, dynamic flattened status columns, and compact nested JSON arrays.
- stdout for primary data, stderr for status/errors, per-device errors without a nonzero exit, fatal errors as `Error: ...` with exit 1, and CLI usage errors with exit 2.

## Utility coverage

| Utility | Ported behavior | Differential verification |
| --- | --- | --- |
| `scan-subnet` | CIDR ambiguity rules, host enumeration, `/shelly` discovery, inventory CSV | Existing golden test in `crates/scan-subnet/tests/parity.rs` |
| `scan-mdns` | `_shelly._tcp` browsing, IPv4 de-duplication, `/shelly` probes, unresolved-instance errors | Native `mdns-sd` implementation; network-dependent behavior is intended for hand verification |
| `get-status` | Live metadata, flattened status JSON, optional output file | Mock-device success and verbose cases |
| `check-for-update` | Stable checks, Gen1 rejection, update trigger/polling, firmware re-read | Check-only and apply-update cases |
| `wifi-report` | Method detection and selected WiFi config fields | Success and verbose cases |
| `cloud-report` | Config/status, status-enabled fallback and filtering | Success, filtered, and verbose cases |
| `disable-cloud` | Capability checks, disable, optional reboot and uptime verification | Immediate and reboot-required cases |
| `matter-report` | Config/status, enabled filtering | Success, filtered, and verbose cases |
| `disable-matter` | Capability checks, disable, confirmation without reboot | Enabled and already-disabled behavior |
| `modbus-report` | Config/status, either-source enabled filtering | Success, filtered, and verbose cases |
| `disable-modbus` | Capability checks, disable, optional reboot and uptime verification | Immediate and reboot-required cases |
| `update-time-settings` | Audit/update, paginated timezone lists, model/firmware cache, validation, patch verification | Audit, update, list, and verbose cases |
| `backup-device` | Metadata/provisioning/capability checks, reboot, backup readiness, chunked base64 download, ZIP/key output | Encrypted chunked backup with identical archive/key bytes |
| `restore-device` | ZIP/manifest/key/auth inspection, compatibility checks, chunked upload retry, restore polling, auth-domain re-key | Unencrypted chunked upload, manifest checks, and reboot polling |
| `ble-report` | BLE config/status, script detection/status fallback, KVS exceptions, compliance filtering | Running proxy, exception, filtered, and verbose cases |
| `mqtt-report` | Config/status fields and disabled filtering | Success, filtered, and verbose cases |
| `survey-methods` | Per-method device counts and ordering | Mixed method-list tally |
| `devices-by-methods-report` | Case-insensitive matching, inventory output, JSON cache refresh/reuse | Matching/non-matching live queries; cache implementation in the same binary |

## Reproducing differential checks

See [README.md](../README.md#development-and-parity-testing). The scripts under `tests/` run the real Python commands and Rust binaries against local mock Shelly devices and compare return codes, stdout, and stderr. They do not touch real devices.

## Deliberate cosmetic/platform differences

- Clap generates help and usage-error layout rather than reproducing argparse's formatting word-for-word. Option names, defaults, positionals, and exit codes are preserved.
- Low-level transport exception text comes from `reqwest` rather than `httpx`. HTTP status handling, authentication failures, JSON errors, per-device error placement, and fatal exit behavior are preserved.
- mDNS packet timing and service event ordering depend on the operating system and network, as they do with Python's `zeroconf`; output devices are still sorted and de-duplicated by IP.
- The Rust archive utilities validate and upload encrypted backups without decrypting them locally, matching the Python workflow: the inferred key is supplied to the device for restoration.
