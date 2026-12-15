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

## Security hardening extensions

Beyond the baseline Python parity contract, the Rust workspace enforces several defensive defaults and opt-in hardening flags:

- **HTTPS transport preservation:** `https://` targets connect over TLS (`--tls-ca` / `--insecure`) instead of silently downgrading to cleartext `http://`.
- **Target & CSV host validation:** Single-device targets and CSV `ip` cells accept authority-only endpoints and reject URL paths, query strings, fragments, userinfo, and invalid characters before issuing requests.
- **Digest authentication hardening:** Requires `SHA-256` with `qop=auth` by default (`--allow-legacy-md5-digest` restores `MD5` with `qop=auth` opt-in; legacy `qop`-less RFC 2069 and unimplemented `*-sess` variants are rejected), escapes quoted header parameters, and increments `nonce_count` atomically under lock.
- **Resource & archive bounds:** Finite/bounded CLI duration validation, lazy `scan-subnet` host iteration with `--max-hosts` (default `65536`), bounded HTTP response bodies (64 KiB discovery, 2 MiB RPC, 16 KiB errors), non-unicast mDNS IPv4 filtering in `scan-mdns`, and size/entry/decompression caps on downloaded and local backup ZIP archives.
- **Output & verification hardening:** Terminal control-character/bidi escaping on diagnostic output, opt-in CSV formula sanitization (`--sanitize-csv` / `SHELLY_SANITIZE_CSV=1`), post-update `/shelly` firmware version change verification in `check-for-update`, and optional `ble-report --flag-observer` enforcement.
