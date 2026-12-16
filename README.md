# shelly-fleet-rust

Rust utilities for scanning a subnet for Shelly devices, collecting device status, checking/applying stable firmware updates, and backing up/restoring device configurations.

This is a functional Rust port of the Python **shelly-fleet** project. All 18 utilities are implemented, including mDNS discovery, HTTP Digest authentication, fleet reports, configuration changes, and chunked backup/restore.

## Requirements

- Rust 1.89 or newer to build from source (`rust-toolchain.toml` selects stable)
- Network access to your Shelly devices
- mDNS discovery requires a host/network that supports link-local multicast

No Python runtime or Python packages are needed to build or use the Rust utilities.

## Build and install

Build every binary:

```bash
cargo build --release
```

The executables are written to `target/release/`. For a debug build, use `cargo build` and `target/debug/` instead. To run one directly from the workspace without installing:

```bash
cargo run -p get-status -- devices.csv status.csv
cargo run -p wifi-report -- 192.168.1.50
```

Optionally install all utilities onto your Cargo binary path:

```bash
for tool in scan-subnet scan-mdns get-status check-for-update wifi-report cloud-report disable-cloud matter-report disable-matter modbus-report disable-modbus update-time-settings backup-device restore-device ble-report mqtt-report survey-methods devices-by-methods-report; do
  cargo install --path "crates/$tool"
done
```

The examples below invoke the installed binary names. Substitute `target/release/<tool>` or `cargo run -p <tool> --` when running from a checkout without installing.

## Project utilities

- `scan-subnet` — discover Shelly devices across a subnet and write inventory CSV (to file or stdout)
- `scan-mdns` — discover Shelly devices by browsing mDNS (`_shelly._tcp`) and write inventory CSV (to file or stdout)
- `get-status` — call `Shelly.GetStatus` for a device CSV or single device and output flattened status CSV
- `check-for-update` — check stable firmware updates (and optionally apply them) for a device CSV or single device
- `wifi-report` — collect WiFi config fields (`ap/sta/sta1`) from `WiFi.GetConfig` for a device CSV or single device
- `cloud-report` — collect cloud config/status from `Cloud.GetConfig` and `Cloud.GetStatus` for a device CSV or single device
- `disable-cloud` — disable Shelly Cloud using `Cloud.GetConfig`, `Cloud.SetConfig`, and `Shelly.Reboot` when required for a device CSV or single device
- `matter-report` — collect Matter config/status from `Matter.GetConfig` and `Matter.GetStatus` for a device CSV or single device
- `disable-matter` — disable Matter protocol using `Matter.GetConfig` and `Matter.SetConfig` for a device CSV or single device
- `modbus-report` — check Modbus support via `Shelly.ListMethods` and collect Modbus-TCP config/status from `Modbus.GetConfig` and `Modbus.GetStatus` for a device CSV or single device
- `disable-modbus` — check Modbus support via `Shelly.ListMethods` and disable Modbus-TCP using `Modbus.GetConfig`, `Modbus.SetConfig`, and `Shelly.Reboot` when required for a device CSV or single device
- `ble-report` — check BLE support via `Shelly.ListMethods`, collect BLE config/status from `BLE.GetConfig` and `BLE.GetStatus`, inspect BLE proxy scripts via `Script.List`/`Script.GetStatus`, and evaluate Bluetooth proxy compliance with optional `KVS.Get` exception keys for a device CSV or single device
- `mqtt-report` — check MQTT support via `Shelly.ListMethods` and collect MQTT config/status from `MQTT.GetConfig` and `MQTT.GetStatus` for a device CSV or single device
- `survey-methods` — call `Shelly.ListMethods` for a device CSV or single device and output a CSV tally of how many devices support each RPC method
- `devices-by-methods-report` — list devices from a device CSV or single device that implement a given RPC method via `Shelly.ListMethods` (with optional JSON caching)
- `update-time-settings` — audit or standardize timezone (validated via `Shelly.ListTimezones`), coordinates, and SNTP server using `Sys.GetConfig` and `Sys.SetConfig` for a device CSV or single device
- `backup-device` — create, reboot to generate, and download a configuration backup archive from a single device using `Sys.CreateBackup`, `Shelly.Reboot`, and `Sys.DownloadBackup`
- `restore-device` — validate compatibility and encryption key requirements, upload a backup archive, and restore it to a single device using `Sys.UploadBackup` and `Sys.RestoreBackup`

Shared code lives in `crates/shelly-common/`; each utility has its own crate under `crates/`.

### Target selection (CSV file, IP address, or device name)

All inspection and configuration utilities (`get-status`, `check-for-update`, `wifi-report`, `cloud-report`, `disable-cloud`, `matter-report`, `disable-matter`, `modbus-report`, `disable-modbus`, `ble-report`, `mqtt-report`, `survey-methods`, `devices-by-methods-report`, and `update-time-settings`) take a positional `target` argument that accepts:

1. **A CSV file path** (e.g. `devices.csv` generated by `scan-subnet` or `scan-mdns`) to operate across a list of devices.
2. **A single IP address** (e.g. `192.168.1.50`).
3. **A single device name or hostname** (e.g. `Test-Plug`, `"Workshop Lights"`, `shelly1pmg4-020000000001`, or `shellyplug.local`). Friendly names with spaces or punctuation are automatically normalized into Shelly DHCP/mDNS hostname candidates (e.g. `"Guest's Reading Lamp"` → `Guest-s-Reading-Lamp`), resolved to an IP address, and probed at `/shelly` to populate device metadata (`name`, `version`, `generation`, etc.).

`backup-device` and `restore-device` use the same `target` resolution for a single device (and reject CSV files).

Single-device targets (and `ip` entries in inventory CSV files) also accept:

- An `http://` or `https://` authority-only URL (e.g. `http://192.168.1.50`, `https://192.168.1.50`, or `https://shellyplug.local:8443/`)
- A `host:port` form (e.g. `192.168.1.50:8080` or `shellyplug.local:80`)
- A bracketed IPv6 address, optionally with a port (e.g. `[fd00::1]` or `[fd00::1]:80`)

When using `https://` targets, all RPC utilities support `--tls-ca <PEM_PATH>` to trust a custom/internal CA bundle or `--insecure` to skip certificate verification for self-signed device certificates. Target URLs and CSV `ip` values must specify only a host/IP (with optional scheme and port) and must not include URL paths, query strings, fragments, or userinfo.

### Output & verbose mode (`-v` / `--verbose`)

- **stdout** carries strictly primary data (CSV rows with header, or saved/restored backup result). The one exception is `update-time-settings --list-timezones`, which prints plain timezone names (one per line) to stdout.
- **stderr** carries human-readable status summaries (`Checked N device(s): ...`), live progress, and `Encountered errors for K device(s):` reports formatted with `ip (name)` device labels.
- **`-v` / `--verbose`** prints `[verbose]` diagnostics to **stderr**, including target/DNS resolution, `/shelly` identification, HTTP/digest-auth status details, per-device summaries, and reboot/chunk progress.
- **`--sanitize-csv`** (or `SHELLY_SANITIZE_CSV=1`) prefixes spreadsheet formula-triggering cells (`=`, `+`, `@`, tab/CR/LF, and non-numeric `-`) with `'` in CSV output to protect against CSV formula injection when opening reports in spreadsheet software.

### Exit codes and errors

- Per-device failures (unreachable device, auth failure, unsupported RPC) do not change the exit code: the row is written to the CSV with the failure recorded in its `error` column, and the device is listed in the stderr `Encountered errors for K device(s):` summary.
- Fatal failures print `Error: ...` to stderr and exit with status `1`. This covers target resolution failures (unknown device name, CSV not found, invalid URL/port), invalid arguments such as an unusable `--cache` file or a missing backup/key file, `backup-device`/`restore-device` failures, and `update-time-settings --list-timezones` when no reachable device supports `Shelly.ListTimezones`.
- Success exits with status `0`. Invalid command-line usage (unknown arguments, missing required positionals such as running `scan-subnet` with no arguments, or an invalid subnet) is rejected by the argument parser with a usage message and exit status `2`.

### Authentication (`--password` and `SHELLY_PWD`)

For all scripts that communicate with password-protected devices (`get-status`, `check-for-update`, `wifi-report`, `cloud-report`, `disable-cloud`, `matter-report`, `disable-matter`, `modbus-report`, `disable-modbus`, `ble-report`, `mqtt-report`, `survey-methods`, `devices-by-methods-report`, `update-time-settings`, `backup-device`, `restore-device`):

- Shelly Gen2+ HTTP Digest authentication always uses the fixed device user `admin`.
- `--password` is **optional**, with one exception: `restore-device` requires a password (via `--password` or `SHELLY_PWD`) when the backup archive has device authentication enabled; see [14) restore-device](#14-restore-device).
- If `--password` is provided on the command line, it is used for all authenticated requests.
- If `--password` is omitted, the script checks the `SHELLY_PWD` environment variable and uses it if set.
- HTTP Digest authentication requires `SHA-256` with `qop=auth` by default (preventing MD5 and legacy RFC 2069 downgrade attacks). Pass `--allow-legacy-md5-digest` only if you intentionally need to communicate with an endpoint that only offers `MD5` (still with `qop=auth`).

```bash
export SHELLY_PWD='YOUR_PASSWORD'
```

All fleet RPC utilities (`get-status`, `check-for-update`, `wifi-report`, `cloud-report`, `disable-cloud`, `matter-report`, `disable-matter`, `modbus-report`, `disable-modbus`, `ble-report`, `mqtt-report`, `survey-methods`, `devices-by-methods-report`, `update-time-settings`) also accept the shared `--tls-ca`, `--insecure`, `--allow-legacy-md5-digest`, and `--sanitize-csv` options described above (`backup-device` and `restore-device` accept `--tls-ca`, `--insecure`, and `--allow-legacy-md5-digest`).

---

## 1) scan-subnet

Discover Shelly devices by probing `http://<ip>/shelly`.

### Usage

```bash
# Use default subnet 192.168.1.0/24 and write to file
scan-subnet devices.csv

# Use explicit subnet and write to file
scan-subnet 192.168.10.0/24 devices.csv

# Write CSV to stdout with verbose discovery logging
scan-subnet 192.168.10.0/24 --verbose > devices.csv
```

### Arguments

- positional (at least one of the two is required; running with no arguments is an error):
  - `[subnet]` (CIDR subnet; IPv4 or IPv6; default `192.168.1.0/24`)
  - `[output_csv]` (output CSV file; writes to stdout if omitted when `subnet` is provided)
- single-argument rule: when exactly one argument is given, it is parsed as a subnet if it is a valid CIDR address/network (and the CSV goes to stdout); otherwise it is treated as `output_csv` with the default subnet. An argument that looks like a subnet or IP but is invalid (e.g. `192.168.1.300/24`) is a hard error rather than a file name.
- optional:
  - `--timeout` (default `1.5`)
  - `--connect-timeout` (default `0.75`)
  - `--read-timeout` (default: `--timeout`)
  - `--max-hosts` (default `65536`; `0` to disable the subnet size limit)
  - `--sanitize-csv` (or `SHELLY_SANITIZE_CSV=1`)
  - `-v`, `--verbose`

### Output CSV columns

- `ip`
- `generation`
- `model_or_type`
- `app`
- `id_or_mac`
- `version`
- `auth_enabled`
- `name`

Script prints a discovery summary (including how many discovered devices have auth disabled) to stderr.

---

## 2) scan-mdns

Discover Shelly devices by browsing mDNS for `_shelly._tcp` service announcements (the same data shown by `avahi-browse -rpt _shelly._tcp`), then probing `http://<ip>/shelly` on each advertised IPv4 address. No subnet is required.

- Uses the native Rust `mdns-sd` crate; `avahi-daemon` is **not** required, and the utility coexists with it.
- Each Gen2+ device advertises two service instances (device ID and friendly name); results are de-duplicated by IP.
- Output CSV has the same columns as `scan-subnet`, so it can be used as the `target` for every other utility.
- Devices that are advertised but fail the `/shelly` probe, and instances that never resolve to an IPv4 address, are reported on stderr as errors.

### Usage

```bash
# Browse for the default window (5 s) and write CSV to stdout
scan-mdns > devices.csv

# Write to a file
scan-mdns devices.csv

# Longer browse window (fractions allowed) with verbose mDNS/probe logging
scan-mdns devices.csv --browse-time 7.5 --verbose
```

### Arguments

- positional:
  - `[output_csv]` (optional output CSV file; writes to stdout if omitted)
- optional:
  - `--browse-time` (seconds to browse, fractions allowed; must be > 0; default `5.0`)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `--sanitize-csv` (or `SHELLY_SANITIZE_CSV=1`)
  - `-v`, `--verbose`

### Limitations (compared with `scan-subnet`)

- Non-unicast IPv4 addresses advertised via mDNS (loopback, unspecified, multicast, broadcast) and port `0` are ignored.

- mDNS is link-local multicast: it only finds devices on the same L2 segment (unless an mDNS reflector is configured) and returns every advertised device regardless of subnet.
- Multicast over Wi-Fi is lossy. Short browse windows can miss slow responders; if device counts vary between runs, increase `--browse-time`, or use `scan-subnet` for an exhaustive inventory.
- Gen1 devices (which do not advertise `_shelly._tcp`) and devices with `Sys.GetConfig` `device.discoverable=false` are not found.
- Under WSL, mDNS requires mirrored networking mode (the default NAT mode does not pass multicast from the LAN).

---

## 3) get-status

Calls `http://<ip>/rpc/Shelly.GetStatus` for a device CSV or single device.

- Handles HTTP Digest auth (`admin` + `--password` / `SHELLY_PWD`)
- Refreshes live device metadata (`version`, `name`, `auth_enabled`, etc.) from `/shelly`
- Flattens JSON response keys under `status.*`
- Writes CSV to `output_csv` if provided, or to **stdout** if omitted

### Usage

```bash
# Fleet CSV to file (or omit status.csv to write to stdout)
get-status devices.csv status.csv

# Single device by IP or name to stdout
get-status 192.168.1.50
get-status "Workshop Lights" --verbose
```

With explicit password:

```bash
get-status devices.csv status.csv --password 'YOUR_PASSWORD'
```

### Arguments

- positional:
  - `target` (input CSV file, IP address, or device name/hostname)
  - `[output_csv]` (optional output CSV file; writes to stdout if omitted)
- optional:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`

### Output CSV columns

The header is dynamic: the input CSV's columns (or `DEVICE_HEADERS` — `ip`, `generation`, `model_or_type`, `app`, `id_or_mac`, `version`, `auth_enabled`, `name` — for a single-device target) are preserved first, followed by one `status.<key>` column for every flattened key in the device's `Shelly.GetStatus` response, plus an `error` column (empty on success). Devices with different components produce different `status.*` columns; when a column is missing for a device its cell is left empty.

---

## 4) check-for-update

Checks stable update availability for a device CSV or single device using:

- `Shelly.CheckForUpdate?stage=stable`

Optionally authorizes update using:

- `Shelly.Update?stage=stable`

When updates are applied, the script waits/polls for reboot completion and re-checks update status.

### Usage

Check a fleet CSV or a single device (prints devices with available stable updates as CSV to stdout):

```bash
check-for-update devices.csv > updates.csv
check-for-update 192.168.1.50
check-for-update Test-Plug --verbose
```

Apply stable updates where available:

```bash
check-for-update devices.csv --apply-update
check-for-update "Workshop Lights" --apply-update --verbose
```

Tune timeout/wait behavior:

```bash
check-for-update devices.csv \
  --password 'YOUR_PASSWORD' \
  --apply-update \
  --timeout 8 \
  --connect-timeout 5 \
  --read-timeout 15 \
  --update-initial-wait 15 \
  --update-poll-interval 5 \
  --update-wait-timeout 420
```

### Arguments

- positional:
  - `target` (input CSV file, IP address, or device name/hostname)
- optional auth/transport:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`
- update behavior:
  - `--apply-update`
  - `--update-initial-wait` (default `10.0`)
  - `--update-poll-interval` (default `5.0`)
  - `--update-wait-timeout` (default `300.0`)

### Output CSV columns

- `ip`
- `name`
- `current_firmware_version`
- `available_firmware_version`
- `auth_required`

Error rows keep the same columns with the failure recorded in an additional `error` column.

### Runtime behavior notes

- Gen1 devices are not supported by `Shelly.CheckForUpdate`; they are reported as per-device errors (`Shelly.CheckForUpdate not supported on Gen1 devices`) and skipped
- Queries `/shelly` live on each device to read its current running firmware version and name (ignoring any stale `version` value stored in an older input CSV), and re-reads `/shelly` after `--apply-update` completes to verify that the running firmware version actually changed from the pre-update version (when known) before marking the device `updated`
- Progress is emitted to stderr as each device completes, e.g. `[12/64] 192.168.1.40 (Kitchen Light): updated (2.0.1 -> 2.2.0)`
- Output CSV on stdout always includes headers and rows for any devices that still have updates available
- Summary counts and any errors are printed to stderr at the end

---

## 5) wifi-report

Checks `WiFi.GetConfig` support via `http://<ip>/rpc/Shelly.ListMethods` and calls `http://<ip>/rpc/WiFi.GetConfig` for a device CSV or single device.

Reports the following configuration fields from the payload:

- `ap.enable`
- `sta.enable`
- `sta.ssid`
- `sta1.enable`
- `sta1.ssid`

Also includes `ip`, `name`, `auth_required`, and `error` columns. Devices without `WiFi.GetConfig` in `Shelly.ListMethods` are marked as `WiFi not supported` and counted separately as unsupported.

### Usage

```bash
wifi-report devices.csv > wifi-report.csv
wifi-report 192.168.1.50
wifi-report Test-Plug --verbose
```

With verbose diagnostics and relaxed timeouts:

```bash
wifi-report devices.csv \
  --password 'YOUR_PASSWORD' \
  --timeout 8 \
  --connect-timeout 5 \
  --read-timeout 15 \
  --verbose > wifi-report.csv
```

### Arguments

- positional:
  - `target` (input CSV file, IP address, or device name/hostname)
- optional:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`

---

## 6) cloud-report

Checks Cloud support via `http://<ip>/rpc/Shelly.ListMethods` and calls both:

- `http://<ip>/rpc/Cloud.GetConfig`
- `http://<ip>/rpc/Cloud.GetStatus`

for a device CSV or single device and outputs a CSV report with:

- `cloud.enable`
- `cloud.server`
- `cloud.connected`

Also includes `ip`, `name`, `auth_required`, and `error` columns. Devices without `Cloud.GetConfig` in `Shelly.ListMethods` are marked as `Cloud not supported` and counted separately as unsupported.

Use `--status-enabled-only` to filter output to devices where Cloud is enabled: the `enabled` value reported by `Cloud.GetStatus`, falling back to the `enable` value from `Cloud.GetConfig` when `Cloud.GetStatus` is unsupported, fails, or omits `enabled`.

### Usage

```bash
cloud-report devices.csv > cloud-report.csv
cloud-report Test-Plug --verbose
```

Only rows where Cloud is enabled:

```bash
cloud-report devices.csv --status-enabled-only > cloud-report.csv
```

With verbose diagnostics and relaxed timeouts:

```bash
cloud-report devices.csv \
  --password 'YOUR_PASSWORD' \
  --status-enabled-only \
  --timeout 8 \
  --connect-timeout 5 \
  --read-timeout 15 \
  --verbose > cloud-report.csv
```

### Arguments

- positional:
  - `target` (input CSV file, IP address, or device name/hostname)
- optional:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--status-enabled-only` (only include rows where Cloud is enabled per `Cloud.GetStatus`, falling back to `Cloud.GetConfig` `enable`)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`

---

## 7) disable-cloud

Disables Shelly Cloud on a device CSV or single device:

1. Calls `http://<ip>/rpc/Shelly.ListMethods` to verify `Cloud.GetConfig` and `Cloud.SetConfig` are supported
2. Calls `http://<ip>/rpc/Cloud.GetConfig`
3. If Cloud is enabled, calls `http://<ip>/rpc/Cloud.SetConfig` with `enable=false`
4. If `Cloud.SetConfig` reports `restart_required=true`, calls `http://<ip>/rpc/Shelly.Reboot` and polls `Sys.GetStatus` with relaxed timeouts until the reboot completes cleanly
5. Calls `Cloud.GetConfig` again to confirm Cloud is disabled

If `Shelly.ListMethods` shows that a device does not implement the Cloud component, the script marks it as `Cloud not supported` and continues without calling `Cloud.*`.

Outputs a CSV report with:

- `cloud_enabled_before`
- `cloud_enabled_after`
- `set_called`
- `changed`
- `restart_required`
- `rebooted`

Also includes `ip`, `name`, `auth_required`, and `error` columns.

### Usage

```bash
disable-cloud devices.csv > disable-cloud.csv
disable-cloud "Workshop Lights" --verbose
```

With verbose diagnostics and custom reboot/HTTP timeouts:

```bash
disable-cloud devices.csv \
  --password 'YOUR_PASSWORD' \
  --timeout 8 \
  --connect-timeout 5 \
  --read-timeout 15 \
  --reboot-initial-wait 10 \
  --reboot-poll-interval 3 \
  --reboot-wait-timeout 240 \
  --verbose > disable-cloud.csv
```

### Arguments

- positional:
  - `target` (input CSV file, IP address, or device name/hostname)
- optional auth/transport:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--timeout` (default `4.0`; automatically relaxed to at least `15.0`s during reboots)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`
- reboot behavior (when `restart_required=true`):
  - `--reboot-delay-ms` (default `1000`)
  - `--reboot-initial-wait` (default `8.0`)
  - `--reboot-poll-interval` (default `3.0`)
  - `--reboot-wait-timeout` (default `180.0`)

---

## 8) matter-report

Checks Matter support via `http://<ip>/rpc/Shelly.ListMethods` and calls:

- `http://<ip>/rpc/Matter.GetConfig`
- `http://<ip>/rpc/Matter.GetStatus`

for a device CSV or single device and outputs a CSV report with:

- `matter.enable`
- `matter.commissionable`
- `matter.num_fabrics`

Also includes `ip`, `name`, `auth_required`, and `error` columns. Devices without `Matter.GetConfig` in `Shelly.ListMethods` are marked as `Matter not supported` and counted separately as unsupported without provoking `404` errors on `Matter.*`.

Use `--status-enabled-only` to filter output to devices where Matter is enabled (per `Matter.GetStatus`, falling back to `Matter.GetConfig` `enable` when the status is unavailable).

### Usage

```bash
matter-report devices.csv > matter-report.csv
matter-report Test-Plug --verbose
```

Only rows where Matter is enabled:

```bash
matter-report devices.csv --status-enabled-only > matter-report.csv
```

### Arguments

- positional:
  - `target` (input CSV file, IP address, or device name/hostname)
- optional:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--status-enabled-only` (only include rows where Matter is enabled per `Matter.GetStatus`, falling back to `Matter.GetConfig` `enable`)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`

---

## 9) disable-matter

Disables Matter on a device CSV or single device:

1. Calls `http://<ip>/rpc/Shelly.ListMethods` to verify `Matter.GetConfig` and `Matter.SetConfig` are supported
2. Calls `http://<ip>/rpc/Matter.GetConfig`
3. If Matter is enabled, calls `http://<ip>/rpc/Matter.SetConfig` with `enable=false`
4. Calls `Matter.GetConfig` again to confirm the setting changed

If `Shelly.ListMethods` shows that a device does not implement Matter, the script marks it as `Matter not supported` and continues without calling `Matter.*`.

Note: this script never reboots the device. If `Matter.SetConfig` reports `restart_required=true`, the flag is ignored, there is no `restart_required` output column, and the confirmation `Matter.GetConfig` call may still show Matter as enabled (reported as an error row) until the device is rebooted by other means.

Outputs a CSV report with:

- `matter_enabled_before`
- `matter_enabled_after`
- `set_called`
- `changed`

Also includes `ip`, `name`, `auth_required`, and `error` columns.

### Usage

```bash
disable-matter devices.csv > disable-matter.csv
disable-matter 192.168.1.50 --verbose
```

With verbose diagnostics and relaxed timeouts:

```bash
disable-matter devices.csv \
  --password 'YOUR_PASSWORD' \
  --timeout 8 \
  --connect-timeout 5 \
  --read-timeout 15 \
  --verbose > disable-matter.csv
```

### Arguments

- positional:
  - `target` (input CSV file, IP address, or device name/hostname)
- optional:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`

---

## 10) modbus-report

Checks Modbus-TCP capability via `http://<ip>/rpc/Shelly.ListMethods` and, on supported devices, calls:

- `http://<ip>/rpc/Modbus.GetConfig`
- `http://<ip>/rpc/Modbus.GetStatus`

for a device CSV or single device and outputs a CSV report with:

- `modbus.enable`
- `modbus.enabled`

Also includes `ip`, `name`, `auth_required`, and `error` columns. Devices whose `Shelly.ListMethods` response omits `Modbus.GetConfig` (or Gen1 devices without `/rpc/Shelly.ListMethods`) are marked as `Modbus not supported` and counted separately as unsupported without provoking `404` errors on `Modbus.*`.

Use `--status-enabled-only` to filter output to devices where Modbus-TCP is enabled. A row is included when either `Modbus.GetConfig` `enable` or `Modbus.GetStatus` `enabled` is true, so devices enabled only in config (or only in status) are both included.

### Usage

```bash
modbus-report devices.csv > modbus-report.csv
modbus-report Test-Plug --verbose
```

Only rows where Modbus is enabled:

```bash
modbus-report devices.csv --status-enabled-only > modbus-report.csv
```

### Arguments

- positional:
  - `target` (input CSV file, IP address, or device name/hostname)
- optional:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--status-enabled-only` (only include rows where `Modbus.GetConfig` `enable` or `Modbus.GetStatus` `enabled` is true)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`

---

## 11) disable-modbus

Disables Modbus-TCP (port 502) on a device CSV or single device:

1. Calls `http://<ip>/rpc/Shelly.ListMethods` to check whether `Modbus.GetConfig` and `Modbus.SetConfig` are supported
2. Calls `http://<ip>/rpc/Modbus.GetConfig`
3. If Modbus is enabled, calls `http://<ip>/rpc/Modbus.SetConfig` with `enable=false`
4. If `Modbus.SetConfig` reports `restart_required=true`, calls `http://<ip>/rpc/Shelly.Reboot` and polls `Sys.GetStatus` with relaxed timeouts until the reboot completes cleanly
5. Calls `http://<ip>/rpc/Modbus.GetConfig` again to confirm Modbus is disabled

If `Shelly.ListMethods` shows that a device does not implement Modbus-TCP, the script marks it as `Modbus not supported` and continues without calling `Modbus.*`.

Outputs a CSV report with:

- `modbus_enabled_before`
- `modbus_enabled_after`
- `set_called`
- `changed`
- `restart_required`
- `rebooted`

Also includes `ip`, `name`, `auth_required`, and `error` columns.

### Usage

```bash
disable-modbus devices.csv > disable-modbus.csv
disable-modbus "Workshop Plug" --verbose
```

### Arguments

- positional:
  - `target` (input CSV file, IP address, or device name/hostname)
- optional auth/transport:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--timeout` (default `4.0`; automatically relaxed to at least `15.0`s during reboots)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`
- reboot behavior (when `restart_required=true`):
  - `--reboot-delay-ms` (default `1000`)
  - `--reboot-initial-wait` (default `8.0`)
  - `--reboot-poll-interval` (default `3.0`)
  - `--reboot-wait-timeout` (default `180.0`)

---

## 12) update-time-settings

Audits or standardizes time settings on a device CSV or single device using:

1. `http://<ip>/rpc/Shelly.ListMethods` to verify `Sys.GetConfig` / `Sys.SetConfig` / `Shelly.ListTimezones` support
2. `http://<ip>/rpc/Sys.GetConfig` to read current `location` (`tz`, `lat`, `lon`) and `sntp.server`
3. `http://<ip>/rpc/Shelly.ListTimezones` (paginated, cached per `(model, firmware)` across fleet runs) to validate `--tz` before writing changes—or in audit mode, to flag any unrecognized `tz` currently stored on a device—suggesting close matches on typos. On devices that do not expose `Shelly.ListTimezones`, the stored `tz` is not audited and `--tz` is written without validation.
4. `http://<ip>/rpc/Sys.SetConfig` (only when at least one requested setting differs from the current device configuration, and `--tz` is valid when the device supports `Shelly.ListTimezones`)
5. `http://<ip>/rpc/Sys.GetConfig` again to verify the updated values

Use `--list-timezones` to print all timezone names supported by a device's firmware and exit. The list is fetched from the first device in the target (in CSV order, or the single device) that is reachable and supports `Shelly.ListTimezones`; if no such device is found, the script prints an error and exits with status `1`. Timezone names are printed to **stdout**, one per line.

Note: this script never reboots the device. When `Sys.SetConfig` reports `restart_required=true` the flag is recorded in the `restart_required` column and summarized on stderr, but the device must be rebooted separately for the change to fully take effect.

Note: Browser-side web UI preferences (12/24-hour time format, date format, and "use local browser time") are not exposed by the Shelly `Sys` RPC API and cannot be set via this script.

Outputs a CSV report with:

- `tz_before`, `tz_after`
- `lat_before`, `lat_after`
- `lon_before`, `lon_after`
- `sntp_server_before`, `sntp_server_after`
- `set_called`
- `changed`
- `restart_required`

Also includes `ip`, `name`, `auth_required`, and `error` columns.

### Usage

Audit current time settings without making changes:

```bash
update-time-settings devices.csv > time-report.csv
update-time-settings Test-Plug
```

List supported timezone names from a device:

```bash
update-time-settings Test-Plug --list-timezones
```

Standardize timezone, coordinates, and SNTP server (using `SHELLY_PWD` or `--password`):

```bash
update-time-settings devices.csv \
  --tz America/New_York \
  --lat 40.7128 \
  --lon -74.0060 \
  --sntp-server time.cloudflare.com > time-updates.csv
```

Update only the SNTP server on a single device with verbose diagnostics:

```bash

update-time-settings "Workshop Lights" \
  --sntp-server time.cloudflare.com \
  --verbose
```

### Arguments

- positional:
  - `target` (input CSV file, IP address, or device name/hostname)
- optional:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--tz` (IANA timezone name validated via `Shelly.ListTimezones`, e.g. `America/New_York`; written unvalidated on devices without `Shelly.ListTimezones`)
  - `--lat` (location latitude in degrees, `-90` to `90`)
  - `--lon` (location longitude in degrees, `-180` to `180`)
  - `--sntp-server` (SNTP/NTP server hostname or IP; empty string `""` to disable)
  - `--list-timezones` (print supported timezones from `Shelly.ListTimezones` on the first suitable device in the target to stdout and exit; exits `1` if no device supports it)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`

---

## 13) backup-device

`backup-device` operates on a **single** Gen2+ Shelly device specified by IP address or device name/hostname:

1. Queries `/shelly`, `Shelly.ListMethods`, and `Sys.GetStatus` to identify the device's friendly name (falling back to `Sys.GetConfig` `device.name` when `/shelly` has no name, then to the device ID), IP address, firmware version, backup RPC support (`Sys.CreateBackup`, `Sys.DownloadBackup`, and `Shelly.Reboot` must all be present), and provisioning state (backup RPCs are rejected while provisioning is `pending` or `confirmed`; any other state such as `complete` or `locked` is accepted)
2. Calls `http://<host>/rpc/Sys.CreateBackup` to stage backup creation for the next boot
3. Calls `http://<host>/rpc/Shelly.Reboot` so the device reboots and writes the backup archive while the filesystem is quiet
4. Polls `http://<host>/rpc/Sys.GetStatus` with relaxed timeouts until the reboot completes (`restart_required=false`) and the new `backup` metadata is ready
5. Downloads the backup archive in base64-encoded chunks via `http://<host>/rpc/Sys.DownloadBackup`, validates the ZIP archive, and saves it to the caller-specified folder

### Backup file naming

Saved files always follow the naming scheme:

```text
<YYYYMMDD-HHMMSS>_<ip-with-dashes>_<friendly_name_with_underscores>_<firmware-version-with-dashes>.zip
```

For example:

```text
20261128-083000_192-168-1-50_Living_Room_Plug_1-7-1.zip
```

If `--encrypt` is specified, `Sys.CreateBackup?encrypt=true` is used and the generated AES-128 decryption key is written alongside the archive as `<backup_filename>.key` (permissions `0600`). Note that `--encrypt` protects the backup archive *at rest*: over unencrypted `http://`, the device returns the generated decryption key in plaintext JSON in transit (and `restore-device` transmits decryption keys and `Shelly.SetAuth` `HA1` digests over the transport connection). Use `https://` targets (with `--tls-ca` or `--insecure` as appropriate) whenever traversing untrusted network segments.

### Usage

Back up a device by IP address or friendly device name (using `SHELLY_PWD` or `--password`):

```bash
backup-device 192.168.1.50 output/backup
backup-device "Living Room Plug" output/backup
```

Back up a device by `*.local` mDNS hostname with explicit password:

```bash
backup-device shellyplugusg4-aabbccddeeff.local output/backup \
  --password 'YOUR_PASSWORD'
```

Create an encrypted backup with verbose progress and custom reboot/HTTP timeouts:

```bash
backup-device 192.168.1.50 output/backup \
  --encrypt \
  --timeout 20 \
  --reboot-initial-wait 10 \
  --reboot-poll-interval 3 \
  --reboot-wait-timeout 240 \
  --verbose
```

### Arguments

- positional:
  - `target` (device IP address or device name/hostname)
  - `output_dir` (folder path where the backup `.zip` file will be saved; created, including parent directories, if it does not exist)
- optional auth/transport:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--allow-legacy-md5-digest` (permit weak MD5 HTTP Digest challenges with `qop=auth`)
  - `--tls-ca` (custom CA certificate PEM file for `https://` targets)
  - `--insecure` (skip TLS certificate verification for `https://` targets)
  - `--timeout` (default `15.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`
- backup/reboot behavior:
  - `--encrypt` (request AES-128 encrypted archive at rest and save `<backup>.key`)
  - `--reboot-delay-ms` (default `1000`)
  - `--reboot-initial-wait` (default `8.0`)
  - `--reboot-poll-interval` (default `3.0`)
  - `--reboot-wait-timeout` (default `180.0`)
  - `--chunk-size` (default `1024`; valid range `1` to `1048576`)

### Runtime behavior notes

- Progress messages are written to **stderr**; the saved backup file path is printed to **stdout** on success.

---

## 14) restore-device

Restores a backup `.zip` archive (unencrypted or AES-128 encrypted) onto a single Gen2+ Shelly device specified by IP address or device name/hostname:

1. **Local pre-flight archive & key validation** (before contacting the device):
   - Verifies that `backup_zip` is a valid ZIP archive containing Shelly's unencrypted `manifest.json`
   - Detects whether the archive is encrypted via both `manifest.json` (`"encrypt": true`) and ZIP entry encryption flags (`flag_bits & 0x1`)
   - Infers the decryption key file path as `<backup_zip>.key` and aborts immediately if a required `.key` file is missing or empty
   - Detects whether the backup archive has device authentication enabled (`passwd256` present); if so, a password must be supplied via `--password` or `SHELLY_PWD` (checked once the target has been contacted and passed compatibility, see step 2)
2. **Source-to-target compatibility & capability checks** (after contacting the device):
   - Queries `/shelly` on the target device and verifies it is a Gen2+ device
   - Ensures hardware model (`manifest.model == target.model`) and firmware application (`manifest.app_name == target.app`) match when both values are known; these checks are skipped when the corresponding manifest or target field is empty or unparseable
   - Ensures target firmware version is not older than the backup's `fw_ver` (skipped when either version cannot be parsed as `major.minor.patch`)
   - If the archive has authentication enabled, requires a password (via `--password` or `SHELLY_PWD`); for unencrypted cross-device restores, verifies that the password matches the backup's stored hash
   - Calls `Shelly.ListMethods` on the target device to confirm `Sys.UploadBackup` and `Sys.RestoreBackup` are supported before starting the upload; `Shelly.SetAuth` is also required when restoring an authenticated backup onto a different physical unit (needed for the `auth_domain` reconciliation in step 5)
3. **Chunked upload & manifest re-verification**:
   - Uploads the archive in base64-encoded chunks via `POST http://<host>/rpc/Sys.UploadBackup` (restarting cleanly from `offset=0` if a transient network error interrupts upload)
   - Re-verifies compatibility and encryption status against the manifest returned by `Sys.UploadBackup` on the final chunk
4. **Restore & automatic reboot verification**:
   - Calls `POST http://<host>/rpc/Sys.RestoreBackup` (supplying `key` when encrypted), which immediately wipes the target filesystem, extracts the backup, and reboots the device
   - Polls `/shelly` and `Sys.GetStatus` with relaxed timeouts until the device finishes rebooting and comes back online running the restored configuration
5. **Cross-device `auth_domain` reconciliation**:
   - When restoring an authenticated backup onto a different physical unit, the restored `passwd256` retains the source device's `id` as its digest `realm` (`auth_domain != id`), which would prevent logging into the target's Web UI
   - `restore-device` automatically detects `auth_domain != id` after reboot, calls `POST http://<host>/rpc/Shelly.SetAuth` to re-key `HA1` to the target device's own `id`, and verifies authenticated RPC access against the updated realm

### Usage

Restore an unencrypted or encrypted backup (automatically inferring `<backup_zip>.key` if encrypted):

```bash
restore-device 192.168.1.50 output/backup/20261128-083000_192-168-1-50_Living_Room_Plug.zip
```

Restore via `*.local` mDNS hostname with explicit password and verbose progress:

```bash
restore-device shellyplugusg4-aabbccddeeff.local \
  output/backup/20261128-083000_192-168-1-50_Living_Room_Plug.zip \
  --password 'YOUR_PASSWORD' \
  --verbose
```

Tune HTTP and post-restore reboot timeouts:

```bash
restore-device 192.168.1.50 \
  output/backup/20261128-083000_192-168-1-50_Living_Room_Plug.zip \
  --timeout 20 \
  --reboot-initial-wait 10 \
  --reboot-poll-interval 3 \
  --reboot-wait-timeout 240 \
  --verbose
```

### Arguments

- positional:
  - `target` (target device IP address or device name/hostname)
  - `backup_zip` (path to the `.zip` backup file; `<backup_zip>.key` is inferred automatically when encrypted)
- optional auth/transport:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--allow-legacy-md5-digest` (permit weak MD5 HTTP Digest challenges with `qop=auth`)
  - `--tls-ca` (custom CA certificate PEM file for `https://` targets)
  - `--insecure` (skip TLS certificate verification for `https://` targets)
  - `--timeout` (default `15.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`
- restore/reboot behavior:
  - `--reboot-initial-wait` (default `8.0`)
  - `--reboot-poll-interval` (default `3.0`)
  - `--reboot-wait-timeout` (default `180.0`)
  - `--chunk-size` (default `1024`; valid range `1` to `1048576`)

### Runtime behavior notes

- Progress and compatibility checks are written to **stderr**; a confirmation summary (including the restored device name) is printed to **stdout** on success.

---

## 15) ble-report

Checks BLE capability via `http://<ip>/rpc/Shelly.ListMethods` and, on supported devices, inspects:

- `http://<ip>/rpc/BLE.GetConfig` — BLE configuration (`enable` on pre-2.0 firmware, `rpc.enable`, and legacy `observer.enable` when present)
- `http://<ip>/rpc/BLE.GetStatus` — BLE runtime status (`addr` and active `flags` such as `scanning` / `advertising` on v2.0+ firmware)
- `http://<ip>/rpc/Script.List` (and `http://<ip>/rpc/Script.GetStatus?id=<id>` as fallback if `running` is omitted) — detects installed BLE-specific scripts such as Home Assistant's `aioshelly_ble_integration` and whether they are currently running (the script `enable` flag is ignored because Home Assistant starts BLE proxy scripts on demand)
- `http://<ip>/rpc/KVS.Get?key=<key>` (when `--proxy-exception-key` is provided) — checks for a device-level compliance exception key

Devices whose `Shelly.ListMethods` response omits `BLE.GetConfig` (or Gen1 devices without `/rpc/Shelly.ListMethods`) are marked as `BLE not supported` and counted separately as unsupported.

### Compliance rules

- If `--proxy-exception-key` is **omitted**, any device running a BLE proxy script is reported as out of compliance (`ble_proxy.compliant=False`).
- If `--proxy-exception-key <key>` is **provided**, a device running a BLE proxy script is compliant (`True`) only when `<key>` exists in KVS and contains `1` or `true` (case-insensitive string, integer `1`, or boolean `True`). Missing keys (Shelly KVS error code `-105`, or an HTTP `404` response, which is treated as key-not-found) or any other value mark the running proxy as non-compliant (`False`) without treating the missing key as an RPC error.
- A BLE proxy script is any script whose name contains `ble` as a standalone token (delimited by non-alphanumeric characters, e.g. `aioshelly_ble_integration` or `BLE proxy`); the match is not tied to a specific script name. Note that this is a cooperative naming-convention audit rather than an enforcement check (it does not inspect script source code or match compound names such as `bleproxy`). Pass `--flag-observer` to also require the exception key when `ble.observer.enable=True`.
- If the script check itself fails (`Script.List` errors or the `running` state cannot be determined), or a non-`-105` KVS error occurs when `--proxy-exception-key` is provided, `ble_proxy.compliant` is left **blank** for that device and the problem is recorded in the `error` column; such rows are excluded by `--non-compliant-only`.

### Output CSV columns

- `ip`
- `name`
- `ble.enable`
- `ble.rpc.enable`
- `ble.observer.enable`
- `ble.addr`
- `ble.flags`
- `ble_script.installed`
- `ble_script.running`
- `ble_script.names`
- `ble_proxy.exception_key`
- `ble_proxy.exception_value`
- `ble_proxy.compliant`
- `auth_required`
- `error`

### Usage

```bash
# Audit BLE config, status, and proxy scripts across a fleet (flagging all running proxies)
ble-report devices.csv > ble-report.csv

# Allow devices with KVS key is_ble_proxy set to 1 or true to run as Bluetooth proxies
ble-report devices.csv --proxy-exception-key is_ble_proxy > ble-report.csv

# Show only non-compliant devices
ble-report devices.csv --proxy-exception-key is_ble_proxy --non-compliant-only

# Inspect a single device by IP or name with verbose output
ble-report 192.168.1.50 --proxy-exception-key is_ble_proxy --verbose
```

### Arguments

- positional:
  - `target` (input CSV file, IP address, or device name/hostname)
- optional:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--proxy-exception-key` (KVS key name granting a compliance exception when set to `1` or `true`, e.g. `is_ble_proxy`)
  - `--flag-observer` (treat `ble.observer.enable=true` as active BLE proxy/observer activity in compliance checks)
  - `--non-compliant-only` (only include rows where `ble_proxy.compliant` is `False`)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`

---

## 16) mqtt-report

Checks MQTT capability via `http://<ip>/rpc/Shelly.ListMethods` and, on supported devices, calls:

- `http://<ip>/rpc/MQTT.GetConfig`
- `http://<ip>/rpc/MQTT.GetStatus`

for a device CSV or single device and outputs a CSV report with:

- `mqtt.enable`
- `mqtt.connected`
- `mqtt.server`
- `mqtt.client_id`
- `mqtt.user`
- `mqtt.topic_prefix`
- `mqtt.ssl_ca`
- `mqtt.use_client_cert`
- `mqtt.rpc_ntf`
- `mqtt.status_ntf`
- `mqtt.enable_rpc`
- `mqtt.enable_control`

Also includes `ip`, `name`, `auth_required`, and `error` columns. Devices whose `Shelly.ListMethods` response omits `MQTT.GetConfig` (or Gen1 devices without `/rpc/Shelly.ListMethods`) are marked as `MQTT not supported` and counted separately as unsupported.

Use `--status-disabled-only` to filter output to devices where MQTT is disabled. Rows with an empty `mqtt.enable` value (unsupported or errored devices) are excluded from the filtered output.

### Usage

```bash
mqtt-report devices.csv > mqtt-report.csv
mqtt-report 192.168.1.50 --verbose
```

Only rows where MQTT is disabled:

```bash
mqtt-report devices.csv --status-disabled-only > mqtt-report.csv
```

### Arguments

- positional:
  - `target` (input CSV file, IP address, or device name/hostname)
- optional:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--status-disabled-only` (only include rows where MQTT is disabled; rows with an empty `mqtt.enable` are excluded)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`

---

## 17) survey-methods

Surveys RPC method support across a fleet by calling `http://<ip>/rpc/Shelly.ListMethods` on every device in a device CSV (or on a single device), then counting how many devices report each method.

- Each method is counted at most once per device, so `InstanceCount` is the number of devices that support that method.
- Rows are sorted by `InstanceCount` (descending), then `MethodName` (alphabetical).
- Gen1 devices (or any device without `/rpc/Shelly.ListMethods`) are counted as unsupported and contribute nothing to the tally.
- Devices that can't be reached or fail authentication are listed on stderr as errors and left out of the tally.

### Output CSV columns

- `MethodName`
- `InstanceCount`

### Usage

```bash
# Survey a fleet CSV and write the tally to stdout
survey-methods devices.csv > methods.csv

# Write the tally to a file
survey-methods devices.csv methods.csv

# List the methods supported by a single device, with verbose diagnostics
survey-methods Test-Plug --verbose
```

### Arguments

- positional:
  - `target` (input CSV file, IP address, or device name/hostname)
  - `[output_csv]` (optional output CSV file; writes to stdout if omitted)
- optional:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`

---

## 18) devices-by-methods-report

Lists the devices from a device CSV (or single device) that implement a specified RPC method (matched case-insensitively, e.g. `Switch.Set` or `BLE.GetStatus`) by querying `http://<ip>/rpc/Shelly.ListMethods` or reading from an optional JSON cache file.

- Output CSV uses the same columns as `scan-subnet` / `scan-mdns`, so the filtered device list can be passed directly as the `target` CSV to any other utility.
- With `--cache <path>`, per-device `Shelly.ListMethods` results are stored in a JSON file and reused on subsequent runs (even when querying different methods) without re-contacting cached devices. Entries are automatically refreshed if a device's firmware `version` in the input CSV differs from the cached version (only when both values are non-empty; a device with an empty `version` in the input CSV is not auto-refreshed), or when `--refresh-cache` is passed. A `--cache` file that exists but cannot be read/parsed or is not a JSON object aborts the run with `Error: ...` and exit status `1` (a missing file starts a fresh cache).
- Gen1 devices (or any device without `/rpc/Shelly.ListMethods`) are counted as unsupported.
- Devices that cannot be reached or fail authentication are reported on stderr as errors and are not cached.

### Output CSV columns

- `ip`
- `generation`
- `model_or_type`
- `app`
- `id_or_mac`
- `version`
- `auth_enabled`
- `name`

### Usage

```bash
# List devices supporting Switch.Set to stdout
devices-by-methods-report devices.csv Switch.Set

# Query BLE.GetStatus, caching Shelly.ListMethods results for reuse across queries
devices-by-methods-report devices.csv BLE.GetStatus output/ble-devices.csv \
  --cache output/methods-cache.json

# Reuse the cached results to query a different method without hitting the network
devices-by-methods-report devices.csv Switch.Set \
  --cache output/methods-cache.json > output/switch-devices.csv

# Force refreshing cached entries from devices
devices-by-methods-report devices.csv Modbus.GetStatus \
  --cache output/methods-cache.json --refresh-cache --verbose

# Check a single device by IP or name
devices-by-methods-report Test-Plug Switch.Set --verbose
```

### Arguments

- positional:
  - `target` (input CSV file, IP address, or device name/hostname)
  - `method` (RPC method name to match, case-insensitive, e.g. `Switch.Set` or `BLE.GetStatus`)
  - `[output_csv]` (optional output CSV file; writes to stdout if omitted)
- optional:
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--cache PATH` (JSON file used to read and save per-device `Shelly.ListMethods` results)
  - `--refresh-cache` (re-query devices even if present in `--cache` and overwrite cached entries)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `-v`, `--verbose`

---

## Development and parity testing

See [docs/parity.md](docs/parity.md) for the complete parity matrix and known platform-level differences.

The workspace follows the Python project's conventions: primary CSV or result data goes to stdout, diagnostics go to stderr, per-device RPC failures remain in output rows, fatal target/archive errors exit 1, and command-line usage errors exit 2.

Project layout:

```text
crates/
  shelly-common/             shared targets, digest RPC, CSV, reports, updates, archive logic
  scan-subnet/               one binary crate per utility
  scan-mdns/
  get-status/
  ...                       all other utility crates
tests/
  mock_device_parity.py     byte-for-byte Python/Rust differential report checks
  digest_parity.py         SHA-256 and MD5 Digest-auth checks
  reboot_parity.py         Cloud and Modbus reboot verification
  update_parity.py         firmware apply and post-update verification
  archive_parity.py        encrypted backup and chunked restore checks
```

Run the normal Rust checks:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The optional differential harnesses require the original Python project as a sibling checkout (or `SHELLY_FLEET_PY`) with its virtualenv and dependencies installed. They start local mock Shelly servers and do not contact or modify real devices:

```bash
cargo build --workspace
python3 tests/mock_device_parity.py
python3 tests/digest_parity.py SHA-256
python3 tests/digest_parity.py MD5
python3 tests/reboot_parity.py
python3 tests/update_parity.py
python3 tests/archive_parity.py
```

Set `SHELLY_FLEET_RUST_BIN` if the binaries are somewhere other than `target/debug`.

## Typical workflow

```bash
# Optional: set password once in environment instead of passing --password each time
export SHELLY_PWD='YOUR_PASSWORD'

# 1) discover devices (by subnet scan, or by mDNS browse on the local segment)
scan-subnet 192.168.1.0/24 devices.csv
# scan-mdns devices.csv

# 2) capture status snapshot
get-status devices.csv status.csv

# 3) capture WiFi config snapshot
wifi-report devices.csv > wifi-report.csv

# 4) capture cloud config/status snapshot
cloud-report devices.csv > cloud-report.csv

# 5) disable Matter protocol (optional)
disable-matter devices.csv > disable-matter.csv

# 6) audit time settings without writing to devices
update-time-settings devices.csv > time-report.csv

# 7) check for stable firmware updates without applying them
check-for-update devices.csv > updates.csv
```

## Handling sensitive data

Keep generated inventories, method caches, diagnostics, backup archives, and backup keys in `output/` or another private location. Backups and status reports can contain sensitive device or network configuration. Review and redact verbose logs before sharing them. Prefer `SHELLY_PWD` over `--password` to avoid exposing the password in command arguments, and avoid saving its value in shell history.

Test commands that change settings, update firmware, reboot, or restore configuration on one device before running them against a fleet.

## License

MIT. See [LICENSE](LICENSE).
