# dreamhost-ddns
![Rust](https://img.shields.io/badge/rust-1.94.0-orange.svg)
[![License: GPL v3](https://img.shields.io/badge/License-GPL%20v3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Rust](https://github.com/PRProd/dreamhost-ddns/actions/workflows/rust.yml/badge.svg)](https://github.com/PRProd/dreamhost-ddns/actions/workflows/rust.yml)
<br>

A lightweight Rust CLI tool that updates a DreamHost **DNS A** and **DNS AAAA** record with your current public WAN IP.

This tool is designed for:

* Home servers with dynamic IPs
* Self-hosted services
* Home Assistant add-ons
* Docker environments
* Simple standalone DDNS setups

It detects your current WAN IP and updates the DNS record **only when necessary**, preventing unnecessary DNS changes.

**Version 2.0.0 requires a new DreamHost v1 API key.** Legacy API keys are no longer supported.

---

## Features

* **IPv4 and IPv6 support** (dual stack)
* Fast public IP detection using multiple services
* Safe DNS updates with API task confirmation
* Optional authoritative DNS propagation validation
* Automatic DNS zone discovery
* Smart error handling (including rate-limit and API faults)
* Persistent protection against unresolved DNS updates
* Structured logging with configurable levels
* Supports config from CLI, environment variables, or file
* Dry-run mode for verification w/o making changes
* Small, fast Rust binary

---

## How It Works

The updater compares your **current WAN IP** with the **DNS record IP** stored at DreamHost.

```
Detect WAN IP
        │
        ▼
Fetch DNS record from DreamHost
        │
        ▼
Compare values
        │
   ┌────┴────┐
   │         │
Match     Mismatch
   │         │
Exit     Safely update DNS
```

An unchanged record is not modified. Use `--verify-dns` to also verify its authoritative DNS publication. A missing record is created automatically if its DNS zone can be verified.

---

## Safe DNS Updates

DreamHost's v1 API allows existing records to be updated directly, without first adding a second record or removing the old one.

1. Verify the DNS zone and public delegation
2. Create the missing record or update the existing record
3. Wait for DreamHost's API task to complete
4. Verify the resulting record through a fresh API read
5. Optionally verify authoritative DNS publication (`--verify-dns`)

Protected records, conflicting aliases and ambiguous multiple-record configurations are not modified. Existing records are preserved if WAN IP detection fails.

By default, the updater does not wait for public DNS propagation after API confirmation. With `--verify-dns`, it requires two consecutive checks in which all discovered authoritative nameservers return the expected record. Public DNS caches may still contain an older value.

Outbound HTTPS and direct UDP/TCP port 53 access are required for DNS changes and authoritative verification. DNSSEC validation is not performed.

---

## WAN IP Detection

Your public IP is detected using multiple services in parallel:

**IPv4 services:**
* https://icanhazip.com
* https://api.ipify.org
* https://ident.me
* https://ifconfig.me/ip
* https://checkip.amazonaws.com

**IPv6 services:**
* https://api64.ipify.org
* https://ipv6.icanhazip.com
* https://v6.ident.me
* https://api-ipv6.ip.sb/ip
* https://ifconfig.co/ip

The first valid public IP response for each selected address family is used. Requests have a five-second timeout. The updater waits for the parallel requests for that family to finish before continuing. In dual-stack mode, IPv4 is processed before IPv6.

If IPv6 is unavailable in dual-stack mode, an existing AAAA record is preserved and a successful IPv4 operation can still complete normally. If IPv4 detection fails when requested, or IPv6 detection fails in IPv6-only mode, the program returns an error without deleting the existing record.

---

## Quick Start

Create a new [DreamHost API key](https://panel.dreamhost.com/?tree=api.dashboard) with **DNS read (`dns:read`) and DNS write (`dns:write`) permissions**. The [DreamHost API documentation](https://developers.dreamhost.com/) describes the new v1 API.

Set your API key in the `DREAMHOST_API_KEY` environment variable or a private config file, then run:

```bash
dreamhost-ddns \
  --record home.example.com \
  --dry-run
```

Remove `--dry-run` to allow DNS updates. If your WAN IP differs from the DNS record, the program updates it automatically.

The program runs once and exits. Use a scheduler to run it periodically, avoiding overlapping invocations. Use `--ipv4-only` on IPv4-only networks if you do not need AAAA updates.

---

## Configuration

Configuration values can be provided in several ways.

### Configuration Priority

Values are resolved in this order:

1. CLI arguments
2. Environment variables
3. Config file specified with `--config`
4. `config.toml` in the current directory

---

### CLI Arguments

Example:

```bash
dreamhost-ddns \
  --record home.example.com \
  --ipv4-only \
  --verbose
```

Available options:

```
--api-key <KEY>        DreamHost v1 API key
--record <HOSTNAME>    DNS record to update
--config <FILE>        Optional config file
--log-level <LEVEL>    Logging level (error, warn, info, debug, trace)
--verbose              Shortcut for info level
--dry-run              Show actions without modifying DNS
--ipv4-only            Only detect & update IPv4 ("A")
--ipv6-only            Only detect & update IPv6 ("AAAA")
--zone <ZONE>          Optional explicit DNS zone (automatic by default)
--state-dir <DIR>      Persistent directory for unresolved mutation markers
--verify-dns           Verify authoritative DNS publication
--help                 Display help
--version              Display version
```

By default both address families are selected. `--ipv4-only` and `--ipv6-only` cannot be combined.

The DNS zone is normally discovered automatically. Specify `--zone` only if you need to explicitly select a DreamHost-managed zone. This does not disable delegation checks before changes.

---

### Environment Variables

You can also configure the tool using environment variables:

```bash
export DREAMHOST_API_KEY=YOUR_API_KEY
export DNS_RECORD=home.example.com

dreamhost-ddns
```

Optional variables:

```
DNS_ZONE                   Explicit DNS zone
DREAMHOST_DDNS_STATE_DIR    Persistent state directory
```

Keep real credentials out of shell history, logs and Git. The example uses a placeholder; supply the actual key securely.

---

### Config File

Example `config.toml`:

```toml
dreamhost_api_key = "YOUR_API_KEY"
dns_record = "home.example.com"
```

Optional settings:

```toml
dns_zone = "example.com"
state_dir = "/path/to/persistent/state"
```

Run with:

```bash
dreamhost-ddns --config config.toml
```

The program also looks for `config.toml` in the current directory. Keep any file containing an API key private. IP-family, logging, dry-run and verification options are CLI flags, not TOML settings.

---

## Logging

Logging verbosity can be controlled using `--log-level`.

Available levels:

```
error
warn
info
debug
trace
```

Example:

```bash
dreamhost-ddns --log-level debug
```

The default level is `warn`. `--verbose`, `--dry-run` and `--verify-dns` select `info` unless an explicit log level is supplied.

Example output:

```
Detected A WAN: 203.0.113.15
API_MUTATION=PASS (task and fresh readback confirmed)
DNS_PUBLICATION=SKIPPED (enable --verify-dns to check)
DDNS_STATUS=PASS
```

---

## Dry Run Mode

To see what changes would be made without modifying DNS:

```bash
dreamhost-ddns --dry-run
```

Dry-run mode requires DNS read permission, but does not submit DNS changes or clear unresolved mutation markers.

---

## Recovering an Unresolved Mutation

A `.pending` file is created before a DNS change and removed after the API task succeeds and a fresh API read confirms the expected result. If the outcome is uncertain, the file is retained to prevent another live update for that hostname and address family. An optional DNS publication timeout alone does not retain the marker.

The marker location is reported in the logs. Default state directories:

* Windows: `%LOCALAPPDATA%\dreamhost-ddns`
* Linux: `$XDG_STATE_HOME/dreamhost-ddns` or `~/.local/state/dreamhost-ddns`
* Home Assistant add-on: `/data/dreamhost-ddns`

If a marker remains:

1. Stop the updater and any other writers for the record. Preserve the logs and marker.
2. Check the original task and exact record using DreamHost's v1 API (`GET /v1/tasks/{taskId}` and `GET /v1/dns/{zone}`). If the task is pending, unknown or cannot be identified, leave the marker in place and seek assistance.
3. Confirm the operation has reached a known terminal state and reconcile the actual API record with the intended result. A successful task requires matching API readback; a failed task requires confirmation that no outstanding mutation can still affect the record.
4. Only once the outcome is resolved, archive or remove the exact affected marker, then review a dry run before resuming normal operation. Never delete the entire state directory or clear a marker simply because public DNS resolves correctly.

Use one updater per record and address family, with a consistent persistent state directory. Markers do not coordinate between different hosts or state directories.

---

## Building

Clone the repository and build using Cargo:

```bash
git clone https://github.com/PRProd/dreamhost-ddns
cd dreamhost-ddns
cargo build --release --locked
```

The validated Rust toolchain is 1.94.0. The compiled binary will be located at:

```
target/release/dreamhost-ddns
```

On Windows, the filename ends in `.exe`.

Pre-built binaries are available in the [binaries](binaries/) directory for Windows x64, Linux x64, Linux ARM64 and Linux ARMv7. Each directory includes an example `config.toml`. Verify the SHA-256 checksums supplied with release downloads. Linux binaries may require `chmod +x` before running.

---

## Home Assistant Add-on

This tool also powers a Home Assistant add-on:

https://github.com/PRProd/home-assistant-addon-dreamhost-ddns

The add-on wraps this binary and allows configuration directly from the Home Assistant UI.

Version 2.0.0 of the add-on supports amd64 and aarch64. ARMv7 remains available as a standalone build.
