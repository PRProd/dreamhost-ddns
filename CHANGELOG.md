# Changelog

## 2.0.0

* Migrated to the DreamHost v1 REST API. A new API key with DNS read and write permissions is required.
* Added automatic DNS zone discovery and an optional explicit zone.
* Use native record creation and updates with API task confirmation and fresh readback.
* Added optional authoritative DNS verification (`--verify-dns`), disabled by default.
* Preserve existing DNS records when WAN IP detection fails.
* Added persistent protection against unresolved DNS mutations and manual recovery instructions in the README.
* Updated HTTP, TLS and DNS dependencies.

Live IPv4 creation and updates have been tested. IPv6 has automated regression coverage, but live AAAA mutations have not yet been validated.
