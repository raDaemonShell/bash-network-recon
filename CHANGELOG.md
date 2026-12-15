# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [2.0.0] — 2026-12-15

Complete rewrite as a modular toolkit.

### Added
- `netscan` CLI with `scan`, `discover`, `ports`, `diff`, `config`, `doctor` and `menu` subcommands
- Target grammar: CIDR, ranges, hostnames, `@file`, exclusions, `MAX_HOSTS` cap
- Discovery methods `arp`, `icmp`, `tcp` and `auto`; results merged, with reverse DNS
- Parallel connect scan using a bounded worker pool, retries and rate limiting
- open / closed / filtered port states
- Banner grabbing, banner fingerprinting and optional `nmap -sV` enrichment
- Port profiles (`top20`, `top100`, `web`, `db`, `windows`, `remote`, `all`)
- TXT, JSON, CSV and HTML reports, a `reports/latest` symlink, and `--diff` change detection
- Schema-validated config, read as data rather than sourced, layered with env vars and flags
- Confirmation prompt before scanning public addresses
- Logging, progress bar, cleanup traps, sysexits exit codes
- Test suite, ShellCheck config, Makefile, GitHub Actions CI

### Changed
- `scanner.sh` now forwards to `netscan` (it opens the same menu as before)
- `config.conf` moved to `config/netscan.conf`

### Removed
- `modules/` (replaced by `lib/`)
- Committed scan output under `reports/` and `logs/`, which exposed LAN IPs and MAC addresses; both are now git-ignored

## [1.0.0]

- Initial menu-driven scanner: arp-scan discovery, fixed-list `/dev/tcp` port checks, nmap wrapper
