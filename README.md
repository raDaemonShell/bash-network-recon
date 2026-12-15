# netscan

[![CI](https://github.com/raDaemonShell/network-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/raDaemonShell/network-scanner/actions/workflows/ci.yml)
![Bash 4.3+](https://img.shields.io/badge/bash-4.3%2B-4EAA25?logo=gnubash&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey)

A modular network reconnaissance toolkit written in pure Bash. netscan finds live hosts, scans their TCP ports in parallel, grabs and fingerprints service banners, and writes reports in TXT, JSON, CSV and HTML. It can also compare scans over time to show which ports opened or closed.

<p align="center">
  <img src="docs/images/html-report.png" alt="netscan HTML report showing open ports, services, risk ratings and banners" width="800">
  <br><sub>Sample HTML report from a loopback test scan</sub>
</p>

> **Legal notice:** Only scan networks you own or have explicit written permission to test. netscan asks for confirmation before it scans any public (non-RFC 1918) address.

---

## Features

| Area | What it does |
|---|---|
| **Targeting** | Single IPs, CIDR blocks, `a.b.c.10-50` and full `a.b.c.d-w.x.y.z` ranges, hostnames, `@file` lists, exclusions and a `MAX_HOSTS` safety cap |
| **Host discovery** | ARP sweep (`arp-scan`, with MAC and vendor), ICMP echo sweep, TCP ping (counts both SYN/ACK *and* RST as alive, so it works when ICMP is blocked), or `auto` |
| **Port scanning** | Parallel TCP connect scan over `/dev/tcp` with a bounded worker pool, configurable concurrency, timeouts, retries and rate limiting; classifies ports as open, closed or filtered |
| **Port profiles** | `top20`, `top100`, `web`, `db`, `windows`, `remote`, `all`, mixed freely with numbers and ranges |
| **Service detection** | Built-in service database, banner grabbing (sends an HTTP `HEAD` on web ports), banner-based fingerprinting for services on non-standard ports, and optional `nmap -sV` enrichment |
| **Reporting** | `summary.txt`, `scan.json` (versioned schema), `ports.csv` (protected against formula injection), a self-contained dark-mode `report.html`, and heuristic risk ratings |
| **Change detection** | `--diff` compares the new scan with the previous one; the exit code is `1` when open ports changed, so you can alert on it from cron or CI |
| **Engineering** | Config file that is parsed rather than executed (no code injection), layered config (file → env → flags), levelled logging, cleanup traps, `sysexits` exit codes, ShellCheck-clean, 50+ tests, GitHub Actions CI |

## Quick start

```bash
git clone https://github.com/raDaemonShell/network-scanner.git
cd network-scanner
./netscan doctor                 # check dependencies
./netscan 192.168.1.0/24         # discover + scan top 100 ports
./netscan                        # interactive menu
```

Optional tools (recommended on Kali/Debian/Ubuntu):

```bash
sudo apt install arp-scan nmap iputils-ping iproute2
```

## Usage

```text
netscan [command] [options] [targets...]

Commands
  scan        Discover live hosts, then port-scan them      (default)
  discover    Host discovery only
  ports       Port-scan targets directly, skipping discovery
  diff A B    Compare two report directories
  config      Print the effective configuration
  doctor      Check dependencies and environment
  menu        Interactive menu                              (default with no args)
```

Run `./netscan --help` for every option.

### Examples

```bash
# Full LAN sweep using ARP (root), web and database ports, with nmap versions
sudo ./netscan scan -t 192.168.18.0/24 -m arp -i wlan0 -p web,db --nmap

# Fast top-1024 scan of one server, JSON straight to jq
./netscan ports -t server.lan -p 1-1024 -T 200 --json -q | jq '.hosts[].ports[] | select(.risk=="high")'

# Several targets with exclusions, slow and polite
./netscan -t 10.0.0.0/24,10.0.1.10-20 -x 10.0.0.1 --rate 50 -T 16

# Nightly change monitoring (exit code 1 when something changed)
./netscan ports -t @servers.txt -p top100 --diff -q || mail -s "Port change" ops@example.com < reports/latest/diff.txt
```

## Configuration

Defaults live in [`config/netscan.conf`](config/netscan.conf). Each setting can be overridden, in increasing order of precedence, by:

1. the config file, or another one passed with `-c FILE`
2. environment variables: `NETSCAN_TIMEOUT=2 ./netscan …`
3. command-line flags

Every value is checked against a schema, and unknown keys or bad values stop the run with exit code `78`.

## Output

Each run writes a directory, and `reports/latest` always points to the newest one:

```
reports/scan_2026-12-15_19-47-43_15832/
├── summary.txt     human-readable report
├── scan.json       machine-readable, schema "netscan/report/v1"
├── ports.csv       one row per host:port
├── report.html     self-contained HTML dashboard
├── hosts.tsv       raw data (used by --diff)
├── ports.tsv
└── diff.txt        only with --diff
```

The JSON schema is documented in [`docs/report-schema.md`](docs/report-schema.md).

## Architecture

```
netscan                 CLI entry point and scan pipeline
scanner.sh              v1 compatibility wrapper (opens the menu)
lib/
├── core.sh             colours, logging, traps, progress bar, exit codes
├── config.sh           schema-validated config loading (never `source`d)
├── target.sh           target grammar, IPv4 math, scope checks
├── ports.sh            port grammar, profiles, service database
├── pool.sh             bounded-concurrency worker pool (`wait -n`)
├── probe.sh            /dev/tcp probing, banner grab, fingerprints, ICMP
├── discovery.sh        ARP / ICMP / TCP-ping discovery and merging
├── portscan.sh         host × port matrix scan and nmap enrichment
├── report.sh           TXT / JSON / CSV / HTML writers and diffing
├── deps.sh             `doctor` dependency check
└── menu.sh             interactive front end
data/services.tsv       port → service database
tests/run_tests.sh      unit and loopback integration tests
```

How a scan runs: **targets → expand and validate → discovery → (live hosts × ports) → worker pool → probe → results TSV → reports → diff**.

## Development

```bash
make lint     # shellcheck
make test     # unit + integration tests
make check    # both (what CI runs)
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Changes detected (with `--diff`) |
| 64 | Bad command-line usage |
| 65 | Invalid target or port specification |
| 69 | Required dependency missing |
| 77 | Insufficient permissions |
| 78 | Invalid configuration |
| 130 | Interrupted (Ctrl-C) |

## Limitations

- IPv4 and TCP only. UDP scanning needs raw sockets and is left to nmap.
- Speed: each probe runs in its own process, so expect a few hundred probes per second on a small machine. Raise `-T` on bigger hosts, and use nmap for full 65,535-port sweeps of many hosts.
- A connect scan completes full handshakes, so the target will log it. It is not stealthy.
- Risk ratings are rough hints based on the port number, not vulnerability findings.

See [CHANGELOG.md](CHANGELOG.md) for release history.
