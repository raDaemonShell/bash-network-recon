#!/usr/bin/env bash
# tests/run_tests.sh — dependency-free unit + integration tests for netscan.
#   ./tests/run_tests.sh            run everything
#   ./tests/run_tests.sh unit       unit tests only (no network)
set -o nounset -o pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
export NETSCAN_COLOR=never NETSCAN_HOME="$ROOT"
# shellcheck source=lib/core.sh
source "$ROOT/lib/core.sh"; core::init_colors
for m in config target ports probe report; do
    # shellcheck source=/dev/null
    source "$ROOT/lib/$m.sh"
done
config::defaults

PASS=0; FAIL=0
ok()   { (( PASS++ )); printf '  \e[32m✓\e[0m %s\n' "$1"; }
bad()  { (( FAIL++ )); printf '  \e[31m✗\e[0m %s\n      expected: %q\n      actual:   %q\n' "$1" "$2" "$3"; }
eq()   { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "$2" "$3"; fi; }
fails(){ local d="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$d" "non-zero exit" "0"; else ok "$d"; fi; }

section() { printf '\n\e[1m%s\e[0m\n' "$1"; }

unit_tests() {
    section "IPv4 arithmetic"
    eq "to_int 10.0.0.1"          167772161          "$(ip::to_int 10.0.0.1)"
    eq "from_int roundtrip"       "192.168.18.67"    "$(ip::from_int "$(ip::to_int 192.168.18.67)")"
    eq "cidr /24 bounds"          "3232235777 3232236030" "$(ip::cidr_bounds 192.168.1.0/24)"
    eq "valid ip"                 0 "$(ip::is_valid 255.255.255.255; echo $?)"
    eq "invalid octet"            1 "$(ip::is_valid 256.1.1.1; echo $?)"
    eq "private 172.20.x"         0 "$(ip::is_private 172.20.1.1; echo $?)"
    eq "public 8.8.8.8"           1 "$(ip::is_private 8.8.8.8; echo $?)"

    section "Target expansion"
    eq "single"                   "10.0.0.5"                       "$(target::expand 10.0.0.5)"
    eq "/30 excludes net+bcast"   "10.0.0.1 10.0.0.2"              "$(target::expand 10.0.0.0/30 | paste -sd' ')"
    eq "/32 single host"          "10.0.0.9"                       "$(target::expand 10.0.0.9/32)"
    eq "last-octet range"         "10.0.0.3 10.0.0.4 10.0.0.5"     "$(target::expand 10.0.0.3-5 | paste -sd' ')"
    eq "cross-octet range"        "10.0.0.255 10.0.1.0"            "$(target::expand 10.0.0.255-10.0.1.0 | paste -sd' ')"
    eq "mixed + dedupe + sort"    "10.0.0.1 10.0.0.2 10.0.0.10"    "$(target::expand '10.0.0.10,10.0.0.1-2' 10.0.0.2 | paste -sd' ')"
    eq "exclusion"                "10.0.0.1 10.0.0.3"              "$(CFG_EXCLUDE=10.0.0.2 target::expand 10.0.0.1-3 | paste -sd' ')"
    eq "localhost resolves"       "127.0.0.1"                      "$(target::expand localhost)"
    local tf; tf="$(mktemp)"; printf '# comment\n10.0.0.7\n\n10.0.0.8 # inline\n' > "$tf"
    eq "@file"                    "10.0.0.7 10.0.0.8"              "$(target::expand "@$tf" | paste -sd' ')"
    rm -f "$tf"
    fails "rejects bad CIDR"      target::expand 10.0.0.0/33
    fails "rejects reversed range" target::expand 10.0.0.9-3
    fails "rejects bad octet"     target::expand 10.0.0.300
    fails "enforces MAX_HOSTS"    target::expand 10.0.0.0/8

    section "Port expansion"
    eq "list + range"             "22,80,81,82"    "$(ports::expand 80-82,22 | paste -sd,)"
    eq "dedupe"                   "22"             "$(ports::expand 22,22,22-22)"
    eq "top100 size"              100              "$(ports::expand top100 | wc -l | tr -d ' ')"
    eq "all size"                 65535            "$(ports::expand all | wc -l | tr -d ' ')"
    eq "leading zeros"            "8"              "$(ports::expand 008)"
    fails "rejects 0"             ports::expand 0
    fails "rejects 65536"         ports::expand 65536
    fails "rejects junk"          ports::expand 'ssh'

    section "Config validation"
    eq "int ok"                   0 "$(config::validate THREADS 10; echo $?)"
    eq "int bad"                  1 "$(config::validate THREADS ten; echo $?)"
    eq "float ok"                 0 "$(config::validate TIMEOUT 0.5; echo $?)"
    eq "enum bad"                 1 "$(config::validate DISCOVERY_METHOD smoke; echo $?)"
    eq "list ok"                  0 "$(config::validate REPORT_FORMATS 'json, html'; echo $?)"
    eq "list bad"                 1 "$(config::validate REPORT_FORMATS 'json,pdf'; echo $?)"
    eq "unknown key"              1 "$(config::validate EVIL 1; echo $?)"
    local cf; cf="$(mktemp)"
    # shellcheck disable=SC2016  # literal $(...) is the attack payload under test
    printf 'TIMEOUT=$(touch /tmp/pwned)\n' > "$cf"
    fails "config is parsed, not executed" bash -c "source '$ROOT/lib/core.sh'; source '$ROOT/lib/config.sh'; config::defaults; config::load_file '$cf'"
    eq "no code execution"        "absent" "$([[ -e /tmp/pwned ]] && echo present || echo absent)"
    rm -f "$cf"

    section "Escaping & fingerprinting"
    eq "json escape"              'a\"b\\c\nd'     "$(json::esc $'a"b\\c\nd')"
    eq "html escape"              '&lt;script&gt;&amp;&quot;' "$(html::esc '<script>&"')"
    eq "csv formula injection"    "\"'=cmd()\""    "$(csv::esc '=cmd()')"
    eq "banner sanitize http"     "HTTP/1.1 200 OK | Server: nginx" \
                                  "$(probe::sanitize $'HTTP/1.1 200 OK\r\nDate: x\r\nServer: nginx\r\n\r\n')"
    eq "fingerprint ssh"          ssh   "$(probe::fingerprint 'SSH-2.0-OpenSSH_9.6')"
    eq "fingerprint redis"        redis "$(probe::fingerprint '-NOAUTH Authentication required.')"
    eq "risk telnet"              high  "$(report::risk 23)"
}

integration_tests() {
    section "Integration (loopback)"
    if ! core::have python3; then printf '  (skipped: python3 not available)\n'; return; fi
    local port=47123 work; work="$(mktemp -d)"
    python3 - "$port" <<'PY' &
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(16); s.settimeout(30)
try:
    while True:
        c, _ = s.accept(); c.sendall(b"SSH-2.0-netscan-test\r\n"); c.close()
except Exception:
    pass
PY
    local srv=$!
    sleep 0.5
    ( cd "$work" && "$ROOT/netscan" ports -t 127.0.0.1 -p "$((port-1))-$((port+1))" -q -y -f json,csv,txt >/dev/null 2>&1 )
    eq "exit code"                0 "$?"
    local json="$work/reports/latest/scan.json"
    eq "json report exists"       yes "$([[ -s $json ]] && echo yes || echo no)"
    if core::have python3 && [[ -s $json ]]; then
        eq "json parses"          ok  "$(python3 -c 'import json,sys; json.load(open(sys.argv[1])); print("ok")' "$json" 2>&1)"
        eq "found open port"      "$port open ssh" \
            "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); p=d["hosts"][0]["ports"][0]; print(p["port"],p["state"],p["service"])' "$json")"
    fi
    eq "only 1 open port"         1 "$(grep -c ',open,' "$work/reports/latest/ports.csv")"
    kill "$srv" 2>/dev/null; wait "$srv" 2>/dev/null
    rm -rf "$work"

    section "CLI"
    eq "--version"                "netscan 2.0.0" "$("$ROOT/netscan" --version)"
    "$ROOT/netscan" --bogus >/dev/null 2>&1;            eq "unknown flag -> 64"  64 "$?"
    "$ROOT/netscan" ports -t 10.0.0.0/33 -y >/dev/null 2>&1; eq "bad target -> 65" 65 "$?"
    "$ROOT/netscan" ports -t 127.0.0.1 -T 0 >/dev/null 2>&1; eq "bad threads -> 78" 78 "$?"
}

unit_tests
[[ "${1:-all}" == unit ]] || integration_tests

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
