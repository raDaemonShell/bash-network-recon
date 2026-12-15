#!/usr/bin/env bash
# lib/probe.sh — low-level TCP probing via bash's /dev/tcp pseudo-device.
#
# State classification (same semantics as nmap's connect scan):
#   open      TCP handshake completed
#   closed    connection actively refused (RST) — host is alive
#   filtered  no answer before timeout — dropped by a firewall or host down
# shellcheck shell=bash

[[ -n "${_NETSCAN_PROBE_LOADED:-}" ]] && return 0
readonly _NETSCAN_PROBE_LOADED=1

# Ports where we nudge the service with an HTTP request to elicit a banner.
readonly HTTP_LIKE_PORTS=" 80 81 3000 5000 8000 8008 8080 8081 8888 9000 9090 9200 "

# probe::tcp <ip> <port> [timeout] [grab_banner:0|1] [banner_bytes]
# stdout: "<state>\t<latency_ms>\t<banner>"
probe::tcp() {
    local ip="$1" port="$2" t="${3:-1}" grab="${4:-0}" bytes="${5:-256}"
    local start end rc out=""
    start="$(core::now_epoch_ms)"

    # The inner shell opens the socket, optionally talks HTTP, and reads a
    # bounded amount of data. `read -t` keeps whatever partial data arrived.
    # Budget: connect timeout, plus the same again for the banner read.
    local budget="$t"
    [[ "$grab" == 1 ]] && budget="${PROBE_BANNER_BUDGET:-$t}"

    # shellcheck disable=SC2016  # inner script is single-quoted on purpose
    out="$(timeout --kill-after=1 "$budget" bash -c '
        exec 3<>"/dev/tcp/$1/$2" || exit 3
        printf "OPEN\n"
        [[ "$4" == 1 ]] || exit 0
        if [[ "$6" == *" $2 "* ]]; then
            printf "HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: netscan\r\nConnection: close\r\n\r\n" "$1" >&3
        fi
        IFS= read -r -t "$3" -d "" -n "$5" data <&3
        printf "%s" "$data"
    ' _ "$ip" "$port" "$t" "$grab" "$bytes" "$HTTP_LIKE_PORTS" 2>/dev/null)"
    rc=$?
    end="$(core::now_epoch_ms)"

    local state
    if [[ "$out" == OPEN* ]]; then
        state=open
    elif (( rc == 124 || rc == 137 )); then
        state=filtered
    else
        state=closed
    fi

    local banner="${out#OPEN}"; banner="${banner#$'\n'}"
    banner="$(probe::sanitize "$banner")"
    printf '%s\t%s\t%s\n' "$state" "$(( end - start ))" "$banner"
}

# Collapse a raw banner into a single printable line, max 160 chars.
# For HTTP responses keep only the status line and the Server header.
probe::sanitize() {
    local raw="$1"
    [[ -z "$raw" ]] && return 0
    if [[ "$raw" == HTTP/* ]]; then
        local status server
        status="$(printf '%s' "$raw" | head -n1 | tr -d '\r')"
        server="$(printf '%s' "$raw" | tr -d '\r' | awk -F': ' 'tolower($1)=="server"{print $2; exit}')"
        raw="$status${server:+ | Server: $server}"
    fi
    raw="$(printf '%s' "$raw" | LC_ALL=C tr -c '[:print:]' ' ' | tr -s ' ')"
    raw="$(core::trim "$raw")"
    printf '%s' "${raw:0:160}"
}

# Infer a service name from the banner when the port number is non-standard.
probe::fingerprint() {
    local b="$1"
    case "$b" in
        SSH-*)                    printf 'ssh' ;;
        HTTP/*)                   printf 'http' ;;
        RFB\ *)                   printf 'vnc' ;;
        220*[Ff][Tt][Pp]*)        printf 'ftp' ;;
        220*SMTP*)                printf 'smtp' ;;
        220*)                     printf 'ftp/smtp' ;;
        +OK*)                     printf 'pop3' ;;
        "* OK"*)                  printf 'imap' ;;
        -ERR*|-NOAUTH*|-DENIED*)  printf 'redis' ;;
        *mysql*|*MariaDB*)        printf 'mysql' ;;
        AMQP*)                    printf 'amqp' ;;
        *) return 1 ;;
    esac
}

# probe::icmp <ip> <timeout>  -> 0 if host replies to echo
probe::icmp() {
    local ip="$1" t="${2:-1}" w
    w="${t%%.*}"; (( w < 1 )) && w=1
    ping -c 1 -W "$w" -n -q "$ip" >/dev/null 2>&1
}

# Reverse DNS (PTR) lookup — best-effort, never fails.
probe::rdns() {
    local name=""
    if core::have getent; then
        name="$(timeout 2 getent hosts "$1" 2>/dev/null | awk '{print $2; exit}')"
    fi
    printf '%s' "$name"
}
