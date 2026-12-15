#!/usr/bin/env bash
# lib/discovery.sh — live-host discovery.
#
# Methods:
#   arp   Layer-2 ARP sweep via arp-scan (most reliable on the local LAN,
#         returns MAC + vendor; needs root)
#   icmp  ICMP echo sweep via ping
#   tcp   TCP "ping": a host is alive if any discovery port answers with
#         either SYN/ACK (open) *or* RST (closed). Works when ICMP is blocked.
#   auto  arp when root + arp-scan are available, otherwise icmp + tcp merged.
#
# Output: $NETSCAN_TMP/hosts.tsv  — ip \t method \t mac \t vendor \t hostname
# shellcheck shell=bash

[[ -n "${_NETSCAN_DISCOVERY_LOADED:-}" ]] && return 0
readonly _NETSCAN_DISCOVERY_LOADED=1

discovery::_record() {
    # ip method mac vendor  (append is atomic for short lines on O_APPEND)
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "${3:--}" "${4:--}" >> "$NETSCAN_TMP/hosts.raw"
}

discovery::_icmp_worker() {
    probe::icmp "$1" "$CFG_TIMEOUT" && discovery::_record "$1" icmp
    return 0
}

discovery::_tcp_worker() {
    local ip="$1" port state
    local -a dports
    mapfile -t dports < "$NETSCAN_TMP/discovery_ports"
    for port in "${dports[@]}"; do
        state="$(probe::tcp "$ip" "$port" "$CFG_TIMEOUT" 0 | cut -f1)"
        if [[ "$state" == open || "$state" == closed ]]; then
            discovery::_record "$ip" "tcp/$port"
            return 0
        fi
    done
    return 0
}

discovery::arp() {
    local targets="$1" iface="${CFG_INTERFACE:-}"
    core::have arp-scan || { log::warn "arp-scan not installed — skipping ARP discovery"; return 1; }
    if ! core::is_root && ! core::have sudo; then
        log::warn "ARP discovery needs root — skipping"; return 1
    fi
    [[ -z "$iface" ]] && iface="$(discovery::default_iface)"
    [[ -n "$iface" ]] || { log::warn "No network interface found for ARP"; return 1; }

    log::info "ARP sweep on ${C_BOLD}${iface}${C_RESET} ($(wc -l < "$targets") addresses)"
    local out
    out="$(core::as_root arp-scan --interface="$iface" --plain --retry=2 \
            --timeout=$(( ${CFG_TIMEOUT%%.*} * 500 + 500 )) --file="$targets" 2>/dev/null)" \
        || { log::warn "arp-scan failed on $iface"; return 1; }

    local ip mac vendor
    while IFS=$'\t' read -r ip mac vendor; do
        ip::is_valid "$ip" && discovery::_record "$ip" arp "$mac" "$vendor"
    done <<< "$out"
    return 0
}

discovery::icmp() {
    core::have ping || { log::warn "ping not available — skipping ICMP sweep"; return 1; }
    log::info "ICMP echo sweep ($(wc -l < "$1") addresses)"
    pool::map "$CFG_THREADS" "icmp" discovery::_icmp_worker < "$1"
}

discovery::tcp() {
    ports::expand "$CFG_DISCOVERY_TCP_PORTS" > "$NETSCAN_TMP/discovery_ports" || return 1
    log::info "TCP ping sweep on ports ${CFG_DISCOVERY_TCP_PORTS} ($(wc -l < "$1") addresses)"
    pool::map "$CFG_THREADS" "tcp-ping" discovery::_tcp_worker < "$1"
}

discovery::default_iface() {
    if core::have ip; then
        ip -o route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'
    fi
}

# discovery::run <targets-file>  -> writes hosts.tsv, prints count
discovery::run() {
    local targets="$1" method="${CFG_DISCOVERY_METHOD:-auto}"
    : > "$NETSCAN_TMP/hosts.raw"

    case "$method" in
        arp)  discovery::arp "$targets" || die "$E_UNAVAILABLE" "ARP discovery unavailable" ;;
        icmp) discovery::icmp "$targets" ;;
        tcp)  discovery::tcp "$targets" ;;
        auto)
            if core::have arp-scan && core::is_root; then
                discovery::arp "$targets" || { discovery::icmp "$targets"; discovery::tcp "$targets"; }
            else
                discovery::icmp "$targets"
                discovery::tcp "$targets"
            fi ;;
    esac

    # Merge duplicates (prefer the record carrying a MAC address), add rDNS.
    local ip method mac vendor
    : > "$NETSCAN_TMP/hosts.tsv"
    sort -t$'\t' -k1,1 -k3,3r "$NETSCAN_TMP/hosts.raw" | awk -F'\t' '!seen[$1]++' \
        | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n \
        | while IFS=$'\t' read -r ip method mac vendor; do
              printf '%s\t%s\t%s\t%s\t%s\n' "$ip" "$method" "$mac" "$vendor" "$(probe::rdns "$ip")"
          done > "$NETSCAN_TMP/hosts.tsv"

    local n; n="$(grep -c . "$NETSCAN_TMP/hosts.tsv" || true)"
    log::info "Discovery complete: ${C_GREEN}${n}${C_RESET} live host(s)"
}
