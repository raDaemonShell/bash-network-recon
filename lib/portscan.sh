#!/usr/bin/env bash
# lib/portscan.sh — parallel TCP connect scan across a host × port matrix.
#
# Input : hosts file (one IP per line) and ports file (one port per line)
# Output: $NETSCAN_TMP/ports.tsv
#         ip \t port \t state \t service \t latency_ms \t banner
# shellcheck shell=bash

[[ -n "${_NETSCAN_PORTSCAN_LOADED:-}" ]] && return 0
readonly _NETSCAN_PORTSCAN_LOADED=1

portscan::_worker() {
    local ip="${1%:*}" port="${1##*:}" attempt=0 result state latency banner
    local grab=0
    config::is_true "$CFG_BANNER_GRAB" && grab=1

    while :; do
        result="$(probe::tcp "$ip" "$port" "$CFG_TIMEOUT" "$grab" "$CFG_BANNER_BYTES")"
        IFS=$'\t' read -r state latency banner <<< "$result"
        [[ "$state" == filtered && attempt -lt "${CFG_RETRIES:-0}" ]] || break
        (( attempt++ ))
        log::debug "retry $attempt for $ip:$port"
    done

    if [[ "$state" == open || "${NETSCAN_SHOW_ALL:-0}" == 1 ]]; then
        local svc fp
        svc="$(ports::service "$port")"
        # Banner evidence beats the port-number guess when they disagree.
        if [[ -n "$banner" ]] && fp="$(probe::fingerprint "$banner")"; then
            [[ "$svc" == unknown || "$svc" != "$fp"* ]] && svc="$fp"
        fi
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$ip" "$port" "$state" "$svc" "$latency" "${banner:--}" \
            >> "$NETSCAN_TMP/ports.raw"
        if [[ "$state" == open ]]; then
            log::info "${C_GREEN}open${C_RESET}  ${ip}:${port}/${svc}${banner:+  ${C_DIM}${banner:0:60}${C_RESET}}"
        fi
    fi
    return 0
}

# portscan::run <hosts-file> <ports-file>
portscan::run() {
    local hosts="$1" ports="$2"
    local nh np
    nh="$(grep -c . "$hosts" || true)"; np="$(grep -c . "$ports" || true)"
    (( nh && np )) || { log::warn "Nothing to scan (hosts=$nh ports=$np)"; return 0; }

    # Precompute the connect+banner time budget once instead of per probe.
    PROBE_BANNER_BUDGET="$(awk -v t="$CFG_TIMEOUT" 'BEGIN{print t*2}')"
    export PROBE_BANNER_BUDGET
    log::info "Port scan: ${nh} host(s) × ${np} port(s) = $(( nh * np )) probes, ${CFG_THREADS} threads, timeout ${CFG_TIMEOUT}s"
    : > "$NETSCAN_TMP/ports.raw"

    # Interleave by port so concurrent probes are spread across hosts —
    # gentler on any single target and fairer under rate limits.
    awk 'NR==FNR{h[++n]=$1; next} {for(i=1;i<=n;i++) print h[i] ":" $1}' "$hosts" "$ports" \
        | pool::map "$CFG_THREADS" "ports" portscan::_worker

    sort -t$'\t' -k1,1V -k2,2n "$NETSCAN_TMP/ports.raw" > "$NETSCAN_TMP/ports.tsv"
    local open; open="$(awk -F'\t' '$3=="open"' "$NETSCAN_TMP/ports.tsv" | grep -c . || true)"
    log::info "Port scan complete: ${C_GREEN}${open}${C_RESET} open port(s)"
}

# Optional deep service/version detection on the ports we found open.
portscan::nmap_enrich() {
    core::have nmap || { log::warn "nmap not installed — skipping service detection"; return 0; }
    local ip ports_csv
    : > "$NETSCAN_TMP/nmap.tsv"
    while IFS= read -r ip; do
        ports_csv="$(awk -F'\t' -v ip="$ip" '$1==ip && $3=="open"{print $2}' "$NETSCAN_TMP/ports.tsv" | paste -sd, -)"
        [[ -z "$ports_csv" ]] && continue
        log::info "nmap service detection on $ip (ports $ports_csv)"
        # shellcheck disable=SC2086  # NMAP_ARGS is intentionally word-split
        nmap $CFG_NMAP_ARGS -Pn -p "$ports_csv" -oG - "$ip" 2>/dev/null \
            | awk -v ip="$ip" -F'Ports: ' '/Ports:/{
                  n=split($2, a, ", ");
                  for(i=1;i<=n;i++){ split(a[i], f, "/");
                      ver=f[7]; gsub(/\t.*/, "", ver);
                      printf "%s\t%s\t%s\t%s\n", ip, f[1], f[5], ver } }' \
            >> "$NETSCAN_TMP/nmap.tsv"
    done < <(cut -f1 "$NETSCAN_TMP/ports.tsv" | sort -uV)

    # Merge nmap's service/version into ports.tsv (service col 4, banner col 6).
    awk -F'\t' -v OFS='\t' 'NR==FNR{svc[$1":"$2]=$3; ver[$1":"$2]=$4; next}
        { k=$1":"$2; if(k in svc){ if(svc[k]!="") $4=svc[k]; if(ver[k]!="") $6=ver[k] } print }' \
        "$NETSCAN_TMP/nmap.tsv" "$NETSCAN_TMP/ports.tsv" > "$NETSCAN_TMP/ports.tmp" \
        && mv "$NETSCAN_TMP/ports.tmp" "$NETSCAN_TMP/ports.tsv"
}
