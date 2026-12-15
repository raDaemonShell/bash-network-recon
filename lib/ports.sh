#!/usr/bin/env bash
# lib/ports.sh — port specification parsing and service-name lookup.
#
# Port spec grammar (comma separated, freely mixed):
#   22            single port
#   1-1024        inclusive range
#   top20 | top100   curated common-port profiles
#   web | db | windows | remote   themed profiles
#   all           1-65535
# shellcheck shell=bash

[[ -n "${_NETSCAN_PORTS_LOADED:-}" ]] && return 0
readonly _NETSCAN_PORTS_LOADED=1

declare -gA SERVICE_NAME=()
declare -gA SERVICE_DESC=()

declare -gA PORT_PROFILES=(
    [top20]="21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080"
    [top100]="7,20,21,22,23,25,26,37,53,79,80,81,88,106,110,111,113,119,135,139,143,144,179,199,389,427,443,444,445,465,513,514,515,543,544,548,554,587,631,646,873,990,993,995,1025,1026,1027,1028,1029,1110,1433,1521,1720,1723,1755,1900,2000,2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000,6001,6646,7070,8000,8008,8009,8080,8081,8443,8888,9100,9999,10000,32768,49152,49153,49154,49155,49156,49157"
    [web]="80,81,443,3000,5000,8000,8008,8080,8081,8443,8888,9000,9090"
    [db]="1433,1521,3306,5432,6379,9200,11211,27017"
    [windows]="135,139,445,3389,5985,5986,49152,49153,49154"
    [remote]="22,23,3389,5800,5900,5985,5986"
)

ports::load_services() {
    local file="$1" port proto name desc
    [[ -r "$file" ]] || { log::warn "Service database not found: $file"; return 0; }
    while IFS=$'\t' read -r port proto name desc; do
        [[ -z "$port" || "$port" == \#* ]] && continue
        SERVICE_NAME[$port]="$name"
        SERVICE_DESC[$port]="$desc"
    done < "$file"
}

ports::service() { printf '%s' "${SERVICE_NAME[$1]:-unknown}"; }

# ports::expand <spec>  -> sorted unique ports, one per line
ports::expand() {
    local spec="$1" tok lo hi p
    local -A seen=()
    local -a toks
    IFS=', ' read -ra toks <<< "$spec"

    for tok in "${toks[@]}"; do
        [[ -z "$tok" ]] && continue
        tok="${tok,,}"
        if [[ -n "${PORT_PROFILES[$tok]:-}" ]]; then
            IFS=',' read -ra _p <<< "${PORT_PROFILES[$tok]}"
            for p in "${_p[@]}"; do seen[$p]=1; done
        elif [[ "$tok" == all ]]; then
            for (( p = 1; p <= 65535; p++ )); do seen[$p]=1; done
        elif [[ "$tok" =~ ^([0-9]{1,5})-([0-9]{1,5})$ ]]; then
            lo=$((10#${BASH_REMATCH[1]})); hi=$((10#${BASH_REMATCH[2]}))
            (( lo >= 1 && hi <= 65535 && lo <= hi )) \
                || { log::error "Invalid port range: $tok"; return 1; }
            for (( p = lo; p <= hi; p++ )); do seen[$p]=1; done
        elif [[ "$tok" =~ ^[0-9]{1,5}$ ]]; then
            p=$((10#$tok))
            (( p >= 1 && p <= 65535 )) || { log::error "Port out of range: $tok"; return 1; }
            seen[$p]=1
        else
            log::error "Invalid port token: '$tok' (profiles: ${!PORT_PROFILES[*]} all)"
            return 1
        fi
    done
    (( ${#seen[@]} )) || { log::error "Empty port specification"; return 1; }
    printf '%s\n' "${!seen[@]}" | sort -n
}
