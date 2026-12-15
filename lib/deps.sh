#!/usr/bin/env bash
# lib/deps.sh — dependency inspection (`netscan doctor`).
# shellcheck shell=bash

[[ -n "${_NETSCAN_DEPS_LOADED:-}" ]] && return 0
readonly _NETSCAN_DEPS_LOADED=1

# name|required|purpose
readonly -a DEPENDENCIES=(
    "bash|yes|runtime (>= 4.3)"
    "timeout|yes|probe time limits (coreutils)"
    "awk|yes|data processing"
    "sort|yes|data processing"
    "ping|no|ICMP discovery"
    "arp-scan|no|ARP discovery (layer 2, needs root)"
    "nmap|no|--nmap service/version detection"
    "getent|no|hostname and reverse-DNS lookups"
    "ip|no|default interface detection (iproute2)"
)

deps::check_required() {
    local entry name req _
    for entry in "${DEPENDENCIES[@]}"; do
        IFS='|' read -r name req _ <<< "$entry"
        [[ "$req" == yes ]] && ! core::have "$name" \
            && die "$E_UNAVAILABLE" "Required command not found: $name"
    done
    return 0
}

deps::doctor() {
    local entry name req purpose status missing=0
    printf '%sDependency check%s\n' "$C_BOLD" "$C_RESET"
    for entry in "${DEPENDENCIES[@]}"; do
        IFS='|' read -r name req purpose <<< "$entry"
        if core::have "$name"; then
            status="${C_GREEN}found${C_RESET}   "
        elif [[ "$req" == yes ]]; then
            status="${C_RED}MISSING${C_RESET} "; (( missing++ ))
        else
            status="${C_YELLOW}optional${C_RESET}"
        fi
        printf '  %-10s %s  %s\n' "$name" "$status" "$purpose"
    done
    printf '\n  bash version: %s\n' "$BASH_VERSION"
    printf '  running as root: %s\n' "$(core::is_root && echo yes || echo no)"
    printf '  default interface: %s\n' "$(discovery::default_iface || true)"
    if (( missing )); then
        printf '\n%sInstall missing tools, e.g.:%s sudo apt install coreutils gawk iputils-ping arp-scan nmap\n' "$C_YELLOW" "$C_RESET"
        return "$E_UNAVAILABLE"
    fi
}
