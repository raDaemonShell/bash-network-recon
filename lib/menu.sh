#!/usr/bin/env bash
# lib/menu.sh — interactive front-end. Every action re-invokes netscan as a
# child process so each run gets a fresh workspace, traps and report.
# shellcheck shell=bash

[[ -n "${_NETSCAN_MENU_LOADED:-}" ]] && return 0
readonly _NETSCAN_MENU_LOADED=1

menu::_ask() {
    # menu::_ask <prompt> <default> -> echoes answer
    local prompt="$1" def="${2:-}" ans
    read -rp "  ${prompt}${def:+ [${def}]}: " ans || exit 0
    printf '%s' "${ans:-$def}"
}

menu::_suggest_subnet() {
    local iface cidr
    iface="$(discovery::default_iface)"
    [[ -n "$iface" ]] && core::have ip \
        && cidr="$(ip -o -4 addr show dev "$iface" 2>/dev/null | awk '{print $4; exit}')"
    if [[ -n "${cidr:-}" ]]; then
        local net bits; net="${cidr%/*}"; bits="${cidr#*/}"
        local mask=$(( (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF ))
        printf '%s/%s' "$(ip::from_int $(( $(ip::to_int "$net") & mask )))" "$bits"
    fi
}

menu::_banner() {
    printf '%s' "$C_CYAN"
    cat <<'ART'
   ┌─────────────────────────────────────────────┐
   │  _ __   ___| |_ ___  ___ __ _ _ __          │
   │ | '_ \ / _ \ __/ __|/ __/ _` | '_ \         │
   │ | | | |  __/ |_\__ \ (_| (_| | | | |        │
   │ |_| |_|\___|\__|___/\___\__,_|_| |_|        │
   └─────────────────────────────────────────────┘
ART
    printf '%s     v%s · authorised testing only%s\n' "$C_DIM" "$NETSCAN_VERSION" "$C_RESET"
}

menu::run() {
    local self="$NETSCAN_HOME/netscan" choice tgt ports method suggest
    suggest="$(menu::_suggest_subnet)"
    menu::_banner
    while :; do
        cat <<EOF

  ${C_BOLD}1${C_RESET}) Full scan            (discovery + ports)
  ${C_BOLD}2${C_RESET}) Host discovery
  ${C_BOLD}3${C_RESET}) Scan a single host
  ${C_BOLD}4${C_RESET}) Rescan last results for changes
  ${C_BOLD}5${C_RESET}) Service/version detection (nmap)
  ${C_BOLD}6${C_RESET}) View latest report
  ${C_BOLD}7${C_RESET}) Show configuration
  ${C_BOLD}8${C_RESET}) Check dependencies
  ${C_BOLD}0${C_RESET}) Exit
EOF
        choice="$(menu::_ask "Choice" "")"
        case "$choice" in
            1)  tgt="$(menu::_ask "Targets" "$suggest")"
                ports="$(menu::_ask "Ports" "$CFG_DEFAULT_PORTS")"
                "$self" scan -t "$tgt" -p "$ports" ;;
            2)  tgt="$(menu::_ask "Targets" "$suggest")"
                method="$(menu::_ask "Method (auto/arp/icmp/tcp)" "$CFG_DISCOVERY_METHOD")"
                "$self" discover -t "$tgt" -m "$method" ;;
            3)  tgt="$(menu::_ask "Host" "")"
                ports="$(menu::_ask "Ports" "top100")"
                [[ -n "$tgt" ]] && "$self" ports -t "$tgt" -p "$ports" ;;
            4)  local last="$CFG_REPORT_DIR/latest/hosts.tsv"
                if [[ -r "$last" ]]; then
                    "$self" ports -t "$(cut -f1 "$last" | paste -sd, -)" -p "$CFG_DEFAULT_PORTS" --diff
                else
                    log::warn "No previous scan found in $CFG_REPORT_DIR"
                fi ;;
            5)  tgt="$(menu::_ask "Host" "")"
                [[ -n "$tgt" ]] && "$self" ports -t "$tgt" -p "$(menu::_ask "Ports" "top100")" --nmap ;;
            6)  local rep="$CFG_REPORT_DIR/latest/summary.txt"
                if [[ -r "$rep" ]]; then "${PAGER:-less}" -R "$rep" 2>/dev/null || cat "$rep"
                else log::warn "No report yet"; fi ;;
            7)  "$self" config ;;
            8)  "$self" doctor ;;
            0|q|quit|exit) exit 0 ;;
            "") ;;
            *)  log::warn "Invalid choice: $choice" ;;
        esac
    done
}
