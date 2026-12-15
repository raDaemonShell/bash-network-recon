#!/usr/bin/env bash
# lib/config.sh — safe configuration loading and validation.
#
# Config files are parsed as KEY=VALUE lines rather than `source`d, so a
# config file can never execute arbitrary code. Only whitelisted keys are
# accepted; precedence is:  defaults < config file < environment < CLI flags.
# shellcheck shell=bash

[[ -n "${_NETSCAN_CONFIG_LOADED:-}" ]] && return 0
readonly _NETSCAN_CONFIG_LOADED=1

# key -> validator type
declare -gA CONFIG_SCHEMA=(
    [TIMEOUT]=float
    [THREADS]=int
    [RATE_LIMIT_MS]=int
    [RETRIES]=int
    [DEFAULT_PORTS]=ports
    [DISCOVERY_METHOD]=enum:auto,arp,icmp,tcp
    [DISCOVERY_TCP_PORTS]=ports
    [INTERFACE]=string
    [BANNER_GRAB]=bool
    [BANNER_BYTES]=int
    [REPORT_DIR]=path
    [LOG_DIR]=path
    [REPORT_FORMATS]=list:txt,json,csv,html
    [MAX_HOSTS]=int
    [LOG_LEVEL]=enum:DEBUG,INFO,WARN,ERROR
    [NMAP_ARGS]=string
    [EXCLUDE]=string
)

config::defaults() {
    CFG_TIMEOUT=1
    CFG_THREADS=64
    CFG_RATE_LIMIT_MS=0
    CFG_RETRIES=0
    CFG_DEFAULT_PORTS="top100"
    CFG_DISCOVERY_METHOD="auto"
    CFG_DISCOVERY_TCP_PORTS="22,80,443,445,3389"
    CFG_INTERFACE=""
    CFG_BANNER_GRAB=true
    CFG_BANNER_BYTES=256
    CFG_REPORT_DIR="reports"
    CFG_LOG_DIR="logs"
    CFG_REPORT_FORMATS="txt,json,csv,html"
    CFG_MAX_HOSTS=4096
    CFG_LOG_LEVEL="INFO"
    CFG_NMAP_ARGS="-sV --version-light"
    CFG_EXCLUDE=""
}

# config::validate <key> <value>  -> 0 if valid
config::validate() {
    local key="$1" val="$2" type="${CONFIG_SCHEMA[$1]:-}"
    [[ -z "$type" ]] && return 1
    case "$type" in
        int)    [[ "$val" =~ ^[0-9]+$ ]] ;;
        float)  [[ "$val" =~ ^[0-9]+(\.[0-9]+)?$ ]] ;;
        bool)   [[ "$val" =~ ^(true|false|yes|no|1|0)$ ]] ;;
        path)   [[ -n "$val" && "$val" != *$'\n'* ]] ;;
        string) [[ "$val" != *$'\n'* ]] ;;
        ports)  [[ "$val" =~ ^[A-Za-z0-9,\ -]+$ ]] ;;
        enum:*)
            local opts=",${type#enum:},"
            [[ "$opts" == *",$val,"* ]] ;;
        list:*)
            local opts=",${type#list:}," item
            local -a items; IFS=',' read -ra items <<< "$val"
            for item in "${items[@]}"; do
                item="$(core::trim "$item")"
                [[ "$opts" == *",$item,"* ]] || return 1
            done ;;
        *) return 1 ;;
    esac
}

config::set() {
    local key="$1" val="$2"
    config::validate "$key" "$val" \
        || die "$E_CONFIG" "Invalid value for ${key}: '${val}' (expected ${CONFIG_SCHEMA[$key]:-known key})"
    printf -v "CFG_${key}" '%s' "$val"
}

# config::load_file <path>
config::load_file() {
    local file="$1" line key val n=0
    [[ -r "$file" ]] || { log::debug "No config file at $file"; return 0; }
    log::debug "Loading config: $file"
    while IFS= read -r line || [[ -n "$line" ]]; do
        (( n++ ))
        line="$(core::trim "${line%%#*}")"
        [[ -z "$line" ]] && continue
        if [[ ! "$line" =~ ^([A-Z_]+)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
            die "$E_CONFIG" "$file:$n: malformed line: $line"
        fi
        key="${BASH_REMATCH[1]}"; val="${BASH_REMATCH[2]}"
        # strip one layer of matching quotes
        if [[ "$val" =~ ^\"(.*)\"$ || "$val" =~ ^\'(.*)\'$ ]]; then val="${BASH_REMATCH[1]}"; fi
        [[ -n "${CONFIG_SCHEMA[$key]:-}" ]] \
            || die "$E_CONFIG" "$file:$n: unknown setting '$key'"
        config::set "$key" "$val"
    done < "$file"
}

# Environment overrides: NETSCAN_TIMEOUT=2 ./netscan ...
config::load_env() {
    local key var
    for key in "${!CONFIG_SCHEMA[@]}"; do
        var="NETSCAN_${key}"
        [[ -n "${!var:-}" ]] && config::set "$key" "${!var}"
    done
    return 0
}

config::is_true() { [[ "$1" =~ ^(true|yes|1)$ ]]; }

config::dump() {
    local key var
    for key in $(printf '%s\n' "${!CONFIG_SCHEMA[@]}" | sort); do
        var="CFG_${key}"
        printf '%-22s = %s\n' "$key" "${!var}"
    done
}
