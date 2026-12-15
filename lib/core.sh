#!/usr/bin/env bash
# lib/core.sh — shared primitives: colours, logging, error handling, utilities.
# shellcheck shell=bash

[[ -n "${_NETSCAN_CORE_LOADED:-}" ]] && return 0
readonly _NETSCAN_CORE_LOADED=1

# ---------------------------------------------------------------------------
# Terminal colours (disabled automatically when stdout is not a TTY or
# when NO_COLOR is set — see https://no-color.org)
# ---------------------------------------------------------------------------
core::init_colors() {
    if [[ -t 1 && -z "${NO_COLOR:-}" && "${NETSCAN_COLOR:-auto}" != "never" ]] \
       || [[ "${NETSCAN_COLOR:-auto}" == "always" ]]; then
        C_RESET=$'\e[0m'; C_BOLD=$'\e[1m'; C_DIM=$'\e[2m'
        C_RED=$'\e[31m'; C_GREEN=$'\e[32m'; C_YELLOW=$'\e[33m'
        C_BLUE=$'\e[34m'; C_MAGENTA=$'\e[35m'; C_CYAN=$'\e[36m'
    else
        C_RESET=''; C_BOLD=''; C_DIM=''
        C_RED=''; C_GREEN=''; C_YELLOW=''
        C_BLUE=''; C_MAGENTA=''; C_CYAN=''
    fi
    export C_RESET C_BOLD C_DIM C_RED C_GREEN C_YELLOW C_BLUE C_MAGENTA C_CYAN
}

# ---------------------------------------------------------------------------
# Logging
#   Levels: DEBUG=10 INFO=20 WARN=30 ERROR=40
#   Human output goes to stderr so stdout stays clean for piping results.
#   Everything is also appended (uncoloured) to $NETSCAN_LOG_FILE if set.
# ---------------------------------------------------------------------------
declare -gA _LOG_LEVELS=([DEBUG]=10 [INFO]=20 [WARN]=30 [ERROR]=40)

log::_emit() {
    local level="$1" colour="$2"; shift 2
    local threshold="${_LOG_LEVELS[${NETSCAN_LOG_LEVEL:-INFO}]:-20}"
    local ts; ts="$(date '+%Y-%m-%dT%H:%M:%S%z')"

    if [[ -n "${NETSCAN_LOG_FILE:-}" ]]; then
        printf '%s [%-5s] %s\n' "$ts" "$level" "$*" >> "$NETSCAN_LOG_FILE" 2>/dev/null || true
    fi
    (( ${_LOG_LEVELS[$level]} < threshold )) && return 0
    [[ "${NETSCAN_QUIET:-0}" == 1 && "$level" != ERROR ]] && return 0
    printf '%s[%-5s]%s %s\n' "$colour" "$level" "$C_RESET" "$*" >&2
}

log::debug() { log::_emit DEBUG "$C_DIM"    "$@"; }
log::info()  { log::_emit INFO  "$C_BLUE"   "$@"; }
log::warn()  { log::_emit WARN  "$C_YELLOW" "$@"; }
log::error() { log::_emit ERROR "$C_RED"    "$@"; }

# die <exit-code> <message...>
die() {
    local code="$1"; shift
    log::error "$@"
    exit "$code"
}

# ---------------------------------------------------------------------------
# Exit codes (documented in README)
# ---------------------------------------------------------------------------
readonly E_OK=0
readonly E_USAGE=64        # bad CLI usage           (sysexits EX_USAGE)
readonly E_DATAERR=65      # invalid target/port spec (EX_DATAERR)
readonly E_UNAVAILABLE=69  # missing dependency       (EX_UNAVAILABLE)
readonly E_NOPERM=77       # needs root               (EX_NOPERM)
readonly E_CONFIG=78       # bad configuration        (EX_CONFIG)
readonly E_INTERRUPTED=130

# ---------------------------------------------------------------------------
# Temp workspace + cleanup traps
# ---------------------------------------------------------------------------
core::init_workspace() {
    NETSCAN_TMP="$(mktemp -d "${TMPDIR:-/tmp}/netscan.XXXXXX")" \
        || die 1 "Unable to create temporary workspace"
    export NETSCAN_TMP
    trap 'core::cleanup' EXIT
    trap 'core::on_interrupt' INT TERM
}

core::cleanup() {
    # Kill any still-running probe jobs belonging to this shell.
    local pids; pids="$(jobs -pr 2>/dev/null)"
    # shellcheck disable=SC2086  # intentional word-splitting of PID list
    [[ -n "$pids" ]] && kill $pids 2>/dev/null
    [[ -n "${NETSCAN_TMP:-}" && -d "$NETSCAN_TMP" ]] && rm -rf -- "$NETSCAN_TMP"
}

core::on_interrupt() {
    printf '\n' >&2
    log::warn "Interrupted — cleaning up and exiting"
    exit "$E_INTERRUPTED"
}

# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------
core::have() { command -v "$1" >/dev/null 2>&1; }

core::is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }

# Run with sudo only when needed and available.
core::as_root() {
    if core::is_root; then "$@"
    elif core::have sudo; then sudo -- "$@"
    else return "$E_NOPERM"
    fi
}

core::now_epoch_ms() {
    # bash 5+: $EPOCHREALTIME avoids forking `date` on every probe.
    if [[ -n "${EPOCHREALTIME:-}" ]]; then
        local r="${EPOCHREALTIME/[.,]/}"; printf '%s' "${r:0:13}"; return
    fi
    local t; t="$(date +%s%N 2>/dev/null)"
    if [[ "$t" == *N ]]; then printf '%s000' "$(date +%s)"; else printf '%s' "${t:0:13}"; fi
}

core::timestamp() { date '+%Y-%m-%d_%H-%M-%S'; }

core::trim() {
    local s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "$s"
}

# Simple, dependency-free progress bar on stderr.
core::progress() {
    local done="$1" total="$2" label="${3:-}"
    [[ "${NETSCAN_QUIET:-0}" == 1 || ! -t 2 ]] && return 0
    (( total == 0 )) && return 0
    local width=30 pct=$(( done * 100 / total ))
    local filled=$(( done * width / total ))
    local bar; printf -v bar '%*s' "$filled" ''; bar="${bar// /#}"
    local pad; printf -v pad '%*s' $(( width - filled )) ''; pad="${pad// /.}"
    printf '\r%s[%s%s] %3d%% (%d/%d) %s%s' "$C_CYAN" "$bar" "$pad" "$pct" "$done" "$total" "$label" "$C_RESET" >&2
    (( done >= total )) && printf '\n' >&2
    return 0
}

core::require_bash() {
    local major="${BASH_VERSINFO[0]}" minor="${BASH_VERSINFO[1]}"
    if (( major < 4 || (major == 4 && minor < 3) )); then
        printf 'netscan requires bash >= 4.3 (found %s)\n' "$BASH_VERSION" >&2
        exit "$E_UNAVAILABLE"
    fi
}
