#!/usr/bin/env bash
# lib/pool.sh — bounded-concurrency worker pool built on bash job control.
#
#   pool::map <concurrency> <label> <callback> < work-items
#
# Reads one work item per line from stdin and runs `<callback> <item>` in a
# background subshell, never exceeding <concurrency> simultaneous jobs.
# Honours CFG_RATE_LIMIT_MS between job launches and renders a progress bar.
# shellcheck shell=bash

[[ -n "${_NETSCAN_POOL_LOADED:-}" ]] && return 0
readonly _NETSCAN_POOL_LOADED=1

pool::_sleep_ms() {
    local ms="$1"
    (( ms > 0 )) || return 0
    sleep "$(printf '%d.%03d' $(( ms / 1000 )) $(( ms % 1000 )))"
}

pool::map() {
    local max="$1" label="$2" cb="$3"
    local -a items
    mapfile -t items
    local total="${#items[@]}" running=0 finished=0 item

    (( total )) || return 0
    (( max < 1 )) && max=1
    log::debug "pool: $total items, concurrency=$max, callback=$cb"

    for item in "${items[@]}"; do
        while (( running >= max )); do
            wait -n 2>/dev/null || true
            (( running--, finished++ ))
            core::progress "$finished" "$total" "$label"
        done
        "$cb" "$item" &
        (( running++ ))
        pool::_sleep_ms "${CFG_RATE_LIMIT_MS:-0}"
    done

    while (( running > 0 )); do
        wait -n 2>/dev/null || true
        (( running--, finished++ ))
        core::progress "$finished" "$total" "$label"
    done
}
