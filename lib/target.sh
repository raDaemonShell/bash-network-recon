#!/usr/bin/env bash
# lib/target.sh — target specification parsing and IPv4 arithmetic.
#
# Supported forms (comma or space separated, freely mixed):
#   192.168.1.10            single host
#   192.168.1.0/24          CIDR block (network/broadcast excluded for /0-/30)
#   192.168.1.10-50         last-octet range
#   192.168.1.10-192.168.2.5 full range
#   router.lan              hostname (resolved via getent/host)
#   @targets.txt            file with one spec per line (# comments allowed)
# shellcheck shell=bash

[[ -n "${_NETSCAN_TARGET_LOADED:-}" ]] && return 0
readonly _NETSCAN_TARGET_LOADED=1

readonly _OCTET='(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
readonly IPV4_RE="^${_OCTET}\.${_OCTET}\.${_OCTET}\.${_OCTET}$"

ip::is_valid() { [[ "$1" =~ $IPV4_RE ]]; }

ip::to_int() {
    local a b c d
    IFS=. read -r a b c d <<< "$1"
    printf '%u' $(( (a << 24) | (b << 16) | (c << 8) | d ))
}

ip::from_int() {
    local n="$1"
    printf '%u.%u.%u.%u' $(( (n >> 24) & 255 )) $(( (n >> 16) & 255 )) $(( (n >> 8) & 255 )) $(( n & 255 ))
}

ip::is_private() {
    local n; n="$(ip::to_int "$1")"
    (( (n >> 24) == 10 )) && return 0                                   # 10/8
    (( (n >> 20) == (172 << 4 | 1) )) && return 0                       # 172.16/12
    (( (n >> 16) == (192 << 8 | 168) )) && return 0                     # 192.168/16
    (( (n >> 24) == 127 )) && return 0                                  # loopback
    (( (n >> 16) == (169 << 8 | 254) )) && return 0                     # link-local
    (( (n >> 22) == (100 << 2 | 1) )) && return 0                       # CGNAT 100.64/10
    return 1
}

# Emits "start end" integers for a CIDR block.
ip::cidr_bounds() {
    local net="${1%/*}" bits="${1#*/}"
    local n mask start end
    n="$(ip::to_int "$net")"
    if (( bits == 0 )); then mask=0; else mask=$(( (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF )); fi
    start=$(( n & mask ))
    end=$(( start | (~mask & 0xFFFFFFFF) ))
    if (( bits <= 30 )); then (( start++, end-- )); fi
    printf '%u %u' "$start" "$end"
}

target::_resolve() {
    local host="$1" ip=""
    if core::have getent; then
        ip="$(getent ahostsv4 "$host" 2>/dev/null | awk 'NR==1{print $1}')"
    fi
    if [[ -z "$ip" ]] && core::have host; then
        ip="$(host -t A "$host" 2>/dev/null | awk '/has address/{print $4; exit}')"
    fi
    [[ -n "$ip" ]] && ip::is_valid "$ip" && printf '%s' "$ip"
}

# target::_expand_one <spec>  -> prints one IP per line, returns 1 on bad spec
target::_expand_one() {
    local spec="$1" start end i
    local max="${CFG_MAX_HOSTS:-4096}"

    if [[ "$spec" == @* ]]; then
        local file="${spec#@}" line
        [[ -r "$file" ]] || { log::error "Target file not readable: $file"; return 1; }
        while IFS= read -r line || [[ -n "$line" ]]; do
            line="$(core::trim "${line%%#*}")"
            [[ -z "$line" ]] && continue
            target::_expand_one "$line" || return 1
        done < "$file"
        return 0
    fi

    if [[ "$spec" == */* ]]; then
        local net="${spec%/*}" bits="${spec#*/}"
        ip::is_valid "$net" && [[ "$bits" =~ ^([0-9]|[12][0-9]|3[0-2])$ ]] \
            || { log::error "Invalid CIDR: $spec"; return 1; }
        read -r start end <<< "$(ip::cidr_bounds "$spec")"
    elif [[ "$spec" == *-* ]] && ip::is_valid "${spec%-*}"; then
        # Split with parameter expansion — ip::is_valid clobbers BASH_REMATCH.
        local lhs="${spec%-*}" rhs="${spec##*-}"
        start="$(ip::to_int "$lhs")"
        if [[ "$rhs" =~ ^[0-9]{1,3}$ ]] && (( 10#$rhs <= 255 )); then
            end=$(( (start & 0xFFFFFF00) | 10#$rhs ))
        elif ip::is_valid "$rhs"; then
            end="$(ip::to_int "$rhs")"
        else
            log::error "Invalid range end: $spec"; return 1
        fi
    elif ip::is_valid "$spec"; then
        printf '%s\n' "$spec"; return 0
    elif [[ "$spec" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$ ]]; then
        local ip; ip="$(target::_resolve "$spec")"
        [[ -n "$ip" ]] || { log::error "Cannot resolve hostname: $spec"; return 1; }
        log::debug "Resolved $spec -> $ip"
        printf '%s\n' "$ip"; return 0
    else
        log::error "Unrecognised target: $spec"; return 1
    fi

    (( start <= end )) || { log::error "Range start is after end: $spec"; return 1; }
    (( end - start + 1 <= max )) \
        || { log::error "$spec expands to $(( end - start + 1 )) hosts (MAX_HOSTS=$max)"; return 1; }
    for (( i = start; i <= end; i++ )); do ip::from_int "$i"; printf '\n'; done
}

# target::expand <spec...>  -> unique, sorted, exclusion-filtered IP list on stdout
target::expand() {
    local -a specs=() excl=()
    local s
    for s in "$@"; do
        IFS=', ' read -ra parts <<< "$s"
        specs+=("${parts[@]}")
    done
    (( ${#specs[@]} )) || { log::error "No targets given"; return 1; }

    local out; out="$(
        for s in "${specs[@]}"; do [[ -n "$s" ]] && { target::_expand_one "$s" || exit 1; }; done
    )" || return 1

    if [[ -n "${CFG_EXCLUDE:-}" ]]; then
        local ex_list; ex_list="$(
            IFS=', ' read -ra excl <<< "$CFG_EXCLUDE"
            for s in "${excl[@]}"; do [[ -n "$s" ]] && target::_expand_one "$s"; done
        )" || return 1
        out="$(grep -vxF -f <(printf '%s\n' "$ex_list") <<< "$out" || true)"
    fi

    local total; total="$(sort -u <<< "$out" | grep -c . || true)"
    (( total <= ${CFG_MAX_HOSTS:-4096} )) \
        || { log::error "Target list has $total hosts (MAX_HOSTS=${CFG_MAX_HOSTS})"; return 1; }
    sort -u -t. -k1,1n -k2,2n -k3,3n -k4,4n <<< "$out" | grep .
}

# Warn if any target falls outside private address space — scanning hosts
# you do not own or have written permission to test may be illegal.
target::check_scope() {
    local ip public=0
    while IFS= read -r ip; do
        ip::is_private "$ip" || (( public++ ))
    done < "$1"
    if (( public > 0 )); then
        log::warn "$public target(s) are public (non-RFC1918) addresses."
        log::warn "Only scan systems you own or are explicitly authorised to test."
        if [[ "${NETSCAN_ASSUME_YES:-0}" != 1 ]]; then
            [[ -t 0 ]] || die "$E_USAGE" "Refusing to scan public addresses non-interactively without --yes"
            local reply
            read -rp "Confirm you are authorised to scan these hosts [y/N]: " reply
            [[ "$reply" =~ ^[Yy]$ ]] || die "$E_USAGE" "Aborted by user"
        fi
    fi
}
