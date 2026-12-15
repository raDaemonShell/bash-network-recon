#!/usr/bin/env bash
# lib/report.sh — multi-format report generation and scan-to-scan diffing.
#
# Each run writes to $CFG_REPORT_DIR/<scan-id>/:
#   summary.txt   human-readable report
#   scan.json     machine-readable (stable schema, see docs/report-schema.md)
#   ports.csv     one row per host:port
#   report.html   self-contained HTML dashboard
#   hosts.tsv / ports.tsv   raw data (used for diffing future runs)
# and updates $CFG_REPORT_DIR/latest -> <scan-id>.
# shellcheck shell=bash

[[ -n "${_NETSCAN_REPORT_LOADED:-}" ]] && return 0
readonly _NETSCAN_REPORT_LOADED=1

json::esc() {
    local s="$1"
    s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"; s="${s//$'\r'/\\r}"; s="${s//$'\t'/\\t}"
    printf '%s' "$s" | LC_ALL=C tr -d '\000-\010\013\014\016-\037'
}

html::esc() {
    local s="$1"
    # '&' is escaped in replacements: bash >= 5.2 (patsub_replacement)
    # otherwise expands it to the matched text.
    s="${s//&/\&amp;}"; s="${s//</\&lt;}"; s="${s//>/\&gt;}"
    s="${s//\"/\&quot;}"; s="${s//\'/\&#39;}"
    printf '%s' "$s"
}

csv::esc() {
    local s="$1"
    # Neutralise spreadsheet formula injection from hostile banners.
    [[ "$s" =~ ^[=+@-] ]] && s="'$s"
    s="${s//\"/\"\"}"
    printf '"%s"' "$s"
}

# Risk heuristics for commonly abused / cleartext services.
report::risk() {
    case "$1" in
        23|21|513|514|512)           printf 'high' ;;   # cleartext remote access
        445|139|135|3389|5900|2375)  printf 'high' ;;   # frequently exploited / unauth APIs
        6379|11211|27017|9200|5432|3306|1433|1521) printf 'medium' ;; # exposed data stores
        80|8080|8000|8008|8081|8888|25|110|143)    printf 'low' ;;    # cleartext but common
        *)                           printf 'info' ;;
    esac
}

report::_meta() {
    # Populates globals used by every writer.
    R_HOSTS_UP="$(grep -c . "$NETSCAN_TMP/hosts.tsv" 2>/dev/null || true)"
    R_OPEN="$(awk -F'\t' '$3=="open"' "$NETSCAN_TMP/ports.tsv" 2>/dev/null | grep -c . || true)"
    R_HOSTS_WITH_OPEN="$(awk -F'\t' '$3=="open"{print $1}' "$NETSCAN_TMP/ports.tsv" 2>/dev/null | sort -u | grep -c . || true)"
    R_DURATION_S="$(( (SCAN_END_MS - SCAN_START_MS) / 1000 ))"
}

report::txt() {
    local out="$1/summary.txt" ip method mac vendor name
    {
        printf '%s\n' "================================================================"
        printf ' netscan %s — scan report\n' "$NETSCAN_VERSION"
        printf '%s\n' "================================================================"
        printf ' Scan ID      : %s\n' "$SCAN_ID"
        printf ' Started      : %s\n' "$SCAN_START_ISO"
        printf ' Duration     : %ss\n' "$R_DURATION_S"
        printf ' Targets      : %s (%s addresses)\n' "$SCAN_TARGET_SPEC" "$SCAN_TARGET_COUNT"
        printf ' Ports        : %s (%s ports)\n' "$SCAN_PORT_SPEC" "$SCAN_PORT_COUNT"
        printf ' Discovery    : %s\n' "$SCAN_DISCOVERY"
        printf ' Hosts up     : %s\n' "$R_HOSTS_UP"
        printf ' Open ports   : %s across %s host(s)\n' "$R_OPEN" "$R_HOSTS_WITH_OPEN"
        printf '%s\n\n' "----------------------------------------------------------------"

        while IFS=$'\t' read -r ip method mac vendor name; do
            printf '■ %s' "$ip"
            [[ -n "$name" ]] && printf '  (%s)' "$name"
            printf '\n    found via %s' "$method"
            [[ "$mac" != - ]] && printf '  |  MAC %s  |  %s' "$mac" "$vendor"
            printf '\n'
            awk -F'\t' -v ip="$ip" '$1==ip {
                    printf "    %-7s %-9s %-16s %s\n", $2"/tcp", $3, $4, ($6=="-"?"":$6) }' \
                "$NETSCAN_TMP/ports.tsv"
            printf '\n'
        done < "$NETSCAN_TMP/hosts.tsv"
    } > "$out"
}

report::csv() {
    local out="$1/ports.csv"
    {
        printf 'ip,hostname,mac,vendor,port,protocol,state,service,risk,latency_ms,banner\n'
        local ip port state svc lat banner
        while IFS=$'\t' read -r ip port state svc lat banner; do
            # Look the host up with awk so empty columns survive (IFS=tab would collapse them).
            local hn mac vendor
            hn="$(awk -F'\t' -v ip="$ip" '$1==ip{print $5; exit}' "$NETSCAN_TMP/hosts.tsv")"
            mac="$(awk -F'\t' -v ip="$ip" '$1==ip{print $3; exit}' "$NETSCAN_TMP/hosts.tsv")"
            vendor="$(awk -F'\t' -v ip="$ip" '$1==ip{print $4; exit}' "$NETSCAN_TMP/hosts.tsv")"
            [[ "$mac" == - ]] && mac=""
            [[ "$vendor" == - ]] && vendor=""
            [[ "$banner" == - ]] && banner=""
            printf '%s,%s,%s,%s,%s,tcp,%s,%s,%s,%s,%s\n' \
                "$ip" "$(csv::esc "$hn")" "$(csv::esc "$mac")" "$(csv::esc "$vendor")" \
                "$port" "$state" "$(csv::esc "$svc")" "$(report::risk "$port")" "$lat" \
                "$(csv::esc "$banner")"
        done < "$NETSCAN_TMP/ports.tsv"
    } > "$out"
}

report::json() {
    local out="$1/scan.json" ip method mac vendor name first_h=1
    {
        printf '{\n'
        printf '  "schema": "netscan/report/v1",\n'
        printf '  "scanner": {"name": "netscan", "version": "%s"},\n' "$NETSCAN_VERSION"
        printf '  "scan": {\n'
        printf '    "id": "%s",\n' "$SCAN_ID"
        printf '    "started": "%s",\n' "$SCAN_START_ISO"
        printf '    "duration_seconds": %s,\n' "$R_DURATION_S"
        printf '    "targets": "%s",\n' "$(json::esc "$SCAN_TARGET_SPEC")"
        printf '    "target_count": %s,\n' "$SCAN_TARGET_COUNT"
        printf '    "ports": "%s",\n' "$(json::esc "$SCAN_PORT_SPEC")"
        printf '    "port_count": %s,\n' "$SCAN_PORT_COUNT"
        printf '    "discovery": "%s",\n' "$(json::esc "$SCAN_DISCOVERY")"
        printf '    "timeout_seconds": %s,\n' "$CFG_TIMEOUT"
        printf '    "threads": %s\n' "$CFG_THREADS"
        printf '  },\n'
        printf '  "summary": {"hosts_up": %s, "open_ports": %s, "hosts_with_open_ports": %s},\n' \
            "$R_HOSTS_UP" "$R_OPEN" "$R_HOSTS_WITH_OPEN"
        printf '  "hosts": ['
        while IFS=$'\t' read -r ip method mac vendor name; do
            (( first_h )) || printf ','
            first_h=0
            printf '\n    {\n      "ip": "%s",\n      "hostname": %s,\n      "discovered_by": "%s",\n' \
                "$ip" "$( [[ -n "$name" ]] && printf '"%s"' "$(json::esc "$name")" || printf 'null')" "$method"
            printf '      "mac": %s,\n      "vendor": %s,\n' \
                "$( [[ "$mac" != - ]] && printf '"%s"' "$mac" || printf 'null')" \
                "$( [[ "$vendor" != - ]] && printf '"%s"' "$(json::esc "$vendor")" || printf 'null')"
            printf '      "ports": ['
            local first_p=1 port state svc lat banner
            while IFS=$'\t' read -r _ port state svc lat banner; do
                (( first_p )) || printf ','
                first_p=0
                printf '\n        {"port": %s, "protocol": "tcp", "state": "%s", "service": "%s", "risk": "%s", "latency_ms": %s, "banner": %s}' \
                    "$port" "$state" "$(json::esc "$svc")" "$(report::risk "$port")" "$lat" \
                    "$( [[ "$banner" != - && -n "$banner" ]] && printf '"%s"' "$(json::esc "$banner")" || printf 'null')"
            done < <(awk -F'\t' -v ip="$ip" '$1==ip' "$NETSCAN_TMP/ports.tsv")
            (( first_p )) && printf ']\n    }' || printf '\n      ]\n    }'
        done < "$NETSCAN_TMP/hosts.tsv"
        (( first_h )) && printf ']\n' || printf '\n  ]\n'
        printf '}\n'
    } > "$out"
}

report::html() {
    local out="$1/report.html" ip method mac vendor name
    {
        cat <<HTML
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>netscan report — $(html::esc "$SCAN_ID")</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--fg:#e6edf3;--mute:#8b949e;--ok:#3fb950;--hi:#f85149;--med:#d29922;--low:#58a6ff}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--fg)}
header{padding:28px 32px;border-bottom:1px solid var(--line)}h1{margin:0;font-size:22px}header p{margin:4px 0 0;color:var(--mute)}
main{padding:24px 32px;max-width:1200px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:24px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px 16px}.card b{display:block;font-size:26px}.card span{color:var(--mute);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.host{background:var(--panel);border:1px solid var(--line);border-radius:8px;margin-bottom:14px;overflow:hidden}
.host h2{margin:0;padding:12px 16px;font-size:15px;border-bottom:1px solid var(--line);display:flex;gap:12px;flex-wrap:wrap;align-items:baseline}
.host h2 small{color:var(--mute);font-weight:400}
table{width:100%;border-collapse:collapse;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
th,td{text-align:left;padding:7px 16px;border-bottom:1px solid var(--line)}th{color:var(--mute);font-weight:500}tr:last-child td{border-bottom:0}
.pill{padding:1px 8px;border-radius:10px;font-size:11px;font-weight:600;text-transform:uppercase}
.high{background:#f8514926;color:var(--hi)}.medium{background:#d2992226;color:var(--med)}.low{background:#58a6ff26;color:var(--low)}.info{background:#8b949e26;color:var(--mute)}
.open{color:var(--ok)}.closed{color:var(--mute)}.filtered{color:var(--med)}.none{padding:12px 16px;color:var(--mute)}
footer{padding:16px 32px;color:var(--mute);font-size:12px}
</style></head><body>
<header><h1>Network scan report</h1>
<p>$(html::esc "$SCAN_ID") · started $(html::esc "$SCAN_START_ISO") · ${R_DURATION_S}s · targets $(html::esc "$SCAN_TARGET_SPEC") · ports $(html::esc "$SCAN_PORT_SPEC")</p></header>
<main>
<div class="cards">
<div class="card"><span>Addresses scanned</span><b>${SCAN_TARGET_COUNT}</b></div>
<div class="card"><span>Hosts up</span><b>${R_HOSTS_UP}</b></div>
<div class="card"><span>Open ports</span><b>${R_OPEN}</b></div>
<div class="card"><span>High-risk services</span><b>$(awk -F'\t' '$3=="open"{print $2}' "$NETSCAN_TMP/ports.tsv" | while read -r p; do [[ "$(report::risk "$p")" == high ]] && echo; done | grep -c '' || true)</b></div>
</div>
HTML
        while IFS=$'\t' read -r ip method mac vendor name; do
            printf '<section class="host"><h2>%s' "$(html::esc "$ip")"
            [[ -n "$name" ]] && printf ' <small>%s</small>' "$(html::esc "$name")"
            [[ "$mac" != - ]] && printf ' <small>%s · %s</small>' "$(html::esc "$mac")" "$(html::esc "$vendor")"
            printf ' <small>via %s</small></h2>\n' "$(html::esc "$method")"
            local rows; rows="$(awk -F'\t' -v ip="$ip" '$1==ip' "$NETSCAN_TMP/ports.tsv")"
            if [[ -z "$rows" ]]; then
                printf '<div class="none">No open ports in the scanned range.</div></section>\n'
                continue
            fi
            printf '<table><tr><th>Port</th><th>State</th><th>Service</th><th>Risk</th><th>Latency</th><th>Banner / version</th></tr>\n'
            local port state svc lat banner risk
            while IFS=$'\t' read -r _ port state svc lat banner; do
                risk="$(report::risk "$port")"
                printf '<tr><td>%s/tcp</td><td class="%s">%s</td><td>%s</td><td><span class="pill %s">%s</span></td><td>%s ms</td><td>%s</td></tr>\n' \
                    "$port" "$state" "$state" "$(html::esc "$svc")" "$risk" "$risk" "$lat" "$(html::esc "${banner#-}")"
            done <<< "$rows"
            printf '</table></section>\n'
        done < "$NETSCAN_TMP/hosts.tsv"
        printf '</main><footer>Generated by netscan %s. Risk ratings are heuristic hints, not vulnerability findings.</footer></body></html>\n' "$NETSCAN_VERSION"
    } > "$out"
}

# report::diff <previous-dir> <current-dir>  -> prints changes, returns 1 if any
report::diff() {
    local prev="$1/ports.tsv" cur="$2/ports.tsv"
    [[ -r "$prev" ]] || { log::info "No previous scan to compare against"; return 0; }
    local a b
    a="$(awk -F'\t' '$3=="open"{print $1":"$2"/"$4}' "$prev" | sort -u)"
    b="$(awk -F'\t' '$3=="open"{print $1":"$2"/"$4}' "$cur" | sort -u)"
    local added removed
    added="$(comm -13 <(printf '%s\n' "$a") <(printf '%s\n' "$b") | grep . || true)"
    removed="$(comm -23 <(printf '%s\n' "$a") <(printf '%s\n' "$b") | grep . || true)"
    {
        printf 'Changes since %s\n' "$(basename "$1")"
        if [[ -z "$added$removed" ]]; then printf '  (no changes in open ports)\n'; fi
        [[ -n "$added"   ]] && sed "s/^/  ${C_GREEN}+ /; s/\$/${C_RESET}/" <<< "$added"
        [[ -n "$removed" ]] && sed "s/^/  ${C_RED}- /; s/\$/${C_RESET}/" <<< "$removed"
    } | tee "$2/diff.txt" >&2
    sed -i 's/\x1b\[[0-9;]*m//g' "$2/diff.txt"
    [[ -z "$added$removed" ]]
}

# report::write -> creates the scan directory and every requested format
report::write() {
    local dir="$CFG_REPORT_DIR/$SCAN_ID" fmt
    mkdir -p "$dir" || die 1 "Cannot create report directory $dir"
    report::_meta
    cp "$NETSCAN_TMP/hosts.tsv" "$NETSCAN_TMP/ports.tsv" "$dir/"
    local -a fmts; IFS=',' read -ra fmts <<< "$CFG_REPORT_FORMATS"
    for fmt in "${fmts[@]}"; do
        fmt="$(core::trim "$fmt")"
        "report::$fmt" "$dir"
        log::debug "wrote $fmt report"
    done
    # Remember the previous "latest" for diffing, then repoint it.
    REPORT_PREVIOUS=""
    [[ -L "$CFG_REPORT_DIR/latest" ]] && REPORT_PREVIOUS="$(readlink -f "$CFG_REPORT_DIR/latest")"
    ln -sfn "$SCAN_ID" "$CFG_REPORT_DIR/latest"
    REPORT_DIR_CURRENT="$dir"
    log::info "Reports written to ${C_BOLD}${dir}/${C_RESET} (${CFG_REPORT_FORMATS})"
}
