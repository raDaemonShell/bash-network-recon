#!/usr/bin/env bash
# Backwards-compatible entry point: v1 users ran ./scanner.sh for the menu.
# All functionality now lives in ./netscan — this simply forwards to it.
exec "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/netscan" "${@:-menu}"
