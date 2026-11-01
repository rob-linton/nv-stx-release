#!/bin/sh
# SEAM-10 §3.24: the fabric shim exports exactly one dynamic symbol, nvstx_fabric_query_api (version script
# nvstx_fabric_shim.map). Usage: check_exports.sh <path to libnvstx_fabric_shim.so>
set -eu
lib="$1"
[ -f "$lib" ] || { echo "check_exports: no such file: $lib" >&2; exit 2; }
syms=$(nm -D --defined-only "$lib" | awk 'NF >= 3 { print $3 }' | sort -u)
count=$(printf '%s\n' "$syms" | sed '/^$/d' | wc -l | tr -d ' ')
if [ "$syms" != "nvstx_fabric_query_api" ]; then
  echo "check_exports: expected exactly nvstx_fabric_query_api, got $count symbol(s):" >&2
  printf '%s\n' "$syms" >&2
  exit 1
fi
echo "check_exports: ok (1 symbol: nvstx_fabric_query_api)"
