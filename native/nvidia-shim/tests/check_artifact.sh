#!/usr/bin/env bash
# Artifact checks for libnvstx_nvidia_shim.so (SEAM-10 §3.13 CI rules; plan §3).
#   1. exports: the dynamic symbol table defines exactly one symbol, nvstx_shim_query_api;
#   2. DT_NEEDED is within libc, libm, libstdc++, libgcc_s and the dynamic loader (plus the sanitizer runtime in
#      sanitizer builds); the null build links no vendor library;
#   3. no GLIBC_ symbol version above MAX_GLIBC (skipped with "none" off the aarch64 builder);
#   4. a GNU build-id, a PT_GNU_RELRO segment and BIND_NOW.
#   Task 2a: with BACKEND=doca, DT_NEEDED must also contain exactly the five DOCA sonames the DOCA backend links
#   (pinned in vendor-pins.toml [profile.dev-bf3-b3220-doca-3_5_0098.libs]): each present, nothing else added.
#   S0.9 task 3: BACKEND=doca-cuobj is the DOCA library with the cuObject server engine: the five DOCA sonames plus
#   libcuobjserver.so.2, each present, nothing else added. The null build links neither.
#   S0.9 task 4: BACKEND=null-nixl is the null library built with NVSTX_UCX_NIXL=ON: DT_NEEDED also holds exactly
#   libnixl.so, libucp.so.0 and libucs.so.0 (linked --no-as-needed, so loading the shim loads UCX), each present.
# Usage: check_artifact.sh LIB.so MAX_GLIBC|none [SANITIZER] [BACKEND: null (default) | doca | doca-cuobj | null-nixl]
set -euo pipefail

so=${1:?usage: check_artifact.sh LIB.so MAX_GLIBC|none [SANITIZER] [BACKEND]}
max_glibc=${2:?missing MAX_GLIBC}
sanitizer=${3:-}
backend=${4:-null}
doca_sonames='libdoca_common.so.2 libdoca_erasure_coding.so.2 libdoca_compress.so.2 libdoca_aes_gcm.so.2 libdoca_dma.so.2'
vendor_what="the five DOCA sonames"
nixl_sonames=""
case "$backend" in null|doca) ;;
  null-nixl) nixl_sonames='libnixl.so libucp.so.0 libucs.so.0' ;;
  doca-cuobj) doca_sonames="$doca_sonames libcuobjserver.so.2"; vendor_what="$vendor_what and libcuobjserver.so.2"
              backend=doca ;;
  *) echo "NO DATA: unknown BACKEND '$backend'"; exit 2;; esac
checks=0
failed=0
ok()   { checks=$((checks + 1)); echo "PASS $*"; }
bad()  { checks=$((checks + 1)); failed=$((failed + 1)); echo "FAIL $*"; }

[ -f "$so" ] || { echo "NO DATA: $so does not exist"; exit 2; }

# 1. exports (defined dynamic symbols, any type)
exports=$(nm -D --defined-only --format=posix "$so" | awk '{print $1}' | sort -u)
if [ "$exports" = "nvstx_shim_query_api" ]; then
  ok "exports: only nvstx_shim_query_api"
else
  bad "exports: expected only nvstx_shim_query_api, got: $(echo "$exports" | tr '\n' ' ')"
fi

# 2. DT_NEEDED
allowed='^(libc\.so\.6|libm\.so\.6|libstdc\+\+\.so\.6|libgcc_s\.so\.1|ld-linux-aarch64\.so\.1|ld-linux-x86-64\.so\.2)$'
if [ -n "$sanitizer" ]; then
  allowed='^(libc\.so\.6|libm\.so\.6|libstdc\+\+\.so\.6|libgcc_s\.so\.1|ld-linux-aarch64\.so\.1|ld-linux-x86-64\.so\.2|libasan\.so\.[0-9]+|libubsan\.so\.[0-9]+|libtsan\.so\.[0-9]+)$'
fi
if [ "$backend" = doca ]; then
  allowed="${allowed%)\$}|$(echo "$doca_sonames" | sed 's/\./\\./g; s/ /|/g'))\$"
fi
if [ -n "$nixl_sonames" ]; then
  allowed="${allowed%)\$}|$(echo "$nixl_sonames" | sed 's/\./\\./g; s/ /|/g'))\$"
fi
needed=$(readelf -dW "$so" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
extra=$(echo "$needed" | grep -vE "$allowed" || true)
if [ -z "$extra" ] && [ -n "$needed" ]; then
  ok "NEEDED: $(echo "$needed" | tr '\n' ' ')"
else
  bad "NEEDED outside the allowed set: ${extra:-<none read>}"
fi
# Sets $missing to the sonames of $1 absent from $needed. One copy of the search for every soname set
# (test_check_artifact.py rebuilds the pre-#635 form from it and needs it exactly once).
lacking() {
  missing=""
  # #635: no `writer | grep -q` under pipefail. grep -q exits at its first match, a writer still writing takes
  # SIGPIPE, and pipefail turns that 141 into a false result. Search a here-string instead (as #637 did for #633).
  for s in $1; do grep -qxF "$s" <<<"$needed" || missing="$missing $s"; done
}
if [ "$backend" = doca ]; then
  lacking "$doca_sonames"
  if [ -z "$missing" ]; then ok "NEEDED has $vendor_what"; else bad "NEEDED lacks DOCA sonames:$missing"; fi
else
  # libcuobjserver in a null build fails the allowed-set check above (it is outside the null set).
  if grep -q '^libdoca_' <<<"$needed"; then bad "null build links a DOCA library"; else ok "null build links no DOCA library"; fi
fi
if [ -n "$nixl_sonames" ]; then
  lacking "$nixl_sonames"
  if [ -z "$missing" ]; then ok "NEEDED has $nixl_sonames"; else bad "NEEDED lacks the UCX/NIXL sonames:$missing"; fi
fi

# 3. glibc ceiling
# With no GLIBC_ symbol, grep exits 1 and pipefail would abort the script here under set -e, before the FAIL line
# below and the summary (#660 review). An empty capture reaches the `-z` check instead.
top=$(objdump -T "$so" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sed 's/GLIBC_//' | sort -V | tail -1) || top=""
if [ "$max_glibc" = "none" ]; then
  echo "SKIP glibc ceiling (not the aarch64 builder; highest required here: GLIBC_${top:-none})"
elif [ -z "$top" ]; then
  bad "glibc: no GLIBC_ version read (objdump output empty?)"
elif [ "$(printf '%s\n%s\n' "$top" "$max_glibc" | sort -V | tail -1)" = "$max_glibc" ]; then
  ok "glibc: highest GLIBC_$top <= GLIBC_$max_glibc"
else
  bad "glibc: GLIBC_$top > GLIBC_$max_glibc"
fi

# 4. build-id, RELRO, BIND_NOW
# Each readelf output is captured whole, then searched (#635). A readelf failure leaves the variable empty, so the
# check still prints its FAIL line instead of aborting under set -e.
notes=$(readelf -nW "$so") || notes=""
phdrs=$(readelf -lW "$so") || phdrs=""
dynamic=$(readelf -dW "$so") || dynamic=""
if grep -q 'Build ID' <<<"$notes"; then ok "GNU build-id present"; else bad "no GNU build-id"; fi
if grep -q 'GNU_RELRO' <<<"$phdrs"; then ok "PT_GNU_RELRO present"; else bad "no PT_GNU_RELRO"; fi
if grep -qE '\(FLAGS\).*BIND_NOW|\(FLAGS_1\).*NOW' <<<"$dynamic"; then ok "BIND_NOW"; else bad "no BIND_NOW"; fi

echo "checks=$checks failed=$failed"
[ "$checks" -gt 0 ] || { echo "NO DATA: zero checks ran"; exit 2; }
[ "$failed" -eq 0 ]
