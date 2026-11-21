#!/usr/bin/env bash
# WP-M0-09 task 1 shim qualification (plan §3). Prints every command and its output; the caller tees the output into
# evidence/builds/wp-m0-09/native-aarch64/shim-qualification.txt. Runs locally (x86_64: no probe, no glibc ceiling)
# and on the aarch64 Ubuntu 22.04 builder (everything).
#
# Usage: qualify.sh REPO_ROOT WORK_DIR [JOBS]
# WORK_DIR must be empty or absent; everything is built there. Exit status: 0 only if every step and every
# falsification behaved as expected.
set -uo pipefail

REPO=$(cd "${1:?usage: qualify.sh REPO_ROOT WORK_DIR [JOBS]}" && pwd)
WORK=${2:?missing WORK_DIR}
JOBS=${3:-8}
SHIM="$REPO/native/nvidia-shim"
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)
[ -z "$(ls -A "$WORK")" ] || { echo "qualify: $WORK is not empty"; exit 64; }

steps=0
bad=0
section() { printf '\n==== %s ====\n' "$*"; }
run() {  # run CMD...: print, execute, record the exit status
  printf '$ %s\n' "$*"
  "$@"
  local rc=$?
  echo "[exit $rc]"
  return $rc
}
expect_ok()   { steps=$((steps + 1)); if run "$@"; then echo "EXPECTED success: ok"; else echo "UNEXPECTED failure"; bad=$((bad + 1)); fi; }
expect_fail() { steps=$((steps + 1)); if run "$@"; then echo "UNEXPECTED success (falsification did not bite)"; bad=$((bad + 1)); else echo "EXPECTED failure: ok"; fi; }

arch=$(uname -m)
on_builder=0
[ "$arch" = "aarch64" ] && on_builder=1

section "harness health (before)"
run uname -a
run sh -c 'grep -E "^(PRETTY_NAME|VERSION_ID)=" /etc/os-release'
run sh -c 'ldd --version | head -1'
run sh -c 'cmake --version | head -1; g++ --version | head -1; (clang++ --version 2>/dev/null | head -1) || true'
run sh -c "df -h '$WORK' | tail -1"
run sh -c 'nproc; uptime'
run sh -c 'ps -eo comm= | grep -cE "^(cargo|rustc|cc1plus|make|cmake|ninja)$" || true'
run sh -c "cd '$REPO' && git rev-parse HEAD && git status --porcelain -- native vendor | head -20"

section "sysroot (dpkg-deb -x, no apt, no root)"
SR="$WORK/sysroot"
PROFILE=dev-bf3-b3220-doca-3_5_0098
if [ "$on_builder" = 1 ]; then
  # Part B2: UCX 1.22.0 from the vendored release tarball (aarch64 builder only; configure output is host-specific).
  # S0.9 task 4: NIXL 1.5.2 too (meson, offline, the UCX plugin only), for the NVSTX_UCX_NIXL library below.
  expect_ok bash "$SHIM/tools/make-sysroot.sh" "$REPO" "$SR" --with-ucx --with-nixl "$JOBS"
  run sh -c "grep -E '^configure: +(UCT|IB|MLX5|UCM) modules:' '$SR/opt/ucx/share/nvstx/configure.log'"
else
  expect_ok bash "$SHIM/tools/make-sysroot.sh" "$REPO" "$SR"
  echo "NO DATA: UCX build skipped off the aarch64 builder"
fi

if [ "${NVSTX_QUALIFY_MEASURE:-0}" = 1 ]; then
  # Measurement pass (part B2): the values the builder produces, to be recorded in vendor-pins.toml. Nothing is
  # checked here; the following full run checks them.
  section "MEASURE: UCX header digest and library pins"
  run python3 -I "$SHIM/tools/header_digest.py" --root "$SR/opt/ucx/include" --pattern '**/*.h'
  run python3 -I "$SHIM/tools/lib_pins.py" emit --sysroot "$SR" libucp=opt/ucx/lib/libucp.so.0 \
    libucs=opt/ucx/lib/libucs.so.0 libuct=opt/ucx/lib/libuct.so.0 libucm=opt/ucx/lib/libucm.so.0
  run sh -c "for f in libucp libucs libuct libucm; do readelf -dW '$SR/opt/ucx/lib/'\$f.so.0 | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p'; done"
  echo "measurement pass done"
  exit 0
fi

section "header digests: oracle 1 (tools/header_digest.py) vs vendor-pins.toml"
run python3 -I "$SHIM/tools/header_digest.py" --root "$SR/opt/mellanox/doca/include" --pattern '**/*.h'
run python3 -I "$SHIM/tools/header_digest.py" --root "$SR/usr/include" --pattern 'cuobj*.h'
run python3 -I "$SHIM/tools/header_digest.py" --root "$SR/opt/nixl-src/src/api/cpp" --pattern '**/*.h'
[ "$on_builder" = 1 ] && run python3 -I "$SHIM/tools/header_digest.py" --root "$SR/opt/ucx/include" --pattern '**/*.h'
run grep -E '^(doca|cuobj|nixl|ucx) *= ' "$SHIM/vendor-pins.toml"
# oracle 3 (coreutils pipeline, no shared code with either implementation)
oracle3_roots="opt/mellanox/doca/include opt/nixl-src/src/api/cpp"
[ "$on_builder" = 1 ] && oracle3_roots="$oracle3_roots opt/ucx/include"
for root in $oracle3_roots; do
  run sh -c "cd '$SR/$root' && find . -type f -name '*.h' | sed 's|^\./||' | LC_ALL=C sort | while read -r f; do printf '%s  %s\n' \"\$(sha256sum \"\$f\" | cut -d' ' -f1)\" \"\$f\"; done | sha256sum"
done

section "library pins (part B2): soname and file digest of every pinned vendor library"
# lib_pins.py reads DT_SONAME with its own ELF parser; readelf below is the independent second oracle.
if [ "$on_builder" = 1 ]; then
  expect_ok python3 -I "$SHIM/tools/lib_pins.py" check --sysroot "$SR" --pins "$SHIM/vendor-pins.toml" --profile "$PROFILE" --require-ucx
else
  expect_ok python3 -I "$SHIM/tools/lib_pins.py" check --sysroot "$SR" --pins "$SHIM/vendor-pins.toml" --profile "$PROFILE"
  # The minimal pins reader against tomllib (Python >= 3.11 here; the builder's 3.10 has no tomllib).
  expect_ok python3 -I "$SHIM/tools/lib_pins.py" selftest --pins "$SHIM/vendor-pins.toml" --profile "$PROFILE"
fi
# Oracle 2 decides too: any disagreement, or an absent library (UCX ones excepted off the builder), fails the step.
# A subshell function, so its counters never touch this script's steps/bad.
readelf_check() (  # readelf_check PINS_FILE: readelf -d SONAME of every libs entry against the pinned soname
  n=0; diff_n=0
  while read -r p s; do
    n=$((n + 1))
    if [ ! -e "$SR/$p" ]; then
      case "$p" in opt/ucx/*|opt/nixl/*) [ "$on_builder" = 1 ] || { echo "absent off the builder (no UCX/NIXL build): $p"; continue; } ;; esac
      echo "ABSENT $p"; diff_n=$((diff_n + 1)); continue
    fi
    r=$(readelf -dW "$SR/$p" | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')
    if [ "$r" = "$s" ]; then echo "readelf agrees: $s"; else echo "READELF DIFFERS: $p pinned $s readelf $r"; diff_n=$((diff_n + 1)); fi
  done < <(grep -E '^lib[a-z0-9_-]+ = \{ path = ' "$1" | sed -E 's/^([^ ]+) = \{ path = "([^"]+)", soname = "([^"]+)".*/\2 \3/')
  echo "readelf entries=$n disagreements=$diff_n"
  [ "$n" -gt 0 ] && [ "$diff_n" -eq 0 ]
)
expect_ok readelf_check "$SHIM/vendor-pins.toml"
if [ "$on_builder" = 1 ]; then
  section "builder tool inventory (task 4 NIXL build prerequisites) and system libnl"
  run sh -c "command -v meson && meson --version || echo 'meson: absent'; command -v ninja && ninja --version || echo 'ninja: absent'; python3 --version; python3 -m pip --version 2>/dev/null || echo 'pip: absent'"
  # Part B3a: a reference lz4 CLI would add an LZ4 oracle (plan §2); clang++ builds the fuzz targets.
  run sh -c "command -v lz4 && lz4 --version 2>&1 | head -1 || echo 'lz4: absent'; command -v clang++ && clang++ --version | head -1 || echo 'clang++: absent'"
  run sh -c "ls -la /lib/aarch64-linux-gnu/libnl-3.so.200 /usr/lib/aarch64-linux-gnu/libnl-route-3.so.200 2>&1 || true"
fi

build_variant() {  # build_variant NAME SANITIZER [extra cmake args...]
  local name=$1 san=$2; shift 2
  local b="$WORK/build-$name"
  section "build $name (sanitizer='${san}')"
  expect_ok cmake -S "$SHIM" -B "$b" -DNVSTX_SANITIZER="$san" "$@"
  expect_ok bash -c "set -o pipefail; cmake --build '$b' -j '$JOBS' 2>&1 | tee '$WORK/build-$name-build.log'"
  expect_ok ctest --test-dir "$b" --output-on-failure
  run "$b/nvstx_unit_tests"
  run "$b/nvstx_backend_tests"
  run "$b/nvstx_codec_tests"
  run "$b/nvstx_c11_header_test"
  run "$b/nvstx_doca_caps_tests"   # task 2a: DOCA observation -> caps mapping (pure, every variant)
  run "$b/nvstx_doca_ec_plan_tests"  # task 2b-ii: the DOCA EC task plan against codec:: (pure, every variant)
  # Task 2b-ii (plan V2): the DOCA EC glue against the test-only fake DOCA (every variant has the sysroot). Its
  # existence is asserted, so a CMake change that drops the target cannot make the variant pass vacuously.
  expect_ok test -x "$b/nvstx_doca_engine_tests"
  run "$b/nvstx_doca_engine_tests"
  # S0.9 task 3: the cuObject server glue against the test-only fake cuObjServer (every variant has the sysroot and
  # its pinned cuobj headers); existence asserted for the same reason as above.
  expect_ok test -x "$b/nvstx_cuobj_backend_tests"
  run "$b/nvstx_cuobj_backend_tests"
}

# Every variant gets the vendor sysroot: the header-digest check (oracle 2, CMake) and the fake-DOCA engine tests
# (task 2b-ii), which compile against the pinned DOCA headers. The plain build on the builder also links the probe.
sr_args=(-DNVSTX_VENDOR_SYSROOT="$SR")
probe_args=("${sr_args[@]}")
[ "$on_builder" = 1 ] && probe_args+=(-DNVSTX_QUALIFY_PROBE=ON)
build_variant plain "" "${probe_args[@]}"
build_variant asan-ubsan asan-ubsan "${sr_args[@]}"
build_variant tsan tsan "${sr_args[@]}"
# Part B1: the same three with fault injection (backend_tests then also runs the FI cases).
build_variant "fi" "" -DNVSTX_FAULT_INJECTION=ON "${sr_args[@]}"
build_variant asan-ubsan-fi asan-ubsan -DNVSTX_FAULT_INJECTION=ON "${sr_args[@]}"
build_variant tsan-fi tsan -DNVSTX_FAULT_INJECTION=ON "${sr_args[@]}"

if [ "$on_builder" = 1 ]; then
  section "NIXL 1.5.2 build facts (S0.9 task 4): sonames, NEEDED, RUNPATH, glibc ceiling, unresolved symbols"
  run cat "$SR/opt/nixl/share/nvstx/build-facts.txt"
  NIXL_LD="$SR/opt/nixl/lib:$SR/opt/ucx/lib:$SR/usr/lib/aarch64-linux-gnu:$SR/lib/aarch64-linux-gnu"
  nixl_libs_check() (  # every installed NIXL shared object: GLIBC_ <= 2.35 and ldd -r reports nothing unresolved
    n=0; badn=0
    while read -r rel; do
      f="$SR/opt/nixl/$rel"; n=$((n + 1))
      d=$(readelf -dW "$f" | grep -E 'SONAME|NEEDED|RUNPATH|RPATH') || d=""
      echo "== $rel"; echo "$d"
      top=$(objdump -T "$f" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sed 's/GLIBC_//' | sort -V | tail -1) || top=""
      if [ -n "$top" ] && [ "$(printf '%s\n%s\n' "$top" 2.35 | sort -V | tail -1)" = 2.35 ]; then echo "glibc GLIBC_$top <= 2.35"
      else echo "GLIBC CEILING: '${top:-none}' for $rel"; badn=$((badn + 1)); fi
      u=$(LD_LIBRARY_PATH="$NIXL_LD" ldd -r "$f" 2>&1 | grep -E 'undefined symbol|not found') || u=""
      if [ -z "$u" ]; then echo "ldd -r: all resolved"; else echo "UNRESOLVED in $rel:"; echo "$u"; badn=$((badn + 1)); fi
    done < "$SR/opt/nixl/share/nvstx/libraries.txt"
    echo "nixl shared objects=$n problems=$badn"
    [ "$n" -gt 0 ] && [ "$badn" -eq 0 ]
  )
  expect_ok nixl_libs_check

  # S0.9 task 4: the null library with NIXL/UCX linked and the UCX process-pin verifier compiled in; its ctest runs
  # the null suites under the pins plus the pins_ctx_* cases (a stray ucx.conf, a UCX_CONFIG_DIR, pins set too late).
  b="$WORK/build-ucx-nixl"
  section "build ucx-nixl (NVSTX_UCX_NIXL=ON: NIXL 1.5.2 + UCX 1.22.0 linked, UCX process-pin verifier)"
  expect_ok cmake -S "$SHIM" -B "$b" -DNVSTX_UCX_NIXL=ON "${sr_args[@]}"
  expect_ok bash -c "set -o pipefail; cmake --build '$b' -j '$JOBS' 2>&1 | tee '$WORK/build-ucx-nixl-build.log'"
  expect_ok ctest --test-dir "$b" --output-on-failure
  run sh -c "readelf -dW '$b/libnvstx_nvidia_shim.so.1' | grep -E 'NEEDED|RUNPATH'"
  run sh -c "objdump -T '$b/libnvstx_nvidia_shim.so.1' | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -1"
  # Paired: the plain null library has none of it (no NIXL/UCX NEEDED, no verifier message).
  expect_fail sh -c "readelf -dW '$WORK/build-plain/libnvstx_nvidia_shim.so.1' | grep -qE 'NEEDED.*\\[lib(nixl|ucp|ucs)'"
  expect_fail sh -c "strings '$WORK/build-plain/libnvstx_nvidia_shim.so.1' | grep -q 'UCX pin differs'"
  expect_ok sh -c "strings '$b/libnvstx_nvidia_shim.so.1' | grep -q 'UCX pin differs'"
fi

section "shared library facts (plain build)"
LIB="$WORK/build-plain/libnvstx_nvidia_shim.so.1"
run sh -c "readelf -dW '$LIB' | grep -E 'NEEDED|SONAME|RUNPATH|RPATH|FLAGS'"
run sh -c "nm -D --defined-only '$LIB'"
run sh -c "objdump -T '$LIB' | grep -oE 'GLIBC_[0-9.]+|GLIBCXX_[0-9.]+|CXXABI_[0-9.]+' | sort -uV"
run sh -c "readelf -nW '$LIB' | grep 'Build ID'"
run sh -c "readelf -lW '$LIB' | grep -E '^ +LOAD'"   # PT_LOAD alignment (S6 input; not a gate in part A)
max_glibc=none
[ "$on_builder" = 1 ] && max_glibc=2.35
expect_ok bash "$SHIM/tests/check_artifact.sh" "$LIB" "$max_glibc"

if [ "$on_builder" = 1 ]; then
  section "qualification probe (linked against the pinned vendor libraries, never executed)"
  PROBE="$WORK/build-plain/libnvstx_vendor_probe.so"
  # RUNPATH is CMake's build-tree rpath into the scratch sysroot; the probe is never installed or shipped.
  run sh -c "readelf -dW '$PROBE' | grep -E 'NEEDED|SONAME|RUNPATH|RPATH|FLAGS'"
  run sh -c "nm -D --undefined-only '$PROBE' | grep -E 'doca_|cuObj' "
  run sh -c "objdump -T '$PROBE' | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -1"
  # DOCA marks experimental entry points deprecated (doca_compat.h); list which probe references drew the warning.
  run sh -c "grep 'Symbol is defined as experimental' '$WORK/build-plain-build.log' | grep -oE 'doca_[a-z_]+\\(' | sort -u"
  # The libraries carry the same split as symbol versions (@EXPERIMENTAL vs @DOCA_2).
  run sh -c "nm -D --undefined-only '$PROBE' | grep -oE 'doca_[a-z_]+@[A-Z_0-9]+' | sort"
  for l in common dma erasure_coding compress aes_gcm rdma; do
    run sh -c "objdump -T '$SR/opt/mellanox/doca/lib/aarch64-linux-gnu/libdoca_$l.so.2' | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -1"
  done

  section "UCX/NIXL probe (part B2, plan P5: UCX 1.22.0 linked with --no-undefined, nixl.h compiled; never executed)"
  UPROBE="$WORK/build-plain/libnvstx_ucx_probe.so"
  # CMake skips the target when the sysroot has no UCX, so its existence and its NEEDED entries are asserted here.
  expect_ok sh -c "test -f '$UPROBE' && readelf -dW '$UPROBE' | grep -E 'NEEDED|RUNPATH' && readelf -dW '$UPROBE' | grep -q 'NEEDED.*\[libucp.so.0\]' && readelf -dW '$UPROBE' | grep -q 'NEEDED.*\[libucs.so.0\]'"
  run sh -c "nm -D --undefined-only '$UPROBE' | grep -E ' (ucp|ucs)_'"
  run sh -c "nm -D --defined-only '$UPROBE' | grep -E 'nvstx_(ucx|nixl)_probe'"
else
  section "qualification probe: SKIPPED here ($arch); it runs on the aarch64 builder"
fi

section "falsification F1: one changed header byte fails the CMake digest check"
cp -a "$SR" "$WORK/sysroot-tampered"
printf '\n/* tampered */\n' >> "$WORK/sysroot-tampered/opt/mellanox/doca/include/doca_dma.h"
expect_fail cmake -S "$SHIM" -B "$WORK/build-f1" -DNVSTX_VENDOR_SYSROOT="$WORK/sysroot-tampered"
cp -a "$SR" "$WORK/sysroot-tampered-cuobj"
printf '\n// tampered\n' >> "$WORK/sysroot-tampered-cuobj/usr/include/cuobjserver.h"
expect_fail cmake -S "$SHIM" -B "$WORK/build-f1b" -DNVSTX_VENDOR_SYSROOT="$WORK/sysroot-tampered-cuobj"
echo "(paired positive: the untampered sysroot configured successfully in 'build plain' above)"

section "falsification F2: a tampered package fails make-sysroot"
mkdir -p "$WORK/repo-tampered"
cp -a "$REPO/vendor" "$WORK/repo-tampered/vendor"
printf 'x' >> "$WORK/repo-tampered/vendor/nvidia/packages/doca/3.5.0/ubuntu22.04/arm64-dpu/libibverbs-dev_2607.0.8-1_arm64.deb"
expect_fail bash "$SHIM/tools/make-sysroot.sh" "$WORK/repo-tampered" "$WORK/sysroot-f2"
rm -rf "$WORK/repo-tampered"

section "falsification F3: an extra export fails the artifact check"
cat > "$WORK/two_exports.c" <<'EOF'
__attribute__((visibility("default"))) int nvstx_shim_query_api(void) { return 0; }
__attribute__((visibility("default"))) int nvstx_extra_export(void) { return 1; }
EOF
run cc -shared -fPIC -Wl,-z,relro,-z,now -o "$WORK/libtwo.so" "$WORK/two_exports.c"
expect_fail bash "$SHIM/tests/check_artifact.sh" "$WORK/libtwo.so" none
expect_ok bash "$SHIM/tests/check_artifact.sh" "$WORK/build-plain/libnvstx_nvidia_shim.so" none  # paired

section "falsification F4: NVSTX_NULL_BACKEND=OFF is refused at configure"
expect_fail cmake -S "$SHIM" -B "$WORK/build-f4" -DNVSTX_NULL_BACKEND=OFF

# Task 2a (plan V3): one backend per library, and the DOCA backend only with the pinned sysroot.
section "falsification F11: both backends ON is refused at configure"
expect_fail cmake -S "$SHIM" -B "$WORK/build-f11" -DNVSTX_DOCA_BACKEND=ON
section "falsification F12: NVSTX_DOCA_BACKEND=ON without a sysroot is refused at configure"
expect_fail cmake -S "$SHIM" -B "$WORK/build-f12" -DNVSTX_NULL_BACKEND=OFF -DNVSTX_DOCA_BACKEND=ON
# S0.9 task 3: the cuObject server engine is part of the real library only (paired positive: "build doca" below).
section "falsification F13: NVSTX_CUOBJ_BACKEND=ON in a null build is refused at configure"
expect_fail cmake -S "$SHIM" -B "$WORK/build-f13" -DNVSTX_CUOBJ_BACKEND=ON -DNVSTX_VENDOR_SYSROOT="$SR"

# Task 2a (plan V3, V4): the DOCA discovery backend, built against the pinned sysroot (paired positive of F11/F12).
# Built and checked here, never run here: its probe runs only on the card (plan 2a-run).
if [ "$on_builder" = 1 ]; then
  section "build doca (task 2a: DOCA discovery backend against the pinned sysroot)"
  DB="$WORK/build-doca"
  expect_ok cmake -S "$SHIM" -B "$DB" -DNVSTX_NULL_BACKEND=OFF -DNVSTX_DOCA_BACKEND=ON -DNVSTX_CUOBJ_BACKEND=ON \
    -DNVSTX_VENDOR_SYSROOT="$SR"
  expect_ok bash -c "set -o pipefail; cmake --build '$DB' -j '$JOBS' 2>&1 | tee '$WORK/build-doca-build.log'"
  run sh -c "grep 'Symbol is defined as experimental' '$WORK/build-doca-build.log' | grep -oE 'doca_[a-z_0-9]+' | sort -u"
  expect_ok ctest --test-dir "$DB" --output-on-failure
  run "$DB/nvstx_doca_caps_tests"
  DLIB="$DB/libnvstx_nvidia_shim.so.1"
  run sh -c "readelf -dW '$DLIB' | grep -E 'NEEDED|SONAME|RUNPATH|RPATH'"
  run sh -c "objdump -T '$DLIB' | grep -oE 'GLIBC_[0-9.]+|GLIBCXX_[0-9.]+|CXXABI_[0-9.]+' | sort -uV"
  # S0.9 task 3: the DOCA library built with -DNVSTX_CUOBJ_BACKEND=ON (opt-in) carries the cuObject server engine:
  # libcuobjserver.so.2 is NEEDED and the cuObjServer members it calls are undefined imports. Paired: the plain
  # "doca" rule (no libcuobjserver allowed) now fails on it.
  expect_ok sh -c "grep -qx 'NVSTX_CUOBJ_BACKEND:BOOL=ON' '$DB/CMakeCache.txt'"
  expect_ok bash "$SHIM/tests/check_artifact.sh" "$DB/libnvstx_nvidia_shim.so" "$max_glibc" "" doca-cuobj
  expect_fail bash "$SHIM/tests/check_artifact.sh" "$DB/libnvstx_nvidia_shim.so" "$max_glibc" "" doca
  expect_ok sh -c "n=\$(nm -DC --undefined-only '$DLIB' | grep -c 'cuObjServer::'); echo \"cuObjServer imports=\$n\"; [ \"\$n\" -ge 8 ]"
  # Task 2b-ii (plan E7): the fake DOCA never reaches the shipped library. Every doca_ symbol of the DOCA library is
  # an undefined import (resolved from the pinned DOCA sonames); the paired positive is the test executable, which
  # defines them (the fake). nm -D on the library, nm on the executable.
  expect_ok sh -c "n=\$(nm -D --undefined-only '$DLIB' | grep -c ' doca_'); d=\$(nm -D --defined-only '$DLIB' | grep -c ' doca_'); echo \"imports=\$n defined=\$d\"; [ \"\$n\" -ge 60 ] && [ \"\$d\" -eq 0 ]"
  expect_ok sh -c "d=\$(nm --defined-only '$DB/nvstx_doca_engine_tests' | grep -cE ' T doca_'); echo \"fake defines=\$d\"; [ \"\$d\" -ge 60 ]"
  run "$DB/nvstx_doca_engine_tests"
  # Paired: the null library fails the DOCA NEEDED rule, and the DOCA library fails the null rule.
  expect_fail bash "$SHIM/tests/check_artifact.sh" "$WORK/build-plain/libnvstx_nvidia_shim.so" none "" doca
  expect_fail bash "$SHIM/tests/check_artifact.sh" "$DB/libnvstx_nvidia_shim.so" none "" null
  # build_flags compiled into the DOCA library: no NULL_BACKEND bit (RelWithDebInfo, no FI, no sanitizer: 0).
  # Paired: the plain null build carries exactly NULL_BACKEND (2).
  expect_ok sh -c "grep -rhoE 'NVSTX_BUILD_FLAGS=[0-9]+u' '$DB/CMakeFiles' | sort -u | grep -qx 'NVSTX_BUILD_FLAGS=0u'"
  expect_ok sh -c "grep -rhoE 'NVSTX_BUILD_FLAGS=[0-9]+u' '$WORK/build-plain/CMakeFiles' | sort -u | grep -qx 'NVSTX_BUILD_FLAGS=2u'"
else
  section "build doca (task 2a)"
  run sh -c "echo 'NO DATA here: the DOCA backend links the arm64 DOCA libraries; built on the aarch64 builder only'"
fi

section "falsification F6: a mistyped internal-symbol name fails internal_symbols_defined"
cp "$SHIM/tests/internal_symbols.txt" "$WORK/internal_symbols_typo.txt"
echo "_ZN5nvstx10fill_tableEP13nvstx_api_v1" >> "$WORK/internal_symbols_typo.txt"   # the 13 should be 12
expect_fail bash -c "while read -r s; do [ -n \"\$s\" ] || continue; nm --defined-only '$WORK/build-plain/libnvstx_shim_testlib.a' | grep -qE \" T \$s\$\" || { echo \"not defined: \$s\"; exit 1; }; done < '$WORK/internal_symbols_typo.txt'"

section "falsification F7/F8: a changed library byte and a wrong pinned soname fail lib_pins.py"
cp -a "$SR" "$WORK/sysroot-libtamper"
printf 'x' >> "$WORK/sysroot-libtamper/opt/mellanox/doca/lib/aarch64-linux-gnu/libdoca_dma.so.3.5.0098"
expect_fail python3 -I "$SHIM/tools/lib_pins.py" check --sysroot "$WORK/sysroot-libtamper" --pins "$SHIM/vendor-pins.toml" --profile "$PROFILE"
rm -rf "$WORK/sysroot-libtamper"
sed 's/soname = "libnuma.so.1"/soname = "libnuma.so.2"/' "$SHIM/vendor-pins.toml" > "$WORK/pins-wrong-soname.toml"
expect_fail python3 -I "$SHIM/tools/lib_pins.py" check --sysroot "$SR" --pins "$WORK/pins-wrong-soname.toml" --profile "$PROFILE"
expect_fail readelf_check "$WORK/pins-wrong-soname.toml"   # F8 against oracle 2 as well
section "falsification F9: a vendor .deb library may not be marked not-pinned (only the UCX build may)"
sed -E '/^libdoca_dma /s/sha256 = "[0-9a-f]{64}"/sha256 = "not-pinned:built-from-source"/' "$SHIM/vendor-pins.toml" > "$WORK/pins-unpinned-vendor.toml"
run grep -c 'libdoca_dma .*not-pinned' "$WORK/pins-unpinned-vendor.toml"
expect_fail python3 -I "$SHIM/tools/lib_pins.py" check --sysroot "$SR" --pins "$WORK/pins-unpinned-vendor.toml" --profile "$PROFILE"
if [ -f "$SR/opt/ucx/lib/libucp.so.0" ]; then
  section "falsification F10: a wrong pinned UCX soname fails (the unpinned sha256 does not hide the soname check)"
  sed 's/soname = "libucp.so.0"/soname = "libucp.so.1"/' "$SHIM/vendor-pins.toml" > "$WORK/pins-wrong-ucx.toml"
  expect_fail python3 -I "$SHIM/tools/lib_pins.py" check --sysroot "$SR" --pins "$WORK/pins-wrong-ucx.toml" --profile "$PROFILE" --require-ucx
fi
echo "(paired positive: the real pins passed in 'library pins' above)"

section "falsification F5: mutants of the shim sources fail the unit tests"
mutant() {  # mutant NAME FILE SED-EXPR [SANITIZER] [TEST] [FI]: copy the shim, apply one edit, build and run TEST
  local name=$1 file=$2 expr=$3 san=${4:-} test=${5:-nvstx_unit_tests} fi=${6:-OFF}
  local m="$WORK/mutant-$name"
  cp -a "$SHIM" "$m"
  # the shim header includes ../../include/nvstx_common.h relative to itself (SEAM-10 0.7, §3.3); from the copy that
  # resolves to $WORK/include, so the shared header sits there unedited (a mutant must still BUILD, see below)
  [ -d "$WORK/include" ] || cp -a "$REPO/native/include" "$WORK/include"
  sed -i "$expr" "$m/$file"
  if cmp -s "$SHIM/$file" "$m/$file"; then echo "MUTANT $name did not change $file"; bad=$((bad + 1)); return; fi
  run diff -u "$SHIM/$file" "$m/$file"
  run cmake -S "$m" -B "$m/build" -DNVSTX_SANITIZER="$san" -DNVSTX_FAULT_INJECTION="$fi" -DNVSTX_VENDOR_SYSROOT="$SR" >/dev/null
  # The mutant must BUILD: a compile error would make the run below fail for the wrong reason (vacuous kill).
  expect_ok bash -c "cmake --build '$m/build' -j '$JOBS' --target '$test' >/dev/null 2>'$m/build.err' || { tail -5 '$m/build.err'; exit 1; }"
  # Only the verdict lines: failed CASEs, the case count and sanitizer summaries (full TSan reports are long).
  expect_fail bash -c "set -o pipefail; '$m/build/$test' 2>&1 | grep -E '^FAIL |cases=|^SUMMARY: |Segmentation|Aborted' | sort | uniq -c"
}
mutant no-retirement src/handles.hpp 's/if (s.generation == kGenerationRetired) {/if (false) {/'
mutant badalloc-as-internal src/guard.hpp 's/return detail_fill(d, NVSTX_E_NO_MEMORY,/return detail_fill(d, NVSTX_E_INTERNAL_EXCEPTION,/'
mutant lifo-free-list src/handles.hpp 's/free_.push_back(slot);  \/\/ FIFO/free_.push_front(slot);  \/\/ FIFO/'
mutant no-kind-check src/handles.hpp 's/if (kind != kind_) return/if (false \&\& kind != kind_) return/'
mutant query-accepts-newer-minor src/api_v1.cpp 's/|| min_abi_minor > NVSTX_SHIM_ABI_MINOR/|| (false \&\& min_abi_minor > NVSTX_SHIM_ABI_MINOR)/'
mutant unlocked-lookup src/handles.hpp '/HandleResult lookup(nvstx_handle_t h, std::shared_ptr<T> \*out) const {/{n;s|std::lock_guard<std::mutex> lock(mu_);|/* unlocked */|}' tsan
# Part B1 (plan N9): the engine rules, killed by the backend tests.
mutant no-owner-check src/engine.cpp 's/if (r->owner_tag.load(std::memory_order_acquire) != owner)/if (false \&\& r->owner_tag.load(std::memory_order_acquire) != owner)/' "" nvstx_backend_tests
mutant bounds-off-by-one src/engine.cpp 's/rg.length > r->len - rg.offset)/rg.length > r->len - rg.offset + 1)/' "" nvstx_backend_tests
mutant refs-released-at-submit src/engine.cpp 's/^  ++eng->outstanding;$/  ++eng->outstanding; drop_refs(*t);/' "" nvstx_backend_tests
mutant cancel-running-allowed src/engine.cpp 's/if (t->state != TaskState::Queued)$/if (false \&\& t->state != TaskState::Queued)/' "" nvstx_backend_tests
# Part B3a (plan E11): the reference codecs and the relabel lock.
mutant ec-wrong-poly src/codec_ec.cpp 's/x ^= 0x11Du;/x ^= 0x11Bu;/' "" nvstx_codec_tests
mutant lz4-no-offset-check src/codec_lz4.cpp 's/if (off == 0 || off > op) return Result::Malformed;/if (false) return Result::Malformed;/' asan-ubsan nvstx_codec_tests
mutant inflate-no-distance-check src/codec_inflate.cpp 's/if (dist > s.op) return Result::Malformed;/if (false) return Result::Malformed;/' asan-ubsan nvstx_codec_tests
mutant submit-ignores-relabel-lock src/engine.cpp 's/if ((v \& kRegionFlags) != 0 ||/if ((v \& kRegionDead) != 0 ||/' "" nvstx_backend_tests ON
# Task 2b-ii (plan V3): the DOCA EC glue's rules, killed by the fake-DOCA engine tests.
mutant doca-error-completion-quiesced src/backend_doca.cpp 's/        o.quiesced = false;/        o.quiesced = true;/' "" nvstx_doca_engine_tests
mutant doca-mmap-stop-failure-reported-ok src/backend_doca.cpp 's/if (doca_mmap_stop(dr->mmap) != DOCA_SUCCESS) return NVSTX_E_DEVICE_ERROR;  \/\/ still mapped: quarantine/if (doca_mmap_stop(dr->mmap) != DOCA_SUCCESS) { r.backend_state = nullptr; return NVSTX_OK; }/' "" nvstx_doca_engine_tests
mutant drain-quarantines-in-flight src/engine.cpp 's/if (mode == NVSTX_FENCE_MODE_DRAIN \&\& !eng.failed.load(std::memory_order_acquire) \&\& !eng.in_device.empty()) {/if (false) {/' "" nvstx_doca_engine_tests
mutant fence-unproven-marked-quiesced src/engine.cpp '0,/push_ready_locked(eng, t, NVSTX_E_FENCE_UNPROVEN, NVSTX_CF_SYNTHESIZED, 0, 0, NVSTX_VC_SHIM);/s//push_ready_locked(eng, t, NVSTX_E_FENCE_UNPROVEN, NVSTX_CF_SYNTHESIZED | NVSTX_CF_QUIESCED, 0, 0, NVSTX_VC_SHIM);/' "" nvstx_doca_engine_tests
# The ring is safe by two guards (capacity = num_tasks, and progress stops when the ring is full); either alone is
# equivalent, so the mutant removes both: a ring below num_tasks that progress overfills loses completions.
# The EC ring line is the one #1463 sized for both pools (the old pattern no longer matched, so only the loop edit
# applied and the mutant did not bite).
mutant doca-ring-below-num-tasks-unchecked src/backend_doca.cpp 's/de->ring.assign(static_cast<size_t>(e.max_outstanding) \* 2, nullptr);/de->ring.assign(1, nullptr);/; s/while (de->count < de->ring.size() \&\& doca_pe_progress(de->pe) != 0) {/while (doca_pe_progress(de->pe) != 0) {/' "" nvstx_doca_engine_tests
# Falsifies the test's scoped LeakSanitizer exemption: a leak outside the quarantine cases is still reported.
mutant doca-region-release-leaks src/backend_doca.cpp 's/^    delete dr;$/    \/* leaked *\//' asan-ubsan nvstx_doca_engine_tests
mutant refs-released-at-submit-doca src/engine.cpp 's/^  ++eng->outstanding;$/  ++eng->outstanding; drop_refs(*t);/' "" nvstx_doca_engine_tests
# Card row 50s09-r2: DOCA reads the raw EC matrix column-major by data; the old row-major order must fail
# test_matrix_layout.
mutant doca-matrix-row-major src/backend_doca.cpp 's/kMatrixLayout = doca_ec::MatrixLayout::ColumnMajorByData;/kMatrixLayout = doca_ec::MatrixLayout::RowMajorByRedundancy;/' "" nvstx_doca_engine_tests
# S0.9 task 3: the cuObject rules, killed by the null-backend tests (INV-FFI-32, rule 8) and the fake-cuObject glue
# tests (an error completion is never QUIESCED while fence_proof is unqualified).
mutant cuobj-token-not-exclusive src/engine.cpp 's/if (!t->cuobj_token.empty() \&\& eng->cuobj_tokens.count(t->cuobj_token) != 0)/if (false)/' "" nvstx_backend_tests
mutant cuobj-window-unchecked src/cuobj.cpp 's/if (offset > d.size || len > static_cast<uint64_t>(d.size) - offset) return false;/(void)len;/' "" nvstx_backend_tests
# S0.9 task 4: the UCX process-pin verifier, killed by its own tests (every variant builds them).
mutant pins-value-unchecked src/process_pins.cpp 's/if (std::strcmp(v, pins\[i\].value) != 0) return/if (false) return/' "" nvstx_process_pins_tests
mutant pins-cwd-conf-ignored src/process_pins.cpp 's/if (exists("\.\/ucx\.conf")) return/if (false) return/' "" nvstx_process_pins_tests
mutant pins-libc-disk-unchecked src/process_pins.cpp 's/if (std::memcmp(disk, now.code\[k\], kCodeBytes) != 0)/if (false)/' "" nvstx_process_pins_tests
mutant cuobj-error-completion-quiesced src/backend_cuobj.cpp '/d.vendor_code = static_cast<int64_t>(ev\[i\].status);/{n;s/d.quiesced = false;/d.quiesced = true;/}' "" nvstx_cuobj_backend_tests

section "fuzz (part B3a, plan E10): libFuzzer targets under ASan+UBSan"
FUZZ_S=${NVSTX_FUZZ_SECONDS:-60}
if command -v clang++ >/dev/null; then
  FB="$WORK/build-fuzz"
  expect_ok cmake -S "$SHIM" -B "$FB" -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DNVSTX_FUZZ=ON -DBUILD_TESTING=OFF
  expect_ok bash -c "cmake --build '$FB' -j '$JOBS' >/dev/null 2>'$FB/build.err' || { tail -20 '$FB/build.err'; exit 1; }"
  # All targets in parallel for FUZZ_S seconds each. Classification (plan §2, plan-check HIGH): an artifact or a
  # sanitizer report fails; a clean run needs exit 0 and the 'Done N runs' line; anything else is NO DATA.
  for f in fuzz_decompress fuzz_ec fuzz_op_validate fuzz_handle_table; do
    mkdir -p "$FB/art-$f"
    ( cd "$FB" && timeout $((FUZZ_S + 120)) "./$f" -max_total_time="$FUZZ_S" -rss_limit_mb=2048 -artifact_prefix="art-$f/" > "$f.log" 2>&1; echo $? > "$f.rc" ) &
  done
  wait
  for f in fuzz_decompress fuzz_ec fuzz_op_validate fuzz_handle_table; do
    expect_ok bash -c "rc=\$(cat '$FB/$f.rc'); arts=\$(ls '$FB/art-$f' | wc -l); done_line=\$(grep -E '^Done [0-9]+ runs' '$FB/$f.log'); echo \"$f exit=\$rc artifacts=\$arts \$done_line\"; grep -m3 -E 'ERROR: |SUMMARY: ' '$FB/$f.log'; if [ \"\$arts\" -ne 0 ] || grep -qE 'ERROR: |SUMMARY: ' '$FB/$f.log'; then echo 'FUZZ FAILURE'; exit 1; fi; if [ \"\$rc\" -ne 0 ] || [ -z \"\$done_line\" ]; then echo 'NO DATA (run did not finish cleanly)'; exit 1; fi"
  done
else
  echo "NO DATA: clang++ not found; fuzz targets not built"
fi

section "Rust: nv-stx-nvidia-sys and nv-stx-nvidia (unit, layout probe, live shim)"
if [ -f "$REPO/Cargo.toml" ] && command -v cargo >/dev/null; then
  # CARGO_INCREMENTAL=0: no incremental caches (disk); pipefail so cargo's exit status, not grep's, decides.
  expect_ok bash -c "set -o pipefail; cd '$REPO' && CARGO_INCREMENTAL=0 flock /tmp/nostromo-cargo.lock cargo test -p nv-stx-nvidia-sys -p nv-stx-nvidia -j '$JOBS' 2>&1 | grep -E '^test |test result'"
  # The live test needs the CMake-built shim; zero tests run is NO DATA, not a pass.
  expect_ok bash -c "set -o pipefail; cd '$REPO' && NVSTX_SHIM_LIB='$WORK/build-plain/libnvstx_nvidia_shim.so.1.0.0' CARGO_INCREMENTAL=0 flock /tmp/nostromo-cargo.lock cargo test -p nv-stx-nvidia --test live_shim -j '$JOBS' -- --ignored 2>&1 | tee '$WORK/live.log' | grep -E '^test |test result' && grep -q 'test result: ok. 1 passed' '$WORK/live.log'"
  # Part B3b (plan R8, R8b, R9): the safe API against the real shim; the quarantine path against the FI shim with
  # QUIESCED withheld (its own binary: a quarantined region keeps the process's one context alive); the loom models.
  # Each needs '1 passed' (or its full count), else it failed or ran nothing (NO DATA).
  expect_ok bash -c "set -o pipefail; cd '$REPO' && NVSTX_SHIM_LIB='$WORK/build-plain/libnvstx_nvidia_shim.so.1.0.0' CARGO_INCREMENTAL=0 flock /tmp/nostromo-cargo.lock cargo test -p nv-stx-nvidia --test live_api -j '$JOBS' -- --ignored 2>&1 | tee '$WORK/live_api.log' | grep -E '^test |test result' && grep -q 'test result: ok. 1 passed' '$WORK/live_api.log'"
  expect_ok bash -c "set -o pipefail; cd '$REPO' && NVSTX_SHIM_LIB_FI='$WORK/build-fi/libnvstx_nvidia_shim.so.1.0.0' NVSTX_FAULT_PLAN='complete=withhold_quiesced' CARGO_INCREMENTAL=0 flock /tmp/nostromo-cargo.lock cargo test -p nv-stx-nvidia --test live_quarantine -j '$JOBS' -- --ignored 2>&1 | tee '$WORK/live_q.log' | grep -E '^test |test result' && grep -q 'test result: ok. 1 passed' '$WORK/live_q.log'"
  # S0.9 task 3: the cuObject server engine through the safe API (CT-FFI-21/35 off-card halves, SIMULATED).
  expect_ok bash -c "set -o pipefail; cd '$REPO' && NVSTX_SHIM_LIB='$WORK/build-plain/libnvstx_nvidia_shim.so.1.0.0' CARGO_INCREMENTAL=0 flock /tmp/nostromo-cargo.lock cargo test -p nv-stx-nvidia --test live_cuobj -j '$JOBS' -- --ignored 2>&1 | tee '$WORK/live_cuobj.log' | grep -E '^test |test result' && grep -q 'test result: ok. 1 passed' '$WORK/live_cuobj.log'"
  # WP-M0-09 task 2: the doca-kat positive control (CP-012 EC and CP-010 LZ4 known answers on the null backend).
  expect_ok bash -c "set -o pipefail; cd '$REPO' && NVSTX_SHIM_LIB='$WORK/build-plain/libnvstx_nvidia_shim.so.1.0.0' CARGO_INCREMENTAL=0 flock /tmp/nostromo-cargo.lock cargo test -p nv-stx-nvidia --test live_doca_kat -j '$JOBS' -- --ignored 2>&1 | tee '$WORK/live_kat.log' | grep -E '^test |test result' && grep -q 'test result: ok. 1 passed' '$WORK/live_kat.log'"
  expect_ok bash -c "set -o pipefail; cd '$REPO' && CARGO_INCREMENTAL=0 flock /tmp/nostromo-cargo.lock cargo test -p nv-stx-nvidia --test loom_lifecycle --release -j '$JOBS' 2>&1 | tee '$WORK/loom.log' | grep -E '^test |test result' && grep -q 'test result: ok. 6 passed' '$WORK/loom.log'"
  # cargo-fuzz smoke runs of the SEAM-10 targets (fuzz/ nested workspace, pinned nightly); B3a classification:
  # an artifact or crash fails; no 'Done' line is NO DATA. The build output is deleted afterwards (disk).
  if command -v cargo-fuzz >/dev/null && [ -d "$REPO/fuzz" ]; then
    for t in nvidia-range nvidia-completion; do
      expect_ok bash -c "cd '$REPO/fuzz' && rm -rf 'artifacts/$t' && CARGO_INCREMENTAL=0 flock /tmp/nostromo-cargo.lock cargo +nightly-2026-09-03 fuzz run '$t' -- -max_total_time=${NVSTX_FUZZ_SECONDS:-60} > '$WORK/cfuzz-$t.log' 2>&1; rc=\$?; rm -rf 'corpus/$t'; grep -E '^Done [0-9]+ runs' '$WORK/cfuzz-$t.log'; arts=\$(ls 'artifacts/$t' 2>/dev/null | wc -l); echo \"$t exit=\$rc artifacts=\$arts\"; [ \"\$arts\" -eq 0 ] && [ \"\$rc\" -eq 0 ] && grep -qE '^Done [0-9]+ runs' '$WORK/cfuzz-$t.log'"
    done
  else
    echo "NO DATA: cargo-fuzz or fuzz/ absent; SEAM-10 cargo-fuzz targets not run"
  fi
else
  echo "NO DATA: no Cargo workspace or cargo here (the builder upload carries native/ only); Rust runs locally"
fi

section "harness health (after)"
run sh -c "df -h '$WORK' | tail -1"
run sh -c 'uptime'
run sh -c 'ps -eo comm= | grep -cE "^(cargo|rustc|cc1plus|make|cmake|ninja)$" || true'

section "summary"
echo "host=$arch steps=$steps unexpected=$bad"
[ "$steps" -gt 0 ] || { echo "NO DATA: zero steps"; exit 2; }
[ "$bad" -eq 0 ]
