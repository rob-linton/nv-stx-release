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
expect_ok bash "$SHIM/tools/make-sysroot.sh" "$REPO" "$SR"

section "header digests: oracle 1 (tools/header_digest.py) vs vendor-pins.toml"
run python3 -I "$SHIM/tools/header_digest.py" --root "$SR/opt/mellanox/doca/include" --pattern '**/*.h'
run python3 -I "$SHIM/tools/header_digest.py" --root "$SR/usr/include" --pattern 'cuobj*.h'
run grep -E '^(doca|cuobj) *= ' "$SHIM/vendor-pins.toml"
# oracle 3 (coreutils pipeline, no shared code with either implementation)
run sh -c "cd '$SR/opt/mellanox/doca/include' && find . -type f -name '*.h' | sed 's|^\./||' | LC_ALL=C sort | while read -r f; do printf '%s  %s\n' \"\$(sha256sum \"\$f\" | cut -d' ' -f1)\" \"\$f\"; done | sha256sum"

build_variant() {  # build_variant NAME SANITIZER [extra cmake args...]
  local name=$1 san=$2; shift 2
  local b="$WORK/build-$name"
  section "build $name (sanitizer='${san}')"
  expect_ok cmake -S "$SHIM" -B "$b" -DNVSTX_SANITIZER="$san" "$@"
  expect_ok bash -c "set -o pipefail; cmake --build '$b' -j '$JOBS' 2>&1 | tee '$WORK/build-$name-build.log'"
  expect_ok ctest --test-dir "$b" --output-on-failure
  run "$b/nvstx_unit_tests"
  run "$b/nvstx_backend_tests"
  run "$b/nvstx_c11_header_test"
}

# Plain build with the vendor sysroot: header-digest check (oracle 2, CMake) and, on the builder, the probe.
probe_args=(-DNVSTX_VENDOR_SYSROOT="$SR")
[ "$on_builder" = 1 ] && probe_args+=(-DNVSTX_QUALIFY_PROBE=ON)
build_variant plain "" "${probe_args[@]}"
build_variant asan-ubsan asan-ubsan
build_variant tsan tsan
# Part B1: the same three with fault injection (backend_tests then also runs the FI cases).
build_variant "fi" "" -DNVSTX_FAULT_INJECTION=ON
build_variant asan-ubsan-fi asan-ubsan -DNVSTX_FAULT_INJECTION=ON
build_variant tsan-fi tsan -DNVSTX_FAULT_INJECTION=ON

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

section "falsification F6: a mistyped internal-symbol name fails internal_symbols_defined"
cp "$SHIM/tests/internal_symbols.txt" "$WORK/internal_symbols_typo.txt"
echo "_ZN5nvstx10fill_tableEP13nvstx_api_v1" >> "$WORK/internal_symbols_typo.txt"   # the 13 should be 12
expect_fail bash -c "while read -r s; do [ -n \"\$s\" ] || continue; nm --defined-only '$WORK/build-plain/libnvstx_shim_testlib.a' | grep -qE \" T \$s\$\" || { echo \"not defined: \$s\"; exit 1; }; done < '$WORK/internal_symbols_typo.txt'"

section "falsification F5: mutants of the shim sources fail the unit tests"
mutant() {  # mutant NAME FILE SED-EXPR [SANITIZER] [TEST]: copy the shim, apply one edit, build and run TEST
  local name=$1 file=$2 expr=$3 san=${4:-} test=${5:-nvstx_unit_tests}
  local m="$WORK/mutant-$name"
  cp -a "$SHIM" "$m"
  sed -i "$expr" "$m/$file"
  if cmp -s "$SHIM/$file" "$m/$file"; then echo "MUTANT $name did not change $file"; bad=$((bad + 1)); return; fi
  run diff -u "$SHIM/$file" "$m/$file"
  run cmake -S "$m" -B "$m/build" -DNVSTX_SANITIZER="$san" >/dev/null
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
mutant refs-released-at-submit src/engine.cpp 's/^  ++eng->outstanding;$/  ++eng->outstanding; drop_region_ref(*src.region); drop_region_ref(*dst.region);/' "" nvstx_backend_tests
mutant cancel-running-allowed src/engine.cpp 's/if (t->state != TaskState::Queued)$/if (false \&\& t->state != TaskState::Queued)/' "" nvstx_backend_tests

section "Rust: nv-stx-nvidia-sys and nv-stx-nvidia (unit, layout probe, live shim)"
if [ -f "$REPO/Cargo.toml" ] && command -v cargo >/dev/null; then
  expect_ok bash -c "cd '$REPO' && flock /tmp/nostromo-cargo.lock cargo test -p nv-stx-nvidia-sys -p nv-stx-nvidia -j '$JOBS' 2>&1 | grep -E '^test |test result'"
  # The live test needs the CMake-built shim; zero tests run is NO DATA, not a pass.
  expect_ok bash -c "set -o pipefail; cd '$REPO' && NVSTX_SHIM_LIB='$WORK/build-plain/libnvstx_nvidia_shim.so.1.0.0' flock /tmp/nostromo-cargo.lock cargo test -p nv-stx-nvidia --test live_shim -j '$JOBS' -- --ignored 2>&1 | tee '$WORK/live.log' | grep -E '^test |test result' && grep -q 'test result: ok. 1 passed' '$WORK/live.log'"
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
