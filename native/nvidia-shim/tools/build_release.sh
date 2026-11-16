#!/usr/bin/env bash
# Release build of the shim for packaging (S4.13 slice 3, lane nv-stx8): the DOCA + cuObject library, built against
# the pinned sysroot as qualify.sh's "build doca" step (task 2a), with no null backend, no fault injection and
# no sanitizer, so a Production load's build_info check (SEAM-10 §3.2 step 4, INV-FFI-21) admits it. aarch64 builder
# only (nothing is built on the card). Run through builder_qualify.py --build-release, which fetches the library.
#   build_release.sh REPO_ROOT WORK_DIR [JOBS]
set -euo pipefail
REPO=$(cd "${1:?usage: build_release.sh REPO_ROOT WORK_DIR [JOBS]}" && pwd)
WORK=${2:?missing WORK_DIR}
JOBS=${3:-8}
SHIM="$REPO/native/nvidia-shim"
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)
[ "$(uname -m)" = aarch64 ] || { echo "build_release: the aarch64 builder only" >&2; exit 2; }
SR="$WORK/sysroot"
bash "$SHIM/tools/make-sysroot.sh" "$REPO" "$SR" --with-ucx "$JOBS"
DB="$WORK/build-release"
# The cuObject server engine links libcuobjserver.so.2, which the dev card does not have (no file, no package: read-only
# check of fsp01-bf3, 16 Nov 2026 10:10Z), so a card release leaves it out unless NVSTX_RELEASE_CUOBJ=1 (S0.9 task 3 / T4).
CUOBJ=OFF
[ "${NVSTX_RELEASE_CUOBJ:-0}" = 1 ] && CUOBJ=ON
echo "release-cuobj $CUOBJ"
cmake -S "$SHIM" -B "$DB" -DNVSTX_NULL_BACKEND=OFF -DNVSTX_DOCA_BACKEND=ON -DNVSTX_CUOBJ_BACKEND="$CUOBJ" \
  -DNVSTX_FAULT_INJECTION=OFF -DNVSTX_SANITIZER= -DNVSTX_VENDOR_SYSROOT="$SR"
cmake --build "$DB" -j "$JOBS"
ctest --test-dir "$DB" --output-on-failure
LIB=$(readlink -f "$DB/libnvstx_nvidia_shim.so.1")
readelf -dW "$LIB" | grep -E 'NEEDED|SONAME|RUNPATH|RPATH'
echo "release-lib $LIB"
echo "release-lib-sha256 $(sha256sum "$LIB" | cut -d' ' -f1)"
echo "vendor-pins-sha256 $(sha256sum "$SHIM/vendor-pins.toml" | cut -d' ' -f1)"
