#!/usr/bin/env bash
# Build a scratch vendor sysroot for the shim qualification build (WP-M0-09 task 1, plan A7/A9).
#
# No apt and no root: every package comes from the repository's vendor tree, is checked against the committed
# SHA256SUMS and, where the vendor publishes one, against the repository index (Packages.gz / Packages), and is
# unpacked with `dpkg-deb -x` into OUT. The sysroot then holds:
#   OUT/opt/mellanox/doca/include, OUT/opt/mellanox/doca/lib/aarch64-linux-gnu   DOCA 3.5.0098 SDK (Ubuntu 22.04)
#   OUT/usr/include/cuobj*.h, OUT/usr/lib/aarch64-linux-gnu/libcuobjserver.so*   cuObject server 2.0.0.109
#   OUT/usr/include/{infiniband,rdma}, libibverbs/librdmacm/libmlx5                rdma-core 2607.0.8 (DOCA repo)
#   OUT/usr/lib/aarch64-linux-gnu/libnuma.so*, libnl-3/libnl-route-3              Ubuntu 22.04 (jammy) arm64
#
# Usage: make-sysroot.sh REPO_ROOT OUT_DIR
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 REPO_ROOT OUT_DIR" >&2
  exit 64
fi
REPO=$(cd "$1" && pwd)
OUT=$2
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
  echo "make-sysroot: $OUT exists and is not empty; refusing to mix sysroots" >&2
  exit 65
fi
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

DOCA="$REPO/vendor/nvidia/packages/doca/3.5.0/ubuntu22.04/arm64-dpu"
CUOBJ="$REPO/vendor/nvidia/packages/cuobjserver/2.0.0/local_installers"
JAMMY="$REPO/vendor/ubuntu/jammy/arm64"

die() { echo "make-sysroot: $*" >&2; exit 1; }

# check_sums DIR FILE...: each FILE must appear in DIR/SHA256SUMS and match it.
check_sums() {
  local dir=$1; shift
  local f line
  for f in "$@"; do
    line=$(grep -E "^[0-9a-f]{64}  \\*?${f//./\\.}\$" "$dir/SHA256SUMS" || true)
    [ -n "$line" ] || die "$f is not listed in $dir/SHA256SUMS"
    (cd "$dir" && printf '%s\n' "$line" | sha256sum -c --quiet -) || die "SHA-256 mismatch for $dir/$f"
    # An LFS pointer instead of content is caught here too: its hash never equals the recorded one.
  done
}

# check_index INDEX_TEXT_FILE DIR FILE...: FILE's SHA-256 must equal the index entry whose Filename ends in FILE.
check_index() {
  local index=$1 dir=$2; shift 2
  local f want have
  for f in "$@"; do
    want=$(awk -v f="$f" '/^Filename: /{fn=$2} /^SHA256: /{h=$2} /^$/{n=split(fn,a,"/"); if (a[n]==f) print h; fn=""; h=""} END{n=split(fn,a,"/"); if (a[n]==f && h!="") print h}' "$index" | head -1)
    [ -n "$want" ] || die "$f not found in index $index"
    have=$(sha256sum "$dir/$f" | cut -d' ' -f1)
    [ "$want" = "$have" ] || die "$f does not match its repository index entry"
  done
}

extract() { dpkg-deb -x "$1" "$OUT"; echo "extracted $(basename "$1")"; }

# --- DOCA SDK and rdma-core from the DOCA 3.5.0 ubuntu22.04/arm64-dpu repository -------------------------------
# All eight SDK packages captured in #35: the pinned header digest covers their 41 headers (vendor-facts §2c), not
# only the six libraries the probe links.
DOCA_DEBS=()
for lib in common dma erasure-coding compress aes-gcm rdma comch telemetry; do
  DOCA_DEBS+=("libdoca-sdk-${lib}-dev_3.5.0098-1_arm64.deb" "doca-sdk-${lib}_3.5.0098-1_arm64.deb")
done
RDMA_DEBS=(libibverbs-dev_2607.0.8-1_arm64.deb libibverbs1_2607.0.8-1_arm64.deb librdmacm-dev_2607.0.8-1_arm64.deb
           librdmacm1_2607.0.8-1_arm64.deb ibverbs-providers_2607.0.8-1_arm64.deb)
check_sums "$DOCA" Packages.gz "${DOCA_DEBS[@]}" "${RDMA_DEBS[@]}"
zcat "$DOCA/Packages.gz" > "$WORK/doca-Packages"
check_index "$WORK/doca-Packages" "$DOCA" "${DOCA_DEBS[@]}" "${RDMA_DEBS[@]}"
for f in "${DOCA_DEBS[@]}" "${RDMA_DEBS[@]}"; do extract "$DOCA/$f"; done

# --- cuObject server 2.0.0.109: local-repo package, then the inner packages against its Packages index ----------
CUOBJ_REPO_DEB=cuobjserver-local-repo-ubuntu2204-2.0.0_2.0.0-1_arm64.deb
check_sums "$CUOBJ" "$CUOBJ_REPO_DEB"
dpkg-deb -x "$CUOBJ/$CUOBJ_REPO_DEB" "$WORK/cuobj"
INNER="$WORK/cuobj/var/cuobjserver-local-repo-ubuntu2204-2.0.0"
[ -f "$INNER/Packages" ] || die "cuObject local repository has no Packages index"
CUOBJ_DEBS=(libcuobjserver_2.0.0.109-1_arm64.deb libcuobjserver-dev_2.0.0.109-1_arm64.deb)
check_index "$INNER/Packages" "$INNER" "${CUOBJ_DEBS[@]}"
for f in "${CUOBJ_DEBS[@]}"; do extract "$INNER/$f"; done

# --- Ubuntu 22.04 (jammy) arm64: libnuma (libcuobjserver NEEDED) and libnl (rdma-core, libdoca_common NEEDED) ---
# Provenance: InRelease (signed by the Ubuntu archive key; verified at fetch time and recorded in the evidence)
# -> main/binary-arm64/Packages.xz -> Packages.excerpt; SHA256SUMS pins the copies committed here.
JAMMY_DEBS=(libnuma1_2.0.14-3ubuntu2_arm64.deb libnuma-dev_2.0.14-3ubuntu2_arm64.deb
            libnl-3-200_3.5.0-0.1_arm64.deb libnl-route-3-200_3.5.0-0.1_arm64.deb)
check_sums "$JAMMY" InRelease "${JAMMY_DEBS[@]}"
for f in "${JAMMY_DEBS[@]}"; do
  grep -qE "^[0-9a-f]{64}  pool/main/.*/${f//./\\.}\$" "$JAMMY/Packages.excerpt" || die "$f missing from Packages.excerpt"
  want=$(grep -E "/${f//./\\.}\$" "$JAMMY/Packages.excerpt" | cut -d' ' -f1)
  [ "$want" = "$(sha256sum "$JAMMY/$f" | cut -d' ' -f1)" ] || die "$f does not match Packages.excerpt"
  extract "$JAMMY/$f"
done

echo "sysroot ready: $OUT"
