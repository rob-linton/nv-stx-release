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
#   OUT/opt/nixl-src/src/api/cpp/*.h                                               NIXL 1.5.2 public headers (part B2)
#   OUT/opt/ucx (with --with-ucx: UCX 1.22.0 built from the vendored release tarball, part B2)
#
# Usage: make-sysroot.sh REPO_ROOT OUT_DIR [--with-ucx [JOBS]]
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 4 ]; then
  echo "usage: $0 REPO_ROOT OUT_DIR [--with-ucx [JOBS]]" >&2
  exit 64
fi
WITH_UCX=0
UCX_JOBS=${4:-8}
if [ "$#" -ge 3 ]; then
  [ "$3" = "--with-ucx" ] || { echo "make-sysroot: unknown option $3" >&2; exit 64; }
  WITH_UCX=1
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
    # #635: capture awk's whole output and keep its first line. `awk … | head -1` under pipefail fails when awk is
    # still printing a later match after head exits (SIGPIPE, 141).
    want=$(awk -v f="$f" '/^Filename: /{fn=$2} /^SHA256: /{h=$2} /^$/{n=split(fn,a,"/"); if (a[n]==f) print h; fn=""; h=""} END{n=split(fn,a,"/"); if (a[n]==f && h!="") print h}' "$index") || want=""
    want=${want%%$'\n'*}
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

# --- Part B2: NIXL 1.5.2 and UCX 1.22.0 source tarballs (vendor/nvidia/upstream, #35) -----------------------------
# Each tarball's SHA-256 must equal its row in vendor/nvidia/INDEX.md (the capture record); no new vendor file.
UPSTREAM="$REPO/vendor/nvidia/upstream/github.com"
NIXL_TGZ=ai-dynamo/nixl/archive/refs/tags/v1.5.2.tar.gz
UCX_TGZ=openucx/ucx/releases/download/v1.22.0/ucx-1.22.0.tar.gz
# index_sha_for INDEX_MD REL_PATH_UNDER_UPSTREAM: print the first SHA-256 on REL's row of INDEX_MD (empty if none).
# #635: no pipe ending in `head -1` or `grep -q`; each stage is captured and searched from a here-string.
index_sha_for() {
  local index=$1 rel=$2 rows want
  rows=$(grep -F "| \`upstream/github.com/$rel\` |" "$index") || rows=""
  want=$(grep -oE '`[0-9a-f]{64}`' <<<"$rows") || want=""
  want=${want%%$'\n'*}
  printf '%s' "${want//\`/}"
}
# ucx_has_transports CONFIGURE_LOG: fail closed unless the UCT modules line names the ib (verbs) and rdmacm transports.
ucx_has_transports() {
  local uct
  uct=$(grep -E '^configure: +UCT modules:' "$1") || uct=""
  grep -qE '[< ]ib[ >]' <<<"$uct" || die "UCX configure found no ib (verbs) transport"
  grep -qE '[< ]rdmacm[ >]' <<<"$uct" || die "UCX configure found no rdmacm transport"
}
check_index_row() {  # check_index_row REL_PATH_UNDER_UPSTREAM
  local rel=$1 want have
  want=$(index_sha_for "$REPO/vendor/nvidia/INDEX.md" "$rel")
  [ -n "$want" ] || die "no INDEX.md row for upstream/github.com/$rel"
  have=$(sha256sum "$UPSTREAM/$rel" | cut -d' ' -f1)
  [ "$want" = "$have" ] || die "upstream/github.com/$rel does not match its INDEX.md row"
}
check_index_row "$NIXL_TGZ"
mkdir -p "$OUT/opt/nixl-src"
tar -xzf "$UPSTREAM/$NIXL_TGZ" -C "$OUT/opt/nixl-src" --strip-components=1 nixl-1.5.2/src/api/cpp
echo "extracted NIXL 1.5.2 public headers (src/api/cpp)"

if [ "$WITH_UCX" = 1 ]; then
  check_index_row "$UCX_TGZ"
  tar -xzf "$UPSTREAM/$UCX_TGZ" -C "$WORK"
  mkdir -p "$WORK/ucx-build"
  LIBDIR="$OUT/usr/lib/aarch64-linux-gnu"
  # UCX looks for verbs/rdmacm libraries under DIR/lib or DIR/lib64 only (config/m4/ib.m4); the sysroot is Debian
  # multiarch, so the library directory is given explicitly (plan P1 amendment). No network is used.
  ( cd "$WORK/ucx-build" && "$WORK/ucx-1.22.0/configure" --prefix="$OUT/opt/ucx" \
      --without-cuda --without-rocm --without-java --without-go --disable-doxygen-doc \
      --with-verbs="$OUT/usr" --with-rdmacm="$OUT/usr" \
      CPPFLAGS="-I$OUT/usr/include" LDFLAGS="-L$LIBDIR -Wl,-rpath-link,$LIBDIR" ) > "$WORK/ucx-configure.log" 2>&1 \
    || { tail -30 "$WORK/ucx-configure.log"; die "UCX configure failed"; }
  mkdir -p "$OUT/opt/ucx/share/nvstx"
  cp "$WORK/ucx-configure.log" "$OUT/opt/ucx/share/nvstx/configure.log"
  grep -E '^configure: +(UCT|IB|MLX5|UCM) modules:' "$WORK/ucx-configure.log" || true
  # Fail closed: a UCX without the verbs (ib) and rdmacm transports is not the UCX this profile pins.
  ucx_has_transports "$WORK/ucx-configure.log"
  ( cd "$WORK/ucx-build" && make -j "$UCX_JOBS" >/dev/null && make install >/dev/null ) 2> "$WORK/ucx-make.err" \
    || { tail -30 "$WORK/ucx-make.err"; die "UCX build failed"; }
  echo "built UCX 1.22.0 into $OUT/opt/ucx"
fi

echo "sysroot ready: $OUT"
