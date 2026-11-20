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
#   OUT/opt/nixl (with --with-nixl, after --with-ucx: NIXL 1.5.2 built with meson from the vendored tarball, its six
#                 vendored meson subprojects and the vendored build-tool wheels, offline; only the UCX plugin; S0.9 task 4)
#
# Usage: make-sysroot.sh REPO_ROOT OUT_DIR [--with-ucx [--with-nixl] [JOBS]]
set -euo pipefail

usage() { echo "usage: $0 REPO_ROOT OUT_DIR [--with-ucx [--with-nixl] [JOBS]]" >&2; exit 64; }
[ "$#" -ge 2 ] && [ "$#" -le 5 ] || usage
WITH_UCX=0
WITH_NIXL=0
UCX_JOBS=8
for opt in "${@:3}"; do
  case "$opt" in
    --with-ucx) WITH_UCX=1 ;;
    --with-nixl) WITH_NIXL=1 ;;
    *[!0-9]*|'') echo "make-sysroot: unknown option $opt" >&2; exit 64 ;;
    *) UCX_JOBS=$opt ;;
  esac
done
# NIXL's UCX plugin links the UCX this script builds (meson -Ducx_path), never a system UCX.
[ "$WITH_NIXL" = 0 ] || [ "$WITH_UCX" = 1 ] || { echo "make-sysroot: --with-nixl needs --with-ucx" >&2; exit 64; }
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
# index_sha_upstream INDEX_MD REL_UNDER_UPSTREAM: as index_sha_for, for any host directory under vendor/nvidia/upstream
# (files.pythonhosted.org, wrapdb.mesonbuild.com, github.com). Same #635 form: no early-exit reader in a pipe.
index_sha_upstream() {
  local index=$1 rel=$2 rows want
  rows=$(grep -F "| \`upstream/$rel\` |" "$index") || rows=""
  want=$(grep -oE '`[0-9a-f]{64}`' <<<"$rows") || want=""
  want=${want%%$'\n'*}
  printf '%s' "${want//\`/}"
}
check_upstream_row() {  # check_upstream_row REL_UNDER_UPSTREAM: the file's SHA-256 equals its INDEX.md row
  local rel=$1 want have
  want=$(index_sha_upstream "$REPO/vendor/nvidia/INDEX.md" "$rel")
  [ -n "$want" ] || die "no INDEX.md row for upstream/$rel"
  have=$(sha256sum "$REPO/vendor/nvidia/upstream/$rel" | cut -d' ' -f1)
  [ "$want" = "$have" ] || die "upstream/$rel does not match its INDEX.md row"
}
# UCX's <sysconfdir>: a root-owned path nv-stx never creates, so the compiled-in UCX_CONFIG_DIR (<sysconfdir>/ucx) is
# never a builder path a card user could write a ucx.conf under (pilot review M1, XO ruling of 20 Nov 2026: MAJOR).
UCX_SYSCONFDIR=/etc/nv-stx/ucx-none
# check_ucx_config_dir UCX_PREFIX: libucs carries UCX_CONFIG_DIR as a string (-DUCX_CONFIG_DIR in src/ucs/Makefile.am:17;
# `ucx_info -b` prints only config.h, so it cannot show it). Require $UCX_SYSCONFDIR/ucx in the installed libucs and
# refuse one that still names the prefix's own etc/ucx (the default <sysconfdir>, a builder path). Fails closed.
check_ucx_config_dir() {
  local lib
  lib=$(readlink -f "$1/lib/libucs.so.0") || die "no libucs.so.0 under $1/lib"
  [ -f "$lib" ] || die "no libucs.so.0 under $1/lib"
  grep -qaF "$UCX_SYSCONFDIR/ucx" "$lib" || die "libucs does not carry the config directory $UCX_SYSCONFDIR/ucx"
  if grep -qaF "$1/etc/ucx" "$lib"; then die "libucs carries the builder path $1/etc/ucx: UCX would read a ucx.conf there"; fi
  echo "UCX config directory: $UCX_SYSCONFDIR/ucx (root-owned, never created; no builder path in libucs)"
}
# check_no_ucx_conf UCX_PREFIX: UCX 1.22.0 reads two install-relative config files the process-pin verifier cannot see
# (src/ucs/config/parser.c:2001-2039): <sysconfdir>/ucx/ucx.conf, compiled in as UCX_CONFIG_DIR, and
# <libdir>/../etc/ucx/ucx.conf. With --prefix=P the second is P/etc/ucx/ucx.conf (the first is $UCX_SYSCONFDIR/ucx,
# check_ucx_config_dir). Fail the build if the sysroot holds one (a file or any link): the UCX packaged with the shim
# carries no ucx.conf (XO ruling of 20 Nov 2026 (c)).
check_no_ucx_conf() {
  local f="$1/etc/ucx/ucx.conf"
  if [ -e "$f" ] || [ -L "$f" ]; then die "$f exists: UCX would read it (install-relative ucx.conf)"; fi
}
# check_origin_runpaths DIR: every shared object under DIR has only $ORIGIN-relative RUNPATH/RPATH entries, so none
# names a build or install path of the builder (XO ruling of 20 Nov 2026 (d)). An empty entry (the working directory)
# is refused too. Fails closed on no shared object and on a readelf error.
check_origin_runpaths() {
  local dir=$1 files f d line v e bad=0 n=0
  files=$(find "$dir" -name '*.so*' -type f | LC_ALL=C sort) || die "cannot list the shared objects under $dir"
  [ -n "$files" ] || die "no shared object under $dir"
  while IFS= read -r f; do
    n=$((n + 1))
    d=$(readelf -dW "$f") || die "readelf failed on $f"
    while IFS= read -r line; do
      case "$line" in *"(RUNPATH)"*|*"(RPATH)"*) ;; *) continue ;; esac
      v=${line#*\[}
      v=${v%\]}
      # one entry per line; an empty entry (leading, trailing or doubled ':') is an empty line and is refused
      while IFS= read -r e; do
        case "$e" in '$ORIGIN'|'$ORIGIN/'*|'${ORIGIN}'|'${ORIGIN}/'*) ;;
          *) echo "make-sysroot: ${f#"$dir"/} RUNPATH/RPATH entry '$e' is not \$ORIGIN-relative" >&2; bad=$((bad + 1)) ;;
        esac
      done <<<"${v//:/$'\n'}"
    done <<<"$d"
  done <<<"$files"
  [ "$bad" -eq 0 ] || die "$bad build-path RUNPATH/RPATH entries in the shared objects under $dir"
  echo "RUNPATH/RPATH: $n shared objects under $dir, every entry \$ORIGIN-relative"
}
# replace_line_once FILE OLD NEW: replace the one line of FILE that equals OLD (a scratch copy only); dies unless
# exactly one line matches.
replace_line_once() {
  local file=$1 old=$2 new=$3 n
  n=$(grep -cxF -- "$old" "$file") || n=0
  [ "$n" = 1 ] || die "$file: expected one line '$old', found $n"
  OLD=$old NEW=$new awk '$0 == ENVIRON["OLD"] { print ENVIRON["NEW"]; next } { print }' "$file" > "$file.nvstx" \
    && mv "$file.nvstx" "$file" || die "$file: edit failed"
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
  ( cd "$WORK/ucx-build" && "$WORK/ucx-1.22.0/configure" --prefix="$OUT/opt/ucx" --sysconfdir="$UCX_SYSCONFDIR" \
      --without-cuda --without-rocm --without-java --without-go --disable-doxygen-doc \
      --with-verbs="$OUT/usr" --with-rdmacm="$OUT/usr" \
      CPPFLAGS="-I$OUT/usr/include" LDFLAGS="-L$LIBDIR -Wl,-rpath-link,$LIBDIR" ) > "$WORK/ucx-configure.log" 2>&1 \
    || { tail -30 "$WORK/ucx-configure.log"; die "UCX configure failed"; }
  mkdir -p "$OUT/opt/ucx/share/nvstx"
  cp "$WORK/ucx-configure.log" "$OUT/opt/ucx/share/nvstx/configure.log"
  grep -E '^configure: +(UCT|IB|MLX5|UCM) modules:' "$WORK/ucx-configure.log" || true
  # Fail closed: a UCX without the verbs (ib) and rdmacm transports is not the UCX this profile pins.
  ucx_has_transports "$WORK/ucx-configure.log"
  # conf_files_DATA= : UCX's config/Makefile.am installs its CPU-tuning ucx.conf into <sysconfdir>/ucx, a file UCX
  # then reads at every context; the packaged UCX ships none (check_no_ucx_conf below fails the build if one appears).
  ( cd "$WORK/ucx-build" && make -j "$UCX_JOBS" >/dev/null && make install conf_files_DATA= >/dev/null ) \
    2> "$WORK/ucx-make.err" || { tail -30 "$WORK/ucx-make.err"; die "UCX build failed"; }
  check_no_ucx_conf "$OUT/opt/ucx"
  check_ucx_config_dir "$OUT/opt/ucx"
  echo "built UCX 1.22.0 into $OUT/opt/ucx (no install-relative ucx.conf)"
fi

if [ "$WITH_NIXL" = 1 ]; then
  # --- S0.9 task 4 (WP-M0-09): NIXL 1.5.2 built offline, only the UCX plugin ---------------------------------------
  # Inputs (XO ruling of 20 Nov 2026: vendored under vendor/nvidia/upstream with INDEX.md rows, C/C++ licences in the
  # INDEX.md allowed-licence table), each checked against its INDEX.md row before use: the build-tool wheels, the four
  # [wrap-file] tarballs and two wrapdb patch zips NIXL's subprojects/*.wrap name, and the two [wrap-git] snapshots
  # (github.com/SNAPSHOTS.md). meson checks every wrap-file input again against the wrap's own source_hash/patch_hash,
  # an oracle independent of INDEX.md; the git snapshots have only their INDEX.md row (and SNAPSHOTS.md tree digests).
  PYPI=files.pythonhosted.org/packages
  case "$(uname -m)" in
    aarch64) NINJA_WHL=$PYPI/35/54/7368ce188625e39acc03ee362bb86cc9bfa6ad15e25c50889ae36e2889b3/ninja-1.13.2-py3-none-manylinux2014_aarch64.manylinux_2_17_aarch64.whl ;;
    x86_64)  NINJA_WHL=$PYPI/6e/53/ebfed7b689c338dd8ebeec9c0730c8d56821292f14e2536e5f3ef1a05744/ninja-1.13.2-py3-none-manylinux2014_x86_64.manylinux_2_17_x86_64.whl ;;
    *) die "no vendored ninja wheel for $(uname -m)" ;;
  esac
  WHEELS=("$PYPI/57/99/36cd25f9598eef70db97577440a70a360af505f6f01c2338a18d1556079c/meson-1.12.1-py3-none-any.whl"
          "$NINJA_WHL"
          "$PYPI/33/fd/8762f7ee3e4e4be6d1d846cffb4916dd9bb02b2f800d3603718a0efe494c/pybind11-3.1.0-py3-none-any.whl"
          "$PYPI/da/46/7d84138a60a8bd796825b2d38ebe92d0d16501ca57d501b7c5d677401bbc/tomlkit-0.15.2-py3-none-any.whl")
  # "<path under vendor/nvidia/upstream> <name the wrap expects in subprojects/packagecache>"
  SUBP_FILES=("github.com/abseil/abseil-cpp/releases/download/20250814.1/abseil-cpp-20250814.1.tar.gz abseil-cpp-20250814.1.tar.gz"
              "wrapdb.mesonbuild.com/v2/abseil-cpp_20250814.1-1/get_patch/abseil-cpp_20250814.1-1_patch.zip abseil-cpp_20250814.1-1_patch.zip"
              "github.com/mesonbuild/wrapdb/releases/download/asio_1.30.2-2/asio-1.30.2.tar.gz asio-1.30.2.tar.gz"
              "wrapdb.mesonbuild.com/v2/asio_1.30.2-2/get_patch/asio_1.30.2-2_patch.zip asio_1.30.2-2_patch.zip"
              "github.com/axboe/liburing/archive/refs/tags/liburing-2.14.tar.gz liburing-2.14.tar.gz"
              "github.com/marzer/tomlplusplus/archive/v3.4.0.tar.gz tomlplusplus-3.4.0.tar.gz")
  # "<path under vendor/nvidia/upstream> <wrap name>": extracted trees for the [wrap-git] wraps
  SUBP_GIT=("github.com/jupp0r/prometheus-cpp/snapshot/v1.3.0/prometheus-cpp-1.3.0-e5fada43131d.tar.gz prometheus-cpp"
            "github.com/taskflow/taskflow/snapshot/v3.10.0/taskflow-3.10.0-2dfa50a567d4.tar.gz taskflow")
  for w in "${WHEELS[@]}"; do check_upstream_row "$w"; done
  for e in "${SUBP_FILES[@]}" "${SUBP_GIT[@]}"; do check_upstream_row "${e%% *}"; done
  echo "verified $((${#WHEELS[@]} + ${#SUBP_FILES[@]} + ${#SUBP_GIT[@]})) NIXL build inputs against INDEX.md"

  NIXL_SRC="$WORK/nixl-1.5.2"
  tar -xzf "$UPSTREAM/$NIXL_TGZ" -C "$WORK"
  [ -d "$NIXL_SRC/subprojects" ] || die "the NIXL tarball has no subprojects/ directory"
  PC="$NIXL_SRC/subprojects/packagecache"
  mkdir -p "$PC"
  for e in "${SUBP_FILES[@]}"; do cp "$REPO/vendor/nvidia/upstream/${e%% *}" "$PC/${e##* }"; done
  # [wrap-git]: meson 1.12.1 copies subprojects/packagecache/<wrap directory>/ (an extracted tree) instead of cloning,
  # also under --wrap-mode=nodownload, and then applies the wrap's diff_files / patch_directory
  # (mesonbuild/wrap/wrap.py Resolver._resolve: cached_directory). Each snapshot has one root, <name>-<version>/.
  for e in "${SUBP_GIT[@]}"; do
    mkdir -p "$PC/${e##* }"
    tar -xzf "$REPO/vendor/nvidia/upstream/${e%% *}" -C "$PC/${e##* }" --strip-components=1
  done
  # NIXL 1.5.2 always builds its Python bindings (src/bindings/meson.build:16, no option), which need the Python
  # development headers; the builder has none ("Run-time dependency python found: NO", probe B iteration 1, 20 Nov
  # 2026) and nv-stx never uses NIXL's Python layer. The one line is commented out in the scratch copy only: the
  # vendored tarball stays byte-identical, and the edit is checked to apply exactly once.
  PYB="$NIXL_SRC/src/bindings/meson.build"
  n_py=$(grep -cx "subdir('python')" "$PYB") || n_py=0
  [ "$n_py" = 1 ] || die "src/bindings/meson.build: expected one subdir('python') line, found $n_py"
  sed -i "s/^subdir('python')\$/# subdir('python')  # nv-stx make-sysroot.sh: no Python headers, bindings unused/" "$PYB"
  echo "NIXL scratch copy: Python bindings left out (src/bindings/meson.build:16)"
  # NIXL 1.5.2 installs libnixl.so with RUNPATH <prefix>/<libdir> (src/core/meson.build:89) and the UCX plugin with
  # $ORIGIN/..:<ucx_path>/lib (src/plugins/ucx/meson.build:58): both builder paths here (probe B iteration 2, 20 Nov
  # 2026), and meson has no option to override a target's install_rpath. Scratch copy only, each line edited exactly
  # once: libnixl.so finds its siblings at $ORIGIN, the plugin at $ORIGIN/..; libucp/libucs are the shim's own
  # DT_NEEDED, already loaded when NIXL opens the plugin. check_origin_runpaths below verifies the installed objects.
  replace_line_once "$NIXL_SRC/src/core/meson.build" \
    "                   install_rpath: join_paths(get_option('prefix'), get_option('libdir')))" \
    "                   install_rpath: '\$ORIGIN')"
  replace_line_once "$NIXL_SRC/src/plugins/ucx/meson.build" \
    "               install_rpath: get_option('ucx_path') != '' ? '\$ORIGIN/..:' + get_option('ucx_path') + '/lib' : '\$ORIGIN/..')" \
    "               install_rpath: '\$ORIGIN/..')"
  echo "NIXL scratch copy: install RUNPATHs \$ORIGIN-relative (src/core/meson.build:89, src/plugins/ucx/meson.build:58)"

  # Build tools in a venv. The builder's Python has neither pip nor ensurepip, so the wheels are installed by
  # wheel_install.py (PEP 427 steps, every file checked against the wheel's RECORD sha256); nothing is downloaded.
  VENV="$WORK/nixl-venv"
  python3 -m venv --without-pip "$VENV" || die "python3 -m venv --without-pip failed"
  WHEEL_PATHS=()
  for w in "${WHEELS[@]}"; do WHEEL_PATHS+=("$REPO/vendor/nvidia/upstream/$w"); done
  "$VENV/bin/python3" -I "$REPO/native/nvidia-shim/tools/wheel_install.py" "$VENV" "${WHEEL_PATHS[@]}"
  # A clean environment: the venv's tools first, no PKG_CONFIG_PATH, no CUDA, no inherited compiler flags.
  NIXL_ENV=(env -i "PATH=$VENV/bin:/usr/local/bin:/usr/bin:/bin" "HOME=$WORK" "LC_ALL=C.UTF-8")
  NIXL_BUILD="$WORK/nixl-build"
  # Only the UCX plugin, against the UCX built above; no tests, examples, docs or Rust bindings. The subprojects are
  # forced from the vendored wraps (never a system abseil, asio, liburing, tomlplusplus or taskflow); prometheus-cpp
  # is NIXL's cmake.subproject() for its telemetry exporter. GDS, Mooncake and Infinia are also switched off by name.
  ( cd "$NIXL_SRC" && "${NIXL_ENV[@]}" meson setup "$NIXL_BUILD" --prefix="$OUT/opt/nixl" --libdir=lib \
      --buildtype=release --wrap-mode=nodownload \
      --force-fallback-for=abseil-cpp,asio,liburing,tomlplusplus,taskflow \
      -Ducx_path="$OUT/opt/ucx" -Denable_plugins=UCX -Ddisable_gds_backend=true -Ddisable_mooncake_backend=true \
      -Ddisable_infinia_backend=true -Dbuild_tests=false -Dbuild_examples=false -Dbuild_docs=false -Drust=false ) \
      > "$WORK/nixl-setup.log" 2>&1 || { tail -60 "$WORK/nixl-setup.log"; die "NIXL meson setup failed"; }
  ( "${NIXL_ENV[@]}" ninja -C "$NIXL_BUILD" -j "$UCX_JOBS" ) > "$WORK/nixl-ninja.log" 2>&1 \
    || { tail -60 "$WORK/nixl-ninja.log"; die "NIXL build failed"; }
  ( "${NIXL_ENV[@]}" meson install -C "$NIXL_BUILD" --no-rebuild ) > "$WORK/nixl-install.log" 2>&1 \
    || { tail -30 "$WORK/nixl-install.log"; die "NIXL install failed"; }
  [ -f "$OUT/opt/nixl/lib/libnixl.so" ] || die "NIXL installed no lib/libnixl.so"
  [ -f "$OUT/opt/nixl/lib/plugins/libplugin_UCX.so" ] || die "NIXL installed no UCX plugin (lib/plugins/libplugin_UCX.so)"
  check_origin_runpaths "$OUT/opt/nixl"

  # Build facts, kept with the install (the inputs, the tools, the options meson recorded).
  FACTS="$OUT/opt/nixl/share/nvstx"
  mkdir -p "$FACTS"
  cp "$WORK/nixl-setup.log" "$NIXL_BUILD/meson-logs/meson-log.txt" "$FACTS/"
  first_line() { local t; t=$("$@" 2>&1) || t="(failed: $*)"; printf '%s\n' "${t%%$'\n'*}"; }
  {
    echo "nixl_tarball_commit $(python3 -I -c 'import sys, tarfile; print(tarfile.open(sys.argv[1]).pax_headers.get("comment", "none"))' "$UPSTREAM/$NIXL_TGZ")"
    echo "meson $(first_line "${NIXL_ENV[@]}" meson --version)"
    echo "ninja $(first_line "${NIXL_ENV[@]}" ninja --version)"
    echo "gcc $(first_line gcc --version)"
    echo "g++ $(first_line g++ --version)"
    echo "cmake $(first_line cmake --version)"
    echo "python $(first_line python3 --version)"
    echo "b_lundef $("${NIXL_ENV[@]}" meson introspect --buildoptions "$NIXL_BUILD" | python3 -I -c 'import json, sys; print([o["value"] for o in json.load(sys.stdin) if o["name"] == "b_lundef"])')"
    for e in "${SUBP_FILES[@]}" "${SUBP_GIT[@]}"; do
      echo "input $(sha256sum "$REPO/vendor/nvidia/upstream/${e%% *}" | cut -d' ' -f1) ${e%% *}"
    done
    for w in "${WHEELS[@]}"; do echo "tool $(sha256sum "$REPO/vendor/nvidia/upstream/$w" | cut -d' ' -f1) $w"; done
  } > "$FACTS/build-facts.txt"
  cat "$FACTS/build-facts.txt"
  find "$OUT/opt/nixl" -name '*.so*' -type f -printf '%P\n' | LC_ALL=C sort > "$FACTS/libraries.txt"
  echo "NIXL shared objects: $(wc -l < "$FACTS/libraries.txt")"
  echo "built NIXL 1.5.2 (UCX plugin only) into $OUT/opt/nixl"
fi

echo "sysroot ready: $OUT"
