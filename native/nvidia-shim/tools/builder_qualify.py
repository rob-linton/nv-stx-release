#!/usr/bin/env python3
"""Run tools/qualify.sh on the native aarch64 builder (securedrop3-warm-build) and fetch its log.

Reuses the WP-D1-05 runner's Builder session (.claude/skills/nv-stx-dev-deploy/scripts/offcard_build.py): the SSH key
comes from SSM into a 0600 temp dir, no agent and no forwarding, strict host-key pinning, a ~/<lane>/.in-use marker,
budgets (timeout, MemoryMax, TasksMax), and the builder is stopped only when no other marker, login or build remains;
every start and stop is logged. The only things uploaded are native/nvidia-shim, native/include (the shared
convention header the shim header includes, SEAM-10 0.7) and the vendor packages
tools/make-sysroot.sh reads (no secret, D12); make-sysroot re-verifies every package on the builder.

Usage: builder_qualify.py OUT_LOG [--jobs N] [--timeout-s S] [--keep-running] [--trust-first-use] [--fetch-lib DIR]
       builder_qualify.py OUT_LOG --build-release DEST_DIR [...]   (S4.13 slice 3: build the release DOCA+cuObject
       library with tools/build_release.sh instead of qualifying, and fetch it to DEST_DIR; no QUALIFY verdict)
"""
import argparse
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / ".claude/skills/nv-stx-dev-deploy/scripts"))
import offcard_build as ob  # noqa: E402

ob.LANE = "nv-stx8"  # this lane's marker and build directories: ~/nv-stx8/.in-use, ~/nv-stx8/builds/

VENDOR_DIRS = [
    "vendor/nvidia/packages/doca/3.5.0/ubuntu22.04/arm64-dpu",
    "vendor/ubuntu/jammy/arm64",
]
VENDOR_FILES = ["vendor/nvidia/packages/cuobjserver/2.0.0/local_installers/SHA256SUMS",
                "vendor/nvidia/packages/cuobjserver/2.0.0/local_installers/"
                "cuobjserver-local-repo-ubuntu2204-2.0.0_2.0.0-1_arm64.deb",
                # part B2: the source tarballs and the capture index make-sysroot.sh checks them against
                "vendor/nvidia/INDEX.md",
                "vendor/nvidia/upstream/github.com/openucx/ucx/releases/download/v1.22.0/ucx-1.22.0.tar.gz",
                "vendor/nvidia/upstream/github.com/ai-dynamo/nixl/archive/refs/tags/v1.5.2.tar.gz"]
# S0.9 task 4: the NIXL 1.5.2 build inputs make-sysroot.sh --with-nixl checks against INDEX.md (its WHEELS, SUBP_FILES
# and SUBP_GIT lists; tools/test_builder_qualify.py proves the two lists name the same files)
NIXL_VENDOR_FILES = [
    "vendor/nvidia/upstream/files.pythonhosted.org/packages/57/99/36cd25f9598eef70db97577440a70a360af505f6f01c2338a18d1556079c/"
    "meson-1.12.1-py3-none-any.whl",
    "vendor/nvidia/upstream/files.pythonhosted.org/packages/35/54/7368ce188625e39acc03ee362bb86cc9bfa6ad15e25c50889ae36e2889b3/"
    "ninja-1.13.2-py3-none-manylinux2014_aarch64.manylinux_2_17_aarch64.whl",
    "vendor/nvidia/upstream/files.pythonhosted.org/packages/33/fd/8762f7ee3e4e4be6d1d846cffb4916dd9bb02b2f800d3603718a0efe494c/"
    "pybind11-3.1.0-py3-none-any.whl",
    "vendor/nvidia/upstream/files.pythonhosted.org/packages/da/46/7d84138a60a8bd796825b2d38ebe92d0d16501ca57d501b7c5d677401bbc/"
    "tomlkit-0.15.2-py3-none-any.whl",
    "vendor/nvidia/upstream/github.com/abseil/abseil-cpp/releases/download/20250814.1/abseil-cpp-20250814.1.tar.gz",
    "vendor/nvidia/upstream/wrapdb.mesonbuild.com/v2/abseil-cpp_20250814.1-1/get_patch/abseil-cpp_20250814.1-1_patch.zip",
    "vendor/nvidia/upstream/github.com/mesonbuild/wrapdb/releases/download/asio_1.30.2-2/asio-1.30.2.tar.gz",
    "vendor/nvidia/upstream/wrapdb.mesonbuild.com/v2/asio_1.30.2-2/get_patch/asio_1.30.2-2_patch.zip",
    "vendor/nvidia/upstream/github.com/axboe/liburing/archive/refs/tags/liburing-2.14.tar.gz",
    "vendor/nvidia/upstream/github.com/marzer/tomlplusplus/archive/v3.4.0.tar.gz",
    "vendor/nvidia/upstream/github.com/jupp0r/prometheus-cpp/snapshot/v1.3.0/prometheus-cpp-1.3.0-e5fada43131d.tar.gz",
    "vendor/nvidia/upstream/github.com/taskflow/taskflow/snapshot/v3.10.0/taskflow-3.10.0-2dfa50a567d4.tar.gz",
]
VENDOR_FILES += NIXL_VENDOR_FILES


def upload_files():
    shim = subprocess.run(["git", "-C", str(REPO), "ls-files", "--cached", "--others", "--exclude-standard",
                           "native/nvidia-shim", "native/include"],  # the shim header includes native/include (0.7)
                          capture_output=True, check=True).stdout.decode().split()
    files = sorted(set(shim))
    for d in VENDOR_DIRS:
        files += sorted(str(p.relative_to(REPO)) for p in (REPO / d).iterdir() if p.is_file())
    files += VENDOR_FILES
    return files


def _reproducible(info):
    """R37 (2), nv-stx's condition: the upload tar is reproducible byte for byte: fixed mtime, uid and gid 0, no
    owner names; only the file mode is the tree's. USTAR format (no pax timestamps); entries are added sorted."""
    info.mtime = 0
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def make_tar(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for rel in sorted(files):
            p = REPO / rel
            if p.stat().st_size < 200 and p.read_bytes().startswith(b"version https://git-lfs"):
                raise SystemExit(f"{rel} is a Git LFS pointer, not content: run git lfs pull first")
            tar.add(str(p), arcname=rel, recursive=False, filter=_reproducible)
    return buf.getvalue()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out_log")
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--timeout-s", type=int, default=2400)
    ap.add_argument("--mem-gib", type=int, default=24)
    ap.add_argument("--keep-running", action="store_true")
    ap.add_argument("--trust-first-use", action="store_true")
    ap.add_argument("--measure", action="store_true",
                    help="measurement pass only (NVSTX_QUALIFY_MEASURE=1): print UCX digests/pins, check nothing")
    ap.add_argument("--fuzz-seconds", type=int, default=600,
                    help="libFuzzer budget per target (part B3a; SEAM-10 §3.19 proposes 10 min per target per change)")
    ap.add_argument("--fetch-lib", metavar="DIR",
                    help="after the run, copy the DOCA build's shim library (build-doca, the cuObject engine included) "
                         f"to DIR/{DOCA_LIB} with DIR/{DOCA_LIB}.sha256 (S0.9 task 3 card kit); the builder's own "
                         "sha256 must match the bytes received")
    ap.add_argument("--build-release", metavar="DEST_DIR",
                    help="run tools/build_release.sh (release DOCA+cuObject library, no qualification) and fetch the "
                         "library, its build header and sha256s to DEST_DIR")
    a = ap.parse_args()

    files = upload_files()
    blob = make_tar(files)
    digest = hashlib.sha256(blob).hexdigest()
    head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                          check=True).stdout.decode().strip()
    bid = ob.make_build_id(ob.utc_now(), head, "shim-qualify")
    header = [f"# builder_qualify: build id {bid}", f"# base revision {head} plus the working tree of the files below",
              f"# upload tar sha256 {digest}, {len(files)} files, {len(blob)} bytes"]
    for rel in files:
        header.append(f"#   {hashlib.sha256((REPO / rel).read_bytes()).hexdigest()}  {rel}")

    with ob.Builder(f"wp-m0-09 shim qualification {bid}", a.keep_running, a.trust_first_use) as b:
        d = b.new_build_dir(bid)
        b.ssh(f"mkdir -p {d}/src && tar -C {d}/src -xf -", input_bytes=blob)
        remote = b.ssh(f"find {d}/src -type f | wc -l", check=False).stdout.decode().strip()
        header.append(f"# remote file count after extract: {remote}")
        prefix, enforced = ob.budget_prefix(a.timeout_s, a.mem_gib, ob.DEFAULTS["tasks_max"], b.user_systemd(),
                                            allow_no_mem_budget=True)
        header.append(f"# budget: {' '.join(prefix)} (memory budget enforced: {enforced})")
        if a.build_release:
            cmd = " ".join(prefix) + f" bash {d}/src/native/nvidia-shim/tools/build_release.sh {d}/src {d}/work {int(a.jobs)}"
        else:
            env = f"env NVSTX_FUZZ_SECONDS={int(a.fuzz_seconds)} " + ("NVSTX_QUALIFY_MEASURE=1 " if a.measure else "")
            cmd = " ".join(prefix) + f" {env}bash {d}/src/native/nvidia-shim/tools/qualify.sh {d}/src {d}/work {int(a.jobs)}"
        header.append(f"# remote command: {cmd}")
        r = b.ssh(cmd + " 2>&1", check=False, timeout=a.timeout_s + 120)
        header.append(f"# remote exit status: {r.returncode}")
        if a.build_release:
            return fetch_release(b, a, r, header, bid, head, digest, tree_sha256(files))
        if a.fetch_lib:
            header += fetch_lib(b, f"{d}/work/build-doca/{DOCA_LIB}", Path(a.fetch_lib))
    out = "\n".join(header) + "\n\n" + r.stdout.decode(errors="replace")
    Path(a.out_log).write_text(out)
    print(f"builder_qualify: exit {r.returncode}; log {a.out_log}")
    rec = record(ob.store_dir(None), bid, head, clean_tree(), a.measure, int(a.fuzz_seconds), r.returncode, out)
    print(verdict_line(rec))
    return r.returncode


DOCA_LIB = "libnvstx_nvidia_shim.so.1"


def fetch_lib(b, remote, out_dir):
    """Copies the builder's DOCA shim library to out_dir and checks the received bytes against the sha256 the builder
    computed itself, so a short or altered transfer is refused rather than staged for the card. Returns header lines;
    a missing library (the doca build did not run or failed) is reported, never an empty file."""
    want = b.ssh(f"sha256sum {remote}", check=False)
    if want.returncode != 0:
        return [f"# fetch-lib: {remote} absent on the builder (exit {want.returncode}); nothing fetched"]
    want_sha = want.stdout.decode().split()[0]
    body = b.ssh(f"cat {remote}").stdout
    got_sha = hashlib.sha256(body).hexdigest()
    if got_sha != want_sha:
        raise SystemExit(f"fetch-lib: received sha256 {got_sha} != builder's {want_sha} for {remote}")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / DOCA_LIB).write_bytes(body)
    (out_dir / f"{DOCA_LIB}.sha256").write_text(f"{got_sha}  {DOCA_LIB}\n")
    return [f"# fetch-lib: {remote} -> {out_dir / DOCA_LIB} sha256 {got_sha} ({len(body)} bytes)"]


RELEASE_LIB_RE = re.compile(r"^release-lib (/\S+)$", re.M)
RELEASE_SHA_RE = re.compile(r"^release-lib-sha256 ([0-9a-f]{64})$", re.M)


def tree_sha256(files):
    """The uploaded tree's deterministic digest (R37 (2): the upload tar carries mtimes, so it is not the tree's
    identity): SHA-256 over the sorted `<sha256>  <path>\\n` lines of every uploaded file, the listing the log header
    prints."""
    lines = "".join(f"{hashlib.sha256((REPO / rel).read_bytes()).hexdigest()}  {rel}\n" for rel in sorted(files))
    return hashlib.sha256(lines.encode()).hexdigest()


def fetch_release(b, a, r, header, bid, head, digest, tree):
    """--build-release: write the build log, fetch the library build_release.sh named (the real file behind the
    SONAME link) and check its bytes against the sha256 the builder printed. Exit non-zero, fetching nothing, when the
    build failed or did not name the library; never a partial DEST."""
    out = "\n".join(header) + "\n\n" + r.stdout.decode(errors="replace")
    dest = Path(a.build_release)
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "build-release.log").write_text(out)
    Path(a.out_log).write_text(out)
    lib, sha = RELEASE_LIB_RE.search(out), RELEASE_SHA_RE.search(out)
    if r.returncode != 0 or not lib or not sha:
        print(f"builder_qualify: release build exit {r.returncode}; no library fetched; log {a.out_log}")
        return r.returncode or 1
    data = b.ssh(f"cat -- {lib.group(1)}").stdout
    got = hashlib.sha256(data).hexdigest()
    if got != sha.group(1):
        print(f"builder_qualify: fetched library sha256 {got} differs from the builder's {sha.group(1)}")
        return 1
    (dest / "libnvstx_nvidia_shim.so.1").write_bytes(data)
    meta = {"build_id": bid, "revision": head, "clean": clean_tree(), "upload_tar_sha256": digest,
            "source_tree_sha256": tree,
            "library_sha256": got, "library_bytes": len(data),
            "vendor_pins_sha256": hashlib.sha256(VENDOR_PINS.read_bytes()).hexdigest()}
    (dest / "release.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(f"builder_qualify: release library {got} ({len(data)} bytes) -> {dest}")
    return 0


SUMMARY_RE = re.compile(r"^host=\S+ steps=([0-9]+) unexpected=([0-9]+)$", re.M)


def clean_tree():
    """True when the uploaded shim files are the commit's own (no uncommitted or untracked change under them)."""
    r = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain", "--untracked-files=all", "--",
                        "native/nvidia-shim", "native/include"], capture_output=True, text=True)
    return r.returncode == 0 and not r.stdout.strip()


def record(store, bid, head, clean, measure, fuzz_seconds, exit_status, log_text):
    """Writes <store>/qualify/<bid>/{qualify.log,runner-summary.json}: the record the build train reads to accept a
    `QUALIFY VERDICT=PASS` line (merge_queue.qualify_record_problem; S0.2, XO ruling of 13 Nov 2026). The outcome is
    pass only for a clean tree, a full (non-measurement) run of at least 600 s of fuzzing per target, exit 0 and
    qualify.sh's own summary line with zero unexpected results; NO DATA when the summary line is missing."""
    d = Path(store) / "qualify" / bid
    d.mkdir(parents=True, exist_ok=True)
    log = log_text.encode()
    (d / "qualify.log").write_bytes(log)
    m = list(SUMMARY_RE.finditer(log_text))
    steps, unexpected = (int(m[-1].group(1)), int(m[-1].group(2))) if m else (None, None)
    if steps is None:
        outcome = "nodata"
    elif clean and not measure and fuzz_seconds >= 600 and exit_status == 0 and unexpected == 0 and steps > 0:
        outcome = "pass"
    else:
        outcome = "fail"
    rec = {"build_id": bid, "revision": head, "clean": bool(clean), "measure": bool(measure),
           "fuzz_seconds": int(fuzz_seconds), "exit": exit_status, "steps": steps, "unexpected": unexpected,
           "outcome": outcome, "log_sha256": hashlib.sha256(log).hexdigest(), "native_sdk": native_sdk(log_text)}
    (d / "runner-summary.json").write_text(json.dumps(rec, indent=2) + "\n")
    return rec


PIN_LINE_RE = re.compile(r"^(doca|cuobj|nixl|ucx) *= .*$", re.M)  # qualify.sh echoes vendor-pins.toml's pin lines
TOOL_LINE_RE = re.compile(r"^(cmake version .*|g\+\+ .*|.*clang version .*)$", re.M)  # its harness-health versions
VENDOR_PINS = REPO / "native/nvidia-shim/vendor-pins.toml"


def native_sdk(log_text, pins=VENDOR_PINS):
    """The build record's `native_sdk` for a shim qualification (schemas/workspace/build-record.v1.schema.json; S0.2,
    XO ruling of 13 Nov 2026): the vendor pin file it ran against (sha256 of the committed file: the tree is clean
    for any PASS) and the pin and toolchain lines the builder itself printed. Absent values stay absent, never guessed."""
    try:
        pins_sha = hashlib.sha256(Path(pins).read_bytes()).hexdigest()
    except OSError:
        pins_sha = None
    return {"vendor_pins": str(Path(pins).relative_to(REPO)) if Path(pins).is_relative_to(REPO) else str(pins),
            "vendor_pins_sha256": pins_sha,
            "pins": sorted(set(m.group(0).strip() for m in PIN_LINE_RE.finditer(log_text))),
            "toolchain": [m.group(0).strip() for m in TOOL_LINE_RE.finditer(log_text)][:3]}


def verdict_line(rec):
    """The line a lane posts on its PR; only PASS is accepted by the train, and only with this record behind it."""
    v = {"pass": "PASS", "fail": "FAIL", "nodata": "NO_DATA"}[rec["outcome"]]
    return f"QUALIFY VERDICT={v} rev={rec['revision']} build={rec['build_id']}"


if __name__ == "__main__":
    sys.exit(main())
