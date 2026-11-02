#!/usr/bin/env python3
"""Run tools/qualify.sh on the native aarch64 builder (securedrop3-warm-build) and fetch its log.

Reuses the WP-D1-05 runner's Builder session (.claude/skills/nv-stx-dev-deploy/scripts/offcard_build.py): the SSH key
comes from SSM into a 0600 temp dir, no agent and no forwarding, strict host-key pinning, a ~/<lane>/.in-use marker,
budgets (timeout, MemoryMax, TasksMax), and the builder is stopped only when no other marker, login or build remains;
every start and stop is logged. The only things uploaded are native/nvidia-shim, native/include (the shared
convention header the shim header includes, SEAM-10 0.7) and the vendor packages
tools/make-sysroot.sh reads (no secret, D12); make-sysroot re-verifies every package on the builder.

Usage: builder_qualify.py OUT_LOG [--jobs N] [--timeout-s S] [--keep-running] [--trust-first-use]
"""
import argparse
import hashlib
import io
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


def upload_files():
    shim = subprocess.run(["git", "-C", str(REPO), "ls-files", "--cached", "--others", "--exclude-standard",
                           "native/nvidia-shim", "native/include"],  # the shim header includes native/include (0.7)
                          capture_output=True, check=True).stdout.decode().split()
    files = sorted(set(shim))
    for d in VENDOR_DIRS:
        files += sorted(str(p.relative_to(REPO)) for p in (REPO / d).iterdir() if p.is_file())
    files += VENDOR_FILES
    return files


def make_tar(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for rel in files:
            p = REPO / rel
            if p.stat().st_size < 200 and p.read_bytes().startswith(b"version https://git-lfs"):
                raise SystemExit(f"{rel} is a Git LFS pointer, not content: run git lfs pull first")
            tar.add(str(p), arcname=rel, recursive=False)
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
        env = f"env NVSTX_FUZZ_SECONDS={int(a.fuzz_seconds)} " + ("NVSTX_QUALIFY_MEASURE=1 " if a.measure else "")
        cmd = " ".join(prefix) + f" {env}bash {d}/src/native/nvidia-shim/tools/qualify.sh {d}/src {d}/work {int(a.jobs)}"
        header.append(f"# remote command: {cmd}")
        r = b.ssh(cmd + " 2>&1", check=False, timeout=a.timeout_s + 120)
        header.append(f"# remote exit status: {r.returncode}")
    out = "\n".join(header) + "\n\n" + r.stdout.decode(errors="replace")
    Path(a.out_log).write_text(out)
    print(f"builder_qualify: exit {r.returncode}; log {a.out_log}")
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
