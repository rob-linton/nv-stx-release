#!/usr/bin/env python3
"""The stub world of `tests/scenarios/tests/d37_minio_session.rs` (lane nv-stx2, 5 November 2026). Stdlib only.

    stubworld.py build DIR OPTIONS_JSON   writes a bed: config, register, pins, the stub hosts `card` and `fsp01`
    stubworld.py tool HOST NAME ARGS...   one stub tool (the hosts' bin/ entries exec this)
    stubworld.py guard run|thermal-clear --def FILE   the stub card-guard (staged on the card by the driver)
    stubworld.py wrapper ARGS...          the stub minio-guarded.sh (staged in its place)
    stubworld.py glue ARGS...             the stub warp_glue.py (staged in its place on fsp01)
    stubworld.py ssm push|list|delete ... the stub SsmSecrets tool

The driver (`tests/benchmarks/d36-raw-s3/t1/card/minio_session.py`) runs under its local runner: every host is
`bash -s` here with PATH=<stub>/<host>/bin first, HOME=<stub>/<host>/home and $R=<stub>/<host>/root. Every stub tool
appends its host, name and argv to <stub>/shared/argv.jsonl (never its stdin or environment), so a test can assert
that nothing ran, and that no secret reached an argv. Injections are keys of <stub>/shared/modes.json, read on each
call, and build options. This file is test tooling: it never touches a real card, host, SSM parameter or network.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time

HERE = os.path.abspath(__file__)
MIB = 1 << 20
CARD_SF, HOST_SF, PORT, IFACE = "10.99.98.2", "10.99.98.1", 9000, "enp3s0f0s0"
MGMT = ["10.99.100.2", "10.99.1.2"]
FSP01_FILTER = """-P INPUT ACCEPT
-P FORWARD DROP
-P OUTPUT ACCEPT
-N DOCKER
-N DOCKER-BRIDGE
-N DOCKER-CT
-N DOCKER-FORWARD
-N DOCKER-INTERNAL
-N DOCKER-USER
-N LIBVIRT_FWI
-N LIBVIRT_FWO
-N LIBVIRT_FWX
-N LIBVIRT_INP
-A INPUT -j LIBVIRT_INP
-A INPUT -i wg0 -j ACCEPT
-A FORWARD -j DOCKER-USER
-A FORWARD -j DOCKER-FORWARD
-A FORWARD -j LIBVIRT_FWX
-A FORWARD -j LIBVIRT_FWI
-A FORWARD -j LIBVIRT_FWO
-A DOCKER ! -i docker0 -o docker0 -j DROP
-A DOCKER-BRIDGE -o docker0 -j DOCKER
-A DOCKER-CT -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A DOCKER-FORWARD -j DOCKER-CT
-A DOCKER-FORWARD -j DOCKER-INTERNAL
-A DOCKER-FORWARD -j DOCKER-BRIDGE
-A DOCKER-FORWARD -i docker0 -j ACCEPT
-A LIBVIRT_FWI -d 192.168.122.0/24 -o virbr0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A LIBVIRT_FWI -o virbr0 -j REJECT --reject-with icmp-port-unreachable
-A LIBVIRT_FWO -s 192.168.122.0/24 -i virbr0 -j ACCEPT
-A LIBVIRT_FWO -i virbr0 -j REJECT --reject-with icmp-port-unreachable
-A LIBVIRT_FWX -i virbr0 -o virbr0 -j ACCEPT
"""
FPR = "SHA256:" + "A" * 43
OVERHEAD = 1.05
SOURCES = ["kernel-log", "nvme-smart-log", "pressure", "devlink", "units", "temperatures"]
# the card's own listeners before the session (sshd on the wildcard, the resolver on loopback): the driver's `ss`
# baseline, never judged; pid 1 exists on every host, so the stub `ss` keeps printing them
BASELINE = ["LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))",
            "LISTEN 0 4096 [::]:22 [::]:* users:((\"sshd\",pid=1,fd=4))",
            "LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=1,fd=14))"]
LIMITS = ("Limit                     Soft Limit           Hard Limit           Units\n"
          "Max processes             127535               127535               processes\n"
          "Max open files            {soft}                 {hard}              files\n")


def shared():
    return os.path.join(os.path.dirname(os.environ["MINIO_G1_STUB"]), "shared")


def modes():
    try:
        with open(os.path.join(shared(), "modes.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def log(host, name, argv):
    with open(os.path.join(shared(), "argv.jsonl"), "a") as f:
        f.write(json.dumps({"host": host, "tool": name, "argv": argv, "t": time.time()}) + "\n")


def write(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode is not None:
        os.chmod(path, mode)


def exe(path, body):
    write(path, body, 0o755)


def sha256(path):
    import hashlib
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def update_counters(path, change):
    """Rewrites a stub counter file as one step: under an exclusive lock (concurrent stub clients add in turn, never
    losing a count) and through a temporary file renamed over it, so a reader (the driver's grep) sees the old or the
    new text, never a truncated file, and a client SIGTERMed mid-update (an injected pull-back or abort) leaves the old
    text in place. The d37 train flake of 22 Nov (u2296): an in-place rewrite killed between its truncate and its write
    left /proc/net/dev empty, and the driver stopped on `tier.netdev` (rc 1, no line) instead of the injected check."""
    import fcntl
    with open(os.path.join(shared(), "counters.lock"), "a") as lk:  # the stub's own dir, outside the fake roots
        fcntl.flock(lk, fcntl.LOCK_EX)
        old = open(path).read() if os.path.exists(path) else None
        tmp = f"{path}.tmp-{os.getpid()}"
        with open(tmp, "w") as f:
            f.write(change(old))
        os.replace(tmp, path)


def netdev_add(rx=0, tx=0):
    """The card's /proc/net/dev SF line: the stub clients add what they moved (the driver's oracle reads it)."""
    p = os.path.join(shared(), "..", "card", "root", "proc", "net", "dev")

    def change(text):
        out = []
        for ln in text.splitlines():
            if ln.strip().startswith(IFACE + ":"):
                cols = ln.split(":", 1)[1].split()
                cols[0] = str(int(cols[0]) + int(rx))
                cols[8] = str(int(cols[8]) + int(tx))
                ln = f"  {IFACE}: " + " ".join(cols)
            out.append(ln)
        return "\n".join(out) + "\n"

    update_counters(p, change)


def rdma_add(rx=0, tx=0):
    """The card SF's vport_rdma (rx, tx) byte counters `ethtool -S` prints: the stub fio adds the NVMe-oF bytes."""
    p = os.path.join(shared(), "rdma.txt")
    got = []

    def change(text):
        r, t = (int(x) for x in text.split()) if text is not None else (1000, 2000)
        got.append((r + int(rx), t + int(tx)))
        return f"{r + int(rx)} {t + int(tx)}\n"

    update_counters(p, change)
    return got[0]


def disk_add(read_b=0, write_b=0):
    """The card data device's sysfs `stat` head (fields 3 and 7, sectors): the stub clients add what the disk moved."""
    p = os.path.join(shared(), "..", "card", "root", "sys", "block", "nvme1n1", "stat")

    def change(text):
        cols = text.split()
        cols[2] = str(int(cols[2]) + int(read_b) // 512)
        cols[6] = str(int(cols[6]) + int(write_b) // 512)
        return "  " + " ".join(cols) + "\n"

    update_counters(p, change)


def proc_io_path(role):
    """The card's /proc/<pid>/io of an nv-stx arm role (the stub wrapper writes them), or None without an arm."""
    try:
        with open(os.path.join(shared(), "proc-io-pids.json")) as f:
            pid = json.load(f)[role]
    except (OSError, ValueError, KeyError):
        return None
    return os.path.join(shared(), "..", "card", "root", "proc", str(pid), "io")


def proc_io_write(role, read_b, write_b):
    p = proc_io_path(role)
    if p:
        write(p, f"rchar: 0\nwchar: 0\nsyscr: 0\nsyscw: 0\nread_bytes: {int(read_b)}\nwrite_bytes: {int(write_b)}\n"
              "cancelled_write_bytes: 0\n")


def proc_io_add(role, read_b=0, write_b=0):
    """R4: what a stub client's window moved through an arm process's /proc/<pid>/io (a role without the file: none)."""
    p = proc_io_path(role)
    if not p or not os.path.exists(p):
        return
    with open(p) as f:
        v = dict(ln.split(": ", 1) for ln in f.read().splitlines() if ": " in ln)
    proc_io_write(role, int(v["read_bytes"]) + int(read_b), int(v["write_bytes"]) + int(write_b))


def bump(name):
    """A shared counter (how many times the stub glue ran): returns the new value."""
    p = os.path.join(shared(), name)
    try:
        with open(p) as f:
            n = int(f.read().strip() or 0)
    except (OSError, ValueError):
        n = 0
    write(p, f"{n + 1}\n")
    return n + 1


def count(name):
    try:
        with open(os.path.join(shared(), name)) as f:
            return int(f.read().strip() or 0)
    except (OSError, ValueError):
        return 0


# the card's processes the receive-side sampler finds (pid, comm, [(tid, thread comm, processor, utime, stime)]): PIDs
# above the kernel's pid_max (4194304), so no real process's /proc/<pid>/io the stub wrapper writes can share one
NETCPU_PROCS = [(4194401, "tikv-server", [(4194401, "tikv-server", 1, 10, 5), (4194402, "raftstore-0", 3, 7, 3)]),
                (4194410, "iperf3", [(4194410, "iperf3", 2, 20, 9)]),
                (4194420, "kworker/0:1H-nvme-wq", [(4194420, "kworker/0:1H-nvme-wq", 0, 0, 4)]),
                (4194430, "sshd", [(4194430, "sshd", 0, 1, 1)])]


def netcpu_root(cr):
    """The files the receive-side sampler (`card_netcpu`) reads under the card's $R: 8 cpus in /proc/stat and
    /proc/softirqs, /proc/uptime, /proc/interrupts with two lines of the SF's PF (mlx5_comp0, mlx5_sf3) and one that is
    not (arch_timer), their affinity files, the SF's device link (an auxiliary device under the PCI parent) and the
    threads of NETCPU_PROCS (sshd's must not be read). Static: the session tests check what is read, the digest test
    the arithmetic."""
    cpus = range(8)
    write(os.path.join(cr, "proc", "stat"), "cpu  800 0 400 6400 0 80 320 0 0 0\n"
          + "".join(f"cpu{i} 100 0 50 800 0 10 40 0 0 0\n" for i in cpus) + "intr 12345\nctxt 678\n")
    write(os.path.join(cr, "proc", "softirqs"), " " * 20 + "".join(f"CPU{i:<11}" for i in cpus) + "\n"
          + "          HI:" + "".join(f"{0:>11}" for _ in cpus) + "\n"
          + "      NET_RX:" + "".join(f"{1000 * (i + 1):>11}" for i in cpus) + "\n")
    write(os.path.join(cr, "proc", "uptime"), "12345.67 98765.43\n")
    hdr = " " * 11 + "".join(f"CPU{i:<7}" for i in cpus) + "\n"
    counts = lambda base: "".join(f"{base + i:>10}" for i in cpus)  # noqa: E731
    write(os.path.join(cr, "proc", "interrupts"), hdr
          + f" 11:{counts(5)}     GICv3  27 Level     arch_timer\n"
          + f" 45:{counts(100)}   ITS-MSI 1572864 Edge      mlx5_comp0@pci:0000:03:00.0\n"
          + f" 46:{counts(200)}   ITS-MSI 1572865 Edge      mlx5_sf3@pci:0000:03:00.0\n")
    for n, aff, eff in ((11, "0-7", "0"), (45, "0-7", "1"), (46, "0-7", "3")):
        write(os.path.join(cr, "proc", "irq", str(n), "smp_affinity_list"), aff + "\n")
        write(os.path.join(cr, "proc", "irq", str(n), "effective_affinity_list"), eff + "\n")
    os.makedirs(os.path.join(cr, "sys", "devices", "pci0000:00", "0000:03:00.0", "mlx5_core.sf.2"), exist_ok=True)
    os.makedirs(os.path.join(cr, "sys", "class", "net", IFACE), exist_ok=True)
    os.symlink("../../../devices/pci0000:00/0000:03:00.0/mlx5_core.sf.2",
               os.path.join(cr, "sys", "class", "net", IFACE, "device"))
    for pid, comm, threads in NETCPU_PROCS:
        write(os.path.join(cr, "proc", str(pid), "comm"), comm + "\n")
        for tid, tcomm, cpu, ut, st in threads:
            f = [str(tid), f"({tcomm})", "S"] + ["0"] * 49
            f[13], f[14], f[38] = str(ut), str(st), str(cpu)
            write(os.path.join(cr, "proc", str(pid), "task", str(tid), "comm"), tcomm + "\n")
            write(os.path.join(cr, "proc", str(pid), "task", str(tid), "stat"), " ".join(f) + "\n")
            # schedstat: on-cpu ns, run-queue wait ns, timeslices (static, as the stat ticks)
            write(os.path.join(cr, "proc", str(pid), "task", str(tid), "schedstat"),
                  f"{(ut + st) * 10_000_000} {tid % 100 * 1000} {ut + st}\n")


# ---------------------------------------------------------------------------------------------------------- build
def build(d, opts):
    o = json.loads(opts)
    stub = os.path.join(d, "stub")
    sh = os.path.join(stub, "shared")
    os.makedirs(sh, exist_ok=True)
    write(os.path.join(sh, "modes.json"), json.dumps(o.get("modes", {})))
    write(os.path.join(sh, "argv.jsonl"), "")
    write(os.path.join(sh, "card-listen.txt"), "".join(r + "\n" for r in BASELINE))
    if o.get("kingston_watcher"):
        # `exit` or `held` from the start: every Kingston loop on fsp01 dies at its first sleep (one reading)
        write(os.path.join(sh, "kingston-watcher"), o["kingston_watcher"])
    if o.get("snapshot_dirty_end"):
        write(os.path.join(sh, "snapshot-dirty-end"), "1\n")
    for host, tools in (("card", ["nproc", "systemctl", "findmnt", "ntpq", "pgrep", "ss", "sudo", "nvme", "rdma",
                                  "ovs-vsctl", "journalctl", "ssh-keygen", "curl", "iperf3", "ip", "ethtool", "dd",
                                  "sync"]),
                        ("fsp01", ["ss", "curl", "iperf3", "ip", "sleep", "sudo", "getent"])):
        for t in tools:
            exe(os.path.join(stub, host, "bin", t), f"#!/bin/sh\nexec python3 -I '{HERE}' tool {host} {t} \"$@\"\n")
        os.makedirs(os.path.join(stub, host, "home"), exist_ok=True)
    mnt = os.path.join(d, "mnt")
    os.makedirs(mnt, exist_ok=True)
    if o.get("known_file", True):
        write(os.path.join(mnt, ".nvmeof-write-test"), "known\n")
    cr = os.path.join(stub, "card", "root")
    # `ramp_cores` n: the operator's core-count ramp (9 Nov 2026): nr_cpus gone from the boot line and grub, all 16
    # cores present, cpu0..cpu<n-1> online (bf3-cpu-limit still boots at 8)
    ramp = o.get("ramp_cores")
    lim = "" if ramp else " nr_cpus=8"
    write(os.path.join(cr, "proc", "cmdline"), f"BOOT_IMAGE=/vmlinuz root=/dev/nvme0n1p2{lim} quiet\n")
    write(os.path.join(cr, "etc", "default", "grub"), f'GRUB_CMDLINE_LINUX="{lim.strip()}"\n')
    write(os.path.join(cr, "boot", "grub", "grub.cfg"), f"linux /vmlinuz{lim}\n")
    # root 0600 on the card: a plain read is refused, only the stub sudo below reads it
    os.chmod(os.path.join(cr, "boot", "grub", "grub.cfg"), 0)
    for k in ("possible", "present", "online"):
        cpus = "0-7" if not ramp else (f"0-{ramp - 1}" if k == "online" else "0-15")
        write(os.path.join(cr, "sys", "devices", "system", "cpu", k), cpus + "\n")
    write(os.path.join(cr, "etc", "default", "bf3-cpu-limit"), "BF3_ONLINE_CPUS=8\n")
    write(os.path.join(cr, "proc", "sys", "kernel", "random", "boot_id"), "3f1e0c56-0000-4000-8000-000000000001\n")
    write(os.path.join(cr, "proc", "net", "dev"), "Inter-|   Receive |  Transmit\n face |bytes packets\n"
          f"  {IFACE}: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n")
    # the write-back settle gate's read: quiet by default; `writeback_kb` keeps Dirty+Writeback over its 64 MiB bar
    write(os.path.join(cr, "proc", "meminfo"), "MemTotal:       16000000 kB\n"
          f"Dirty:          {o.get('writeback_kb', 120)} kB\nWriteback:      0 kB\n")
    write(os.path.join(cr, "proc", "self", "limits"), LIMITS.format(soft=1024, hard=o.get("card_nofile_hard",
                                                                                           1048576)))
    write(os.path.join(cr, "etc", "ssh", "ssh_host_ed25519_key.pub"), f"256 {FPR} root@card (ED25519)\n")
    # Addendum D: the iperf3 launcher's exec target (D4, X5), and the data device as a native-multipath head with
    # one path device (D1, H22: what stage A records from sysfs)
    write(os.path.join(cr, "usr", "bin", "iperf3"), "stub iperf3 exec target\n")
    write(os.path.join(cr, "sys", "block", "nvme1n1", "queue", "iostats"), "1\n")
    write(os.path.join(cr, "sys", "block", "nvme1n1", "stat"), "  100 0 800 10 200 0 1600 20 0 30 30 0 0 0 0 0 0\n")
    write(os.path.join(cr, "sys", "class", "nvme", "nvme1", "nvme1c1n1", "stat"),
          "  100 0 800 10 200 0 1600 20 0 30 30 0 0 0 0 0 0\n")
    netcpu_root(cr)
    if o.get("marker_pending"):
        write(os.path.join(stub, "card", "home", ".local", "state", "nv-stx-card-guard", "thermal-abort.json"), "{}")
    # the boot log: benign XFS and NVMe lines of a normal boot (mount, queues; an nvme0 line the data-device rule
    # must not read as the pool), plus a pool event before the session (`klog_boot`: "xfs" or "reset")
    boot = ("1730790000.000000 card kernel: nvme nvme0: 8/0/0 default/read/poll queues\n"
            "1730790001.000000 card kernel: nvme nvme1: creating 8 I/O queues.\n"
            "1730790002.000000 card kernel: XFS (nvme1n1): Mounting V5 Filesystem\n"
            "1730790003.000000 card kernel: XFS (nvme1n1): Ending clean mount\n"
            "1730790004.000000 card kernel: nvme nvme0: I/O 3 QID 1 timeout, reset controller\n")
    events = {"xfs": "card kernel: XFS (nvme1n1): metadata I/O error in \"xfs_buf_ioend\" at daddr 0x10\n",
              "reset": "card kernel: nvme nvme1: I/O 7 QID 2 timeout, reset controller\n"}
    if o.get("klog_boot"):
        boot += "1730790005.000000 " + events[o["klog_boot"]]
    write(os.path.join(sh, "klog.txt"), boot)
    # a pool event during the session (`klog_xfs`: an XFS error; `klog_reset`: an NVMe-oF reset), visible to the
    # journal once the first guarded run has a result
    late = "".join("1730800000.000000 " + events[k] for k, opt in (("xfs", "klog_xfs"), ("reset", "klog_reset"))
                   if o.get(opt))
    write(os.path.join(sh, "klog-late.txt"), late)
    if o.get("card_hold"):
        write(os.path.join(stub, "card", "home", ".local", "state", "nv-stx-d37", "pool-hold.json"),
              '{"session_id": "earlier"}\n')
    tools = os.path.join(stub, "card", "tools")
    # snapshot.sh as the real one decides: dirty while a `~/nv-stx-run-*` scratch dir exists (`scratch:1`, with the
    # session's `<mount>/minio`), clean otherwise; `snapshot_dirty_end` keeps it dirty after the first guarded run
    exe(os.path.join(tools, "snapshot.sh"),
        "#!/bin/sh\nS=$MINIO_G1_STUB/../shared\n"
        "if ls -d \"$HOME\"/nv-stx-run-* > /dev/null 2>&1 || { [ -e \"$S/snapshot-dirty-end\" ] && "
        "[ -n \"$(ls \"$S/results\" 2> /dev/null)\" ]; }; then\n"
        "  echo '{\"verdict\": \"dirty\", \"reasons\": [\"scratch:1\", \"mount-root-extra:minio\"]}'; exit 4\nfi\n"
        "echo '{\"verdict\": \"clean\", \"reasons\": []}'\n")
    # t2-precheck.sh: the real output's shape (two smart-log reads, `idle_rate`); T1 time grows by `t1_growth` s
    # (default 1, the M4 boundary, so every full session is its PRESERVE)
    g = o.get("t1_growth", 1)
    t2 = {"schema": "nv-stx.m0.card-window.t2-precheck.v1", "elapsed_s": 60.0, "t2_time": [100, 100],
          "idle_rate": 0.0, "first": {"epoch_s": 1.0, "smart": {"thm_temp1_total_time": 500,
                                                               "thm_temp2_total_time": 100, "warning_temp_time": 7}},
          "second": {"epoch_s": 61.0, "smart": {"thm_temp1_total_time": 500 + g, "thm_temp2_total_time": 100,
                                                "warning_temp_time": 7}}}
    if o.get("t2_broken"):
        t2 = {"error": "smart-log read 1 failed"}
    exe(os.path.join(tools, "t2-precheck.sh"), f"#!/bin/sh\necho '{json.dumps(t2)}'\n")
    stage = os.path.join(stub, "card", "stage")
    exe(os.path.join(stage, "minio-guarded.sh"), f"#!/bin/sh\nexec python3 -I '{HERE}' wrapper \"$@\"\n")
    exe(os.path.join(stage, "objcheck.py"), "import json, sys\nprint(json.dumps({'ok': True, 'op': sys.argv[1]}))\n")
    # the iperf3 launcher: writes its PID (the stub server's, after exec) to $1, as the driver's does for /usr/bin
    exe(os.path.join(stage, "iperf3-pid"),
        f"#!/bin/sh\necho $$ > \"$1\" || exit 3\nshift\nexec python3 -I '{HERE}' tool card iperf3 \"$@\"\n")
    parity = o.get("config", {}).get("parity", 2)
    exe(os.path.join(stage, "minio-baseline.sh"), f"#!/bin/sh\necho '{{\"standardSCParity\":{parity}}}'\n")
    fr = os.path.join(stub, "fsp01", "root")
    write(os.path.join(fr, "proc", "sys", "net", "ipv4", "ip_forward"), o.get("host_ip_forward", "0") + "\n")
    write(os.path.join(fr, "proc", "sys", "net", "ipv6", "conf", "all", "forwarding"),
          o.get("host_ip6_forward", "0") + "\n")
    # what `sudo -n iptables -S` prints on fsp01 (the stub sudo below reads it); the default's FORWARD side is the shape
    # read on fsp01 on 6 Nov 2026 (docker + libvirt chains, policy DROP, every ACCEPT bound to docker0 or virbr0), plus
    # an INPUT ACCEPT that the FORWARD walk must not judge
    write(os.path.join(sh, "iptables-forward.txt"), o.get("host_forward_rules", FSP01_FILTER) + o.get("host_forward_extra", ""))
    write(os.path.join(fr, "proc", "self", "limits"), LIMITS.format(soft=1024, hard=o.get("host_nofile_hard",
                                                                                           1048576)))
    kh = os.path.join(fr, "sys", "class", "nvme", "nvme0")
    write(os.path.join(kh, "model"), o.get("kingston_model", "KINGSTON SNV3S1000G") + "                     \n")
    hot = 78_000 if o.get("kingston_start_hot") else 40_000
    for f, v in (("temp1_input", hot), ("temp1_crit", o.get("kingston_crit", 79_850)), ("temp1_max", 74_850),
                 ("temp1_alarm", 0)):
        write(os.path.join(kh, "hwmon0", f), f"{v}\n")
    write(os.path.join(fr, "sys", "class", "nvme", "nvme1", "model"), "CT2000E100SSD8\n")
    pyexec = "import subprocess, sys\nsys.exit(subprocess.call([sys.executable, '-I', '{}', '{}', *sys.argv[1:]]))\n"
    exe(os.path.join(stub, "fsp01", "stage", "warp_glue.py"), pyexec.format(HERE, "glue"))
    # Addendum D: the staged warp answers `put|get --help` (D2, X12); stage A's fio on the card (D1, X11)
    exe(os.path.join(stub, "fsp01", "stage", "warp"), f"#!/bin/sh\nexec python3 -I '{HERE}' tool fsp01 warp \"$@\"\n")
    exe(os.path.join(stage, "fio"), f"#!/bin/sh\nexec python3 -I '{HERE}' tool card fio \"$@\"\n")
    # the local side: pinned dummies, the stub card-guard and its build record, the stub SSM tool
    b = os.path.join(d, "bin")
    for n in ("minio-arm64", "mc-arm64", "warp-amd64"):
        exe(os.path.join(b, n), f"#!/bin/sh\necho {n}\n")
    exe(os.path.join(b, "mc-amd64"), f"#!/bin/sh\nexec python3 -I '{HERE}' tool fsp01 mc \"$@\"\n")
    exe(os.path.join(b, "card-guard"), f"#!/bin/sh\nexec python3 -I '{HERE}' guard \"$@\"\n")
    exe(os.path.join(b, "ssm-secrets.py"), pyexec.format(HERE, "ssm"))
    # the parameter store holds another session's parameter under the same prefix (the teardown must leave it), and
    # with `ssm_same_exists` one with this session's own name (the driver must refuse to touch it)
    pstore = os.path.join(sh, "ssm", "nottracked", "nv-stx")
    for n, opt in (("minio-bf3-session-earlier.txt", True), ("minio-bf3-session-g1-test.txt",
                                                            o.get("ssm_same_exists", False))):
        if opt:
            write(os.path.join(pstore, n), "MINIO_ROOT_USER=earlier\nMINIO_ROOT_PASSWORD=EarlierNotOurs000\n", 0o600)
    pins = {"minio arm64": sha256(os.path.join(b, "minio-arm64")), "mc arm64": sha256(os.path.join(b, "mc-arm64")),
            "mc amd64": sha256(os.path.join(b, "mc-amd64")), "warp amd64": sha256(os.path.join(b, "warp-amd64"))}
    if o.get("pins_bad"):
        pins["warp amd64"] = "0" * 64
    write(os.path.join(d, "pins.json"), json.dumps(pins))
    rec = {"profile": "release", "artifact_kind": "example", "package": "nv-stx-testkit",
           "target": "aarch64-unknown-linux-gnu",
           "binary": {"sha256": "0" * 64 if o.get("record_bad") else sha256(os.path.join(b, "card-guard"))}}
    write(os.path.join(d, "card-guard.record.json"), json.dumps(rec))
    q4 = "Operator answers, terminal /blockers, 2026-11-05 18:33"
    row_extra = o.get("row_extra", "")
    reg = {"with-row": f"| 2026-11-05 | nv-stx2 | R07-S1 (R07, q1) | session g1-test; {q4}{row_extra} | teardown | - |\n",
           "no-row": "| 2026-11-05 | nv-stx2 | R07-S2 (R07, q1) | another session | teardown | - |\n",
           "no-q4": "| 2026-11-05 | nv-stx2 | R07-S1 (R07, q1) | session g1-test; no ruling | teardown | - |\n"}
    write(os.path.join(d, "register.md"), "# register\n\n" + reg[o.get("register", "with-row")])
    c = {"schema": "nv-stx.d37.minio-g1-session.v1", "session_id": "g1-test", "register_row": "R07-S1",
         "register": os.path.join(d, "register.md"), "operator_ruling_ref": q4, "outbox": os.path.join(d, "outbox"),
         "ssh_config": os.path.join(d, "ssh_config"), "card_host_keys": [FPR], "sf_card_ip": CARD_SF,
         "sf_host_ip": HOST_SF, "sf_iface": IFACE, "mgmt_card_ips": MGMT, "port": PORT, "mount": mnt,
         "data_device": "nvme1n1", "card_user": "ubuntu", "card_group": "ubuntu",
         "minio_arm64": os.path.join(b, "minio-arm64"), "mc_arm64": os.path.join(b, "mc-arm64"),
         "mc_amd64": os.path.join(b, "mc-amd64"), "warp_amd64": os.path.join(b, "warp-amd64"),
         "card_guard": os.path.join(b, "card-guard"), "card_guard_record": os.path.join(d, "card-guard.record.json"),
         "ssm_prefix": "/nottracked/nv-stx", "thermal_margin_c": 2, "host_watch_model": "KINGSTON SNV3S1000G",
         "profile": "rehearsal", "parity": parity, "card_sudo": "all",
         "tiers": [{"name": "t1", "op": "put", "sizes": [1048576], "concurrency": [4], "window_s": 1, "windows": 2,
                    "warmup_s": 0}],
         "iperf_streams": 4, "iperf_seconds": 1, "grace_s": 6, "wrapper_grace_s": 2, "clear_wait_s": 0,
         "heartbeat_every_s": 0.5, "heartbeat_timeout_s": 2, "live_every_s": 1,
         "local_tmp": os.path.join(d, "tmp"), "pool_hold": os.path.join(d, "pool-hold.json"),
         "ssm_tool": os.path.join(b, "ssm-secrets.py"), "pins_file": os.path.join(d, "pins.json")}
    if o.get("fio"):
        # stage A on (D1): a pinned dummy fio on the workstation; the card runs the stub `fio` staged in its place
        exe(os.path.join(b, "fio"), "#!/bin/sh\necho fio-dummy\n")
        c.update({"fio": os.path.join(b, "fio"), "fio_sha256": sha256(os.path.join(b, "fio"))})
    write(os.path.join(fr, "etc", "hosts"), "127.0.0.1 localhost\n" + o.get("hosts_extra", "")
          + ("::1 ip6-localhost" if o.get("hosts_no_eol") else ""))  # H2: a last line with no newline
    if o.get("arm") == "nvstx":
        nvstx_build(d, o, c, b, stage, sh)
    if o.get("s3load"):
        # RDMA R4: the s3-load client in place of warp (a pinned stub that prints one window and a summary)
        exe(os.path.join(b, "s3-load-amd64"), f"#!/bin/sh\nexec python3 -I '{HERE}' tool fsp01 s3load \"$@\"\n")
        c.update({"client": "s3load", "s3load_amd64": os.path.join(b, "s3-load-amd64"),
                  "s3load_sha256": sha256(os.path.join(b, "s3-load-amd64"))})
    os.makedirs(c["local_tmp"], exist_ok=True)
    if o.get("local_tmp_exists"):
        # a directory of the same name that this session did not create: refused, and never removed
        write(os.path.join(c["local_tmp"], "nv-stx-minio-g1-g1-test", "sentinel"), "not this session's\n")
    for k, v in o.get("config", {}).items():
        if v is None:
            c.pop(k, None)
        else:
            c[k] = v
    if o.get("pool_hold"):
        write(c["pool_hold"], json.dumps({"why": "an earlier session"}))
    write(os.path.join(d, "config.json"), json.dumps(c, indent=1))


NVSTX_NAME = "g1-test.nvstx.internal"
NVSTX_SSM = "/nottracked/nv-stx/bed/dev-t1"
NVSTX_SECRET_VALUES = {"s3-credential-seal-1": "a1" * 32, "cp019-token-root-1": "b2" * 32,
                       "s3-test-secret-1": "StubS3TestSecretValue0000000000000000000"}
NVSTX_KEY_ID = "NXSTUBKEYID000000000"


def nvstx_build(d, o, c, b, stage, sh):
    """The nv-stx arm's bed (`arm: nvstx`): the config's arm keys (the MinIO keys removed), dummy binaries with release
    aarch64 bin records, pinned stand-ins for PD and TiKV (the pins file names them), the bed tools, the three bed
    secrets in the stub parameter store, an R07-S2 register row, and the stub wrapper, launcher and bed-meta staged in
    place of the real ones on the card."""
    for k in ("minio_arm64", "mc_arm64", "mc_amd64"):
        c.pop(k, None)
    for n in ("nv-stx-lb", "nv-stx-storage", "pd-server", "tikv-server"):
        exe(os.path.join(b, n), f"#!/bin/sh\necho {n}\n")
    for role in ("lb", "storage"):
        rec = {"profile": "release", "artifact_kind": "bin", "package": f"nv-stx-{role}",
               "target": "aarch64-unknown-linux-gnu", "features": ["bed-file-identity", "generic"],
               "binary": {"sha256": sha256(os.path.join(b, f"nv-stx-{role}"))}}
        write(os.path.join(d, f"{role}.record.json"), json.dumps(rec))
    tools = os.path.join(b, "bed-tools")
    for t in ("bed-seed-credential", "bed-seed-bucket", "bed-meta-probe", "bed-pool-init", "bed-admission-fixtures"):
        exe(os.path.join(tools, t), f"#!/bin/sh\necho {t}\n")
    pins = json.load(open(os.path.join(d, "pins.json")))
    pins["pd arm64"] = sha256(os.path.join(b, "pd-server"))
    pins["tikv arm64"] = "0" * 64 if o.get("nvstx_pin_bad") else sha256(os.path.join(b, "tikv-server"))
    write(os.path.join(d, "pins.json"), json.dumps(pins))
    store = os.path.join(sh, "ssm", NVSTX_SSM.strip("/"))
    for n, v in NVSTX_SECRET_VALUES.items():
        write(os.path.join(store, n), v + "\n", 0o600)
    q4 = "Operator answers, terminal /blockers, 2026-11-05 18:33"
    write(os.path.join(d, "register.md"),
          f"# register\n\n| 2026-11-06 | nv-stx2 | R07-S2 (R07, q1) | session g1-test; {q4} | teardown | - |\n")
    c.update({"arm": "nvstx", "register_row": "R07-S2", "lb_arm64": os.path.join(b, "nv-stx-lb"),
              "lb_record": os.path.join(d, "lb.record.json"), "storage_arm64": os.path.join(b, "nv-stx-storage"),
              "storage_record": os.path.join(d, "storage.record.json"), "bed_tools_arm64": tools,
              "pd_arm64": os.path.join(b, "pd-server"), "tikv_arm64": os.path.join(b, "tikv-server"),
              "s3_name": NVSTX_NAME, "nvstx_ssm_prefix": NVSTX_SSM})
    exe(os.path.join(stage, "nvstx-guarded.sh"), f"#!/bin/sh\nexec python3 -I '{HERE}' nvstx-wrapper \"$@\"\n")
    exe(os.path.join(stage, "nvstx-launcher.sh"), f"#!/bin/sh\nexec python3 -I '{HERE}' launcher \"$@\"\n")
    write(os.path.join(stage, "bed-meta.py"), "import subprocess, sys\n"
          f"sys.exit(subprocess.call([sys.executable, '-I', '{HERE}', 'bedmeta', *sys.argv[1:]]))\n")


# ---------------------------------------------------------------------------------------------------------- tools
def tool(host, name, argv):
    log(host, name, argv)
    m = modes()
    if name == "nproc":
        print(m.get("nproc", 8))
    elif name == "sync":
        # the settle gate's `sync` (minio_session.py wb_script): the card's own, never the test host's; under three
        # overlapping gates (u238, 18 Nov 2026) every settle timed out at its 240 s script bound and the tier went NoData
        return 0
    elif name == "systemctl":
        if m.get("limit_missing") and "bf3-cpu-limit" in argv:
            print("disabled" if argv[0] == "is-enabled" else "inactive")
            return 1
        print("enabled" if argv[0] == "is-enabled" else "active")
    elif name == "findmnt":
        print("/dev/nvme1n1 xfs" if "SOURCE,FSTYPE" in argv else "/dev/nvme1n1")
    elif name == "ntpq":
        print("leap=00, stratum=3, peer=4242, refid=x" if "rv" in argv else f"*{HOST_SF} .GPS. 1 u 1 64 377 0.1")
    elif name == "pgrep":
        # H1: a server of the nv-stx arm that survives every stop (an NVMe-oF D state), seen by name only
        # (the teardown's check, `-u <uid>`; step 2's stale-server check has no -u and still reads none)
        if host == "card" and modes().get("nvstx_survivor") and "-u" in argv \
                and any("nv-stx-storage" in a for a in argv):
            print("4242")
    elif name == "ss":
        if "state" in argv and "established" in argv:
            return 0
        port = next((a.split(":")[-1] for a in argv if a.startswith("sport")), None)
        rows = []
        # `-u` (UDP) reads the card's UDP sockets, empty unless a stub MinIO opened one (mode udp_row); TCP otherwise
        udp = any(a.startswith("-") and "u" in a for a in argv)
        path = os.path.join(shared(), "card-udp.txt" if udp else "card-listen.txt")
        if host == "card" and os.path.exists(path):
            with open(path) as f:
                rows = [ln for ln in f.read().splitlines() if ln.strip()]
        for ln in rows:
            pid = ln.split("pid=", 1)[1].split(",", 1)[0] if "pid=" in ln else ""
            if pid and not os.path.exists(f"/proc/{pid}"):
                continue  # a killed listener's socket is gone, as on the card
            if port is None or f":{port} " in ln:
                print(ln)
    elif name == "getent":
        # `getent hosts NAME` from the stub host's own etc/hosts (never the workstation's)
        with open(os.path.join(os.environ["MINIO_G1_STUB"], "root", "etc", "hosts")) as f:
            hits = [ln.split()[0] for ln in f.read().splitlines()
                    if len(argv) == 2 and argv[1] in ln.split("#", 1)[0].split()[1:]]
        for h in hits:
            print(f"{h}       {argv[1]}")
        return 0 if hits else 2
    elif name == "ip":
        return ip(host, argv, m)
    elif name == "sleep":
        return stub_sleep(argv)
    elif name == "sudo":
        a = argv[1:] if argv[:1] == ["-n"] else argv
        if a[:1] == ["install"]:
            keep, i = [], 1
            while i < len(a):
                if a[i] in ("-o", "-g"):
                    i += 2
                    continue
                keep.append(a[i])
                i += 1
            return subprocess.call(["/usr/bin/install", *keep])
        if a[:1] == ["rmdir"]:
            return subprocess.call(["rmdir", *a[1:]])
        if a[:1] == ["tee"] and len(a) == 2 and a[1].endswith("/proc/sys/vm/drop_caches"):
            os.makedirs(os.path.dirname(a[1]), exist_ok=True)
            with open(a[1], "a") as f:
                f.write(sys.stdin.read())
            bump("drop-caches")
            return 0
        if a[:1] and a[0] in ("nvme", "rdma", "ovs-vsctl", "journalctl"):
            return tool(host, a[0], a[1:])
        if host == "fsp01" and a[:2] == ["tee", "-a"] and len(a) == 3 and a[2].endswith("/etc/hosts"):
            bump("sudo-hosts-add")
            with open(a[2], "a") as f:
                f.write(sys.stdin.read())
            return 0
        if host == "fsp01" and a[:2] == ["sed", "-i"] and len(a) == 4 and a[3].endswith("/etc/hosts"):
            bump("sudo-hosts-del")
            return subprocess.call(["sed", "-i", a[2], a[3]])
        if host == "fsp01" and a == ["iptables", "-S"] and not m.get("iptables_unread"):
            bump("sudo-iptables")
            with open(os.path.join(shared(), "iptables-forward.txt")) as f:
                sys.stdout.write(f.read())
            return 0
        if a[:1] == ["grep"] and a[-1].endswith("/boot/grub/grub.cfg"):
            # the root-only file is readable to sudo alone: open it for this one read, then close it again
            os.chmod(a[-1], 0o600)
            try:
                bump("sudo-grubcfg")
                return subprocess.call(["grep", *a[1:]])
            finally:
                os.chmod(a[-1], 0)
        return 1
    elif name == "nvme":
        print(json.dumps({"critical_warning": int(m.get("critical_warning", 0))}))
    elif name == "rdma":
        print("0: mlx5_0: pd 4 cq 8 qp 2 cm_id 0 mr 0 ctx 0 srq 2")
    elif name == "ethtool":
        r, t = rdma_add()
        # with two rx queues' counters and the global drop counters the receive-side sampler takes, and tx lines it
        # must leave
        print(f"NIC statistics:\n     rx_packets: 3000\n     rx_out_of_buffer: 4\n     rx_discards_phy: 0\n"
              "     rx0_packets: 1000\n     rx0_bytes: 64000\n     rx0_xdp_drop: 0\n     rx0_buff_alloc_err: 0\n"
              "     rx1_packets: 2000\n     rx1_bytes: 128000\n     rx1_xdp_drop: 0\n     rx1_buff_alloc_err: 0\n"
              "     tx0_packets: 500\n"
              f"     rx_vport_rdma_unicast_packets: 7\n     rx_vport_rdma_unicast_bytes: {r}\n"
              f"     tx_vport_rdma_unicast_packets: 9\n     tx_vport_rdma_unicast_bytes: {t}")
    elif name == "ovs-vsctl":
        print("Bridge ovsbr1\n    Port p0")
    elif name == "journalctl":
        with open(os.path.join(shared(), "klog.txt")) as f:
            sys.stdout.write(f.read())
        res = os.path.join(shared(), "results")
        if os.path.isdir(res) and os.listdir(res):
            with open(os.path.join(shared(), "klog-late.txt")) as f:
                sys.stdout.write(f.read())
    elif name == "ssh-keygen":
        with open(argv[-1]) as f:
            sys.stdout.write(f.read())
    elif name == "curl":
        return curl(host, argv, m)
    elif name == "iperf3":
        return iperf3(host, argv)
    elif name == "mc":
        return 0
    elif name == "s3load":
        return s3load(argv)
    elif name == "warp":
        return warp_help(argv)
    elif name == "fio":
        return fio(argv, m)
    elif name == "dd":
        return dd(argv, m)
    return 0


def s3load(argv):
    """The staged s3-load on fsp01: one `s3load.window` line (1 GB/s) and one clean `s3load.summary`, as the real
    driver prints them (tests/scenarios/examples/s3-load.rs)."""
    v = {argv[i]: argv[i + 1] for i in range(len(argv) - 1) if argv[i].startswith("--")}
    mode, size = v.get("--mode", "get"), int(v.get("--size", "0"))
    n = int(v.get("--objects", "1"))
    if modes().get("s3load_bytes") and mode != "populate":
        # crediting by bytes (RDMA R4): 4 ops complete in the window, 5 ops' worth of bytes fall inside it, 6 ops
        # are verified in all (two finish after it), and the link counters carry the 6 at the stub's overhead
        # (mode `s3load_prorated` replaces the 5, to break the proration bound)
        secs, p = float(v.get("--window-s", "1")), modes().get("s3load_prorated", 5)
        print(json.dumps({"kind": "s3load.window", "index": 0, "mode": mode, "size": size,
                          "gb_per_s": 4 * size / secs / 1e9, "credited_objects": 4, "credited_bytes": 4 * size,
                          "prorated_bytes": p * size, "prorated_gb_per_s": p * size / secs / 1e9, "refused": {}}))
        print(json.dumps({"kind": "s3load.summary", "mode": mode, "size": size, "credited_objects": 4,
                          "prorated_bytes": p * size, "verified_bytes": 6 * size, "refused": {},
                          "product_failure": False}))
        netdev_add(rx=6 * size * OVERHEAD) if mode == "put" else netdev_add(tx=6 * size * OVERHEAD)
        if mode == "put":
            disk_add(write_b=6 * size)
        return 0
    print(json.dumps({"kind": "s3load.window", "index": 0, "mode": mode, "size": size, "gb_per_s": 1.0,
                      "credited_objects": n, "refused": {}}))
    print(json.dumps({"kind": "s3load.summary", "mode": mode, "size": size, "credited_objects": n, "refused": {},
                      "product_failure": False}))
    return 0


def warp_help(argv):
    """The staged warp on fsp01: `put|get --help` prints a help text in warp 1.3.1's shape (the flags the driver's
    windows use); anything else is not a call the stub world expects."""
    if len(argv) == 2 and argv[0] in ("put", "get") and argv[1] == "--help":
        print(f"NAME:\n  warp {argv[0]} - benchmark {argv[0]} objects\n\nUSAGE:\n  warp {argv[0]} [FLAGS]\n\nFLAGS:\n"
              "  --obj.size value     Size of each generated object. (default: \"10MiB\")\n"
              "  --concurrent value   Run this many concurrent operations per warp client (default: 20)\n"
              "  --duration value     Duration to run the benchmark. (default: 5m0s)\n")
        return 0
    print(f"stub warp: unexpected {argv}", file=sys.stderr)
    return 2


def fio(argv, m):
    """Stage A's fio on the card (D1). `--rw=write` lays down the file (a few bytes, never 8 GiB); `--rw=read` needs it.
    JSON as fio prints it: `jobs[0].<rw>.bw_bytes` (write 1.8e9, read 2.4e9 B/s) and `disk_util` for the device under
    the file. Each pass's entry has both counters above zero (XFS metadata writes during a read), so judging a pass on
    the other pass's counter is visible. Modes, each naming the pass it hits (`write`|`read`) unless boolean:
    `fio_disk` (another device name), `fio_zero_ios` (that pass's own counter 0), `fio_no_disk_util`, `fio_rc` (exit 1 with the
    JSON still printed, as fio on an I/O error), `fio_bad_json` (an error line, no JSON), `fio_zero_bw` (`bw_bytes` 0), `fio_keep_file` (the read pass leaves a
    non-empty directory where the file was, so the driver's removal fails)."""
    opt = dict(a[2:].split("=", 1) for a in argv if a.startswith("--") and "=" in a)
    rw, path = opt.get("rw"), opt.get("filename", "")
    if rw == "write":
        write(path, "g1a\n")
    elif rw == "read":
        if not os.path.isfile(path):
            print(f"fio: {path}: no such file for a read pass", file=sys.stderr)
            return 1
        if m.get("fio_keep_file"):
            os.remove(path)
            write(os.path.join(path, "held"), "x\n")
    else:
        return 1
    failed = m.get("fio_rc") == rw
    if failed:
        # as fio on an I/O error: the error on stderr, the job's JSON still printed (with its error), exit 1
        print("fio: io_u error on file: Input/output error", file=sys.stderr)
    if m.get("fio_bad_json") == rw:
        print("fio: error: no JSON for this pass")
        return 0
    bw = 0 if m.get("fio_zero_bw") == rw else (1.8e9 if rw == "write" else 2.4e9)
    own, other = (8192, 2) if rw == "write" else (8192, 3)
    if m.get("fio_zero_ios") == rw:
        own = 0
    ios = {"write_ios": own, "read_ios": other} if rw == "write" else {"read_ios": own, "write_ios": other}
    job = {"jobname": "g1a", "error": 5 if failed else 0, "read": {"bw_bytes": 0, "io_bytes": 0},
           "write": {"bw_bytes": 0, "io_bytes": 0}}
    job[rw] = {"bw_bytes": int(bw), "io_bytes": 8 << 30}
    out = {"fio version": "fio-3.36", "jobs": [job]}
    if not m.get("fio_no_disk_util"):
        out["disk_util"] = [{"name": m.get("fio_disk", "nvme1n1"), **ios, "util": 99.1}]
    print(json.dumps(out, indent=1))
    return 1 if failed else 0


def dd(argv, m):
    """The NVMe-oF control session's dd on the card (the XO's ruling (b), 8 Nov 2026). `of=<file>` with oflag=direct
    lays the file down (a few bytes, never 8 GiB); `if=<file>` with iflag=direct needs it. Each pass adds count x bs
    to the data device and to the SF's vport_rdma counter at k (read 1.04, write 1.05) in its direction, plus a little
    the other way (commands, completions), then prints dd's summary line on stderr. Modes: `rdma_flat` (the counters
    do not move), `dd_short` (it copies one block less)."""
    opt = dict(a.split("=", 1) for a in argv if "=" in a)
    n = int(opt.get("count", "0")) - (1 if m.get("dd_short") else 0)
    moved = n * (1 << 20) if opt.get("bs") == "1M" else 0
    if opt.get("oflag") == "direct" and opt.get("if") == "/dev/zero":
        write(opt["of"], "nvmeof-control\n")
        disk_add(write_b=moved)
        if not m.get("rdma_flat"):
            rdma_add(tx=moved * 1.05, rx=4096)
    elif opt.get("iflag") == "direct" and opt.get("of") == "/dev/null":
        if not os.path.isfile(opt.get("if", "")):
            print(f"dd: failed to open '{opt.get('if')}': No such file or directory", file=sys.stderr)
            return 1
        disk_add(read_b=moved)
        if not m.get("rdma_flat"):
            rdma_add(rx=moved * 1.04, tx=4096)
    else:
        return 1
    print(f"{n}+0 records in\n{n}+0 records out\n{moved} bytes (8.6 GB, 8.0 GiB) copied, 4.0 s, 2.1 GB/s",
          file=sys.stderr)
    return 0


def ip(host, argv, m):
    """`ip route get X` routes through a management device unless `route_fail` names X; `ip route` is a table."""
    if argv[:2] == ["route", "get"]:
        dst = argv[2]
        if dst in m.get("route_fail", []):
            print("RTNETLINK answers: Network is unreachable", file=sys.stderr)
            return 2
        dev = "tmfifo_net0" if dst.startswith("10.99.100.") else "eno1"
        print(f"{dst} dev {dev} src 10.99.0.1 uid 1000 \n    cache ")
        return 0
    if argv[:1] == ["route"]:
        print(f"10.99.98.0/24 dev {IFACE if host == 'card' else 'enp1s0f0np0'} proto kernel scope link\n"
              "10.99.100.0/30 dev tmfifo_net0 proto kernel scope link")
        return 0
    return 1


def stub_sleep(argv):
    """fsp01's `sleep`. When `shared/kingston-watcher` says `exit` or `held` and the caller is the driver's Kingston
    loop (its cmdline reads temp1_input), the loop's bash is SIGKILLed: `exit` then returns, so the loop's stdout
    closes (EOF); `held` keeps that stdout open for 12 s (a dead watcher whose pipe does not close)."""
    try:
        with open(os.path.join(shared(), "kingston-watcher")) as f:
            how = f.read().strip()
    except OSError:
        how = ""
    if how in ("exit", "held"):
        try:
            with open(f"/proc/{os.getppid()}/cmdline", "rb") as f:
                parent = f.read()
        except OSError:
            parent = b""
        if b"temp1_input" in parent:
            log("fsp01", "kingston-watcher-killed", [how, str(os.getppid())])
            os.kill(os.getppid(), signal.SIGKILL)
            if how == "held":
                time.sleep(12)
            return 0
    try:
        time.sleep(float(argv[0]) if argv else 0)
    except ValueError:
        pass
    return 0


def curl(host, argv, m):
    url = next(a for a in argv if a.startswith("https://"))
    # host:port with the port after the last colon, so a bracketed IPv6 host (`[::1]`) stays whole
    ip_, _, port = url.split("//", 1)[1].split("/", 1)[0].rpartition(":")
    if "/minio/health/" in url:
        first = os.path.join(shared(), "health-first")
        if not os.path.exists(first):
            write(first, str(time.time()))
        with open(first) as f:
            t0 = float(f.read())
        if time.time() - t0 < float(m.get("health_delay_s", 0)):
            print("000", end="")
            return 7
        down = m.get("health_down_after_glue")
        if down is not None and count("glue-count") >= int(down):
            log(host, "health-down", [url])
            print("000", end="")
            return 7
        # as a real MinIO: no answer before the server listens (the stub wrapper writes minio.pid, then its row), so
        # a health 200 always follows the new pid file, as on the card
        with open(os.path.join(shared(), "card-listen.txt")) as f:
            live = [ln for ln in f.read().splitlines() if f":{port} " in ln and '"minio"' in ln
                    and os.path.exists("/proc/" + ln.split("pid=", 1)[1].split(",", 1)[0])]
        if not live:
            print("000", end="")
            return 7
        print("200", end="")
        return 0
    if "-k" in argv:  # the driver's TCP probe: refused unless the injection opens this address, or (on the card) a
        # live listening row's local column is exactly this address and port, as a real connect would find it
        live_row = False
        if host == "card" and not m.get("loopback_refuse"):
            with open(os.path.join(shared(), "card-listen.txt")) as f:
                for ln in f.read().splitlines():
                    cols = ln.split()
                    pid = ln.split("pid=", 1)[1].split(",", 1)[0] if "pid=" in ln else ""
                    if len(cols) >= 4 and cols[3] == f"{ip_}:{port}" and pid and os.path.exists(f"/proc/{pid}"):
                        live_row = True
        if host == "fsp01" and ip_ in m.get("unreachable_from_host", []):  # no link: the connect times out
            print(f"curl: (28) Failed to connect to {ip_} port {port} after 3002 ms: Timeout was reached",
                  file=sys.stderr)
            return 28
        if ip_ in m.get("open", []) or live_row:
            if "-v" in argv:  # curl -v's connect line names the address without its brackets
                print(f"* Connected to {ip_.strip('[]')} ({ip_.strip('[]')}) port {port}", file=sys.stderr)
            return 0
        if "-v" in argv:  # as measured on curl 8.18: only the verbose connect line names ECONNREFUSED
            print(f"* connect to {ip_} port {port} from 10.99.98.1 port 51000 failed: Connection refused",
                  file=sys.stderr)
        print(f"curl: (7) Failed to connect to {ip_} port {port} after 0 ms: Could not connect to server",
              file=sys.stderr)
        return 7
    print(m.get("anon_code", "403"), end="")
    return 0


def iperf3(host, argv):
    done = os.path.join(shared(), "iperf-client-done")
    if host == "card":  # the one-shot server: ends after one client
        write(os.path.join(shared(), "iperf-server-pids", str(os.getpid())), " ".join(argv))
        t0 = time.time()
        while not os.path.exists(done) and time.time() - t0 < 60:
            time.sleep(0.1)
        if os.path.exists(done):
            os.remove(done)
        print(json.dumps({"end": {"sum_received": {"bytes": 1}}}))
        return 0
    secs = int(argv[argv.index("-t") + 1])
    rev = "-R" in argv
    gbps = 2.0 if not rev else 2.2
    payload = int(gbps * 1e9 * secs)
    time.sleep(min(secs, 30))
    netdev_add(tx=payload * OVERHEAD) if rev else netdev_add(rx=payload * OVERHEAD)
    write(done, "1")
    print(json.dumps({"end": {"sum_received": {"bytes": payload, "bits_per_second": gbps * 8e9}}}))
    return 0


# ---------------------------------------------------------------------------------------------------------- glue
def glue(argv):
    log("fsp01", "warp_glue", argv)
    m = modes()
    rest = argv[argv.index("--") + 1:]
    op = rest[0]
    size = int(rest[rest.index("--obj.size") + 1])
    conc = int(rest[rest.index("--concurrent") + 1])
    secs = float(rest[rest.index("--duration") + 1].rstrip("s"))
    killed = os.path.join(shared(), "client-killed")

    def on_term(signum, frame):
        write(killed, f"{signum}\n")
        sys.exit(143)
    signal.signal(signal.SIGTERM, on_term)
    time.sleep(secs)
    rate = 0.5e9  # bytes/s
    moved = rate * secs * (float(m.get("oracle_scale", 1.0)))
    netdev_add(rx=moved * OVERHEAD) if op == "put" else netdev_add(tx=moved * OVERHEAD)
    # the disk: a PUT writes what it moved; a GET window reads it from the drive unless the stub serves it from the
    # page cache (mode cached_get), as a population that fits in RAM would without the drop
    if op == "put":
        disk_add(write_b=moved)
    elif "--list-existing" in rest and not m.get("cached_get"):
        disk_add(read_b=moved)
        # R4: on the nv-stx arm storage read the bytes and TiKV a little metadata (no pd file: unreadable)
        proc_io_add("storage", read_b=moved)
        proc_io_add("tikv", read_b=4096, write_b=512)
    log("fsp01", "warp_flags", [op] + [x for x in rest if x in ("--list-existing", "--noclear", "--objects")])
    bump("glue-count")
    report = (f"Report: {op.upper()}. Concurrency: {conc}. Ran: {secs}s\n * Average: {rate / MIB:.2f} MiB/s, "
              f"{rate / size:.2f} obj/s\nThroughput, split into 1 x 1s:\n")
    # as the real warp_glue: the whole output goes to <--out>.stdout, stdout keeps only its last 4000 bytes; the
    # stub's debug head ("STUB-DEBUG-HEAD" plus 5000 bytes) is therefore only in the file
    full = "STUB-DEBUG-HEAD " + "d" * 5000 + "\n" + report
    out = argv[argv.index("--out") + 1]
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    write(out + ".stdout", full)
    sys.stdout.write(full[-4000:])
    return 0


# ---------------------------------------------------------------------------------------------------------- wrapper
def wrapper(argv):
    log("card", "minio-guarded", argv)
    a = {}
    i = 0
    while i < len(argv):
        if argv[i] == "--wipe":
            i += 1
            continue
        a[argv[i]] = argv[i + 1] if i + 1 < len(argv) else ""
        i += 2
    rid, run, listen = a["--run-id"], a["--run-dir"], a["--listen"]
    # what the data directory holds when this MinIO run starts (stage A's file must be gone before the listener)
    dd = os.path.join(a.get("--drive", ""), "minio")
    log("card", "drive-entries", [rid] + (sorted(os.listdir(dd)) if os.path.isdir(dd) else ["<no data dir>"]))
    m = modes()
    child = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(3600)", "server", run])
    write(os.path.join(run, "minio.pid"), f"{child.pid}\n")
    bind = f"0.0.0.0:{listen.rsplit(':', 1)[1]}" if m.get("wildcard") else listen
    port = listen.rsplit(":", 1)[1]
    rows = [f"LISTEN 0 4096 {bind} 0.0.0.0:* users:((\"minio\",pid={m.get('card_pid', child.pid)},fd=7))"]
    # as the pinned MinIO does on the card (capture (b), evidence/runs/d37-minio-listener-card-20261105/; its
    # getServerListenAddrs adds every loopback address): its own 127.0.0.1 and [::1] rows on the same port
    if not m.get("no_loopback"):
        lpid = m.get("loopback_pid", child.pid)
        shared_by = ',("x",pid=1,fd=3)' if m.get("loopback_shared") else ""
        rows.append(f"LISTEN 0 4096 127.0.0.1:{port} 0.0.0.0:* users:((\"minio\",pid={lpid},fd=9){shared_by})")
        rows.append(f"LISTEN 0 4096 [::1]:{port} [::]:* users:((\"minio\",pid={lpid},fd=10))")
    if m.get("extra_listener"):  # a second MinIO listener (a console, or a wildcard on another port)
        rows.append(f"LISTEN 0 4096 {m['extra_listener']} 0.0.0.0:* users:((\"minio\",pid={child.pid},fd=8))")
    lp = os.path.join(shared(), "card-listen.txt")
    # a wrapper descheduled before its listen rows exist (per run id, seconds): the guard's 1 s pull-back then lands
    # before MinIO's first health 200, as under train load (23 Nov, u2645/u2688)
    time.sleep(float(m.get("wrapper_rows_delay_s", {}).get(rid, 0)))
    with open(lp, "a") as f:
        f.write("".join(r + "\n" for r in rows))
    up = os.path.join(shared(), "card-udp.txt")
    udp_rows = ([f"UNCONN 0 0 10.99.98.2:9001 0.0.0.0:* users:((\"minio\",pid={child.pid},fd=12))"]
                if m.get("udp_row") else [])
    with open(up, "a") as f:
        f.write("".join(r + "\n" for r in udp_rows))
    rec = os.path.join(run, f"wrapper-{rid}.json")

    def record(end, code):
        # the real wrapper's record (minio-guarded.sh `record`), the fields the driver reads
        write(rec, json.dumps({"schema": "nv-stx.d37.minio-guarded.v1", "run_id": rid, "end": end, "exit": code,
                               "listen": listen, "pid": child.pid, "test_mode": bool(m.get("wrapper_test_mode"))}))

    def clean():
        child.terminate()
        child.wait()
        for path, mine in ((lp, rows), (up, udp_rows)):
            with open(path) as f:
                keep = [ln for ln in f.read().splitlines() if ln.strip() and ln not in mine]
            with open(path, "w") as f:
                f.write("".join(r + "\n" for r in keep))

    def on_term(signum, frame):
        clean()
        record("guard-signal", 143)
        sys.exit(143)
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    marker = os.path.join(run, f"stop-{rid}")
    while not os.path.exists(marker):
        time.sleep(0.2)
    clean()
    record("marker", 0)
    return 0


def nvstx_wrapper(argv):
    """The stub nvstx-guarded.sh: four sleeper processes stand for the lb, storage, PD and TiKV, each in its own session
    (as the real ones are, outside card-guard's process group), with the pid files the real launcher and bed-meta write,
    the wrapper's nvstx.pids, bed-meta's seed.json and creds, and the listening rows captured on the T1-37 storage host
    (the lb on the SF address; PD on three 127.0.0.1 ports; TiKV twice on [::ffff:127.0.0.1]; storage none). Modes:
    `nvstx_wildcard` (the lb on 0.0.0.0), `nvstx_extra` ({"bind", "role"}: one more row held by that role's pid)."""
    log("card", "nvstx-guarded", argv)
    a, i = {}, 0
    while i < len(argv):
        if argv[i] == "--wipe":
            i += 1
            continue
        a[argv[i]] = argv[i + 1] if i + 1 < len(argv) else ""
        i += 2
    rid, run, bed, listen = a["--run-id"], a["--run-dir"], a["--bed"], a["--listen"]
    m = modes()
    rec = os.path.join(run, f"wrapper-{rid}.json")
    pids = {}
    # as nvstx-guarded.sh (`rm -f "$MARKER" "$PIDS"`): a previous run's nvstx.pids never survives into this start
    pids_file = os.path.join(run, "nvstx.pids")
    if os.path.exists(pids_file):
        os.remove(pids_file)

    def record(end, code):
        write(rec, json.dumps({"schema": "nv-stx.d37.nvstx-guarded.v1", "run_id": rid, "end": end, "exit": code,
                               "listen": listen, "pids": pids, "test_mode": bool(m.get("wrapper_test_mode"))}))
    for n in NVSTX_SECRET_VALUES:
        p = os.path.join(bed, "secrets", n)
        if not os.path.isfile(p) or os.stat(p).st_mode & 0o077:
            record("nodata", 3)
            return 3
    kids = {}
    for role in ("lb", "storage", "pd", "tikv"):
        kids[role] = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(3600)", role, run],
                                      start_new_session=True)
        pids[role] = kids[role].pid
    # the real order: bed-meta (PD/TiKV pid files, seed, creds) before the launcher's lb/storage pid files, which the
    # launcher's `health` reads; nvstx.pids last of all (below), after the wrapper's own health
    write(os.path.join(bed, "pd.pid"), f"{pids['pd']}\n")
    write(os.path.join(bed, "tikv.pid"), f"{pids['tikv']}\n")
    write(os.path.join(bed, "seed.json"), json.dumps({"credential": {"access_key_id": NVSTX_KEY_ID}}))
    write(os.path.join(bed, "creds"), f"access_key_id={NVSTX_KEY_ID}\nsecret_access_key="
          f"{NVSTX_SECRET_VALUES['s3-test-secret-1']}\n", 0o600)
    write(os.path.join(bed, "launch", "nvstx", "lb.pid"), f"{pids['lb']}\n")
    write(os.path.join(bed, "launch", "nvstx", "storage.pid"), f"{pids['storage']}\n")
    # what the real launcher and storage leave for the driver's keep (plan 1(b)): a stderr and a spool log line
    write(os.path.join(bed, "launch", "nvstx", "lb.stderr"), f"stub lb stderr {rid}\n")
    write(os.path.join(a["--pool"], "a", "nv-stx-spool", "storage", "log.v1.jsonl"), f'{{"run":"{rid}"}}\n')
    # R4: the card's /proc/<pid>/io of the lb, storage and TiKV (PD's is left unreadable: no file)
    write(os.path.join(shared(), "proc-io-pids.json"), json.dumps(pids))
    for role in ("lb", "storage", "tikv"):
        proc_io_write(role, 1000, 2000)
    port = listen.rsplit(":", 1)[1]
    bind = f"0.0.0.0:{port}" if m.get("nvstx_wildcard") else listen
    rows = [f"LISTEN 0 1024 {bind} 0.0.0.0:* users:((\"nv-stx-lb\",pid={pids['lb']},fd=41))"]
    rows += [f"LISTEN 0 4096 127.0.0.1:{p} 0.0.0.0:* users:((\"pd-server\",pid={pids['pd']},fd={fd}))"
             for p, fd in ((23891, 6), (23892, 3), (37131, 32))]
    rows += [f"LISTEN 0 4096 [::ffff:127.0.0.1]:20361 *:* users:((\"tikv-server\",pid={pids['tikv']},fd={fd}))"
             for fd in (351, 353)]
    if m.get("nvstx_extra"):
        x = m["nvstx_extra"]
        rows.append(f"LISTEN 0 4096 {x['bind']} 0.0.0.0:* users:((\"x\",pid={pids[x['role']]},fd=99))")
    lp = os.path.join(shared(), "card-listen.txt")
    with open(lp, "a") as f:
        f.write("".join(r + "\n" for r in rows))
    write(pids_file, "".join(f"{r}={p}\n" for r, p in pids.items()))

    def clean():
        for k in kids.values():
            k.terminate()
            k.wait()
        with open(lp) as f:
            keep = [ln for ln in f.read().splitlines() if ln.strip() and ln not in rows]
        with open(lp, "w") as f:
            f.write("".join(r + "\n" for r in keep))

    def on_term(signum, frame):
        clean()
        record("guard-signal", 143)
        sys.exit(143)
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    marker = os.path.join(run, f"stop-{rid}")
    while not os.path.exists(marker):
        time.sleep(0.2)
    clean()
    record("marker", 0)
    return 0


def pid_alive(p):
    """A live process (a zombie of the stub wrapper's own children counts as gone, as `kill -0` after a reap would)."""
    try:
        with open(f"/proc/{p}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        return False


def stub_kill(pidfile):
    try:
        with open(pidfile) as f:
            p = int(f.read().strip())
    except (OSError, ValueError):
        return
    if pid_alive(p):
        try:
            os.kill(p, signal.SIGTERM)
        except ProcessLookupError:
            pass


def launcher(argv):
    """The stub nvstx-launcher.sh: `health` (lb and storage alive), `pid --role R`, `stop` (both, by pid file)."""
    log("card", "nvstx-launcher", argv)
    cmd, arm = argv[0], os.path.join(argv[argv.index("--remote-dir") + 1], "nvstx")
    if cmd == "health":
        for r in ("lb", "storage"):
            try:
                with open(os.path.join(arm, f"{r}.pid")) as f:
                    if not pid_alive(int(f.read().strip())):
                        return 1
            except (OSError, ValueError):
                return 1
        return 0
    if cmd == "stop":
        for r in ("lb", "storage"):
            stub_kill(os.path.join(arm, f"{r}.pid"))
        return 0
    return 0


def bedmeta(argv):
    """The stub bed-meta.py: `down` SIGTERMs PD and TiKV by their pid files; every other subcommand is a no-op."""
    log("card", "bed-meta", argv)
    d = argv[argv.index("--dir") + 1]
    if argv[0] == "down":
        for r in ("pd", "tikv"):
            stub_kill(os.path.join(d, f"{r}.pid"))
    return 0


# ---------------------------------------------------------------------------------------------------------- guard
def guard(argv):
    log("card", "card-guard", argv)
    cmd = argv[0]
    with open(argv[argv.index("--def") + 1]) as f:
        d = json.load(f)
    rid = d["run_id"]
    sh = shared()
    os.makedirs(os.path.join(sh, "defs"), exist_ok=True)
    write(os.path.join(sh, "defs", f"{rid}.json"), json.dumps(d))
    marker = os.path.join(os.environ["HOME"], ".local", "state", "nv-stx-card-guard", "thermal-abort.json")
    m = modes()
    if cmd == "thermal-clear":
        ok = m.get("clear", "ok") == "ok"
        time.sleep(0.2)
        if ok and os.path.exists(marker):
            os.remove(marker)
        print(json.dumps({"cleared": ok, "waited_s": 0.2, "reason": None if ok else "thermal-reentry-timeout"}))
        return 0
    mode = str(m.get("guard", {}).get(rid, ""))
    t0 = time.time()
    last_hb = [t0]
    eof = [False]

    def hb():
        for _ in sys.stdin:
            last_hb[0] = time.time()
        eof[0] = True
    if not mode.startswith("stdin-closed"):  # that mode closes fd 0 below; a blocked reader would keep the pipe open
        threading.Thread(target=hb, daemon=True).start()
    out = d["out_dir"]
    os.makedirs(out, exist_ok=True)
    trip = None
    if mode == "start-refused":
        end = {"kind": "StartFailed", "reason": "thermal-reentry-pending"}
        return result(d, end, t0, None, [])
    w = list(d["workload"])
    stub_bin = os.path.join(os.environ["MINIO_G1_STUB"], "bin", os.path.basename(w[0]))
    if w[0].startswith("/usr/bin/") and os.path.exists(stub_bin):
        w[0] = stub_bin
    with open(os.path.join(out, "workload.stdout"), "w") as so, open(os.path.join(out, "workload.stderr"), "w") as se:
        p = subprocess.Popen(w, stdout=so, stderr=se, stdin=subprocess.DEVNULL, start_new_session=True)
    parts = mode.split(":") if mode else [""]
    kind = parts[0]
    delay = float(parts[1]) if len(parts) > 1 else 0.0
    value = parts[2] if len(parts) > 2 else None
    end = None
    samples = open(os.path.join(out, "samples.jsonl"), "w")
    survivors = []
    fired = False
    # `kingston-hot-pulled-back`: the card pulls back once the driver's host stop has touched the run's stop marker
    # (checked before the workload's own exit, which that marker also causes)
    pull_back_on = None
    # test-only `guard_stall`: this guard loop is descheduled until its workload has ended (a starved gate slot, made
    # deterministic); bounded by the workload's end, which the driver's teardown forces, and the run's max_duration_s
    if m.get("guard_stall", {}).get(rid):
        while p.poll() is None and time.time() - t0 < d["max_duration_s"]:
            time.sleep(0.05)
    while end is None:
        time.sleep(0.2)
        now = time.time()
        samples.write(json.dumps({"t_s": round(now - t0, 2), "thermal_max_mc": 70000,
                                  "thermal_hottest": "mlx5:0000:03:00.0:asic", "thermal_headroom_mc": 19000}) + "\n")
        samples.flush()
        if pull_back_on is not None and os.path.exists(pull_back_on):
            group(p, signal.SIGTERM, 2)
            end = {"kind": "PulledBack", "trigger": "nvme-t2-time", "source": "nvme-smart-log"}
            log("card", "pulled-back-after-host-stop", [rid])
            break
        # Event-ordered (XO ruling (a) on the d37 flake, 18 Nov 2026): an injected run's workload end is observed only
        # once its injection has fired, so the injection always lands inside the run. The wall-clock order alone lets
        # a guard loop descheduled past the workload's end report Completed (driver rc 0) under oversubscribed gates.
        rc = p.poll() if fired or not kind else None
        if rc is not None:
            end = {"kind": "Completed", "exit_code": rc}
            if kind == "survivors":
                survivors = [4242]
            break
        # `deaf`: this stub ignores its heartbeat (a real guard never does), so a workload outlives a dead driver
        if kind not in ("stdin-closed", "deaf") and (eof[0] or now - last_hb[0] > d["heartbeat_timeout_s"]):
            group(p, signal.SIGTERM, 2)
            end = {"kind": "HeartbeatLost"}
            break
        if kind == "stdin-closed" and not fired and now - t0 >= delay:
            # the guard's stdin breaks while the guard runs on: the driver's next heartbeat write fails, and that
            # must count as a lost heartbeat even though this guard ends Completed
            fired = True
            os.close(0)
            continue
        if kind and not fired and now - t0 >= delay:
            fired = True
            kh = os.path.join(sh, "..", "fsp01", "root", "sys", "class", "nvme", "nvme0", "hwmon0", "temp1_input")
            if kind == "thermal-abort":
                group(p, signal.SIGKILL, 0)
                trip = {"trigger": "thermal-critical-margin", "sensor": "mlx5:0000:03:00.0:asic", "reading_mc": 89000,
                        "crit_mc": 91000, "cut_mc": 89000, "t_s": round(now - t0, 2)}
                write(marker, json.dumps({"run_id": rid, "trip": trip}))
                end = {"kind": "Aborted", "trigger": "thermal-abort", "source": "temperatures"}
            elif kind == "pool":
                group(p, signal.SIGTERM, 2)
                end = {"kind": "Aborted", "trigger": "nvme-reset-or-timeout", "source": "kernel-log"}
            elif kind == "pulled-back":
                group(p, signal.SIGTERM, 2)
                end = {"kind": "PulledBack", "trigger": "nvme-t2-time", "source": "nvme-smart-log"}
            elif kind == "kingston-hot":
                write(kh, f"{value or 78000}\n")
                log("card", "kingston-hot", [str(value or 78000)])
            elif kind == "kingston-hot-pulled-back":
                # heat on both sides of one run: the host watch stops it first, then the card pulls back
                write(kh, f"{value or 78000}\n")
                log("card", "kingston-hot", [str(value or 78000)])
                pull_back_on = os.path.join(os.path.dirname(os.path.dirname(out)), f"stop-{rid}")
            elif kind == "kingston-stale":
                os.chmod(kh, 0)
            elif kind in ("kingston-watcher-exit", "kingston-watcher-held"):
                write(os.path.join(sh, "kingston-watcher"), kind.rsplit("-", 1)[1])
            elif kind == "lock-scratch":
                # an entry in the card scratch that `rm -rf` cannot remove (a file in a 0555 directory): the
                # teardown's removal fails, as it would on a card where something else holds the tree
                lk = os.path.join(os.path.dirname(os.path.dirname(out)), "locked")
                write(os.path.join(lk, "pinned"), "x\n")
                os.chmod(lk, 0o555)
                log("card", "lock-scratch", [lk])
            elif kind == "rm-s3obj":
                # the staged s3obj.py disappears after the stage check (out_dir is <scratch>/out/<run>)
                s3 = os.path.join(os.path.dirname(os.path.dirname(out)), "s3obj.py")
                if os.path.exists(s3):
                    os.remove(s3)
                    log("card", "rm-s3obj", [s3])
        if now - t0 > d["max_duration_s"]:
            group(p, signal.SIGTERM, 2)
            end = {"kind": "MaxDuration"}
    samples.close()
    return result(d, end, t0, trip, survivors, bad_source=kind == "sources-bad")


def group(p, sig, grace):
    try:
        os.killpg(p.pid, sig)
    except ProcessLookupError:
        return
    try:
        p.wait(timeout=grace or 2)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()


def result(d, end, t0, trip, survivors, bad_source=False):
    src = {s: "ok" for s in SOURCES}
    src.update({"cooling": "cannot-signal", "cpufreq": "not-exposed"})
    if bad_source:
        src["temperatures"] = "unreadable"
    plan = {"key": "mlx5:0000:03:00.0:asic", "action": "watch", "crit_mc": 91000, "cut_mc": 89000,
            "warn_mc": 89000, "warn_source": "cut", "covered_by": None, "reason": "the card's ASIC"}
    r = {"schema": "nv-stx.m0.card-guard.result.v1", "run_id": d["run_id"], "end": end, "labels": [],
         "duration_s": round(time.time() - t0, 2), "sources": src, "survivors": survivors, "units_stopped": {},
         "memory_locked": True, "privileged_sampler_exited": True, "throttle_signals": [], "fixture_root": None,
         "last_samples": [], "thermal": {"margin_c": d.get("thermal_margin_c"), "sensors": [plan], "max_mc": 70000,
                                         "hottest": plan["key"], "min_headroom_mc": 19000, "trip": trip}}
    text = json.dumps(r)
    write(os.path.join(d["out_dir"], "result.json"), text)
    write(os.path.join(shared(), "results", f"{d['run_id']}.json"), text)
    try:
        print(text, flush=True)
    except BrokenPipeError:  # the driver is gone (a SIGKILLed driver): the result file above still exists
        pass
    return 0


# ---------------------------------------------------------------------------------------------------------- ssm
def ssm(argv):
    """The stub SsmSecrets tool, on the driver's `local` host. Its parameter store is <stub>/shared/ssm/<full name>
    (0600 files): `push` creates or updates and says which (as the real tool's "create"/"update" line), `list --mine
    --json` prints the names under the prefix (never values), `delete NAME... --yes` removes exactly the named ones.
    Every value pushed is also kept in <stub>/shared/ssm-pushed/ so a test can scan for it after the delete."""
    cmd = argv[0]
    log("local", "ssm", argv)
    if cmd == "get":
        # `get FULL_NAME --out FILE`: the value into a new 0600 file, never to stdout (the nv-stx arm's bed secrets)
        src = os.path.join(shared(), "ssm", argv[1].strip("/"))
        out = argv[argv.index("--out") + 1]
        if not os.path.isfile(src) or os.path.exists(out):
            print(f"stub ssm: {argv[1]} not found or {out} exists", file=sys.stderr)
            return 1
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with open(src, "rb") as f:
            os.write(fd, f.read())
        os.close(fd)
        print(f"wrote {out} (0600)")
        return 0
    prefix = argv[argv.index("--prefix") + 1] if "--prefix" in argv else "/nottracked/default"
    store = os.path.join(shared(), "ssm", prefix.strip("/"))
    if cmd == "push":
        name, dirp = argv[1], argv[argv.index("--dir") + 1]
        if sorted(os.listdir(dirp)) != [name]:
            print("stub ssm: the push directory holds more than the named file", file=sys.stderr)
            return 1
        existed = os.path.exists(os.path.join(store, name))
        os.makedirs(store, mode=0o700, exist_ok=True)
        os.makedirs(os.path.join(shared(), "ssm-pushed"), mode=0o700, exist_ok=True)
        for dst in (os.path.join(store, name), os.path.join(shared(), "ssm-pushed", name)):
            shutil.copyfile(os.path.join(dirp, name), dst)
            os.chmod(dst, 0o600)
        print(f"  {'update' if existed else 'create':<12} {name} -> v1 (read back, byte-identical)")
        return 0
    if cmd == "list":
        names = sorted(os.listdir(store)) if os.path.isdir(store) else []
        print(json.dumps([{"name": f"{prefix}/{n}", "description": "stub", "version": 1} for n in names]))
        return 0
    if cmd == "delete":
        if "--yes" not in argv:
            return 3
        bad = 0
        skip = {argv.index("--prefix") + 1} if "--prefix" in argv else set()
        for i, n in enumerate(argv[1:], 1):
            if n.startswith("--") or i in skip:
                continue
            p = os.path.join(store, n)
            if os.path.exists(p):
                os.remove(p)
                print(f"  deleted    {prefix}/{n}")
            else:
                print(f"  not found  {prefix}/{n}", file=sys.stderr)
                bad = 1
        return bad
    return 0


def main():
    cmd, rest = sys.argv[1], sys.argv[2:]
    if cmd == "build":
        build(rest[0], rest[1])
        return 0
    if cmd == "tool":
        return tool(rest[0], rest[1], rest[2:])
    if cmd == "guard":
        return guard(rest)
    if cmd == "wrapper":
        return wrapper(rest)
    if cmd == "nvstx-wrapper":
        return nvstx_wrapper(rest)
    if cmd == "launcher":
        return launcher(rest)
    if cmd == "bedmeta":
        return bedmeta(rest)
    if cmd == "glue":
        return glue(rest)
    if cmd == "ssm":
        return ssm(rest)
    return 2


if __name__ == "__main__":
    sys.exit(main() or 0)
