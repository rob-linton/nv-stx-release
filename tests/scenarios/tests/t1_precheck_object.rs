//! The T1-37 precheck row `nvstx-local-object` (operator directive, 3 November 2026: no performance test unless an
//! object is really written to disk and read back through lb -> storage), the shared object-check oracles and CLI
//! `objcheck.py`, and the helpers `s3obj.py` and `local_meta.py`, in tests/benchmarks/d36-raw-s3/t1/bed/. Lane nv-stx2.
//! Scratch lives under CARGO_TARGET_TMPDIR (disk-backed, asserted not tmpfs: the write_bytes oracle needs block-layer
//! accounting); each arm's runtime directory stays in a short $TMPDIR (sun_path).
//! - **PRESERVE:**
//!   - a storage stub that writes the body into a pool segment file (holding the pool LOCK and the segment open) and
//!     serves it after a restart, behind an lb stub that forwards over `rpc.sock`: green, storage's write_bytes over
//!     the PUT at least the object and the lb's below it;
//!   - the same with the segment closed after the write, and with no pool LOCK at all (D9-1a/D9-1b before D9-2);
//!   - objcheck's MinIO oracle on fixture trees in the placements the real MinIO wrote (B6), and its CLI against the
//!     stub arm;
//!   - `s3obj.sign` reproduces AWS's published SigV4 test-suite signatures (get-vanilla, post-x-www-form-urlencoded);
//!   - the local_meta pins equal tikv-pd-METHOD.md's amd64 table;
//!   - a live listener reads "in use", a free port does not.
//! - **DENY** (red, the reason named):
//!   - storage keeps the body in memory: "not in any pool segment file";
//!   - storage writes it outside a segment: "not in a segment file";
//!   - storage writes the segment but serves GET from memory: red after the restart;
//!   - the lb answers 503: "not serving (503)";
//!   - the lb returns other bytes: both digests named;
//!   - the lb cuts its GET reply short: a red row naming `IncompleteRead`, never a crash of the precheck;
//!   - the lb writes the pool itself: "the lb holds a pool file open"; the same with the file closed: red by
//!     write_bytes alone;
//!   - a pool LOCK nobody holds, or another process holds; a storage whose writes another process does (both deltas
//!     0: "no data for (a)"); a segment moved out of the segment directory at stop (red after the restart); pool
//!     mounts on tmpfs (a stubbed mountinfo, refused outside T1_TEST);
//!   - MinIO: a missing, duplicated or stray slice, a wrong `part.1` size, a placement that is not MinIO's;
//!   - a red `nvstx-local-start`, a missing config block, or `meta = none` without T1_TEST;
//!   - local_meta's preflight refusing low MemAvailable and a bound port;
//!   - the `timeout` + PR_SET_PDEATHSIG life killing a server whose Python parent is SIGKILLed.
//! - **No residue:** no stub outlives a case (a stop for every start) and no scratch directory is left.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

const STORAGE: &str = r#"#!/usr/bin/env python3
import fcntl, hashlib, json, os, signal, socket, subprocess, sys, threading
a = sys.argv[1:]
if len(a) != 2 or a[0] != "--config":  # storage's D9-1a CLI: `--config <path>` only
    sys.exit(64)
cfg = json.load(open(a[1]))["values"]
rt, mounts = cfg["runtime_dir"], cfg["pools"]  # the pool mounts; storage creates <mount>/nv-stx/ itself (SEAM-04)
if not all(os.path.isdir(m) and not os.path.islink(m) for m in mounts):
    sys.exit(78)  # as D9-1a storage: a missing or symlinked mount is a config refusal
mode = os.environ.get("STUB_STORAGE", "disk")
HDR = b"NVSTXREC-stub-header"
# another process that holds a pool LOCK until this stub is gone (lock-other)
HOLD = ("import fcntl, os, sys, time\np = os.getppid()\nf = open(sys.argv[1], 'a+')\nfcntl.flock(f, fcntl.LOCK_EX)\n"
        "print('held', flush=True)\nwhile os.getppid() == p:\n    time.sleep(0.2)\n")
# a live child that does storage's file writes (helper): its write_bytes are never in storage's /proc/<pid>/io
WRITER = ("import os, sys\nwhile True:\n    l = sys.stdin.buffer.readline()\n    if not l:\n        break\n"
          "    path, n = l.decode().split()\n    data = sys.stdin.buffer.read(int(n))\n    with open(path, 'wb') as f:\n"
          "        f.write(data); f.flush(); os.fsync(f.fileno())\n    sys.stdout.write('ok\\n'); sys.stdout.flush()\n")
def note(line):
    if os.environ.get("STUB_ORDER_LOG"):
        open(os.environ["STUB_ORDER_LOG"], "a").write(line + "\n")
def early_stop(*_):  # until the full handler below is installed, a SIGTERM is still a recorded stop
    note("stop nv-stx-storage")
    os._exit(0)
signal.signal(signal.SIGTERM, early_stop)
def crashed(t, v, tb):  # a stub that dies on its own records why: the order log settles the cause
    note(f"crash nv-stx-storage: {v!r}")
    sys.__excepthook__(t, v, tb)
sys.excepthook = crashed
note("start nv-stx-storage")
locks, open_segs, mem, kids = [], [], {}, []
for m in mounts:
    root = os.path.join(m, "nv-stx")
    os.makedirs(os.path.join(root, "a", "00", "alloc1", "s", "00"), mode=0o700, exist_ok=True)
    if mode in ("nolock", "helper"):  # no pool LOCK file at all, as D9-1a/D9-1b storage before D9-2
        continue
    f = open(os.path.join(root, "LOCK"), "a+")
    if mode == "lock-other":
        k = subprocess.Popen([sys.executable, "-c", HOLD, f.name], stdout=subprocess.PIPE)
        k.stdout.readline()
        kids.append(k)
    elif mode != "lock-unheld":  # lock-unheld: the file exists and nobody holds it
        fcntl.flock(f, fcntl.LOCK_EX)
    locks.append(f)
writer = None
if mode == "helper":
    writer = subprocess.Popen([sys.executable, "-c", WRITER], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    kids.append(writer)
wlock = threading.Lock()
seg_dir = os.path.join(mounts[0], "nv-stx", "a", "00", "alloc1", "s", "00")
moved_dir = os.path.join(mounts[0], "nv-stx", "t")
os.makedirs(os.path.join(rt, "storage"), exist_ok=True)
sock_path = os.path.join(rt, "storage", "rpc.sock")
if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen()
def stop(*_):
    if mode == "moves":  # at stop the segments leave the segment directory; GET still serves them after a restart
        os.makedirs(moved_dir, exist_ok=True)
        for n in os.listdir(seg_dir):
            os.rename(os.path.join(seg_dir, n), os.path.join(moved_dir, n[:-4] + ".tmp"))
    for k in kids:
        k.kill()
        k.wait()
    try:  # best effort: a stop is recorded whether or not the launcher's notify socket still listens
        socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM).sendto(b"STOPPING=1", os.environ["NOTIFY_SOCKET"])
    except OSError as err:
        note(f"stopping-notify-failed nv-stx-storage: {err!r}")
    note("stop nv-stx-storage")
    os._exit(0)
signal.signal(signal.SIGTERM, stop)
def readn(c, n):
    out = b""
    while len(out) < n:
        chunk = c.recv(n - len(out))
        if not chunk:
            break
        out += chunk
    return out
def serve(c):
    f = c.makefile("rb")
    line = f.readline().decode().split()
    if line[0] == "PUT":
        key, n = line[1], int(line[2])
        body = f.read(n)
        name = hashlib.sha256(key.encode()).hexdigest()[:16]
        if mode in ("disk", "ephemeral", "moves", "close", "nolock", "lock-unheld", "lock-other"):
            seg = open(os.path.join(seg_dir, name + ".seg"), "wb")
            seg.write(HDR + body)  # a framed record: header, then the payload
            seg.flush()
            os.fsync(seg.fileno())
            if mode in ("disk", "ephemeral", "moves"):
                open_segs.append(seg)
            else:  # the segment closed after the write: its fd's lifetime is not a contract (nv-stx, 4 November)
                seg.close()
        elif mode == "helper":
            with wlock:
                writer.stdin.write(b"%s %d\n" % (os.path.join(seg_dir, name + ".seg").encode(), len(HDR + body)))
                writer.stdin.write(HDR + body)
                writer.stdin.flush()
                writer.stdout.readline()
        elif mode == "stray":
            os.makedirs(os.path.join(mounts[0], "nv-stx", "t"), exist_ok=True)
            with open(os.path.join(mounts[0], "nv-stx", "t", name + ".tmp"), "wb") as t:
                t.write(body)
        if mode in ("memory", "ephemeral", "stray"):
            mem[key] = body
        c.sendall(b"OK\n")
    elif line[0] == "GET":
        key = line[1]
        body = None
        name = hashlib.sha256(key.encode()).hexdigest()[:16]
        if mode in ("memory", "ephemeral"):
            body = mem.get(key)
        elif mode == "stray":
            # persisted, but outside a segment file: it survives the restart, so only the pool scan can catch it
            p = os.path.join(mounts[0], "nv-stx", "t", name + ".tmp")
            if os.path.exists(p):
                body = open(p, "rb").read()
        else:
            p = os.path.join(seg_dir, name + ".seg")
            if mode == "moves" and not os.path.exists(p):
                p = os.path.join(moved_dir, name + ".tmp")
            if os.path.exists(p):
                body = open(p, "rb").read()[len(HDR):]
        if body is None:
            c.sendall(b"NF\n")
        else:
            c.sendall(b"OK %d\n" % len(body) + body)
    c.close()
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.sendto(b"READY=1", os.environ["NOTIFY_SOCKET"])
note("ready nv-stx-storage")
while True:
    c, _ = srv.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
"#;

const LB: &str = r#"#!/usr/bin/env python3
import http.server, json, os, signal, socket, ssl, sys
a = sys.argv[1:]
if len(a) != 2 or a[0] != "--config":
    sys.exit(64)
cfg = json.load(open(a[1]))["values"]
addr, port = cfg["net"]["frontend"]["address"], cfg["net"]["listeners"]["lb_s3"]["port"]
rt, files = cfg["runtime_dir"], cfg["identity"]["files"]
mode = os.environ.get("STUB_LB", "forward")
if os.environ.get("STUB_EXIT", "").startswith("nv-stx-lb:"):  # an lb that stops before READY (today's P5-3a lb)
    sys.exit(int(os.environ["STUB_EXIT"].split(":")[1]))
def note(line):
    if os.environ.get("STUB_ORDER_LOG"):
        open(os.environ["STUB_ORDER_LOG"], "a").write(line + "\n")
def early_stop(*_):  # until the full handler below is installed, a SIGTERM is still a recorded stop
    note("stop nv-stx-lb")
    os._exit(0)
signal.signal(signal.SIGTERM, early_stop)
def crashed(t, v, tb):  # a stub that dies on its own (a bind failure, say) records why
    note(f"crash nv-stx-lb: {v!r}")
    sys.__excepthook__(t, v, tb)
sys.excepthook = crashed
note("start nv-stx-lb")
held = []
def rpc(msg, body=b""):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(os.path.join(rt, "storage", "rpc.sock"))
    s.sendall(msg + body)
    f = s.makefile("rb")
    head = f.readline().split()
    data = f.read(int(head[1])) if head[0] == b"OK" and len(head) > 1 else b""
    s.close()
    return head[0], data
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *x):
        pass
    def reply(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_PUT(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        if mode == "503":
            return self.reply(503, b"<Error><Code>ServiceUnavailable</Code></Error>")
        if mode == "403":
            return self.reply(403, b"<Error><Code>SignatureDoesNotMatch</Code></Error>")
        parts = self.path.strip("/").split("/", 1)
        if len(parts) == 1:
            return self.reply(200)
        if os.environ.get("STUB_LB_LOG_BYTES"):  # the lb writes a log page during the PUT, outside every pool root
            pools = json.load(open(os.path.join(os.path.dirname(a[1]), "storage-config.json")))["values"]["pools"]
            with open(os.path.join(os.path.dirname(pools[0]), "lb.log"), "ab") as lf:
                lf.write(b"x" * int(os.environ["STUB_LB_LOG_BYTES"]))
        if mode in ("lb-writes", "lb-writes-closed"):
            # the lb writes the pool itself; the pool mounts from storage's config beside this one (R/nvstx/)
            pools = json.load(open(os.path.join(os.path.dirname(a[1]), "storage-config.json")))["values"]["pools"]
            root = os.path.join(pools[0], "nv-stx", "a", "00", "alloc1", "s", "00")
            os.makedirs(root, exist_ok=True)
            f = open(os.path.join(root, "lb.seg"), "wb")
            f.write(body)
            f.flush()
            if mode == "lb-writes":
                held.append(f)
            else:  # closed: no fd left for the fd oracle to see, only the kernel's write accounting
                os.fsync(f.fileno())
                f.close()
        code, _ = rpc(b"PUT %s %d\n" % (parts[1].encode(), len(body)), body)
        self.reply(200 if code == b"OK" else 500)
    def do_GET(self):
        if mode == "503":
            return self.reply(503)
        parts = self.path.strip("/").split("/", 1)
        code, data = rpc(b"GET %s\n" % parts[1].encode())
        if code != b"OK":
            return self.reply(404, b"<Error><Code>NoSuchKey</Code></Error>")
        if mode == "flip":
            data = bytes([data[0] ^ 1]) + data[1:]
        if mode == "cut":  # a reply cut short: Content-Length promises more than is sent, then the connection closes
            self.send_response(200)
            self.send_header("Content-Length", str(len(data) + 100))
            self.end_headers()
            return self.wfile.write(data)
        self.reply(200, data)
srv = http.server.ThreadingHTTPServer((addr, port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(files["s3_cert_chain"], files["s3_key"])
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
def stop(*_):
    try:  # best effort: a stop is recorded whether or not the launcher's notify socket still listens
        socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM).sendto(b"STOPPING=1", os.environ["NOTIFY_SOCKET"])
    except OSError as err:
        note(f"stopping-notify-failed nv-stx-lb: {err!r}")
    note("stop nv-stx-lb")
    os._exit(0)
signal.signal(signal.SIGTERM, stop)
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.sendto(b"READY=1", os.environ["NOTIFY_SOCKET"])
note("ready nv-stx-lb")
srv.serve_forever()
"#;

fn bed() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/benchmarks/d36-raw-s3/t1/bed")
}

fn need(tool: &str) {
    let ok = Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(
        ok,
        "NO DATA: {tool} is not installed in this test environment"
    );
}

fn chmod(p: &Path, mode: &str) {
    assert!(
        Command::new("chmod")
            .arg(mode)
            .arg(p)
            .status()
            .unwrap()
            .success()
    );
}

/// The filesystem type of `p`, from `stat -f` (independent of objcheck's mountinfo reader).
fn fs_type(p: &Path) -> String {
    let o = Command::new("stat")
        .args(["-f", "-c", "%T"])
        .arg(p)
        .output()
        .unwrap();
    String::from_utf8(o.stdout).unwrap().trim().to_owned()
}

/// A scratch directory on the target directory's filesystem, the object row's `scratch_parent`: the write_bytes oracle
/// needs a filesystem that accounts block-layer writes. tmpfs there is a named harness error, never a pass or a skip.
fn scratch(name: &str) -> PathBuf {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&base).unwrap();
    let t = fs_type(&base);
    assert!(
        t != "tmpfs" && t != "ramfs",
        "HARNESS: CARGO_TARGET_TMPDIR {} is on {t}: the object row's write_bytes oracle has no data there",
        base.display()
    );
    let d = base.join(format!("t1-obj-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The short $TMPDIR for a scratch arm's runtime directory (storage's payload socket path must fit sun_path, 107 bytes,
/// which a target-directory path would not).
fn short_tmp(d: &Path) -> PathBuf {
    let name = d.file_name().unwrap().to_string_lossy().into_owned();
    let t = std::env::temp_dir().join(format!("t1o-{}", name.trim_start_matches("t1-obj-")));
    std::fs::create_dir_all(&t).unwrap();
    t
}

/// The two stubs written into `d`, executable: (lb, storage).
fn stubs(d: &Path) -> (PathBuf, PathBuf) {
    let (lb, st) = (d.join("nv-stx-lb"), d.join("nv-stx-storage"));
    std::fs::write(&lb, LB).unwrap();
    std::fs::write(&st, STORAGE).unwrap();
    chmod(&lb, "755");
    chmod(&st, "755");
    (lb, st)
}

/// The `nvstx-local-object` row from `t1_bed.py precheck --mode bed`, with the stubs as the arm's binaries.
fn object_row(d: &Path, extra: Value, env: &[(&str, &str)]) -> (bool, String) {
    let (lb, st) = stubs(d);
    // the bed build records of exactly these stubs (host triple, bed-file-identity): A3.1 and A3.1-storage green, the
    // object row's provenance half
    let host = if std::env::consts::ARCH == "aarch64" {
        "aarch64-unknown-linux-gnu"
    } else {
        "x86_64-unknown-linux-gnu"
    };
    let rec = |name: &str, package: &str, bin: &Path| {
        let p = d.join(name);
        let out = Command::new("sha256sum").arg(bin).output().unwrap();
        let sha = String::from_utf8(out.stdout).unwrap()[..64].to_owned();
        std::fs::write(
            &p,
            json!({"package": package, "profile": "release", "artifact_kind": "bin", "target": host,
                   "features": ["generic", "bed-file-identity"], "binary": {"sha256": sha}})
            .to_string(),
        )
        .unwrap();
        p.display().to_string()
    };
    let mut c = json!({
        "hosts": {"storage": {"alias": "s"}, "client": {"alias": "c"}}, "outbox": d.display().to_string(),
        "nvstx_launcher": bed().join("../nvstx/nvstx-launcher.sh").display().to_string(),
        "nvstx_binary": lb.display().to_string(), "nvstx_storage_binary": st.display().to_string(),
        "nvstx_build_record": rec("lb-record.json", "nv-stx-lb", &lb),
        "nvstx_storage_build_record": rec("st-record.json", "nv-stx-storage", &st),
        "nvstx_local_start_timeout_s": 15,
        "nvstx_local_object": {"meta": "none", "meta_cache_dir": d.display().to_string(),
                               "scratch_parent": d.display().to_string()}});
    for (k, v) in extra.as_object().unwrap() {
        if v.is_null() {
            c.as_object_mut().unwrap().remove(k);
        } else {
            c[k] = v.clone();
        }
    }
    let cfg = d.join("cfg.json");
    std::fs::write(&cfg, c.to_string()).unwrap();
    let order = d.join("order.log");
    let _ = std::fs::remove_file(&order);
    let tmp = short_tmp(d);
    let mut p = Command::new("python3");
    p.args(["-I", "-B"])
        .arg(bed().join("t1_bed.py"))
        .args(["precheck", "--mode", "bed", "--config"])
        .arg(&cfg)
        .env("TMPDIR", &tmp)
        .env("STUB_ORDER_LOG", &order);
    for (k, v) in env {
        p.env(k, v);
    }
    let o = p.output().unwrap();
    let doc: Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| {
        panic!(
            "precheck printed no document: {}",
            String::from_utf8_lossy(&o.stderr)
        )
    });
    let log = std::fs::read_to_string(&order).unwrap_or_default();
    // the local rows' own reasons, so a residue failure names its cause (the stubs also log `ready` and `crash`)
    let rows: Vec<String> = doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["id"].as_str().unwrap_or("").starts_with("nvstx-local"))
        .map(|c| c["what"].to_string())
        .collect();
    for name in log.lines().filter_map(|l| l.strip_prefix("start ")) {
        // no stub outlives a case: every start ends in a stop, or in a recorded crash (a stub that died on its own)
        let ended = log
            .lines()
            .filter(|l| *l == format!("stop {name}") || l.starts_with(&format!("crash {name}:")))
            .count();
        let started = log
            .lines()
            .filter(|l| *l == format!("start {name}"))
            .count();
        assert!(
            ended >= started,
            "{name} started and neither stopped nor crashed every time: {log}\nrows: {rows:?}"
        );
    }
    // the stop-order oracle the best-effort STOPPING=1 must not hide (nv-stx3's review of #581): the launcher stops
    // each process before its notify listener, so a stub's STOPPING=1 always has a listener to reach
    assert!(
        !log.contains("stopping-notify-failed"),
        "a stub's STOPPING=1 found no listener (stop order broken): {log}"
    );
    let left: Vec<_> = std::fs::read_dir(&tmp).unwrap().collect();
    assert!(left.is_empty(), "precheck left scratch behind: {left:?}");
    std::fs::remove_dir(&tmp).unwrap();
    // the pool mounts' own scratch under scratch_parent is removed too
    let pools: Vec<_> = std::fs::read_dir(d)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("t1-local-"))
        .collect();
    assert!(
        pools.is_empty(),
        "precheck left pool scratch behind: {pools:?}"
    );
    let r = doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "nvstx-local-object")
        .expect("the nvstx-local-object row")
        .clone();
    (
        r["ok"].as_bool().unwrap(),
        r["what"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn the_object_row_is_green_only_for_a_real_write_and_read_back() {
    for t in ["python3", "sha256sum", "setsid", "ip", "openssl"] {
        need(t);
    }
    let test = [("T1_TEST", "1")];
    // PRESERVE: storage writes the segment (holding LOCK and the segment open) and serves it after the restart
    let d = scratch("ok");
    let (ok, what) = object_row(&d, json!({}), &test);
    assert!(ok, "{what}");
    // green carries its evidence: the digest, the write_bytes deltas over the PUT (storage wrote the 1 MiB object; the
    // lb stub forwards over a socket, which write_bytes does not count), the pool LOCK holder and the row's wall time
    let ev = what
        .split("write_bytes over the PUT: ")
        .nth(1)
        .unwrap_or_else(|| panic!("no write_bytes evidence: {what}"));
    let field = |name: &str| -> u64 {
        ev.split(&format!("{name} "))
            .nth(1)
            .and_then(|s| s.split([' ', ')']).next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("no {name} evidence: {what}"))
    };
    assert!(field("storage") >= 1 << 20, "storage's write_bytes: {what}");
    assert!(field("lb") < 1 << 20, "the lb's write_bytes: {what}");
    let _ = field("lb wchar");
    assert!(what.contains("pool LOCK: ['storage', 'storage']"), "{what}");
    assert!(what.contains("segment open in storage: True"), "{what}");
    assert!(what.contains("sha256 "), "no digest: {what}");
    assert!(what.contains(" s]"), "no wall time: {what}");
    std::fs::remove_dir_all(&d).unwrap();
    // DENY: each way an object is not really on disk, or not really read back, is red with its reason
    for (env, want) in [
        (("STUB_STORAGE", "memory"), "not in any pool segment file"),
        (("STUB_STORAGE", "stray"), "not in a segment file"),
        (
            ("STUB_STORAGE", "ephemeral"),
            "after the restart answered HTTP 404",
        ),
        (("STUB_LB", "503"), "not serving (503)"),
        // an lb refusing the client's signature (SigV4 SignatureDoesNotMatch): red with the 403
        (("STUB_LB", "403"), "answered HTTP 403"),
        (("STUB_LB", "flip"), "returned other bytes"),
        (("STUB_LB", "cut"), "did not reach the lb: IncompleteRead"),
        (("STUB_LB", "lb-writes"), "the lb holds a pool file open"),
    ] {
        let d = scratch(env.1);
        let (ok, what) = object_row(&d, json!({}), &[test[0], env]);
        assert!(!ok && what.contains(want), "{env:?}: {what}");
        std::fs::remove_dir_all(&d).unwrap();
    }
    // DENY: a red local-start, a missing config block, and meta = none outside the test environment
    let d = scratch("pre");
    let (ok, what) = object_row(&d, json!({}), &[test[0], ("STUB_EXIT", "nv-stx-lb:0")]);
    assert!(
        !ok && what.contains("needs nvstx-local-start green"),
        "{what}"
    );
    let (ok, what) = object_row(&d, json!({"nvstx_local_object": Value::Null}), &test);
    assert!(!ok && what.contains("not configured"), "{what}");
    // DENY (provenance half of (a)): the same arm with a red record row (no storage build record) is red, though it
    // would come up
    let (ok, what) = object_row(
        &d,
        json!({"nvstx_storage_build_record": Value::Null}),
        &test,
    );
    assert!(
        !ok && what.contains("needs A3.1 and A3.1-storage green"),
        "{what}"
    );
    let (ok, what) = object_row(&d, json!({}), &[]);
    assert!(!ok && what.contains("test-only"), "{what}");
    std::fs::remove_dir_all(&d).unwrap();
}

/// B1, oracle (a) as nv-stx recommends (4 November 2026: CP-014 holds no pool LOCK before D9-2, and a segment's open
/// fd is not a contract). Who wrote the object comes from the kernel's write_bytes, the content is checked again after
/// the restart, and a pool LOCK binds only where one exists.
/// - **PRESERVE:** storage closes the segment after the write (green, "segment open in storage: False"); storage
///   holds no pool LOCK at all and closes the segment (green, "no pool LOCK yet (D9-2)"), the real D9-1a/D9-1b case.
/// - **DENY:** a LOCK file nobody holds (paired with `nolock`) and a LOCK held by another process are red; an lb that
///   writes the pool and closes the file (no fd left to see) is red by write_bytes alone; a storage whose writes are
///   done by another process (both deltas 0) is red "no data for (a)"; a storage that moves its segment out of the
///   segment directory at stop is red after the restart; pool mounts on tmpfs (a stubbed mountinfo) are red "no data
///   for (a)" before anything starts; the stubbed mountinfo outside T1_TEST is refused.
#[test]
fn the_object_row_reads_who_wrote_it_from_write_bytes() {
    for t in ["python3", "sha256sum", "setsid", "ip", "openssl", "stat"] {
        need(t);
    }
    let test = ("T1_TEST", "1");
    for (mode, want) in [
        ("close", "segment open in storage: False"),
        ("nolock", "pool LOCK: no pool LOCK yet (D9-2)"),
    ] {
        let d = scratch(mode);
        let (ok, what) = object_row(&d, json!({}), &[test, ("STUB_STORAGE", mode)]);
        assert!(ok && what.contains(want), "{mode}: {what}");
        std::fs::remove_dir_all(&d).unwrap();
    }
    for (env, want) in [
        (
            ("STUB_STORAGE", "lock-unheld"),
            "pool 0's LOCK (nv-stx/LOCK) exists but is held by nobody, not by storage (",
        ),
        // write_bytes alone: the lb closed its pool file, so no fd is left for the fd oracle to name first
        (
            ("STUB_LB", "lb-writes-closed"),
            "bytes to the storage layer during the PUT (at least the object): not storage",
        ),
        (
            ("STUB_STORAGE", "helper"),
            "no data for (a): neither process's write_bytes moved over the PUT",
        ),
        (
            ("STUB_STORAGE", "moves"),
            "after the restart: the body is in the pool directory but not in a segment file",
        ),
    ] {
        let d = scratch(env.1);
        let (ok, what) = object_row(&d, json!({}), &[test, env]);
        assert!(!ok && what.contains(want), "{env:?}: {what}");
        std::fs::remove_dir_all(&d).unwrap();
    }
    // storage's own bound alone (nv-stx3's review of #581, MED-1): another process does storage's writes while the lb
    // writes one log page, so neither the both-zero NO DATA nor the lb's bound decides; only "storage wrote less than
    // the object" can
    let d = scratch("storage-short");
    let (ok, what) = object_row(
        &d,
        json!({}),
        &[
            test,
            ("STUB_STORAGE", "helper"),
            ("STUB_LB_LOG_BYTES", "4096"),
        ],
    );
    assert!(
        !ok && what.contains("storage wrote 0 bytes to the storage layer during the PUT, less than the object (1048576)"),
        "{what}"
    );
    std::fs::remove_dir_all(&d).unwrap();
    // a LOCK held by another process: red, naming that process's PID (a number, not storage's)
    let d = scratch("lock-other");
    let (ok, what) = object_row(&d, json!({}), &[test, ("STUB_STORAGE", "lock-other")]);
    let holder = what
        .split("exists but is held by ")
        .nth(1)
        .and_then(|s| s.split(',').next())
        .unwrap_or("");
    assert!(
        !ok && holder.parse::<u32>().is_ok() && what.contains(", not by storage ("),
        "{what}"
    );
    std::fs::remove_dir_all(&d).unwrap();
    // tmpfs: a mountinfo naming scratch_parent a tmpfs mount; no tmpfs is mounted
    let d = scratch("tmpfs");
    let mi = d.join("mountinfo");
    std::fs::write(
        &mi,
        format!(
            "1 0 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
             90 1 0:61 / {} rw,nosuid shared:9 - tmpfs tmpfs rw,size=65536k\n",
            d.display()
        ),
    )
    .unwrap();
    let mi_s = mi.display().to_string();
    let (ok, what) = object_row(&d, json!({}), &[test, ("T1_TEST_MOUNTINFO", &mi_s)]);
    assert!(
        !ok && what.contains("no data for (a): ")
            && what.contains("is on tmpfs: write_bytes has no data"),
        "{what}"
    );
    let order = std::fs::read_to_string(d.join("order.log")).unwrap_or_default();
    // local-start ran its own arm (in $TMPDIR); the object row's arm never started
    assert_eq!(
        order.lines().filter(|l| l.starts_with("start ")).count(),
        2,
        "{order}"
    );
    let (ok, what) = object_row(&d, json!({}), &[("T1_TEST_MOUNTINFO", &mi_s)]);
    assert!(
        !ok && what.contains("T1_TEST_MOUNTINFO is a test-only setting"),
        "{what}"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

fn py(code: &str) -> String {
    let o = Command::new("python3")
        .args(["-I", "-B", "-c"])
        .arg(format!(
            "import sys; sys.path.insert(0, {:?})\n{code}",
            bed().display().to_string()
        ))
        .env("T1_TEST", "1")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap().trim().to_owned()
}

/// The scratch arm's port claim (the cause of the t1_precheck_object flake, confirmed in train 031139Z: "start exit 1:
/// OSError: [Errno 98] Address already in use"; the old allocator released a `bind(0)` port that any other process's
/// `bind(0)` or `connect()` autobind could take before the lb bound it). Narrow test bands make each property able to
/// fail; children are separate processes with their own TMPDIR and XDG_RUNTIME_DIR, as concurrent tests have. The
/// test-slice ports are fixed, and remote-cargo's 4 slots run lanes side by side as one user (one /tmp), so a copy of
/// this test in another lane would take them: the whole body holds a host-wide flock (`test-slice.lock` in the claim
/// directory, a bounded wait), so concurrent copies run one after another instead of reddening each other.
/// - **PRESERVE:** every claimed port lies outside the kernel's ephemeral range (read here from /proc); 16 concurrent
///   claimers on a 48-port band, one of whose ports a plain listener occupies, hold 16 distinct ports and never the
///   occupied one; a port held by another process is claimable again once that process exits; ScratchArm releases its
///   claim when the arm is removed.
/// - **DENY:** while another process holds the only port, or a listener occupies it, a claim is a LocalRowError, never
///   a fallback; a claim on a fully held 2-port band is refused (exhaustion); a band inside the kernel's range (an
///   injected range file), a band outside the test slice, and T1_TEST_PORT_BAND without T1_TEST are refused.
/// - The race's band has spare ports because other tests on a shared builder bind random loopback ports below the
///   ephemeral range without claiming them (lb_ready.rs `free_port`, real_console_e2e.rs `pick_port`): on the old
///   16-port band one such listener left a claimer refused (train run 0954 on b2; reproduced on b1 with a plain listener
///   on one band port: 15 distinct, 1 refused, the 17th refused).
#[test]
fn scratch_arm_ports_are_claimed_outside_the_ephemeral_range() {
    let out = py(r##"
import fcntl, json, os, socket, subprocess, sys, time, t1_bed
# Concurrent copies of this test (another lane in another remote-cargo slot, the same user, the same /tmp) would take
# each other's fixed test-slice ports: serialise on a host-wide lock, released when this process exits.
SLICE_LOCK = os.open(os.path.join(t1_bed._claim_dir(), "test-slice.lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                     0o600)
_deadline = time.monotonic() + 300
while True:
    try:
        fcntl.flock(SLICE_LOCK, fcntl.LOCK_EX | fcntl.LOCK_NB)
        break
    except BlockingIOError:
        if time.monotonic() > _deadline:
            raise SystemExit("HARNESS: another copy of this test held test-slice.lock for 300 s")
        time.sleep(0.2)
HERE = t1_bed.HERE
CHILD = ("import os, sys; sys.path.insert(0, sys.argv[1]); import t1_bed\n"
         "port, fd = t1_bed.claim_port()\n"
         "print(port, flush=True)\n"
         "sys.stdin.read()\n")
import shutil, tempfile
ENVS = tempfile.mkdtemp(prefix="t1-port-env-")
def spawn(band, i=0):
    # each child has its own existing TMPDIR and XDG_RUNTIME_DIR (a missing TMPDIR would fall back to /tmp and hide a
    # TMPDIR-derived claim directory)
    own = {k: os.path.join(ENVS, "%s-%s-%d" % (k, band, i)) for k in ("TMPDIR", "XDG_RUNTIME_DIR")}
    for v in own.values():
        os.makedirs(v, mode=0o700, exist_ok=True)
    env = dict(os.environ, T1_TEST="1", T1_TEST_PORT_BAND=band, **own)
    return subprocess.Popen([sys.executable, "-I", "-B", "-c", CHILD, HERE], env=env, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True)
def held(p):
    line = p.stdout.readline()
    return int(line) if line.strip() else None  # None: the child's claim was refused (its traceback is on stderr)
def child(band):
    p = spawn(band)
    return p, held(p)
def claim(band=None, **env):
    old = dict(os.environ)
    os.environ.pop("T1_TEST_PORT_BAND", None)
    if band:
        os.environ["T1_TEST_PORT_BAND"] = band
    os.environ.update(env)
    try:
        port, fd = t1_bed.claim_port()
        os.close(fd)
        return ["ok", port]
    except t1_bed.LocalRowError as e:
        return ["refused", str(e)]
    finally:
        os.environ.clear(); os.environ.update(old)
res = {}
lo, hi = (int(x) for x in open("/proc/sys/net/ipv4/ip_local_port_range").read().split())
res["range"] = [lo, hi]
default = [claim() for _ in range(20)]
res["outside"] = all(c[0] == "ok" and not lo <= c[1] <= hi for c in default) or default
# a port held by another process (its own TMPDIR) is not claimable while held, and is once it exits
p, res["held_port"] = child("31950-31950")
res["while_held"] = claim("31950-31950")
p.stdin.close(); p.wait()
res["after_exit"] = claim("31950-31950")
# a listener that does not claim (another program) occupies the only port
l = socket.socket(); l.bind(("127.0.0.1", 31951)); l.listen(1)
res["listener"] = claim("31951-31951")
l.close()
# 16 claimers, all started before any is read (they race), each holding until released, on a 48-port band with room to
# spare: other tests on a shared host bind random loopback ports below the ephemeral range without claiming them
# (lb_ready.rs free_port, real_console_e2e.rs pick_port), and on a band with no spare port one such listener left a
# claimer refused (train run 0954). One band port is held by a plain listener here, so a skipped occupied port is part
# of the property: the 16 still hold 16 distinct ports, never the occupied one
occupant = socket.socket()
try:
    occupant.bind(("127.0.0.1", 31947)); occupant.listen(1)
except OSError:
    pass  # another program already occupies it: still an occupied, unclaimed port
kids = [spawn("31900-31947", i) for i in range(16)]
ports = [held(k) for k in kids]
res["ports"] = ports
res["distinct"] = len({p for p in ports if p is not None})
res["occupied_taken"] = 31947 in ports
for k in kids:
    k.stdin.close(); k.wait()
occupant.close()
# exhaustion: a band whose every port is held (or, on a shared host, otherwise in use) refuses the next claim
kids = [spawn("31960-31961", i) for i in range(2)]
for k in kids:
    held(k)
res["seventeenth"] = claim("31960-31961")
for k in kids:
    k.stdin.close(); k.wait()
shutil.rmtree(ENVS)
# the refusals of the band itself: an injected kernel range covering the band
fd, rng = tempfile.mkstemp(prefix="t1-port-range-")
os.write(fd, b"1024 65535\n"); os.close(fd)
res["inside_range"] = claim("31990-31991", T1_TEST_EPHEMERAL=rng)
os.remove(rng)
res["outside_slice"] = claim("30000-30001")
res["test_only"] = claim("31992-31992", T1_TEST="0")
res["ephemeral_test_only"] = claim(None, T1_TEST="0", T1_TEST_EPHEMERAL=os.devnull)
# the claim directory, for a stand-in euid (the real directory is never touched). Each refusal is reached alone:
# lstat_as_ours makes whatever sits at the path look owned by the stand-in, so a symlink and a plain file are refused by
# their type checks only (nv-stx3's MED-1: before, the uid check refused them all); another user's directory by the
# owner check (lstat real); a directory of ours open to group (0770) or to others (0707) by the mode check; the same
# directory, ours and 0700, is used (paired positive)
real_geteuid, real_lstat = os.geteuid, os.lstat
fake = 3999999000 + os.getpid() % 1000
cd = "/tmp/nvstx-t1-port-claims-%d" % fake
target = tempfile.mkdtemp(prefix="t1-port-target-")
def lstat_as_ours(p, *a, **k):
    st = real_lstat(p, *a, **k)
    if p != cd:
        return st
    f = list(st); f[4] = fake
    return os.stat_result(f)
os.geteuid = lambda: fake
try:
    os.lstat = lstat_as_ours
    os.symlink(target, cd)
    res["dir_symlink"] = claim("31994-31994")
    os.remove(cd)
    open(cd, "w").close()
    res["dir_file"] = claim("31994-31994")
    os.remove(cd)
    os.mkdir(cd, 0o700)
    os.lstat = real_lstat
    res["dir_foreign"] = claim("31994-31994")
    os.lstat = lstat_as_ours
    os.chmod(cd, 0o770)
    res["dir_open"] = claim("31994-31994")
    os.chmod(cd, 0o707)
    res["dir_open_others"] = claim("31994-31994")
    os.chmod(cd, 0o700)
    res["dir_ours"] = claim("31994-31994")
finally:
    os.geteuid, os.lstat = real_geteuid, real_lstat
    if os.path.islink(cd):
        os.remove(cd)
    else:
        shutil.rmtree(cd, ignore_errors=True)
    shutil.rmtree(target, ignore_errors=True)
# ScratchArm holds its claim for its life and releases it when removed
os.environ["T1_TEST_PORT_BAND"] = "31980-31980"
arm = t1_bed.ScratchArm({"nvstx_launcher": "/bin/true"}, "/bin/true", "/bin/true", 10, "t1-port-")
res["arm_listen"] = arm.listen
res["during_arm"] = claim("31980-31980")
arm._remove()
res["after_arm"] = claim("31980-31980")
res["arm_dir_left"] = os.path.exists(arm.d)
print(json.dumps(res))
"##);
    let r: Value = serde_json::from_str(&out).unwrap();
    let (lo, hi) = (
        r["range"][0].as_u64().unwrap(),
        r["range"][1].as_u64().unwrap(),
    );
    // the plan's M1: the host's ephemeral range is evidence on every run (the claim band must lie outside it), so the
    // test prints it, as d36_provider_alloc prints its measured figures
    #[allow(clippy::print_stderr)]
    fn report(line: &str) {
        eprintln!("{line}");
    }
    report(&format!(
        "ip_local_port_range on this host: {lo}-{hi}; 16 racing claimers held {}",
        r["ports"]
    ));
    // the host assumption (stricter than claim_port needs, which only needs one candidate left): the whole claim band
    // and test slice 24000-31999 lie outside the kernel's range, as on the builder and the bed (32768-60999); a host
    // whose range reaches into it gives no data here, not a product failure
    assert!(
        lo > 31999 || hi < 24000,
        "HARNESS: this host's ephemeral range {lo}-{hi} covers the claim band: {r}"
    );
    assert_eq!(r["outside"], true, "{r}");
    assert_eq!(r["held_port"], 31950, "{r}");
    assert_eq!(
        r["while_held"][0], "refused",
        "another process's claim was taken: {r}"
    );
    assert!(
        r["while_held"][1]
            .as_str()
            .unwrap()
            .contains("no claimable loopback port in 31950-31950"),
        "{r}"
    );
    assert_eq!(
        r["after_exit"],
        json!(["ok", 31950]),
        "the claim is the lock, released with its process: {r}"
    );
    assert_eq!(
        r["listener"][0], "refused",
        "a port in use was claimed: {r}"
    );
    assert_eq!(
        r["distinct"], 16,
        "concurrent claimers shared a port or one was refused with room left: {r}"
    );
    assert_eq!(
        r["occupied_taken"], false,
        "a port a listener occupies was claimed: {r}"
    );
    assert_eq!(
        r["seventeenth"][0], "refused",
        "a claim on a fully held band: {r}"
    );
    assert_eq!(
        r["inside_range"][0], "refused",
        "a band inside the kernel's range was used: {r}"
    );
    assert!(
        r["inside_range"][1]
            .as_str()
            .unwrap()
            .contains("lies inside the kernel's ephemeral range"),
        "{r}"
    );
    assert!(
        r["outside_slice"][1]
            .as_str()
            .unwrap()
            .contains("is outside 31900-31999"),
        "{r}"
    );
    assert!(
        r["test_only"][1].as_str().unwrap().contains("test-only"),
        "{r}"
    );
    assert_eq!(
        r["ephemeral_test_only"],
        json!([
            "refused",
            "T1_TEST_EPHEMERAL is a test-only setting (T1_TEST=1)"
        ]),
        "{r}"
    );
    for (case, why) in [
        ("dir_symlink", "is a symlink, not a directory"),
        ("dir_file", "is not a directory (remove it)"),
        ("dir_foreign", "not to this user"),
        ("dir_open", "is open to other users (mode 770)"),
        ("dir_open_others", "is open to other users (mode 707)"),
    ] {
        assert!(
            r[case][0] == "refused" && r[case][1].as_str().unwrap().contains(why),
            "{case} must be refused by its own check ({why}): {r}"
        );
    }
    assert_eq!(
        r["dir_ours"],
        json!(["ok", 31994]),
        "the paired positive: {r}"
    );
    assert_eq!(r["arm_listen"], "127.0.0.1:31980", "{r}");
    assert_eq!(
        r["during_arm"][0], "refused",
        "the arm's port was claimable during its life: {r}"
    );
    assert_eq!(
        r["after_arm"],
        json!(["ok", 31980]),
        "the arm did not release its claim: {r}"
    );
    assert_eq!(r["arm_dir_left"], false, "{r}");
}

/// objcheck's MinIO oracle (B2) against fixture trees in F5's layout, with no MinIO in CI. The placements are the
/// oracle: drive i's slice for each key as the real pinned MinIO (RELEASE.2025-10-15T17-29-55Z, EC:0, bucket `d36`)
/// wrote them in B6 on 4 November 2026, copied here from that run's verdict lines, never computed by the code under
/// test. The keys cover every residue of crc32 mod 4 (so mod 2 too).
/// - **PRESERVE:** 1, 2 and 4 drives in MinIO's own placement are green, the identity placement and the rotations.
/// - **DENY (red):** a missing slice, a duplicated slice, a slice outside the object's `part.1` (a stray copy under
///   `.minio.sys/tmp`), a `part.1` that is not the shard + 32 bytes, and a valid permutation that is not MinIO's.
/// - **NO DATA:** parity 1, 3 or 8 drives (not qualified), an object larger than one 1 MiB erasure block.
#[test]
fn objcheck_reads_minio_s_layout_against_the_real_placements() {
    let d = scratch("minio");
    let out = py(&format!(
        r##"
import json, os, secrets, objcheck as oc
D = {d:?}
body = secrets.token_bytes(1 << 20)
def tree(name, key, placement, size_fix=0, stray=False):
    n = len(placement)
    drives = [os.path.join(D, name, f"d{{i}}") for i in range(n)]
    sl = -(-len(body) // n)
    for i, dr in enumerate(drives):
        obj = os.path.join(dr, "minio", "d36", key)
        os.makedirs(os.path.join(obj, "uuid-1"))
        open(os.path.join(obj, "xl.meta"), "wb").write(b"XL2 meta")
        s = placement[i]
        if s is not None:
            open(os.path.join(obj, "uuid-1", "part.1"), "wb").write(os.urandom(32) + body[s * sl:(s + 1) * sl] + b"\0" * size_fix)
    if stray:
        t = os.path.join(drives[0], "minio", ".minio.sys", "tmp")
        os.makedirs(t)
        open(os.path.join(t, "leftover"), "wb").write(body[:sl])
    return drives
def check(drives, key, parity=0, b=body):
    try:
        why, ev = oc.minio_slices(drives, "d36", key, b, parity)
        return ["green", ev] if why is None else ["red", why]
    except oc.NoData as e:
        return ["nodata", str(e)]
real = [(1, "b6-key-5", [0]), (2, "b6-key-5", [1, 0]), (2, "b6-key-1", [0, 1]),
        (4, "b6-key-5", [1, 2, 3, 0]), (4, "b6-key-1", [2, 3, 0, 1]), (4, "b6-key-4", [3, 0, 1, 2]),
        (4, "b6-key-0", [0, 1, 2, 3])]
res = {{"green": [check(tree(f"g{{n}}-{{k}}", k, p), k) for n, k, p in real]}}
k = "b6-key-5"
for case, kw in (("missing", dict(placement=[1, 2, 3, None])), ("dup", dict(placement=[1, 1, 3, 0])),
                 ("stray", dict(placement=[1, 2, 3, 0], stray=True)), ("size", dict(placement=[1, 2, 3, 0], size_fix=1)),
                 ("order", dict(placement=[0, 1, 2, 3]))):
    res[case] = check(tree(case, k, **kw), k)
res["parity"] = check(tree("parity", k, [1, 0]), k, parity=1)
res["n3"] = check([os.path.join(D, "x")] * 3, k)
res["n8"] = check([os.path.join(D, "x")] * 8, k)
res["big"] = check(tree("big", k, [1, 0]), k, b=body + b"x")
# the content scan's reader: a file gone since the listing is "not found"; one it cannot read is NO DATA, never "the
# bytes are not there" (a directory stands in for an unreadable file: open() refuses it even as root)
res["gone"] = oc.find_in_file(os.path.join(D, "no-such-file"), b"x")
# a drive whose minio/ tree cannot be listed is NO DATA, never red (a file stands where the directory belongs: listing
# it fails even as root)
bad = os.path.join(D, "bad-drive")
os.makedirs(bad)
open(os.path.join(bad, "minio"), "w").write("x")
res["unlistable"] = check([bad] * 4, k)
try:
    res["unreadable"] = ["found", oc.find_in_file(D, b"x")]
except oc.NoData as e:
    res["unreadable"] = ["nodata", str(e)]
print(json.dumps(res))
"##
    ));
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["gone"], -1, "{r}");
    assert_eq!(r["unlistable"][0], "nodata", "{r}");
    assert!(
        r["unlistable"][1]
            .as_str()
            .unwrap()
            .contains("cannot list minio (NotADirectoryError)"),
        "{r}"
    );
    assert_eq!(r["unreadable"][0], "nodata", "{r}");
    assert!(
        r["unreadable"][1]
            .as_str()
            .unwrap()
            .contains("no data for the content check"),
        "{r}"
    );
    for (i, g) in r["green"].as_array().unwrap().iter().enumerate() {
        assert_eq!(g[0], "green", "real placement {i}: {g}");
        assert_eq!(g[1]["map_matches_prediction"], true, "{g}");
    }
    for (case, want) in [
        ("missing", "slice 0 of the object is on no drive"),
        ("dup", "slice 1 is on 2 drives"),
        (
            "stray",
            "slice 0 is on drive 0 outside the object's part.1 (.minio.sys/tmp/leftover)",
        ),
        (
            "size",
            "part.1 is 262177 bytes, not the 262144-byte shard + 32",
        ),
        ("order", "not MinIO's hashOrder placement [1, 2, 3, 0]"),
    ] {
        assert_eq!(r[case][0], "red", "{case}: {r}");
        assert!(r[case][1].as_str().unwrap().contains(want), "{case}: {r}");
    }
    for (case, want) in [
        // S4.12: EC:2 over 6 drives (the EC A/B's MinIO arm) is qualified too; EC:1 over 2 drives still is not
        (
            "parity",
            "MinIO EC:1 over 2 drives: only EC:0 and (drives, parity) [(6, 2)] are qualified",
        ),
        ("n3", "3 drives: only [1, 2, 4] are qualified"),
        ("n8", "8 drives: only [1, 2, 4] are qualified"),
        ("big", "spans several erasure blocks"),
    ] {
        assert_eq!(r[case][0], "nodata", "{case}: {r}");
        assert!(r[case][1].as_str().unwrap().contains(want), "{case}: {r}");
    }
    std::fs::remove_dir_all(&d).unwrap();
}

/// objcheck's CLI (B2), the one the bed procedure runs on the storage host, end to end against the stub arm brought up
/// by the launcher, with the kernel's own /proc readers.
/// - **PRESERVE:** `put` against storage that writes a segment is green (exit 0) with storage's write_bytes at least
///   the object; after a launcher restart `get` is green with the same sha256.
/// - **DENY:** storage that keeps the object in memory: `put` red (exit 1, "not in any pool segment file") and `get`
///   red after the restart; a reused state directory is NO DATA (exit 3), nothing overwritten; a `--pid` without the
///   lb is a usage error (exit 2).
/// - **No residue:** the pool scratch under the disk-backed parent is removed.
#[test]
fn objcheck_cli_puts_and_gets_through_the_stub_arm() {
    for t in ["python3", "sha256sum", "setsid", "ip", "openssl"] {
        need(t);
    }
    let d = scratch("cli");
    stubs(&d);
    let out = py(&format!(
        r##"
import json, os, subprocess, sys, t1_bed
D = {d:?}
lb, st = os.path.join(D, "nv-stx-lb"), os.path.join(D, "nv-stx-storage")
launcher = os.path.join(t1_bed.T1, "nvstx", "nvstx-launcher.sh")
oc = os.path.join(t1_bed.HERE, "objcheck.py")
def run(*a):
    r = subprocess.run([sys.executable, "-I", "-B", oc, *a], capture_output=True, text=True)
    lines = r.stdout.strip().splitlines()
    return [r.returncode, json.loads(lines[-1]) if lines else None, r.stderr[-300:]]
res = {{}}
for case in ("disk", "memory"):
    os.environ["STUB_STORAGE"] = case
    with t1_bed.ScratchArm({{"nvstx_launcher": launcher}}, lb, st, 15, "t1-oc-", data_parent=D) as arm:
        up = arm.start()
        creds = os.path.join(arm.d, "c.creds")
        fd = os.open(creds, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, f"access_key_id={{arm.creds[0]}}\nsecret_access_key={{arm.creds[1]}}\n".encode())
        os.close(fd)
        common = ["--endpoint", arm.listen, "--name", t1_bed.S3_NAME, "--ca", os.path.join(arm.pki, "ca.crt"),
                  "--creds", creds]
        state = os.path.join(arm.d, "state")
        put = ["--arm", "nvstx", "--bucket", "b1", "--key", "k1", "--drives", ",".join(arm.data)]
        pids = f"storage={{arm.pid('storage')}},lb={{arm.pid('lb')}}"
        p = run("put", *common, "--state", state, *put, "--pid", pids)
        again = run("put", *common, "--state", state, *put, "--pid", pids)
        nolb = run("put", *common, "--state", state + "2", *put, "--pid", f"storage={{arm.pid('storage')}}")
        loose = os.path.join(arm.d, "loose.creds")  # a credential file others can read: refused before any state
        fd = os.open(loose, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, b"access_key_id=a\nsecret_access_key=b\n")
        os.close(fd)
        os.chmod(loose, 0o644)
        lc = run("put", *[loose if x == creds else x for x in common], "--state", state + "3", *put, "--pid", pids)
        arm.stop()
        up2 = arm.start()
        g = run("get", *common, "--state", state)
        res[case] = {{"up": up, "up2": up2, "put": p, "again": again, "nolb": nolb[0], "get": g,
                      "loose": lc[:2], "loose_state": os.path.exists(state + "3")}}
res["left"] = [n for n in os.listdir(D) if n.startswith("t1-oc-")]
print(json.dumps(res))
"##
    ));
    let r: Value = serde_json::from_str(&out).unwrap();
    let ok = &r["disk"];
    assert_eq!(ok["up"][0], true, "{r}");
    assert_eq!(ok["put"][0], 0, "{r}");
    assert_eq!(ok["put"][1]["verdict"], "green", "{r}");
    assert!(
        ok["put"][1]["storage_write_bytes"].as_u64().unwrap() >= 1 << 20,
        "{r}"
    );
    assert_eq!(
        ok["put"][1]["pool_lock"],
        json!(["storage", "storage"]),
        "{r}"
    );
    assert_eq!(ok["up2"][0], true, "{r}");
    assert_eq!(ok["get"][0], 0, "{r}");
    assert_eq!(ok["get"][1]["sha256"], ok["put"][1]["sha256"], "{r}");
    assert_eq!(ok["again"][0], 3, "a reused state directory: {r}");
    assert!(
        ok["again"][1]["reason"]
            .as_str()
            .unwrap()
            .contains("cannot write the put state"),
        "{r}"
    );
    assert_eq!(ok["nolb"], 2, "{r}");
    // DENY: a 0644 credential file is NO DATA (exit 3) before any state is written; the reason names no path or value
    assert_eq!(ok["loose"][0], 3, "{r}");
    let why = ok["loose"][1]["reason"].as_str().unwrap();
    assert!(
        why.contains("--creds file is not a readable 0600 file") && !why.contains("loose.creds"),
        "{r}"
    );
    assert_eq!(ok["loose_state"], false, "{r}");
    let mem = &r["memory"];
    assert_eq!(mem["put"][0], 1, "{r}");
    assert!(
        mem["put"][1]["reason"]
            .as_str()
            .unwrap()
            .contains("not in any pool segment file"),
        "{r}"
    );
    assert_eq!(mem["get"][0], 1, "{r}");
    assert!(
        mem["get"][1]["reason"]
            .as_str()
            .unwrap()
            .starts_with("after the restart: "),
        "{r}"
    );
    assert_eq!(r["left"], json!([]), "pool scratch left: {r}");
    std::fs::remove_dir_all(&d).unwrap();
}

/// The oracle is AWS's published SigV4 test suite (aws4_testsuite, credentials AKIDEXAMPLE, 20150830T123600Z),
/// copied here from its .authz files, never computed by the code under test.
#[test]
fn s3obj_reproduces_the_aws_sigv4_test_suite() {
    let out = py(r#"
import hashlib, s3obj
S = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
h = {"Host": "example.amazonaws.com", "X-Amz-Date": "20150830T123600Z"}
print(s3obj.sign("GET", "/", [], h, hashlib.sha256(b"").hexdigest(), "AKIDEXAMPLE", S, "us-east-1", "service",
                 "20150830T123600Z")[0])
h["Content-Type"] = "application/x-www-form-urlencoded"
print(s3obj.sign("POST", "/", [], h, hashlib.sha256(b"Param1=value1").hexdigest(), "AKIDEXAMPLE", S, "us-east-1",
                 "service", "20150830T123600Z")[0])
"#);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines[0],
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
         SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    );
    assert_eq!(
        lines[1],
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
         SignedHeaders=content-type;host;x-amz-date, \
         Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"
    );
}

/// The meta client leaf storage presents (local_meta's, and ScratchArm's scratch one) carries SAN URI 1 in the SEAM-13
/// §3.12 `svc-uri` form that nv-stx5's seeding tool verifies. The oracle is a regex transcribed here from the ABNF
/// (domain `dev-` 1*16 [a-z0-9], `cl_`/`nd_` + 26 SEAM-02 canonical base32, role, `q/cp-019.<run>`), never the
/// format string under test; the pre-fix shape `nvstx://dev/<run>/node/run-host/role/storage/q/cp-019` must fail it.
/// The server leaf's role is `metadata-pd`, and both rows' leaves share the one run identity.
#[test]
fn the_meta_leaves_carry_the_seam_13_svc_uri() {
    need("openssl");
    let d = scratch("san");
    let out = py(&format!(
        r#"
import json, re, subprocess, os, local_meta, t1_bed
ID = r"[0-7][0-9a-hjkmnp-tv-z]{{25}}"
SVC = re.compile(r"nvstx://dev-([a-z0-9]{{1,16}})/cl_" + ID + r"/node/nd_" + ID +
                 r"/role/(agent|lb|storage|kms|console|verifier|plugin-worker|metadata-tikv|metadata-pd|frontend)"
                 r"(/q/[a-z0-9._-]{{1,63}})?")
def uri(crt):
    t = subprocess.run(["openssl", "x509", "-in", crt, "-noout", "-ext", "subjectAltName"], capture_output=True,
                       text=True, check=True).stdout
    return re.search(r"URI:(\S+?)(,|$)", t, re.M).group(1)
i = local_meta.run_identity()
m = os.path.join({d:?}, "meta"); os.makedirs(m)
t = local_meta.make_pki(m, i)
s = os.path.join({d:?}, "scratch"); os.makedirs(s)
t1_bed._scratch_pki(s, i, scratch_meta=True)
res = {{}}
for name, crt in (("client", t["client_cert"]), ("server", t["cert"]), ("scratch-meta", s + "/meta.crt"),
                  ("storage-svc", s + "/st-svc.crt"), ("lb-svc", s + "/svc.crt")):
    u = uri(crt)
    g = SVC.fullmatch(u)
    res[name] = [u, bool(g) and g.group(1) == i["run"], g.group(2) if g else None]
res["old"] = bool(SVC.fullmatch("nvstx://dev/local-meta-ab12_cd/node/run-host/role/storage/q/cp-019"))
res["run"] = i["run"]
print(json.dumps(res))
"#
    ));
    let r: Value = serde_json::from_str(&out).unwrap();
    let run = r["run"].as_str().unwrap();
    for (leaf, role) in [
        ("client", "storage"),
        ("server", "metadata-pd"),
        ("scratch-meta", "storage"),
        ("storage-svc", "storage"),
        ("lb-svc", "lb"),
    ] {
        assert_eq!(r[leaf][1], true, "{leaf}: {}", r[leaf][0]);
        assert_eq!(r[leaf][2], role, "{leaf}: {}", r[leaf][0]);
    }
    // the lb's leaf names the same trust domain and cluster as storage's (its own node)
    let domain_cluster = |u: &Value| {
        u.as_str()
            .unwrap()
            .split("/node/")
            .next()
            .unwrap()
            .to_owned()
    };
    assert_eq!(
        domain_cluster(&r["lb-svc"][0]),
        domain_cluster(&r["storage-svc"][0])
    );
    for leaf in ["client", "scratch-meta"] {
        let u = r[leaf][0].as_str().unwrap();
        assert!(u.ends_with(&format!("/q/cp-019.{run}")), "{leaf}: {u}");
    }
    // one run identity: the meta client and the scratch meta leaf name the same cluster and storage node
    let prefix = |u: &Value| {
        u.as_str()
            .unwrap()
            .split("/role/")
            .next()
            .unwrap()
            .to_owned()
    };
    assert_eq!(prefix(&r["client"][0]), prefix(&r["scratch-meta"][0]));
    assert_eq!(prefix(&r["client"][0]), prefix(&r["storage-svc"][0]));
    assert_eq!(r["old"], false, "the oracle accepts the pre-fix shape");
    std::fs::remove_dir_all(&d).unwrap();
}

/// D9-1b (#576): with `nvstx_admission_tool`, ScratchArm runs nv-stx7's `bed-admission-fixtures` (here a fake that
/// records its argv and writes its outputs) and passes the three D9-1b inputs in arm.env.
/// - **PRESERVE:** the tool gets this run's trust domain, the cluster hex whose SEAM-02 text is the storage leaf's SAN
///   `cl_`, the storage service leaf for the decision and a numeric `--now-ms`; arm.env carries the admission files and
///   the topology `bed,bed,storage-0`. Without the key, arm.env carries none of them and no tool runs.
/// - **DENY:** a tool that fails is a red reason naming its exit code and stderr, and the scratch is removed.
///
/// The arms' scratch goes to this test's own short TMPDIR: the fail arm's "nothing left" check lists TMPDIR, and
/// remote-cargo runs concurrent train units as one user on one /tmp, so in the shared /tmp two copies of this test saw
/// each other's in-flight `t1-adm-fail-` scratch (train units u2192 and u2193, 22 Nov 05:15Z, both red).
#[test]
fn scratch_arm_passes_the_d9_1b_inputs_from_the_admission_tool() {
    need("openssl");
    let d = scratch("adm");
    let tmp = short_tmp(&d);
    let out = py(&format!(
        r##"
import os, tempfile
os.environ["TMPDIR"] = {tmp:?}
tempfile.tempdir = None
import json, re, subprocess, t1_bed, local_meta
D = {d:?}
tool = os.path.join(D, "fake-tool")
open(tool, "w").write('''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
open(os.environ["FAKE_ARGV"], "w").write(json.dumps(a))
if os.environ.get("FAKE_FAIL"):
    sys.stderr.write("bed-admission-fixtures: the member key is unreadable\\n"); sys.exit(1)
for flag in ("--signers-out",):
    open(a[a.index(flag) + 1], "w").write("signers")
for i, x in enumerate(a):
    if x == "--decision":
        open(a[i + 1].split(":")[2], "w").write("decision")
''')
os.chmod(tool, 0o755)
for b in ("lb", "st"):
    open(os.path.join(D, b), "w").write(b)
launcher = os.path.join(t1_bed.T1, "nvstx", "nvstx-launcher.sh")
os.environ["FAKE_ARGV"] = os.path.join(D, "argv.json")
res = {{}}
for case, cfg in (("with", {{"nvstx_launcher": launcher, "nvstx_admission_tool": tool}}),
                  ("both", {{"nvstx_launcher": launcher, "nvstx_admission_tool": tool,
                             "nvstx_admission_roles": ["storage", "lb"]}}),
                  ("without", {{"nvstx_launcher": launcher}})):
    if os.path.exists(os.environ["FAKE_ARGV"]):
        os.remove(os.environ["FAKE_ARGV"])
    with t1_bed.ScratchArm(cfg, os.path.join(D, "lb"), os.path.join(D, "st"), 10, "t1-adm-") as arm:
        env = dict(l.split("=", 1) for l in open(os.path.join(arm.rem, "nvstx", "arm.env")).read().splitlines())
        san = subprocess.run(["openssl", "x509", "-in", os.path.join(arm.pki, "st-svc.crt"), "-noout", "-ext",
                              "subjectAltName"], capture_output=True, text=True).stdout
        ran = os.path.exists(os.environ["FAKE_ARGV"])
        a = json.load(open(os.environ["FAKE_ARGV"])) if ran else []
        res[case] = {{"ran": ran, "argv": a, "env": {{k: v for k, v in env.items() if "ADMISSION" in k or "TOPOLOGY" in k}},
                      "san_cluster": re.search(r"/(cl_[0-9a-z]{{26}})/", san).group(1),
                      "td": arm.ident["trust_domain"], "pki": arm.pki,
                      "cluster_text": local_meta.typed_id("cl", bytes.fromhex(a[a.index("--cluster-id") + 1])) if ran else None}}
os.environ["FAKE_FAIL"] = "1"
before = set(os.listdir(os.environ.get("TMPDIR", "/tmp")))
try:
    t1_bed.ScratchArm({{"nvstx_launcher": launcher, "nvstx_admission_tool": tool}}, os.path.join(D, "lb"),
                      os.path.join(D, "st"), 10, "t1-adm-fail-").__enter__()
    res["fail"] = "entered"
except t1_bed.LocalRowError as e:
    res["fail"] = str(e)
res["fail_left"] = [n for n in set(os.listdir(os.environ.get("TMPDIR", "/tmp"))) - before if n.startswith("t1-adm-fail-")]
del os.environ["FAKE_FAIL"]
try:
    t1_bed.ScratchArm({{"nvstx_launcher": launcher, "nvstx_admission_tool": tool, "nvstx_admission_roles": ["kms"]}},
                      os.path.join(D, "lb"), os.path.join(D, "st"), 10, "t1-adm-fail-").__enter__()
    res["bad_roles"] = "entered"
except t1_bed.LocalRowError as e:
    res["bad_roles"] = str(e)
print(json.dumps(res))
"##
    ));
    let r: Value = serde_json::from_str(&out).unwrap();
    let w = &r["with"];
    assert_eq!(w["ran"], true, "{r}");
    let a: Vec<&str> = w["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    let arg = |f: &str| a[a.iter().position(|x| *x == f).unwrap() + 1];
    assert_eq!(arg("--trust-domain"), w["td"].as_str().unwrap());
    assert_eq!(
        w["cluster_text"], w["san_cluster"],
        "the decision's cluster is the SAN's: {r}"
    );
    let pki = w["pki"].as_str().unwrap();
    assert_eq!(
        arg("--decision"),
        format!("storage:{pki}/st-svc.crt:{pki}/storage-admission.cose")
    );
    assert!(arg("--now-ms").parse::<u64>().is_ok(), "{r}");
    // the fixture member's signing key stays inside the run's scratch PKI (removed with the scratch)
    assert_eq!(arg("--member-key"), format!("{pki}/member.key"));
    // the lb's topology labels go to every arm (a P5-3c-2 bed lb refuses an lb-values.json without them, 78)
    assert_eq!(
        w["env"],
        json!({"NVSTX_STORAGE_ADMISSION_RESULT": format!("{pki}/storage-admission.cose"),
               "NVSTX_STORAGE_ADMISSION_SIGNERS": format!("{pki}/signers.cbor"),
               "NVSTX_STORAGE_TOPOLOGY": "bed,bed,storage-0",
               "NVSTX_LB_TOPOLOGY": "bed,bed,lb-0"})
    );
    // both roles (a D9-1b storage and a P5-3c-1 lb): one signers file, a decision per role bound to its own leaf
    let both = &r["both"];
    let decisions: Vec<&str> = both["argv"]
        .as_array()
        .unwrap()
        .windows(2)
        .filter(|w| w[0] == "--decision")
        .map(|w| w[1].as_str().unwrap())
        .collect();
    let bp = both["pki"].as_str().unwrap();
    assert_eq!(
        decisions,
        [
            format!("storage:{bp}/st-svc.crt:{bp}/storage-admission.cose"),
            format!("lb:{bp}/svc.crt:{bp}/lb-admission.cose")
        ]
    );
    assert_eq!(
        both["env"],
        json!({"NVSTX_STORAGE_ADMISSION_RESULT": format!("{bp}/storage-admission.cose"),
               "NVSTX_STORAGE_ADMISSION_SIGNERS": format!("{bp}/signers.cbor"),
               "NVSTX_STORAGE_TOPOLOGY": "bed,bed,storage-0",
               "NVSTX_LB_ADMISSION_RESULT": format!("{bp}/lb-admission.cose"),
               "NVSTX_LB_ADMISSION_SIGNERS": format!("{bp}/signers.cbor"),
               "NVSTX_LB_TOPOLOGY": "bed,bed,lb-0"})
    );
    assert!(
        r["bad_roles"]
            .as_str()
            .unwrap()
            .contains("nvstx_admission_roles ['kms'] is not a non-empty list of storage and lb"),
        "{r}"
    );
    assert_eq!(r["without"]["ran"], false, "{r}");
    assert_eq!(
        r["without"]["env"],
        json!({"NVSTX_LB_TOPOLOGY": "bed,bed,lb-0"}),
        "{r}"
    );
    assert!(
        r["fail"].as_str().unwrap().contains(
            "the admission tool exited 1: bed-admission-fixtures: the member key is unreadable"
        ),
        "{r}"
    );
    assert_eq!(
        r["fail_left"],
        json!([]),
        "a failed build left its scratch: {r}"
    );
    std::fs::remove_dir_all(&tmp).unwrap();
    std::fs::remove_dir_all(&d).unwrap();
}

/// local_meta's own refusals and life, with fakes (no network, no real PD/TiKV on the builder):
/// - `ensure_binaries` (a `fetch=` fake): a tarball that is not the pin, and a binary inside a pinned-looking tarball
///   that is not the binary pin, are refused and removed (the cache is left empty); the pinned bytes are accepted,
///   0755; a tampered cached binary is removed and refetched;
/// - the rendered PD/TiKV configs listen on loopback only, with the TiKV status listener off and the allowed CNs, and
///   a wildcard rendering is refused by `loopback_only`;
/// - a PD that answers before anything started is NO DATA and nothing is spawned;
/// - fake servers end on their own at a 2 s life; after the block no process group and no scratch is left;
/// - SIGTERM inside the block raises (code 143), the servers are stopped and the default handler is restored;
/// - preflight refuses a hard open-file limit below TiKV's 13288, and passes when the need is below the limit.
#[test]
fn local_meta_refusals_render_and_life() {
    need("openssl");
    let d = scratch("lm");
    let out = py(&format!("D = {:?}\n{LM_CHECKS}", d.display().to_string()));
    let r: Value = serde_json::from_str(&out).unwrap();
    let b = &r["binaries"];
    assert_eq!(b["wrong-tar"][0], "refused", "{r}");
    assert!(
        b["wrong-tar"][1]
            .as_str()
            .unwrap()
            .contains("not the pinned tarball"),
        "{r}"
    );
    assert_eq!(
        b["wrong-tar"][2],
        json!([]),
        "a refused tarball is removed: {r}"
    );
    assert_eq!(b["wrong-binary"][0], "refused", "{r}");
    assert!(
        b["wrong-binary"][1]
            .as_str()
            .unwrap()
            .contains("not the pinned binary"),
        "{r}"
    );
    assert_eq!(b["wrong-binary"][2], json!([]), "{r}");
    assert_eq!(b["good"], json!(["ok", "0o755"]), "{r}");
    assert_eq!(b["tampered-cache"], "the pinned pd", "{r}");
    // the download cap: an endless mirror stream is read to tar_len + 1 at most, refused, nothing left
    assert_eq!(b["endless"][0], "refused", "{r}");
    assert!(
        b["endless"][1]
            .as_str()
            .unwrap()
            .contains("not the pinned tarball"),
        "{r}"
    );
    assert_eq!(b["endless"][2], json!([]), "{r}");
    assert_eq!(b["endless"][3], true, "read past the cap: {r}");
    // a cut download is refused with its cause, and no partial tarball stays in the cache
    assert_eq!(b["cut"][0], "refused", "{r}");
    // local_meta fetches this host's tarball (PINS_BY_ARCH), so the refusal names it
    let tar_arch = if std::env::consts::ARCH == "aarch64" {
        "arm64"
    } else {
        "amd64"
    };
    assert!(
        b["cut"][1].as_str().unwrap().contains(&format!(
            "cannot fetch pd-v8.5.8-linux-{tar_arch}.tar.gz: IncompleteRead"
        )),
        "{r}"
    );
    assert_eq!(b["cut"][2], json!([]), "{r}");
    assert_eq!(
        r["render"],
        json!({"loopback": true, "status_off": true, "allowed_cn": true, "wildcard_refused": true})
    );
    assert_eq!(
        r["foreign"],
        json!([
            "PD answers before anything was started: a foreign PD, NO DATA",
            0,
            []
        ])
    );
    assert_eq!(
        r["life"],
        json!({"ended_by_life": [true, true], "groups_gone": [true, true], "scratch_left": []})
    );
    assert_eq!(
        r["sigterm"],
        json!({"code": 143, "alive": [], "handler_restored": true, "scratch_left": []})
    );
    assert!(
        r["nofile_deny"]
            .as_str()
            .unwrap()
            .contains("hard open-file limit 2048 < 13288"),
        "{r}"
    );
    assert_eq!(r["nofile_ok"], "passed", "{r}");
    std::fs::remove_dir_all(&d).unwrap();
}

const LM_CHECKS: &str = r##"
import hashlib, io, json, os, resource, signal, socket, subprocess, tarfile, time
import local_meta as lm

out = {}
def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def tgz(name, body):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as t:
        i = tarfile.TarInfo(name); i.size = len(body); t.addfile(i, io.BytesIO(body))
    return b.getvalue()
good = tgz("pd-server", b"the pinned pd")
pin = {"binary": "pd-server", "tar_len": len(good), "tar_sha256": hashlib.sha256(good).hexdigest(),
       "binary_sha256": hashlib.sha256(b"the pinned pd").hexdigest()}
cache = os.path.join(D, "cache")
def fetch_with(data):
    def f(url, dst):
        with open(dst, "wb") as o:
            o.write(data)
    return f
res = {}
for case, data, p in (("wrong-tar", b"not the tarball", pin), ("wrong-binary", good, dict(pin, binary_sha256="0" * 64)),
                      ("good", good, pin)):
    try:
        got = lm.ensure_binaries(cache, pins={"pd": p}, fetch=fetch_with(data))
        res[case] = ["ok", oct(os.stat(got["pd"]).st_mode & 0o777)]
    except lm.Refused as e:
        res[case] = ["refused", str(e), sorted(os.listdir(cache))]
with open(os.path.join(cache, "pd-server"), "wb") as f:
    f.write(b"tampered")
got = lm.ensure_binaries(cache, pins={"pd": pin}, fetch=fetch_with(good))
res["tampered-cache"] = open(got["pd"], "rb").read().decode()
# the real download loop (no fetch= hook; urlopen faked): an endless stream is read only to the pinned length plus
# one byte and refused; a cut download (IncompleteRead) is refused; neither leaves a partial file
import http.client, urllib.request
class Endless:
    def __init__(self): self.read_total = 0
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def read(self, n):
        self.read_total += n; return b"x" * n
class Cut(Endless):
    def read(self, n): raise http.client.IncompleteRead(b"x", 10)
for case, stream in (("endless", Endless()), ("cut", Cut())):
    urllib.request.urlopen = lambda url, timeout=0, s=stream: s
    c2 = os.path.join(D, "cache-" + case)
    try:
        lm.ensure_binaries(c2, pins={"pd": pin}); res[case] = ["ok"]
    except lm.Refused as e:
        res[case] = ["refused", str(e), sorted(os.listdir(c2)), stream.read_total <= pin["tar_len"] + 1]
out["binaries"] = res

tls = {"ca": "/c/ca.crt", "cert": "/c/s.crt", "key": "/c/s.key", "allowed_cn": ["tikv-pd.r", "storage/q/cp-019.r"]}
pd, tikv = lm.render_pd(D, tls), lm.render_tikv(D, tls)
out["render"] = {"loopback": lm.loopback_only(pd, tikv), "status_off": 'status-addr = ""' in tikv,
                 "allowed_cn": 'cert-allowed-cn = ["tikv-pd.r", "storage/q/cp-019.r"]' in pd,
                 "wildcard_refused": not lm.loopback_only(pd, tikv.replace("127.0.0.1:20260", "0.0.0.0:20260"))}

fake = os.path.join(D, "fake-server")
with open(fake, "w") as f:
    f.write("#!/bin/sh\nexec sleep 300\n")
os.chmod(fake, 0o755)
mem = os.path.join(D, "meminfo")
with open(mem, "w") as f:
    f.write("MemTotal: 64000000 kB\nMemAvailable: 32000000 kB\n")
ports = {"pd_client": free_port(), "pd_peer": free_port(), "tikv": free_port(), "reserved": free_port()}
scratch = os.path.join(D, "scratch"); os.makedirs(scratch)
real_preflight, real_pd_get, real_eval = lm.preflight, lm.pd_get, lm.evaluate
lm.preflight = lambda *a, **k: None
def meta(**kw):
    return lm.LocalMeta(cache, scratch, ports=ports, binaries={"pd": fake, "tikv": fake}, meminfo=mem, **kw)
lm.pd_get = lambda *a, **k: '{"health": true}'
m = meta()
try:
    m.__enter__(); out["foreign"] = "entered"
except lm.Refused as e:
    out["foreign"] = [str(e), len(m.pids), os.listdir(scratch)]
lm.pd_get, lm.evaluate = (lambda *a, **k: None), (lambda h, s: None)
with meta(life_s=2) as m:
    pids = [p.pid for p in m.pids]
    time.sleep(5)
    life = [p.poll() is not None for p in m.pids]
gone = []
for p in pids:
    try:
        os.killpg(p, 0); gone.append(False)
    except ProcessLookupError:
        gone.append(True)
out["life"] = {"ended_by_life": life, "groups_gone": gone, "scratch_left": os.listdir(scratch)}
try:
    with meta() as m:
        pids = [p.pid for p in m.pids]
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(5)
    out["sigterm"] = "not raised"
except SystemExit as e:
    alive = []
    for p in pids:
        try:
            os.killpg(p, 0); alive.append(p)
        except ProcessLookupError:
            pass
    out["sigterm"] = {"code": e.code, "alive": alive,
                      "handler_restored": signal.getsignal(signal.SIGTERM) == signal.SIG_DFL,
                      "scratch_left": os.listdir(scratch)}
lm.preflight, lm.pd_get, lm.evaluate = real_preflight, real_pd_get, real_eval

soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (min(soft, 2048), 2048))
lm.MIN_DISK_FREE = 0
try:
    lm.preflight(D, ports=ports, meminfo=mem); out["nofile_deny"] = "passed"
except lm.Refused as e:
    out["nofile_deny"] = str(e)
try:
    lm.preflight(D, ports=ports, meminfo=mem, nofile_needed=1024); out["nofile_ok"] = "passed"
except lm.Refused as e:
    out["nofile_ok"] = str(e)
print(json.dumps(out))
"##;

/// local_meta's pins are tikv-pd-METHOD.md's amd64 rows (the cp-019 `binary_pins_are_the_method_values` pattern), and
/// its preflight refuses low memory and a bound port, while a free port passes.
#[test]
fn local_meta_pins_and_preflight() {
    let method = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/benchmarks/m0/tikv-pd-METHOD.md"),
    )
    .unwrap();
    let pins: Value = serde_json::from_str(&py(
        "import json, local_meta; print(json.dumps(local_meta.PINS))",
    ))
    .unwrap();
    for comp in ["tikv", "pd"] {
        for field in ["tar_sha256", "binary_sha256"] {
            let v = pins[comp][field].as_str().unwrap();
            assert!(
                method.contains(v),
                "{comp} {field} {v} is not in the METHOD table"
            );
        }
    }
    let d = scratch("pre-meta");
    std::fs::write(
        d.join("meminfo"),
        "MemTotal: 16000000 kB\nMemAvailable: 1000000 kB\n",
    )
    .unwrap();
    let out = py(&format!(
        r#"
import local_meta, socket
try:
    local_meta.preflight({p:?}, meminfo={m:?})
    print("passed")
except local_meta.Refused as e:
    print(e)
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("127.0.0.1", 0)); l.listen()
port = l.getsockname()[1]
print(local_meta.port_in_use(port))
l.close()
print(local_meta.port_in_use(port))
"#,
        p = d.display().to_string(),
        m = d.join("meminfo").display().to_string()
    ));
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines[0].contains("< 3 GiB"), "{out}");
    assert_eq!(lines[1], "True", "a live listener is in use");
    assert_eq!(lines[2], "False", "a closed port is free");
    std::fs::remove_dir_all(&d).unwrap();
}

/// The XO's 15-minute life must survive the Python parent dying: a server started the way local_meta starts one
/// (`timeout --kill-after` in its own session, PR_SET_PDEATHSIG on the wrapper) is gone soon after its parent is
/// SIGKILLed.
#[test]
fn a_local_meta_server_dies_with_its_sigkilled_parent() {
    need("timeout");
    let d = scratch("pdeath");
    let server = d.join("server.sh");
    std::fs::write(&server, "#!/bin/sh\nexec sleep 600\n").unwrap();
    chmod(&server, "755");
    let pidfile = d.join("pids");
    let driver = format!(
        r#"
import subprocess, sys, time, local_meta
p = subprocess.Popen(["timeout", "--signal=TERM", "--kill-after=2s", "600s", {s:?}], start_new_session=True,
                     preexec_fn=local_meta._preexec(1024))
time.sleep(1)
kids = subprocess.run(["pgrep", "-P", str(p.pid)], capture_output=True, text=True).stdout.split()
open({f:?}, "w").write(" ".join([str(p.pid)] + kids))
time.sleep(600)
"#,
        s = server.display().to_string(),
        f = pidfile.display().to_string()
    );
    let mut parent = Command::new("python3")
        .args(["-I", "-B", "-c"])
        .arg(format!(
            "import sys; sys.path.insert(0, {:?})\n{driver}",
            bed().display().to_string()
        ))
        .spawn()
        .unwrap();
    let mut pids = String::new();
    for _ in 0..50 {
        pids = std::fs::read_to_string(&pidfile).unwrap_or_default();
        if pids.split_whitespace().count() >= 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let pids: Vec<String> = pids.split_whitespace().map(str::to_owned).collect();
    assert!(
        pids.len() >= 2,
        "harness: the wrapper and its server did not start: {pids:?}"
    );
    parent.kill().unwrap(); // SIGKILL: no finally, no handler runs in the parent
    parent.wait().unwrap();
    let gone = (0..75).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(200));
        pids.iter()
            .all(|p| !Path::new(&format!("/proc/{p}")).exists())
    });
    assert!(gone, "a server outlived its SIGKILLed parent: {pids:?}");
    std::fs::remove_dir_all(&d).unwrap();
}
