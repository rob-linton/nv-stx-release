//! The T1-37 precheck row `nvstx-local-object` (operator directive, 3 November 2026: no performance test unless an
//! object is really written to disk and read back through lb -> storage) and its two helpers, `s3obj.py` and
//! `local_meta.py`, in tests/benchmarks/d36-raw-s3/t1/bed/. Lane nv-stx2.
//! - **PRESERVE:**
//!   - a storage stub that writes the body into a pool segment file (holding the pool LOCK and the segment open) and
//!     serves it after a restart, behind an lb stub that forwards over `rpc.sock`: green;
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
//!   - the lb writes the pool itself: "the lb holds a pool file open";
//!   - a red `nvstx-local-start`, a missing config block, or `meta = none` without T1_TEST;
//!   - local_meta's preflight refusing low MemAvailable and a bound port;
//!   - the `timeout` + PR_SET_PDEATHSIG life killing a server whose Python parent is SIGKILLed.
//! - **No residue:** no stub outlives a case (a stop for every start) and no scratch directory is left.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

const STORAGE: &str = r#"#!/usr/bin/env python3
import fcntl, hashlib, json, os, signal, socket, sys, threading
a = sys.argv[1:]
if len(a) != 2 or a[0] != "--config":  # storage's D9-1a CLI: `--config <path>` only
    sys.exit(64)
cfg = json.load(open(a[1]))["values"]
rt, mounts = cfg["runtime_dir"], cfg["pools"]  # the pool mounts; storage creates <mount>/nv-stx/ itself (SEAM-04)
if not all(os.path.isdir(m) and not os.path.islink(m) for m in mounts):
    sys.exit(78)  # as D9-1a storage: a missing or symlinked mount is a config refusal
mode = os.environ.get("STUB_STORAGE", "disk")
def note(line):
    if os.environ.get("STUB_ORDER_LOG"):
        open(os.environ["STUB_ORDER_LOG"], "a").write(line + "\n")
note("start nv-stx-storage")
locks, open_segs, mem = [], [], {}
for m in mounts:
    root = os.path.join(m, "nv-stx")
    os.makedirs(os.path.join(root, "a", "00", "alloc1", "s", "00"), mode=0o700, exist_ok=True)
    f = open(os.path.join(root, "LOCK"), "a+")
    fcntl.flock(f, fcntl.LOCK_EX)
    locks.append(f)
seg_dir = os.path.join(mounts[0], "nv-stx", "a", "00", "alloc1", "s", "00")
os.makedirs(os.path.join(rt, "storage"), exist_ok=True)
sock_path = os.path.join(rt, "storage", "rpc.sock")
if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen()
def stop(*_):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.sendto(b"STOPPING=1", os.environ["NOTIFY_SOCKET"])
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
        if mode in ("disk", "ephemeral"):
            seg = open(os.path.join(seg_dir, name + ".seg"), "wb")
            seg.write(b"NVSTXREC-stub-header" + body)  # a framed record: header, then the payload
            seg.flush()
            os.fsync(seg.fileno())
            open_segs.append(seg)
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
        if mode == "disk":
            p = os.path.join(seg_dir, name + ".seg")
            if os.path.exists(p):
                body = open(p, "rb").read()[len(b"NVSTXREC-stub-header"):]
        elif mode == "stray":
            # persisted, but outside a segment file: it survives the restart, so only the pool scan can catch it
            p = os.path.join(mounts[0], "nv-stx", "t", name + ".tmp")
            if os.path.exists(p):
                body = open(p, "rb").read()
        else:
            body = mem.get(key)
        if body is None:
            c.sendall(b"NF\n")
        else:
            c.sendall(b"OK %d\n" % len(body) + body)
    c.close()
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.sendto(b"READY=1", os.environ["NOTIFY_SOCKET"])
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
        parts = self.path.strip("/").split("/", 1)
        if len(parts) == 1:
            return self.reply(200)
        if mode == "lb-writes":
            # the lb writes the pool itself: <scratch>/data/a/nv-stx/... from runtime_dir <scratch>/rem/nvstx/run
            root = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(rt))), "data", "a",
                                "nv-stx", "a", "00", "alloc1", "s", "00")
            os.makedirs(root, exist_ok=True)
            f = open(os.path.join(root, "lb.seg"), "wb")
            f.write(body)
            f.flush()
            held.append(f)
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
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.sendto(b"STOPPING=1", os.environ["NOTIFY_SOCKET"])
    note("stop nv-stx-lb")
    os._exit(0)
signal.signal(signal.SIGTERM, stop)
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.sendto(b"READY=1", os.environ["NOTIFY_SOCKET"])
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

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("t1-obj-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("tmp")).unwrap();
    d
}

/// The `nvstx-local-object` row from `t1_bed.py precheck --mode bed`, with the stubs as the arm's binaries.
fn object_row(d: &Path, extra: Value, env: &[(&str, &str)]) -> (bool, String) {
    let (lb, st) = (d.join("nv-stx-lb"), d.join("nv-stx-storage"));
    std::fs::write(&lb, LB).unwrap();
    std::fs::write(&st, STORAGE).unwrap();
    chmod(&lb, "755");
    chmod(&st, "755");
    let mut c = json!({
        "hosts": {"storage": {"alias": "s"}, "client": {"alias": "c"}}, "outbox": d.display().to_string(),
        "nvstx_launcher": bed().join("../nvstx/nvstx-launcher.sh").display().to_string(),
        "nvstx_binary": lb.display().to_string(), "nvstx_storage_binary": st.display().to_string(),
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
    let mut p = Command::new("python3");
    p.args(["-I", "-B"])
        .arg(bed().join("t1_bed.py"))
        .args(["precheck", "--mode", "bed", "--config"])
        .arg(&cfg)
        .env("TMPDIR", d.join("tmp"))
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
    for name in log.lines().filter_map(|l| l.strip_prefix("start ")) {
        assert!(
            log.lines().filter(|l| *l == format!("stop {name}")).count()
                >= log
                    .lines()
                    .filter(|l| *l == format!("start {name}"))
                    .count(),
            "{name} started and was not stopped every time: {log}"
        );
    }
    let left: Vec<_> = std::fs::read_dir(d.join("tmp")).unwrap().collect();
    assert!(left.is_empty(), "precheck left scratch behind: {left:?}");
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
    let (ok, what) = object_row(&d, json!({}), &[]);
    assert!(!ok && what.contains("test-only"), "{what}");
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
                  ("storage-svc", s + "/st-svc.crt")):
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
    ] {
        assert_eq!(r[leaf][1], true, "{leaf}: {}", r[leaf][0]);
        assert_eq!(r[leaf][2], role, "{leaf}: {}", r[leaf][0]);
    }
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
