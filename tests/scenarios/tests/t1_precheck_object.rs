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
        if mode == "403":
            return self.reply(403, b"<Error><Code>SignatureDoesNotMatch</Code></Error>")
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
    // green carries its evidence: the digest, the lb's /proc io deltas over the PUT (recorded, not judged: the stub
    // forwards with send(2), which wchar does not count) and the row's wall time
    let field = |name: &str| -> u64 {
        what.split(&format!("{name} "))
            .nth(1)
            .and_then(|s| s.split(' ').next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("no {name} evidence: {what}"))
    };
    let (_, _) = (field("wchar"), field("write_bytes"));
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
#[test]
fn scratch_arm_passes_the_d9_1b_inputs_from_the_admission_tool() {
    need("openssl");
    let d = scratch("adm");
    let out = py(&format!(
        r##"
import json, os, re, subprocess, t1_bed, local_meta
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
    assert_eq!(
        w["env"],
        json!({"NVSTX_STORAGE_ADMISSION_RESULT": format!("{pki}/storage-admission.cose"),
               "NVSTX_STORAGE_ADMISSION_SIGNERS": format!("{pki}/signers.cbor"),
               "NVSTX_STORAGE_TOPOLOGY": "bed,bed,storage-0"})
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
               "NVSTX_LB_ADMISSION_SIGNERS": format!("{bp}/signers.cbor")})
    );
    assert!(
        r["bad_roles"]
            .as_str()
            .unwrap()
            .contains("nvstx_admission_roles ['kms'] is not a non-empty list of storage and lb"),
        "{r}"
    );
    assert_eq!(r["without"]["ran"], false, "{r}");
    assert_eq!(r["without"]["env"], json!({}), "{r}");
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
    assert!(
        b["cut"][1]
            .as_str()
            .unwrap()
            .contains("cannot fetch pd-v8.5.8-linux-amd64.tar.gz: IncompleteRead"),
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
