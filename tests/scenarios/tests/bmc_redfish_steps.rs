//! Tests of `tests/benchmarks/m0/bmc/redfish-get-steps.sh`: the BMC stop rule is enforced by the script itself
//! (XO, 1 November 2026, after card window 2 sent two read-only GETs after a 500). The script runs with `bash` and
//! `curl` against an in-process plain-HTTP mock on 127.0.0.1 that logs every request line, so "the next request is
//! never sent" is checked on the server side, not inferred from the script's output.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code; clippy.toml's allow-in-tests covers only #[test] bodies

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

const SECRET_ECHO: &str = "FAKE-SECRET-ECHO-7d1c";

struct Mock {
    base: String,
    seen: Arc<Mutex<Vec<String>>>,
}

/// Serves `routes` (path -> (status, body)); unknown paths get 404. Every request path is logged in arrival order.
fn mock(routes: HashMap<&'static str, (u16, String)>) -> Mock {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            if r.read_line(&mut line).is_err() {
                continue;
            }
            let mut h = String::new();
            while r.read_line(&mut h).is_ok_and(|n| n > 2) {
                h.clear();
            }
            let path = line.split_whitespace().nth(1).unwrap_or("").to_owned();
            if path == "/__health" {
                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
                continue;
            }
            log.lock().unwrap().push(path.clone());
            let (code, body) = routes
                .get(path.as_str())
                .cloned()
                .unwrap_or((404, String::new()));
            let _ = write!(
                s,
                "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let m = Mock { base, seen };
    // Harness health: the mock must answer before a case is scored; otherwise the case fails as a harness fault.
    let addr = m.base.trim_start_matches("http://").to_owned();
    let mut probe = TcpStream::connect(&addr).expect("HARNESS: mock did not start");
    probe
        .write_all(b"GET /__health HTTP/1.1\r\nHost: x\r\n\r\n")
        .unwrap();
    let mut first = String::new();
    BufReader::new(probe).read_line(&mut first).unwrap();
    assert!(first.contains("204"), "HARNESS: mock unhealthy: {first}");
    m
}

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/m0/bmc/redfish-get-steps.sh")
}

struct Case {
    dir: PathBuf,
}

impl Case {
    fn new(name: &str, cfg_mode: u32) -> Case {
        let dir =
            std::env::temp_dir().join(format!("nvstx-bmc-steps-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("cfg");
        std::fs::write(&cfg, "user = \"reader:not-a-real-password\"\n").unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(cfg_mode)).unwrap();
        Case { dir }
    }
    fn run(&self, base: &str, budget: u32, paths: &[&str]) -> (i32, String) {
        let o = Command::new("bash")
            .arg(script())
            .arg(base)
            .arg(self.dir.join("cfg"))
            .arg(self.dir.join("out"))
            .arg(self.dir.join("budget"))
            .arg(budget.to_string())
            .args(paths)
            .output()
            .expect("bash must be installed on the test host");
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
        )
    }
    fn out(&self, f: &str) -> PathBuf {
        self.dir.join("out").join(f)
    }
    fn any_file_contains(&self, needle: &str) -> bool {
        let Ok(rd) = std::fs::read_dir(self.dir.join("out")) else {
            return false;
        };
        rd.flatten()
            .any(|e| std::fs::read_to_string(e.path()).is_ok_and(|s| s.contains(needle)))
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn need_curl() {
    let ok = Command::new("curl").arg("--version").output();
    assert!(
        ok.is_ok_and(|o| o.status.success()),
        "curl must be installed on the test host (not skipped)"
    );
}

#[test]
fn every_step_2xx_runs_all_steps_in_order() {
    need_curl();
    let m = mock(HashMap::from([
        (
            "/redfish/v1/",
            (200, "{\"RedfishVersion\":\"1.9.0\"}".into()),
        ),
        ("/redfish/v1/Managers", (200, "{\"Members\":[]}".into())),
        ("/redfish/v1/Systems", (200, "{\"Members\":[]}".into())),
    ]));
    let c = Case::new("ok", 0o600);
    let (code, out) = c.run(
        &m.base,
        20,
        &[
            "/redfish/v1/",
            "/redfish/v1/Managers",
            "/redfish/v1/Systems",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        *m.seen.lock().unwrap(),
        [
            "/redfish/v1/",
            "/redfish/v1/Managers",
            "/redfish/v1/Systems"
        ]
    );
    for f in ["01.json", "02.json", "03.json"] {
        assert!(c.out(f).is_file(), "PRESERVE: 2xx body {f} kept");
    }
    assert_eq!(
        std::fs::read_to_string(c.dir.join("budget"))
            .unwrap()
            .trim(),
        "3"
    );
    assert!(out.contains("requests=3 outcome=ok"), "{out}");
}

#[test]
fn a_non_2xx_stops_before_the_next_request_is_sent() {
    need_curl();
    let echo = format!(
        "{{\"error\":{{\"@Message.ExtendedInfo\":[{{\"MessageId\":\"Base.1.13.0.InternalError\",\"Message\":\"{SECRET_ECHO}\"}}]}}}}"
    );
    let m = mock(HashMap::from([
        ("/redfish/v1/Managers", (200, "{\"Members\":[]}".into())),
        ("/redfish/v1/ComponentIntegrity", (500, echo)),
        (
            "/redfish/v1/AccountService/Roles/ReadOnly",
            (200, "{}".into()),
        ),
    ]));
    let c = Case::new("stop", 0o600);
    let (code, out) = c.run(
        &m.base,
        20,
        &[
            "/redfish/v1/Managers",
            "/redfish/v1/ComponentIntegrity",
            "/redfish/v1/AccountService/Roles/ReadOnly",
        ],
    );
    assert_eq!(code, 3, "{out}");
    // DENY, checked on the server: the step after the 500 never reached it.
    assert_eq!(
        *m.seen.lock().unwrap(),
        ["/redfish/v1/Managers", "/redfish/v1/ComponentIntegrity"]
    );
    assert!(
        !c.out("02.json").exists(),
        "non-2xx body deleted (the BMC echoes passwords)"
    );
    assert!(
        !c.any_file_contains(SECRET_ECHO),
        "echoed text in no output file"
    );
    let tsv = std::fs::read_to_string(c.out("steps.tsv")).unwrap();
    assert!(
        tsv.contains("/redfish/v1/ComponentIntegrity\t500\t")
            && tsv.contains("Base.1.13.0.InternalError"),
        "{tsv}"
    );
    assert!(
        std::fs::read_to_string(c.out("stopped"))
            .unwrap()
            .starts_with("02 ")
    );
    assert!(
        c.out("01.json").is_file(),
        "PRESERVE: the 2xx before the stop kept"
    );
}

#[test]
fn a_transport_failure_stops_as_status_000_after_one_attempt() {
    need_curl();
    // A listener that closes every connection without a byte: curl gets an empty reply or a reset (exit 52 or 56), a
    // transport failure the script records as status 000. The listener stays bound for the whole test, so no other listener can be given
    // this port. (Binding a port and dropping it raced: the kernel handed the freed port to a sibling test's mock, in
    // this process or another test binary, which then answered 200 and logged this test's requests as its own.)
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            drop(s);
        }
    });
    let c = Case::new("transport", 0o600);
    let (code, out) = c.run(
        &format!("http://127.0.0.1:{port}"),
        20,
        &["/redfish/v1/", "/redfish/v1/Managers"],
    );
    assert_eq!(code, 3, "{out}");
    let tsv = std::fs::read_to_string(c.out("steps.tsv")).unwrap();
    assert_eq!(tsv.lines().count(), 2, "header plus one attempt: {tsv}");
    assert!(tsv.contains("/redfish/v1/\t000\t"), "{tsv}");
}

#[test]
fn an_exhausted_budget_sends_nothing_and_steps_share_one_budget() {
    need_curl();
    let m = mock(HashMap::from([("/redfish/v1/", (200, "{}".into()))]));
    let c = Case::new("budget", 0o600);
    std::fs::write(c.dir.join("budget"), "19\n").unwrap();
    // One request left: the first step runs, the second is refused before it is sent.
    let (code, out) = c.run(&m.base, 20, &["/redfish/v1/", "/redfish/v1/"]);
    assert_eq!(code, 9, "{out}");
    assert_eq!(m.seen.lock().unwrap().len(), 1);
    let (code, _) = c.run(&m.base, 20, &["/redfish/v1/"]);
    assert_eq!(code, 9);
    assert_eq!(
        m.seen.lock().unwrap().len(),
        1,
        "nothing sent at the budget"
    );
}

#[test]
fn a_loose_config_or_a_bad_path_is_refused_before_any_request() {
    need_curl();
    let m = mock(HashMap::from([("/redfish/v1/", (200, "{}".into()))]));
    let c = Case::new("mode", 0o644);
    let (code, _) = c.run(&m.base, 20, &["/redfish/v1/"]);
    assert_eq!(code, 2, "a config readable by others is refused");
    let c = Case::new("path", 0o600);
    let (code, _) = c.run(&m.base, 20, &["redfish/v1/"]);
    assert_eq!(code, 2, "a path without a leading / is refused");
    assert!(m.seen.lock().unwrap().is_empty(), "no request sent");
}
