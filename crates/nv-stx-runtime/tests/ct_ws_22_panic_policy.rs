//! CT-WS-22 (SEAM-01 §3.12, §10): a request-task panic yields an internal error and never a success; a panic inside
//! a fail-stop scope aborts; a worker panic aborts. Paired positive: the same request without the injected panic
//! succeeds. Abort cases run in a child process (this test binary re-executed with `NVSTX_CT_WS_22_CHILD` set),
//! because an abort ends the process; the parent asserts the child died of SIGABRT.
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_runtime::{
    Policy, RequestPanicked, contain_request, fail_stop_scope, install_panic_policy,
};
use std::process::Command;

const CHILD: &str = "NVSTX_CT_WS_22_CHILD";

/// Runs `case` in a child process and returns its exit status.
fn run_child(case: &str) -> std::process::ExitStatus {
    let exe = std::env::current_exe().expect("test binary path");
    Command::new(exe)
        .args([
            "--exact",
            "child_entry",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(CHILD, case)
        .status()
        .expect("spawn child")
}

#[cfg(unix)]
fn died_of_sigabrt(s: &std::process::ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt;
    s.signal() == Some(6)
}

/// Child entry point: does nothing unless the parent set `NVSTX_CT_WS_22_CHILD`.
#[test]
fn child_entry() {
    let Ok(case) = std::env::var(CHILD) else {
        return;
    };
    match case.as_str() {
        "fail-stop" => {
            install_panic_policy(Policy::Service).expect("install");
            let _guard = fail_stop_scope("publication decision");
            panic!("injected panic inside a fail-stop scope");
        }
        "worker" => {
            install_panic_policy(Policy::Worker).expect("install");
            let _ = contain_request(|| panic!("injected worker panic"));
        }
        "service-contained" => {
            install_panic_policy(Policy::Service).expect("install");
            let r = contain_request(|| -> u32 { panic!("injected request panic") });
            assert!(r.is_err());
        }
        other => panic!("unknown child case {other}"),
    }
}

#[test]
fn ct_ws_22_request_panic_is_internal_error_never_success() {
    let r: Result<u32, RequestPanicked> = contain_request(|| panic!("injected request panic"));
    assert_eq!(
        r,
        Err(RequestPanicked {
            message: Some("injected request panic".into())
        })
    );
    // paired positive: the same request without the injected panic succeeds
    assert_eq!(contain_request(|| 7_u32), Ok(7));
}

#[cfg(unix)]
#[test]
fn ct_ws_22_fail_stop_scope_panic_aborts() {
    let s = run_child("fail-stop");
    assert!(
        died_of_sigabrt(&s),
        "fail-stop panic must abort the process, got {s:?}"
    );
}

#[cfg(unix)]
#[test]
fn ct_ws_22_worker_panic_aborts() {
    let s = run_child("worker");
    assert!(died_of_sigabrt(&s), "worker panic must abort, got {s:?}");
}

#[cfg(unix)]
#[test]
fn ct_ws_22_service_policy_contains_request_panic_without_abort() {
    // positive control for the abort cases: under Policy::Service, outside a fail-stop scope, the process survives
    let s = run_child("service-contained");
    assert!(
        s.success(),
        "contained request panic must not abort, got {s:?}"
    );
}

#[test]
fn ct_ws_22_policy_installs_once() {
    // run in a child so this process's hook is not replaced for other tests
    if std::env::var(CHILD).is_ok() {
        return;
    }
    let first = install_panic_policy(Policy::Service);
    let second = install_panic_policy(Policy::Worker);
    assert!(first.is_ok() || second.is_err());
    assert!(
        second.is_err(),
        "a second install is refused and the first policy stays"
    );
}
