//! EX-D0-01 kit: `exd01-card.sh bootstrap` reloads systemd between the manual `dpkg -i` and the agent restart
//! (`tests/benchmarks/dev0/runs/ex-d0-01/`). T9 on fsp01 (10 Nov 2026) found all five nv-stx units
//! `NeedDaemonReload=yes` after the bootstrap and the agent running under the old core's unit text.
//!
//! The script runs with bash against stub tools that log their argv and model systemd's rule: `dpkg -i` marks the unit
//! files changed, only `systemctl daemon-reload` clears the mark, and a `restart` records whether it ran under the
//! stale or the reloaded unit text. This is not a card run and is never evidence of one.
//! - **PRESERVE:** with an active agent, the order is `dpkg -i`, `daemon-reload`, `restart`, the restart runs under
//!   the reloaded text and the step passes; with an inactive agent the reload still runs and nothing is restarted.
//! - **DENY:** a failing `daemon-reload`, or a unit still marked stale after it, fails the step and the agent is never
//!   restarted; the test-only `EXD01_BIN` is refused without `EXD01_TEST=1` before any tool runs.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const REV: &str = "37c437eb593b9e897ebab00522abfbf5eb4c095a";

fn script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/dev0/runs/ex-d0-01/exd01-card.sh")
}

fn write_exec(p: &Path, body: &str) {
    std::fs::write(p, format!("#!/usr/bin/env bash\n{body}\n")).unwrap();
    let st = Command::new("chmod").arg("755").arg(p).status().unwrap();
    assert!(st.success());
}

/// `$S` is the stub state directory: `log` (argv per call), `units-changed` (set by `dpkg -i`, cleared by
/// `daemon-reload`), `agent-state` (`is-active` answer), `reload-fails` and `reload-noop` (fault switches).
const SYSTEMCTL: &str = r#"S=$EXD01_STUB_STATE
printf 'systemctl %s\n' "$*" >> "$S/log"
case "$1" in
daemon-reload)
    [ -e "$S/reload-fails" ] && exit 1
    [ -e "$S/reload-noop" ] || rm -f "$S/units-changed"
    exit 0 ;;
restart)
    if [ -e "$S/units-changed" ]; then echo "restart-under stale-unit-text" >> "$S/log"
    else echo "restart-under reloaded-unit-text" >> "$S/log"; fi
    exit 0 ;;
is-active) cat "$S/agent-state"; exit 0 ;;
show)
    case "$*" in
    *NeedDaemonReload*) if [ -e "$S/units-changed" ]; then echo yes; else echo no; fi ;;
    *MainPID*) echo 4242 ;;
    *) echo ActiveState=active; echo SubState=running; echo InvocationID=0123 ;;
    esac
    exit 0 ;;
esac
exit 0"#;

struct Bed {
    root: PathBuf,
    state: PathBuf,
    path: PathBuf,
    core: PathBuf,
    out: PathBuf,
    home: PathBuf,
}

fn bed(tag: &str, agent_state: &str) -> Bed {
    let root = std::env::temp_dir().join(format!("nvstx-exd01-boot-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let b = Bed {
        state: root.join("state"),
        path: root.join("path"),
        core: root.join("core-bin"),
        out: root.join("out"),
        home: root.join("home"),
        root,
    };
    for d in [
        &b.state,
        &b.path,
        &b.core,
        &b.out,
        &b.home.join("nv-stx-exd01-state"),
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(b.state.join("log"), "").unwrap();
    std::fs::write(b.state.join("agent-state"), format!("{agent_state}\n")).unwrap();
    std::fs::write(b.home.join("nv-stx-exd01-state/before.txt"), "unit x\n").unwrap();
    std::fs::write(b.out.join("nv-stx-core_0.1.0_arm64.deb"), "not a deb").unwrap();
    // `root` is `sudo -n <cmd>`: the stub drops -n, logs nothing itself and runs <cmd> from PATH (the stubs below)
    write_exec(
        &b.path.join("sudo"),
        "[ \"$1\" = -n ] && shift\nexec \"$@\"",
    );
    write_exec(
        &b.path.join("dpkg"),
        "printf 'dpkg %s\\n' \"$*\" >> \"$EXD01_STUB_STATE/log\"\n\
         [ \"$1\" = -i ] && touch \"$EXD01_STUB_STATE/units-changed\"\nexit 0",
    );
    write_exec(
        &b.path.join("dpkg-query"),
        "printf 'install ok installed 0.1.0'",
    );
    write_exec(&b.path.join("systemctl"), SYSTEMCTL);
    write_exec(
        &b.path.join("readlink"),
        "echo /usr/lib/nv-stx/core/bin/nv-stx-agent",
    );
    write_exec(
        &b.path.join("sha256sum"),
        "printf '%064d  %s\\n' 0 \"${1:--}\"",
    );
    for n in ["nv-stx-agent", "nv-stx-helper"] {
        write_exec(
            &b.core.join(n),
            &format!("echo '{n} 0.1.0'\necho 'source_revision={REV}'"),
        );
    }
    b
}

impl Bed {
    fn run(&self, test_env: bool) -> Output {
        let mut c = Command::new("bash");
        c.arg(script())
            .args(["bootstrap", REV])
            .current_dir(&self.out);
        c.env(
            "PATH",
            format!("{}:{}", self.path.display(), std::env::var("PATH").unwrap()),
        );
        c.env("HOME", &self.home)
            .env("EXD01_STUB_STATE", &self.state)
            .env("EXD01_BIN", &self.core);
        if test_env {
            c.env("EXD01_TEST", "1");
        } else {
            c.env_remove("EXD01_TEST");
        }
        c.output().unwrap()
    }

    fn log(&self) -> Vec<String> {
        std::fs::read_to_string(self.state.join("log"))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn touch(&self, name: &str) {
        std::fs::write(self.state.join(name), "").unwrap();
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn pos(log: &[String], prefix: &str) -> Option<usize> {
    log.iter().position(|l| l.starts_with(prefix))
}

fn show(o: &Output, log: &[String]) -> String {
    format!(
        "exit {:?}\nstdout:\n{}\nstderr:\n{}\nstub log:\n{}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr),
        log.join("\n")
    )
}

#[test]
fn bootstrap_reloads_systemd_after_dpkg_and_before_the_agent_restart() {
    let b = bed("order", "active");
    let o = b.run(true);
    let log = b.log();
    let ctx = show(&o, &log);
    assert_eq!(o.status.code(), Some(0), "PRESERVE: {ctx}");
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("EXD01 bootstrap RESULT PASS"),
        "{ctx}"
    );
    let dpkg = pos(&log, "dpkg -i ").expect("no dpkg -i");
    let reload = pos(&log, "systemctl daemon-reload").expect("no daemon-reload");
    let restart = pos(&log, "systemctl restart nv-stx-agent.service").expect("no agent restart");
    assert!(
        dpkg < reload && reload < restart,
        "want dpkg -i < daemon-reload < restart: {ctx}"
    );
    assert!(
        log.iter().any(|l| l == "restart-under reloaded-unit-text"),
        "the agent restarted under the stale unit text: {ctx}"
    );
    assert!(
        !log.iter().any(|l| l == "restart-under stale-unit-text"),
        "{ctx}"
    );
}

#[test]
fn bootstrap_reloads_systemd_even_when_the_agent_is_not_running() {
    let b = bed("inactive", "inactive");
    let o = b.run(true);
    let log = b.log();
    let ctx = show(&o, &log);
    assert_eq!(o.status.code(), Some(0), "PRESERVE: {ctx}");
    let dpkg = pos(&log, "dpkg -i ").expect("no dpkg -i");
    let reload = pos(&log, "systemctl daemon-reload").expect("no daemon-reload");
    assert!(dpkg < reload, "{ctx}");
    assert!(pos(&log, "systemctl restart").is_none(), "{ctx}");
}

#[test]
fn a_failed_or_ineffective_reload_fails_the_step_and_never_restarts_the_agent() {
    for (tag, fault, want) in [
        ("fails", "reload-fails", "daemon-reload failed"),
        ("noop", "reload-noop", "units still need a daemon-reload"),
    ] {
        let b = bed(tag, "active");
        b.touch(fault);
        let o = b.run(true);
        let log = b.log();
        let ctx = show(&o, &log);
        assert_eq!(o.status.code(), Some(1), "DENY {tag}: {ctx}");
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(
            out.contains("EXD01 bootstrap RESULT FAIL") && out.contains(want),
            "DENY {tag}: {ctx}"
        );
        assert!(
            pos(&log, "systemctl restart").is_none(),
            "DENY {tag}: restarted: {ctx}"
        );
    }
}

#[test]
fn the_test_only_bin_override_is_refused_without_the_test_switch() {
    let b = bed("gate", "active");
    let o = b.run(false);
    let log = b.log();
    let ctx = show(&o, &log);
    assert_eq!(o.status.code(), Some(3), "DENY: {ctx}");
    assert!(
        String::from_utf8_lossy(&o.stdout)
            .contains("EXD01 HARNESS UNHEALTHY EXD01_BIN is test-only"),
        "{ctx}"
    );
    assert!(log.is_empty(), "a tool ran before the gate: {ctx}");
}
