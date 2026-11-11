//! The worker's panic policy (SEAM-01 §3.12: plugin workers get the `Policy::Worker` behaviour from
//! `nv-stx-plugin-sdk-rt`, because the SDK depends on no internal crate; OD-WS-06).
//!
//! Every panic aborts the process before any unwinding, so a half-finished invocation can never reply. The broker
//! sees the socket close and fails the gate closed (`EXT_WORKER_CRASHED`). The message carries no panic payload,
//! which could hold request data.

use std::io::Write;

/// Installs the aborting panic hook.
pub fn install_abort_hook() {
    std::panic::set_hook(Box::new(|_| {
        // Best effort: the process aborts whether or not stderr is writable.
        let _ = std::io::stderr().write_all(b"nv-stx plugin worker: panic; aborting\n");
        std::process::abort();
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HookEntry;
    use crate::proto::hook_result::Result as WireResult;
    use crate::proto::{Decision, MetadataInput};
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;

    const CHILD: &str = "NVSTX_RT_PANIC_CHILD";

    fn panicking(_: &MetadataInput) -> WireResult {
        panic!("handler bug")
    }

    fn fine(_: &MetadataInput) -> WireResult {
        WireResult::Decision(Decision {
            kind: 1,
            ..Default::default()
        })
    }

    /// Runs only as the child of `panic_in_handler_aborts`: installs the hook, then calls a handler.
    #[test]
    fn abort_child() {
        let Some(mode) = std::env::var_os(CHILD) else {
            return;
        };
        install_abort_hook();
        let handler = if mode == "panic" { panicking } else { fine };
        let entry = HookEntry {
            hook: "put.admit",
            code: 1,
            handler: crate::Handler::Gate(handler),
        };
        let crate::Handler::Gate(f) = entry.handler else {
            panic!("a gate entry")
        };
        assert!(matches!(f(&MetadataInput::default()), WireResult::Decision(d) if d.kind == 1));
    }

    fn run_child(mode: &str) -> std::process::ExitStatus {
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "panic::tests::abort_child", "--test-threads=1"])
            .env(CHILD, mode)
            .output()
            .unwrap()
            .status
    }

    #[test]
    fn panic_in_handler_aborts() {
        // A panicking handler kills the process with SIGABRT: no unwinding, no reply, no test-harness recovery.
        assert_eq!(run_child("panic").signal(), Some(6));
        // Paired positive: the same child with a handler that returns exits normally.
        let ok = run_child("fine");
        assert!(ok.success(), "{ok:?}");
    }
}
