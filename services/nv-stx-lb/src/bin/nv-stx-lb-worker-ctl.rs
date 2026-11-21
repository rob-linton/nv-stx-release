//! `nv-stx-worker-ctl` of the lb role (S4.23 task 5; SEAM-16 OD-EXT-04 (a), §12.2 R-02; SEAM-19 §3.5): a bin target of
//! the `nv-stx-lb` package, cargo name `nv-stx-lb-worker-ctl` (never the storage bin's `nv-stx-worker-ctl`: two bins of
//! one output name race in one target directory, cargo #6313), installed with the lb role as
//! `roles/lb/active/bin/nv-stx-worker-ctl` and run only as `ExecStart` of an `nv-stx-worker-ctl-lb@.service`
//! instance: root with no capability, one connection to `/run/nv-stx/worker-ctl/lb.sock` on fd 0. It serves the lb's
//! pool only: the peer must be the `nvstx-lb` account and the slot an lb slot (`LbSlotUid`, [1065536, 1069631]), so
//! it never touches a storage worker unit; storage ships its own for its own pool. The wire, the checks and the call
//! are `nv_stx_extension::sandbox::unit_launch::worker_ctl`'s.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use nv_stx_config::worker_slots::LbSlotUid;
use nv_stx_extension::sandbox::unit_launch::worker_ctl;

/// The pool's account: the only peer the helper serves.
const ACCOUNT: &str = "nvstx-lb";

/// The lb's slot unit: `nvstx-lbworker@<uid>.service` for an lb slot, nothing for any other uid (a storage slot
/// included).
fn lb_unit(uid: u32) -> Option<String> {
    LbSlotUid::new(uid).map(LbSlotUid::unit_name)
}

/// `nvstx-lb`'s uid from `/etc/passwd` (no NSS; the lb release's sysusers fragment declares it), or `None`, logged,
/// when it is absent, ambiguous or root: every request is then refused.
fn account() -> Option<u32> {
    match nv_stx_net::proc_ids::read_account_uid(ACCOUNT) {
        Ok(uid) => Some(uid),
        Err(e) => {
            tracing::error!(account = ACCOUNT, error = %e, "worker-ctl: the pool's account is not resolved; every request is refused");
            None
        }
    }
}

/// The helper's log: each event as one `nvstx.log.v1` line on stderr (SEAM-18 §3.4; the unit's journal), INFO and up.
mod log {
    use std::io::Write as _;
    use std::time::{Instant, SystemTime};

    use nv_stx_telemetry::log::{Producer, encode_event};
    use tracing_subscriber::layer::SubscriberExt as _;

    struct Lines(Instant);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Lines {
        #[allow(
            clippy::disallowed_methods,
            reason = "SEAM-18 §3.4 `ts` is the producer's wall clock, informational: the record says `clk` unqualified"
        )]
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let producer = Producer { svc: "lb", boot: 0 };
            let mono = u64::try_from(self.0.elapsed().as_nanos()).unwrap_or(u64::MAX);
            let mut line = String::with_capacity(256);
            encode_event(&mut line, event, producer, SystemTime::now(), mono);
            line.push('\n');
            let _ = std::io::stderr().write_all(line.as_bytes());
        }
    }

    pub(super) fn install() {
        let s = tracing_subscriber::registry()
            .with(tracing_subscriber::filter::LevelFilter::INFO)
            .with(Lines(Instant::now()));
        let _ = tracing::subscriber::set_global_default(s);
    }
}

fn main() -> ExitCode {
    log::install();
    worker_ctl::main(account, lb_unit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use worker_ctl::{Decision, Refusal, Request, Verb, decide};

    /// A stand-in uid for `nvstx-lb`, and one for `nvstx-storage`.
    const LB: u32 = 996;
    const STORAGE: u32 = 997;

    fn req(verb: Verb, slot_uid: u32) -> [u8; worker_ctl::REQUEST_LEN] {
        Request { verb, slot_uid }.encode()
    }

    /// ALLOW: on the lb's socket, `nvstx-lb` and slot 1065536 give exactly systemctl's argv for each verb.
    #[test]
    fn allow_nvstx_lb_gets_the_exact_systemctl_argv() {
        for (verb, words) in [
            (Verb::Start, "start"),
            (Verb::Stop, "stop"),
            (Verb::Kill, "kill --kill-whom=all --signal=SIGKILL"),
        ] {
            let Decision::Allow { unit, argv } =
                decide(LB, Some(LB), lb_unit, &req(verb, 1_065_536))
            else {
                panic!("{verb:?} refused");
            };
            assert_eq!(unit, "nvstx-lbworker@1065536.service");
            assert_eq!(
                argv.join(" "),
                format!(
                    "/usr/bin/systemctl --no-ask-password {words} nvstx-lbworker@1065536.service"
                )
            );
        }
    }

    /// DENY: an `nvstx-storage` peer (and root, and any other uid) on the lb's socket; a storage slot, the uids next
    /// to the lb range and slots outside both pools.
    #[test]
    fn deny_lb_helper_refusals() {
        let start = req(Verb::Start, 1_065_536);
        for peer in [STORAGE, 0, 1000] {
            assert_eq!(
                decide(peer, Some(LB), lb_unit, &start),
                Decision::Refuse(Refusal::Peer(peer)),
                "{peer}"
            );
        }
        for slot in [1_000_000, 1_001_023, 1_065_535, 1_069_632, 0, 2_000_000] {
            assert_eq!(
                decide(LB, Some(LB), lb_unit, &req(Verb::Kill, slot)),
                Decision::Refuse(Refusal::NotASlot(slot)),
                "{slot}"
            );
        }
        let mut verb = start;
        verb[1] = 7;
        assert_eq!(
            decide(LB, Some(LB), lb_unit, &verb),
            Decision::Refuse(Refusal::Verb(7))
        );
    }
}
