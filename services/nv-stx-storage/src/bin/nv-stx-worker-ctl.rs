//! `nv-stx-worker-ctl` of the storage role (S4.23 task 5; SEAM-19 §3.5, OD-DEP-06; SEAM-16 §12.2 R-02): a bin target
//! of the `nv-stx-storage` package, installed with the storage role as `roles/storage/active/bin/nv-stx-worker-ctl` and
//! run only as `ExecStart` of an `nv-stx-worker-ctl-storage@.service` instance: root with no capability, one
//! connection to `/run/nv-stx/worker-ctl/storage.sock` on fd 0. It serves storage's pool only: the peer must be the
//! `nvstx-storage` account and the slot a storage slot (`SlotUid`), so it never touches an lb worker unit; the lb role
//! ships its own for its own pool. The wire, the checks and the call are
//! `nv_stx_extension::sandbox::unit_launch::worker_ctl`'s.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use nv_stx_config::worker_slots::SlotUid;
use nv_stx_extension::sandbox::unit_launch::worker_ctl;

/// The pool's account: the only peer the helper serves.
const ACCOUNT: &str = "nvstx-storage";

/// sysexits `EX_SOFTWARE`: the process default could not be set.
#[cfg(feature = "provider-cp-019")]
const EX_SOFTWARE: u8 = 70;

/// Storage's slot unit: `nvstx-worker@<uid>.service` for a storage slot, nothing for any other uid.
fn storage_unit(uid: u32) -> Option<String> {
    SlotUid::new(uid).map(SlotUid::unit_name)
}

/// `nvstx-storage`'s uid from `/etc/passwd` (no NSS; the storage release's sysusers fragment declares it), or `None`,
/// logged, when it is absent, ambiguous or root: every request is then refused.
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
            let producer = Producer {
                svc: "storage",
                boot: 0,
            };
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
    // Rule (SEAM-01 INV-WS-52): this package's rustls carries the `ring` provider, so every artifact of it installs
    // aws-lc-rs as the process default first, as `nv-stx-storage` and its launcher do. It only sets an in-process
    // default; the helper opens no TLS
    #[cfg(feature = "provider-cp-019")]
    if nv_stx_cp_019_tikv_metadata::client::install_crypto_provider().is_err() {
        return ExitCode::from(EX_SOFTWARE);
    }
    log::install();
    worker_ctl::main(account, storage_unit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use worker_ctl::{Decision, Refusal, Request, Verb, decide};

    /// A stand-in uid for `nvstx-storage`, and one for `nvstx-lb`.
    const STORAGE: u32 = 997;
    const LB: u32 = 996;

    fn req(verb: Verb, slot_uid: u32) -> [u8; worker_ctl::REQUEST_LEN] {
        Request { verb, slot_uid }.encode()
    }

    /// ALLOW: on storage's socket, `nvstx-storage` and slot 1000000 give exactly systemctl's argv for each verb.
    #[test]
    fn allow_nvstx_storage_gets_the_exact_systemctl_argv() {
        for (verb, words) in [
            (Verb::Start, "start"),
            (Verb::Stop, "stop"),
            (Verb::Kill, "kill --kill-whom=all --signal=SIGKILL"),
        ] {
            let Decision::Allow { unit, argv } =
                decide(STORAGE, Some(STORAGE), storage_unit, &req(verb, 1_000_000))
            else {
                panic!("{verb:?} refused");
            };
            assert_eq!(unit, "nvstx-worker@1000000.service");
            assert_eq!(
                argv.join(" "),
                format!(
                    "/usr/bin/systemctl --no-ask-password {words} nvstx-worker@1000000.service"
                )
            );
        }
        assert!(matches!(
            decide(
                STORAGE,
                Some(STORAGE),
                storage_unit,
                &req(Verb::Stop, 1_001_023)
            ),
            Decision::Allow { .. }
        ));
    }

    /// DENY: every other peer (root and the lb's account included), every slot outside storage's range (1001024, 0,
    /// lb slots, slots outside both pools), an unknown verb, a short or long request and a bad version.
    #[test]
    fn deny_storage_helper_refusals() {
        let start = req(Verb::Start, 1_000_000);
        for peer in [0, LB, 1000, 65534] {
            assert_eq!(
                decide(peer, Some(STORAGE), storage_unit, &start),
                Decision::Refuse(Refusal::Peer(peer)),
                "{peer}"
            );
        }
        for slot in [
            1_001_024,
            999_999,
            0,
            1_065_536,
            1_069_631,
            1_064_000,
            u32::MAX,
        ] {
            for verb in [Verb::Start, Verb::Stop, Verb::Kill] {
                assert_eq!(
                    decide(STORAGE, Some(STORAGE), storage_unit, &req(verb, slot)),
                    Decision::Refuse(Refusal::NotASlot(slot)),
                    "{slot}"
                );
            }
        }
        let mut verb = start;
        verb[1] = 0;
        assert_eq!(
            decide(STORAGE, Some(STORAGE), storage_unit, &verb),
            Decision::Refuse(Refusal::Verb(0))
        );
        let mut version = start;
        version[0] = 2;
        assert_eq!(
            decide(STORAGE, Some(STORAGE), storage_unit, &version),
            Decision::Refuse(Refusal::Version(2))
        );
        assert_eq!(
            decide(STORAGE, Some(STORAGE), storage_unit, &start[..5]),
            Decision::Refuse(Refusal::Length(5))
        );
        let mut long = start.to_vec();
        long.push(0);
        assert_eq!(
            decide(STORAGE, Some(STORAGE), storage_unit, &long),
            Decision::Refuse(Refusal::Length(7))
        );
        // an unresolved account refuses everything
        assert_eq!(
            decide(STORAGE, None, storage_unit, &start),
            Decision::Refuse(Refusal::NoAccount)
        );
    }
}
