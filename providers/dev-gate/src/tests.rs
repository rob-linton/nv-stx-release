//! The development gate against a real `nvpv/1` provider (`nv-stx-provider-sdk::nvpv::serve`) on a real socket.

use super::*;
use nv_stx_extension_api::hooks::BoundedReason;
use nv_stx_provider_sdk::nvpv::{ProviderHello, serve};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::thread::JoinHandle;

const DIGEST: [u8; 32] = [0x5A; 32];
const DEADLINE: Duration = Duration::from_secs(5);

fn put_admit() -> HookId {
    HookId::from_name("put.admit").unwrap()
}

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

/// A fresh private directory for one test's socket.
fn scratch(tag: &str) -> PathBuf {
    // each test has its own tag, and the pid separates concurrent runs
    let d = std::env::temp_dir().join(format!("nvstx-dev-gate-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir(&d).unwrap();
    d
}

/// One provider session on `sock`: `HELLO` with `digest`, each dispatch answered by `answer`.
fn provider(
    sock: &Path,
    digest: [u8; 32],
    answer: impl Fn(&[u8]) -> Result<Vec<u8>, &'static str> + Send + 'static,
) -> JoinHandle<()> {
    provider_at(sock, digest, dev_gate::MINOR, answer)
}

/// [`provider`], offering the family at `minor`.
fn provider_at(
    sock: &Path,
    digest: [u8; 32],
    minor: u32,
    answer: impl Fn(&[u8]) -> Result<Vec<u8>, &'static str> + Send + 'static,
) -> JoinHandle<()> {
    let listener = UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let hello = ProviderHello {
            release_digest: digest,
            families: vec![(dev_gate::FAMILY.to_owned(), dev_gate::MAJOR, minor)],
            service_identity_ref: "test".to_owned(),
        };
        let _ = serve(&mut s, &hello, Some(me()), |_f, _m, body| answer(body));
    })
}

fn gate(sock: &Path) -> DevGate {
    DevGate::new(DevGateConfig {
        socket: sock.to_owned(),
        release_digest: DIGEST,
        provider_uid: me(),
    })
}

/// The template worker's rule: `dataset-id` must be present.
fn dataset_rule(body: &[u8]) -> Result<Vec<u8>, &'static str> {
    let req = dev_gate::decode_request(body).map_err(|_| "EXT_PROVIDER_UNAVAILABLE")?;
    let outcome = if req.user_metadata.iter().any(|e| e.name == b"dataset-id") {
        GateOutcome::Continue
    } else {
        GateOutcome::Deny {
            reason: BoundedReason::new("dataset-id metadata is required"),
            code: None,
        }
    };
    dev_gate::encode_reply(&outcome).map_err(|_| "EXT_PROVIDER_UNAVAILABLE")
}

#[test]
fn the_provider_s_answer_is_the_gate_s_outcome_allow_and_deny() {
    let dir = scratch("allow-deny");
    let sock = dir.join("gate.sock");
    let p = provider(&sock, DIGEST, dataset_rule);
    let g = gate(&sock);
    let with: [(&[u8], &[u8]); 1] = [(b"dataset-id", b"ds-1")];
    // ALLOW: the metadata the rule wants is present
    assert_eq!(
        g.gate(
            1,
            put_admit(),
            MetadataView {
                content_type: b"text/csv",
                user_metadata: &with
            },
            DEADLINE
        ),
        Ok(GateOutcome::Continue)
    );
    // DENY on the same session: the rule's veto comes back as Deny, never Continue
    let out = g.gate(
        2,
        put_admit(),
        MetadataView {
            content_type: b"",
            user_metadata: &[],
        },
        DEADLINE,
    );
    assert!(
        matches!(out, Ok(GateOutcome::Deny { .. })),
        "a veto is a Deny: {out:?}"
    );
    drop(g);
    p.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn no_provider_socket_is_provider_missing() {
    let dir = scratch("missing");
    let g = gate(&dir.join("absent.sock"));
    assert_eq!(
        g.gate(
            1,
            put_admit(),
            MetadataView {
                content_type: b"",
                user_metadata: &[]
            },
            DEADLINE
        ),
        Err(ExtError::ProviderMissing)
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_provider_with_another_digest_or_a_failed_answer_is_unavailable_never_a_pass() {
    // DENY: the HELLO does not pin the configured release (INV-EXT-80)
    let dir = scratch("digest");
    let sock = dir.join("gate.sock");
    let p = provider(&sock, [0x11; 32], dataset_rule);
    let with: [(&[u8], &[u8]); 1] = [(b"dataset-id", b"ds-1")];
    let view = MetadataView {
        content_type: b"",
        user_metadata: &with,
    };
    assert_eq!(
        gate(&sock).gate(1, put_admit(), view, DEADLINE),
        Err(ExtError::ProviderUnavailable)
    );
    p.join().unwrap();
    // DENY: the provider answers with a status (its worker failed): the gate fails closed
    let sock2 = dir.join("gate2.sock");
    let p2 = provider(&sock2, DIGEST, |_| Err("EXT_PROVIDER_UNAVAILABLE"));
    let g2 = gate(&sock2);
    assert_eq!(
        g2.gate(1, put_admit(), view, DEADLINE),
        Err(ExtError::ProviderUnavailable)
    );
    drop(g2);
    p2.join().unwrap();
    // PRESERVE: the same metadata through a well-behaved provider is let through
    let sock3 = dir.join("gate3.sock");
    let p3 = provider(&sock3, DIGEST, dataset_rule);
    let g3 = gate(&sock3);
    assert_eq!(
        g3.gate(1, put_admit(), view, DEADLINE),
        Ok(GateOutcome::Continue)
    );
    drop(g3);
    p3.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

/// WP-D2-04 slice 5 (XO, nv-stx6): a provider's refusal keeps its own code on the channel, on the gate and on the
/// `object.committed` delivery, so storage can dead-letter it once and never replay it. DENY: a denial, a suspended or
/// revoked binding and a call outside the capability set each fail closed as themselves, never as
/// `ProviderUnavailable` and never a pass. PRESERVE: an unregistered status name still decodes as unavailable.
#[test]
fn a_refusal_status_keeps_its_own_code_and_never_passes() {
    let dir = scratch("refusal");
    let with: [(&[u8], &[u8]); 1] = [(b"dataset-id", b"ds-1")];
    let view = MetadataView {
        content_type: b"",
        user_metadata: &with,
    };
    let committed = dev_gate::CommittedView {
        bucket: b"b",
        key: b"k",
        size: 1,
        content_type: b"",
        user_metadata: &[],
    };
    let committed_hook = HookId::from_name("object.committed").unwrap();
    for (i, (status, want)) in [
        ("EXT_HOOK_DENIED", ExtError::HookDenied),
        ("EXT_BINDING_SUSPENDED", ExtError::BindingSuspended),
        ("EXT_BINDING_REVOKED", ExtError::BindingRevoked),
        ("EXT_CAPABILITY_DENIED", ExtError::CapabilityDenied),
        ("EXT_NOT_A_CODE", ExtError::ProviderUnavailable),
    ]
    .into_iter()
    .enumerate()
    {
        let sock = dir.join(format!("refusal{i}.sock"));
        let p = provider(&sock, DIGEST, move |_| Err(status));
        let g = gate(&sock);
        assert_eq!(
            g.gate(1, put_admit(), view, DEADLINE),
            Err(want),
            "{status}"
        );
        assert_eq!(
            g.committed(2, committed_hook, committed, DEADLINE),
            Err(want),
            "{status}"
        );
        drop(g);
        p.join().unwrap();
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// WP-D2-05 slice 1 (family minor 5; nv-stx6's condition 1), over a real `nvpv/1` socket. ALLOW: a provider offering
/// minor 5 is asked with `output_allowed`, and its output comes back checked. DENY: a provider offering minor 4 or 1
/// is never asked for one, and an output it sends anyway is a broken provider, never an ack.
#[test]
fn only_a_minor_5_channel_carries_an_output() {
    let dir = scratch("output");
    let committed = dev_gate::CommittedView {
        bucket: b"b",
        key: b"src.csv",
        size: 1,
        content_type: b"",
        user_metadata: &[],
    };
    let hook = HookId::from_name("object.committed").unwrap();
    let out = DerivedOutput {
        key: b".nvstx-derived/src.csv.summary".to_vec(),
        content_type: b"text/plain".to_vec(),
        body: b"3 rows".to_vec(),
    };
    for (i, (minor, want)) in [
        (5, Ok(Some(out.clone()))),
        (4, Err(ExtError::ProviderUnavailable)),
        (1, Err(ExtError::ProviderUnavailable)),
    ]
    .into_iter()
    .enumerate()
    {
        let sock = dir.join(format!("output{i}.sock"));
        let o = out.clone();
        // the provider answers an output whatever it was asked, and reports what the request allowed
        let (tx, rx) = std::sync::mpsc::channel();
        let p = provider_at(&sock, DIGEST, minor, move |body| {
            let req =
                dev_gate::decode_committed(body, minor).map_err(|_| "EXT_PROVIDER_UNAVAILABLE")?;
            let _ = tx.send(req.output_allowed);
            Ok(dev_gate::encode_committed_output(&o))
        });
        let g = gate(&sock);
        assert_eq!(
            g.committed(1, hook, committed, DEADLINE),
            want,
            "minor {minor}"
        );
        assert_eq!(
            rx.recv().unwrap(),
            minor >= dev_gate::MINOR_OUTPUT,
            "output_allowed at minor {minor}"
        );
        drop(g);
        p.join().unwrap();
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_worker_timeout_or_crash_status_keeps_its_cause_and_never_passes() {
    // WP-D1-07 task 7: the served worker's failure reaches storage typed, and still fails the gate closed
    let dir = scratch("typed");
    let with: [(&[u8], &[u8]); 1] = [(b"dataset-id", b"ds-1")];
    let view = MetadataView {
        content_type: b"",
        user_metadata: &with,
    };
    for (i, (status, want)) in [
        ("EXT_HOOK_TIMEOUT", ExtError::HookTimeout),
        ("EXT_WORKER_CRASHED", ExtError::WorkerCrashed),
        // a name the registry does not know stays unavailable: the provider broke its contract
        ("EXT_NOT_A_CODE", ExtError::ProviderUnavailable),
    ]
    .into_iter()
    .enumerate()
    {
        let sock = dir.join(format!("typed{i}.sock"));
        let p = provider(&sock, DIGEST, move |_| Err(status));
        let g = gate(&sock);
        assert_eq!(
            g.gate(1, put_admit(), view, DEADLINE),
            Err(want),
            "{status}"
        );
        // the provider answered, so the session stays usable: the next gate needs no new connection
        assert_eq!(
            g.gate(2, put_admit(), view, DEADLINE),
            Err(want),
            "{status}"
        );
        drop(g);
        p.join().unwrap();
    }
    // PRESERVE: the same request through a provider whose worker answers is let through
    let sock = dir.join("typed-ok.sock");
    let p = provider(&sock, DIGEST, dataset_rule);
    let g = gate(&sock);
    assert_eq!(
        g.gate(1, put_admit(), view, DEADLINE),
        Ok(GateOutcome::Continue)
    );
    drop(g);
    p.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}
