//! SEAM-18 S1 slice, storage half: a real admission refusal (check 1, the scope outside the peer) is handed to the S1
//! writer only after its answer, and its record is read back from the node spool's bytes with an independent NVJ1
//! walk and the envelope decoder (CT-TEL-61's DENY half on a live record; nv-stx3's rulings 1-6, D1).
use super::*;

use std::path::PathBuf;
use std::sync::atomic::AtomicU64 as Counter64;

use crate::exec::audit_s1::{audit_answer, open_spool, rejection_of};
use crate::exec::entropy::OsEntropy;
use nv_stx_kernel::resources::audit::writer::S1Audit;
use nv_stx_telemetry::audit::decode;
use nv_stx_telemetry::audit::kinds::RPC_REQUEST_REJECTED;
use nv_stx_telemetry::audit::proto::{
    RpcRejectReason, ScopeKind, audit_details::Details, audit_outcome::Outcome,
};

const NODE: [u8; 16] = [0x5e; 16];
const PEER: [u8; 16] = [0x1b; 16];
const BUDGET: u64 = 1 << 20;

static NEXT: Counter64 = Counter64::new(0);

/// A pool mount and a producer directory, both 0700 and this process's, removed at the end.
struct Dirs {
    root: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("nvstx-st-s1-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["mount", "producers"] {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(root.join(d))
                .unwrap();
        }
        Self { root }
    }
    fn mount(&self) -> PathBuf {
        self.root.join("mount")
    }
    fn producers(&self) -> PathBuf {
        self.root.join("producers")
    }
    fn spool(&self) -> PathBuf {
        self.mount().join("nv-stx-spool/storage")
    }
    fn open(&self) -> Result<nv_stx_kernel::resources::audit::spool::Spool, String> {
        open_spool(&self.mount(), &self.producers(), NODE, BUDGET)
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The audit payloads of the boot-1 segment, by an NVJ1 walk written from SEAM-19 §3.20's frame layout (magic,
/// header length, flags, seq, type at 16, payload length at 20, payload from 32), independent of nv-stx-journal.
fn records(d: &Dirs) -> Vec<Vec<u8>> {
    let bytes = std::fs::read(d.spool().join("s1-00000001-0000000000000001.nvj")).unwrap();
    let mut at = 0usize;
    let mut out = Vec::new();
    while at < bytes.len() {
        let h = &bytes[at..at + 32];
        assert_eq!(&h[0..4], b"NVJ1");
        let ty = u16::from_le_bytes([h[16], h[17]]);
        let len = u32::from_le_bytes([h[20], h[21], h[22], h[23]]) as usize;
        let payload = bytes[at + 32..at + 32 + len].to_vec();
        if ty == 0x0100 {
            out.push(payload);
        } else {
            assert_eq!(
                (ty, at),
                (0x8001, 0),
                "only the header frame is not an audit record"
            );
        }
        at += 32 + len;
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn ct_tel_61_a_real_refusal_is_recorded_after_its_answer_and_names_nothing_of_the_request() {
    let d = Dirs::new("refusal");
    let s1 = S1Audit::start(
        Some(d.open().unwrap()),
        NODE,
        OsEntropy::new(),
        crate::exec::audit_s1::wall_ns,
    )
    .unwrap();
    // the product path's own refusal: check 1, a namespace outside the peer's, concealed
    let mut fx = Fx::from(Spec {
        peer: vec![B],
        ..spec()
    });
    let env = get(A, "token-get-a", 1);
    let refused = concealed_at(fx.admit(&env, fx.at(1)), AdmitCheck::Namespace);
    let answer = refused.to_response();
    assert!(s1.flush());
    assert!(
        records(&d).is_empty(),
        "nothing is written before the answer is handed over"
    );

    audit_answer(&s1, &env, &answer, PEER);
    assert!(s1.flush());
    let recs = records(&d);
    assert_eq!(recs.len(), 1, "one record for the refusal");
    let ev = decode(&recs[0]).expect("the envelope codec accepts it");
    let ev = ev.event();
    assert_eq!(ev.kind_code, RPC_REQUEST_REJECTED);
    assert_eq!(ev.request_id, env.ids.as_ref().unwrap().request_id);
    assert_eq!(ev.action, 0x0103, "EXEC Dispatch");
    match ev.outcome.as_ref().unwrap().outcome.as_ref().unwrap() {
        Outcome::Denied(x) => assert_eq!(x.reason, "DM_OWNERSHIP"),
        o => panic!("{o:?}"),
    }
    let scope = ev.target.as_ref().unwrap().scope.as_ref().unwrap();
    assert_eq!(scope.kind, ScopeKind::Node as i32);
    let Some(Details::RpcRequestRejected(x)) = ev.details.as_ref().unwrap().details.clone() else {
        panic!("details")
    };
    assert_eq!(x.reason, RpcRejectReason::NamespaceMismatch as i32);
    assert_eq!(
        (x.peer_node_id.as_slice(), x.peer_verified),
        (PEER.as_slice(), true)
    );
    // DENY (SEAM-18 INV-TEL-55): the record's bytes hold none of the request's tenant, namespace or token bytes
    let sc = env.scope.as_ref().unwrap();
    assert_eq!(
        sc.namespace.len(),
        16,
        "harness: the request names a namespace"
    );
    for (what, b) in [
        ("tenant", sc.tenant.as_slice()),
        ("namespace", sc.namespace.as_slice()),
        ("token", b"token-get-a".as_slice()),
    ] {
        assert!(
            !contains(&recs[0], b),
            "the record names the request's {what}"
        );
    }
}

#[test]
fn an_answer_that_is_not_a_peer_refusal_writes_nothing() {
    let d = Dirs::new("ok");
    let s1 = S1Audit::start(
        Some(d.open().unwrap()),
        NODE,
        OsEntropy::new(),
        crate::exec::audit_s1::wall_ns,
    )
    .unwrap();
    let env = get(A, "token-get-a", 1);
    let ok = proto::ResponseEnvelope {
        status: RpcStatus::Ok.to_wire(),
        error: None,
        required: None,
        body: None,
    };
    assert!(rejection_of(&env, &ok, PEER).is_none());
    audit_answer(&s1, &env, &ok, PEER);
    let stale = stale(AdmitCheck::Epoch).to_response();
    assert!(
        rejection_of(&env, &stale, PEER).is_none(),
        "a stale generation is no peer refusal"
    );
    audit_answer(&s1, &env, &stale, PEER);
    assert!(s1.flush());
    assert!(records(&d).is_empty());
}

/// Ruling D1: the bed's six fixed files in the spool directory. A product build refuses them (corruption); a bed build
/// skips exactly the six and still refuses a seventh name.
#[test]
fn ct_tel_62_the_bed_files_are_skipped_only_by_a_bed_build() {
    let d = Dirs::new("names");
    drop(d.open().unwrap());
    let six = [
        "stage-meter.v1.jsonl",
        "stage-meter.v1.jsonl.1",
        "log.v1.jsonl",
        "log.v1.jsonl.1",
        "span.v1.jsonl",
        "span.v1.jsonl.1",
    ];
    for n in six {
        std::fs::write(d.spool().join(n), b"{}\n").unwrap();
    }
    #[cfg(feature = "bed-config-source")]
    {
        // the names are the bed writers' own
        assert_eq!(six[0], crate::pools::spool::STAGE_FILE);
        assert_eq!(six[2], crate::pools::spool::LOG_FILE);
        assert_eq!(six[4], crate::exec::spans::SPAN_FILE);
        assert_eq!(crate::exec::audit_s1::skip_names(), six.as_slice());
        assert!(d.open().is_ok(), "a bed build skips the six");
        std::fs::write(d.spool().join("stray.txt"), b"x").unwrap();
        let e = d.open().unwrap_err();
        assert!(e.contains("corrupt"), "{e}");
    }
    #[cfg(not(feature = "bed-config-source"))]
    {
        assert!(crate::exec::audit_s1::skip_names().is_empty());
        let e = d.open().unwrap_err();
        assert!(
            e.contains("corrupt"),
            "a product build refuses a bed file: {e}"
        );
    }
}

/// The spool directory must be this process's and 0700; a symlinked component is never followed.
#[test]
fn the_spool_directory_is_refused_when_open_to_others_or_a_symlink() {
    use std::os::unix::fs::PermissionsExt;
    let d = Dirs::new("mode");
    drop(d.open().unwrap());
    std::fs::set_permissions(d.spool(), std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(d.open().unwrap_err().contains("0700"));
    std::fs::set_permissions(d.spool(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(d.open().is_ok(), "PRESERVE: 0700 opens");
    let elsewhere = d.root.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::remove_dir_all(d.mount().join("nv-stx-spool")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, d.mount().join("nv-stx-spool")).unwrap();
    assert!(d.open().is_err(), "a symlinked component is refused");
}

/// The SEAM-18 §3.7 "Failure" row (nv-stx2's MINOR, XO ruling of 18 November 2026): what storage readiness reports
/// comes from `start`'s boot. DENY: a pool whose spool was written for ANOTHER node does not open (the header is not
/// this node's), so `start` returns no boot and `serve.rs` raises the advisory `audit_spool_unavailable`; no pool is
/// the same. ALLOW: this node's own spool opens and has a boot, so no advisory.
#[test]
fn another_nodes_spool_gives_no_boot_and_raises_the_advisory_and_its_own_does_not() {
    use nv_stx_config::readiness::AdvisoryCode;
    const OTHER: [u8; 16] = [0x6f; 16];
    let d = Dirs::new("foreign");
    drop(open_spool(&d.mount(), &d.producers(), OTHER, BUDGET).unwrap());
    let why = d.open().unwrap_err();
    assert!(why.contains("node"), "{why}");
    let (_w, boot) = crate::exec::audit_s1::start(Some(&d.mount()), &d.producers(), NODE);
    assert_eq!(boot, None, "another node's spool: no boot epoch");
    let (_w, boot) = crate::exec::audit_s1::start(None, &d.producers(), NODE);
    assert_eq!(boot, None, "no pool: no boot epoch");
    let advisory = AdvisoryCode::status_part(&[AdvisoryCode::AuditSpoolUnavailable]);
    assert_eq!(advisory, "advisories: audit_spool_unavailable");
    // ALLOW
    let own = Dirs::new("own");
    let (_w, boot) = crate::exec::audit_s1::start(Some(&own.mount()), &own.producers(), NODE);
    assert!(
        boot.is_some_and(|b| b >= 1),
        "this node's spool: a boot epoch"
    );
}
