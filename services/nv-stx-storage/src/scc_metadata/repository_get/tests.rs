//! S4.18 B3a: storage's `repository.get` over CP-019's in-memory store and the backup-read world of
//! `test_doubles::backup_read`, with a fake exec read. ALLOW: the tenant's root reads its own loopback repository object
//! and gets exactly the stored bytes, under a context the kernel minted for exactly `<prefix>/nvstx-bak/v1/<repo>/<key>`.
//! DENY: a bad key or body (`ERR_MALFORMED_MESSAGE`); development off, another namespace's `dest_id`, an unnamed
//! repository, a profile that is not a qualified loopback, a non-root principal, a node-authority principal, a refused
//! own admission (each the concealed `ERR_CONCEALED_NOT_FOUND`); a bucket the root does not own (`AUZ_DENIED`); another
//! admission (`AUZ_POLICY_CHANGED`); no tenant mirror (`AUZ_DEPENDENCY_UNAVAILABLE`) and quorum loss
//! (`MD_QUORUM_UNAVAILABLE`); an object over the bound or not released is the read's refusal, never bytes. The allowlist
//! names cp-005 under 0x0102 only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::task::{Context, Poll, Waker};
use std::sync::Mutex;

use nv_stx_backup::destination::DestinationProfile;
use nv_stx_cp_019_tikv_metadata::test_doubles::LbAdapterFixture;
use nv_stx_cp_019_tikv_metadata::test_doubles::MemPolicyStore;
use nv_stx_cp_019_tikv_metadata::test_doubles::backup_read::{
    BUCKET, BUCKET_NAME, DEST, DEST_B, OTHER, OWNER, POLICY, PSG, fixture, ns_a, policy_id,
    repository, seed_bucket, store,
};
use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
use nv_stx_mgmt_api::scc::{HOST_METHOD_METADATA_DISPATCH, HOST_METHOD_REPOSITORY_GET, Origin};
use nv_stx_types::id::EgressGrantId;

use super::*;
use crate::scc_metadata::tests::{clock, grant_local};

const NOW: i128 = 1_800_000_000_000;
const PREFIX: &str = "backups/a";

fn run<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read waited"),
    }
}

fn profile() -> Vec<u8> {
    nv_stx_backup::destination_codec::encode(&DestinationProfile::development_loopback_v1(
        EgressGrantId::from_bytes([0x49; 16]).unwrap(),
        BucketName::new(BUCKET_NAME).unwrap(),
        PREFIX,
    ))
}

fn world() -> MemPolicyStore {
    store(profile(), profile())
}

fn hex(b: [u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn principal_of(who: u8, authority: dispatch::AuthorityKind) -> dispatch::PrincipalContext {
    dispatch::PrincipalContext {
        principal_id: vec![who; 16],
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: ns_a().tenant.as_bytes().to_vec(),
        credential_id: vec![0x6c; 16],
        credential_generation: 3,
        authority: Some(dispatch::AuthorityScope {
            kind: authority as i32,
            id: vec![0x0c; 16],
        }),
    }
}

fn body(dest: [u8; 16], repo: &str, key: &str) -> Vec<u8> {
    format!(
        r#"{{"dest_id":"{}","repository_id":"{repo}","key":"{key}"}}"#,
        hex(dest)
    )
    .into_bytes()
}

/// The repository read CP-005 sends for `key`, as the agent relays it (fields 4 and 14, no field 9).
fn request(key: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: vec![0x41; 16],
        operation: dispatch::OPERATION_REPOSITORY_GET.into(),
        target_chain: vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: ns_a().tenant.as_bytes().to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: ns_a().namespace.as_bytes().to_vec(),
            },
        ],
        body: body(DEST, &repository().to_string(), key),
        deadline_unix_ms: u64::try_from(NOW).unwrap() + 2_000,
        principal: Some(principal_of(OWNER, dispatch::AuthorityKind::Cluster)),
        principal_state_generation: PSG,
        ..Default::default()
    }
}

struct World {
    store: MemPolicyStore,
    fx: LbAdapterFixture,
    development: bool,
    /// (S4.18 F1) When set, the development switch read for each request in place of `development`.
    switch: Option<crate::scc_metadata::backup_policy::BackupDevelopment>,
    admission: Option<Option<AdmissionRef>>,
}

impl World {
    fn new() -> Self {
        Self {
            store: world(),
            fx: fixture(None, true),
            development: true,
            switch: None,
            admission: None,
        }
    }
    fn serve(&self, r: &DispatchRequest) -> Result<Authorized, ErrorCode> {
        let local = grant_local();
        let fx = &self.fx;
        let deps = Deps {
            store: &self.store,
            stand_ins: &fx,
            providers: None,
            local: &local,
            admission: self.admission.unwrap_or(Some(local.admission)),
            development: self.switch.as_ref().map_or(self.development, |s| s.on()),
        };
        run(serve(&deps, r, clock(NOW, 0)))
    }
    fn code(&self, r: &DispatchRequest) -> ErrorCode {
        match self.serve(r) {
            Ok(_) => panic!("served"),
            Err(c) => c,
        }
    }
}

/// A fake exec read: the stored objects by full key, recording what it was asked.
#[derive(Default)]
struct Fake {
    objects: Vec<(String, Result<Vec<u8>, ErrorCode>)>,
    asked: Mutex<Vec<(BucketId, String, usize)>>,
}

impl RepositoryRead for Fake {
    fn read(
        &self,
        ctx: Arc<RequestContext>,
        bucket: BucketId,
        key: ObjectKey,
        max: usize,
    ) -> Result<Vec<u8>, ErrorCode> {
        // the context is the kernel's, for exactly this bucket and key
        assert_eq!(ctx.bucket().map(|b| b.bucket), Some(bucket));
        assert!(matches!(
            ctx.object(),
            Some(nv_stx_types::context::ObjectTarget::Unresolved { key: k, .. }) if *k == key
        ));
        let k = String::from_utf8(key.as_bytes().to_vec()).unwrap();
        self.asked.lock().unwrap().push((bucket, k.clone(), max));
        self.objects
            .iter()
            .find(|(o, _)| *o == k)
            .map_or(Err(nv_stx_errors::io::IO_NOT_FOUND), |(_, r)| r.clone())
    }
}

fn full(key: &str) -> String {
    format!("{PREFIX}/nvstx-bak/v1/{}/{key}", repository())
}

#[test]
fn allow_the_root_reads_its_own_repository_object_byte_for_byte() {
    let w = World::new();
    let a = w.serve(&request("repository")).unwrap();
    let fake = Fake {
        objects: vec![(full("repository"), Ok(b"NXBK repository".to_vec()))],
        ..Fake::default()
    };
    let r = answer(read(&fake, a), &[0x41; 16]);
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"NXBK repository");
    assert_eq!((r.etag_revision, r.audit_ref.is_empty()), (None, true));
    let asked = fake.asked.lock().unwrap();
    assert_eq!(
        asked.as_slice(),
        &[(
            BucketId::from_bytes([BUCKET; 16]).unwrap(),
            full("repository"),
            dispatch::REPOSITORY_GET_MAX_REPLY_BYTES
        )]
    );
}

/// Every stored row of `m`, keys as stored and values read back through a fresh snapshot (heads are not grouped in
/// this world, so stored keys are the logical keys a snapshot reads).
fn md_rows(m: &MemPolicyStore) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    use nv_stx_cp_019_tikv_metadata::lb_adapter::{PolicySnapshot as _, PolicyStateStore as _};
    let mut snap = run(m.snapshot()).unwrap();
    m.stored_keys()
        .into_iter()
        .map(|k| {
            let v = run(snap.get(k.clone())).unwrap();
            (k, v)
        })
        .collect()
}

/// S4.18 B3a (SEAM-17 owner nv-stx's ruling (a), 16 November 2026, condition 4; the verify route ruling of 15 November,
/// condition 2). ALLOW: a verify's storage half, the policy read and then the three repository reads of checkpoint 5
/// (all answered 200), leaves the metadata store byte-identical, every key and every value, while it did open snapshots
/// (the reads happened); no answer carries an ETag or an audit reference (nothing was committed).
#[test]
fn s418_b3a_a_verifys_reads_leave_md_state_byte_identical() {
    let w = World::new();
    let before = md_rows(&w.store);
    assert!(!before.is_empty());
    let opened = w.store.snapshots();
    // the policy read CP-005 sends first (policy_get's own request shape)
    let fx = fixture(None, true);
    let policy_deps = crate::scc_metadata::policy_get::Deps {
        store: &w.store,
        stand_ins: &&fx,
        admitted: true,
    };
    let get = DispatchRequest {
        operation: dispatch::OPERATION_BACKUP_POLICY_GET.into(),
        body: format!(r#"{{"policy_id":"{}"}}"#, policy_id(POLICY).to_text()).into_bytes(),
        ..request("repository")
    };
    let p = crate::scc_metadata::policy_get::answer(
        run(crate::scc_metadata::policy_get::serve(
            &policy_deps,
            &get,
            clock(NOW, 0),
        )),
        &[0x41; 16],
    );
    assert_eq!(p.status, 200, "{}", String::from_utf8_lossy(&p.body));
    assert_eq!((p.etag_revision, p.audit_ref.is_empty()), (None, true));
    // then the three derived reads (S4.18 T2-1d: the seal, then the per-attempt manifest it names)
    let keys = [
        "ckpt/0000000000000005.seal",
        "ckpt/0000000000000005-c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5.mf",
        "repository",
    ];
    let fake = Fake {
        objects: keys
            .iter()
            .map(|k| (full(k), Ok(format!("NXBK {k}").into_bytes())))
            .collect(),
        ..Fake::default()
    };
    for k in keys {
        let r = answer(read(&fake, w.serve(&request(k)).unwrap()), &[0x41; 16]);
        assert_eq!(r.status, 200, "{k}");
        assert_eq!((r.etag_revision, r.audit_ref.is_empty()), (None, true));
    }
    assert!(w.store.snapshots() > opened, "the reads opened snapshots");
    assert_eq!(md_rows(&w.store), before, "MD state is byte-identical");
}

#[test]
fn deny_a_bad_key_or_body_is_malformed_before_any_read() {
    let w = World::new();
    for key in [
        "../repository",
        "ckpt/../../x",
        "nope",
        "",
        "ckpt/1.mf",
        "seg/../a.sg",
        "seg/./a.sg",
        "seg//a.sg",
    ] {
        assert_eq!(w.code(&request(key)), err::ERR_MALFORMED_MESSAGE, "{key}");
    }
    let mut r = request("repository");
    r.body = br#"{"dest_id":"d1","repository_id":"x","key":"repository"}"#.to_vec();
    assert_eq!(w.code(&r), err::ERR_MALFORMED_MESSAGE);
    let mut r = request("repository");
    let mut b: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    b["path"] = "x".into();
    r.body = serde_json::to_vec(&b).unwrap();
    assert_eq!(w.code(&r), err::ERR_MALFORMED_MESSAGE);
    let mut r = request("repository");
    r.principal_state_generation = 0;
    assert_eq!(w.code(&r), err::ERR_MALFORMED_MESSAGE);
    // and the store was never opened
    assert_eq!(w.store.snapshots(), 0);
}

#[test]
fn deny_development_off_another_namespaces_destination_and_an_unnamed_repository_are_concealed() {
    let mut w = World::new();
    w.development = false;
    assert_eq!(w.code(&request("repository")), err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(w.store.snapshots(), 0);
    let w = World::new();
    let mut r = request("repository");
    r.body = body(DEST_B, &repository().to_string(), "repository");
    assert_eq!(w.code(&r), err::ERR_CONCEALED_NOT_FOUND);
    let other = RepositoryId::from_bytes([0xB3; 16]).unwrap();
    r.body = body(DEST, &other.to_string(), "repository");
    assert_eq!(w.code(&r), err::ERR_CONCEALED_NOT_FOUND);
}

/// S4.18 F1 (nv-stx's rule 3: on a product build the backup read mint is reachable only in development). DENY: while
/// storage's current decision is its provisioned production one, the verify path's read is concealed before the CP-019
/// snapshot, so before the kernel's mint. ALLOW: once the agent serves a development decision at epoch 1, the same
/// switch reads the object. FLIP: a refresh into production refuses the next read, again before any snapshot.
#[test]
fn s418_f1_a_production_decision_refuses_the_read_before_the_mint_and_a_refresh_flips_it() {
    use crate::acceptor::product_tests::F1Identity;
    let f1 = F1Identity::new("repository-get");
    let mut w = World::new();
    w.switch =
        Some(crate::scc_metadata::backup_policy::BackupDevelopment::of_parts(f1.decision(), None));
    // DENY
    assert_eq!(w.code(&request("repository")), err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(w.store.snapshots(), 0);
    // ALLOW
    assert_eq!(f1.serve_development(1, 2), Ok(2));
    let a = w.serve(&request("repository")).unwrap();
    let fake = Fake {
        objects: vec![(full("repository"), Ok(b"NXBK repository".to_vec()))],
        ..Fake::default()
    };
    assert_eq!(read(&fake, a).unwrap(), b"NXBK repository");
    let snapshots = w.store.snapshots();
    assert!(snapshots > 0);
    // FLIP
    assert_eq!(f1.refresh_into_production(3), 3);
    assert_eq!(w.code(&request("repository")), err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(w.store.snapshots(), snapshots);
    // R10a: under the production decision, the read is probed per request. DENY: a probe whose replier is not the
    // agent's uid is refused before the snapshot. ALLOW: the agent's uid serving this node's dev-* Nonce reads.
    use crate::svcadmit_client::probe_tests::{DEV_TD, NonceAgent, nonce_frame, own_uid};
    let dir = std::env::temp_dir().join(format!("nvstx-s418-r10a-get-{}", std::process::id()));
    let node = f1.ident.node_id();
    let probing = |socket: &std::path::Path, uid: u32| {
        crate::scc_metadata::backup_policy::BackupDevelopment::of_parts(
            f1.decision(),
            Some(crate::scc_metadata::backup_policy::AgentProbe::new(
                socket.to_path_buf(),
                nv_stx_types::id::NodeId::from_bytes(node).unwrap(),
                Arc::new(move || Some(uid)),
            )),
        )
    };
    let a = NonceAgent::start(&dir, "otheruid.sock", nonce_frame(DEV_TD, node));
    w.switch = Some(probing(&a.socket, own_uid().wrapping_add(1)));
    assert_eq!(w.code(&request("repository")), err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(w.store.snapshots(), snapshots);
    assert!(a.finish().is_empty());
    let a = NonceAgent::start(&dir, "agent.sock", nonce_frame(DEV_TD, node));
    w.switch = Some(probing(&a.socket, own_uid()));
    w.serve(&request("repository")).unwrap();
    assert!(w.store.snapshots() > snapshots);
    drop(a.finish());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deny_a_profile_that_is_not_a_qualified_loopback_is_concealed() {
    let mut w = World::new();
    w.store = store(vec![0x4E, 0x58], profile());
    assert_eq!(w.code(&request("repository")), err::ERR_CONCEALED_NOT_FOUND);
}

#[test]
fn deny_a_non_root_or_node_authority_principal_is_concealed() {
    let w = World::new();
    let mut r = request("repository");
    r.principal = Some(principal_of(OTHER, dispatch::AuthorityKind::Cluster));
    assert_eq!(w.code(&r), err::ERR_CONCEALED_NOT_FOUND);
    // the root itself, but under node authority: the kernel mints nothing (INV-AUZ-13)
    r.principal = Some(principal_of(OWNER, dispatch::AuthorityKind::Node));
    assert_eq!(w.code(&r), err::ERR_CONCEALED_NOT_FOUND);
}

#[test]
fn deny_a_refused_or_moved_own_admission() {
    let mut w = World::new();
    w.admission = Some(None);
    assert_eq!(w.code(&request("repository")), err::ERR_CONCEALED_NOT_FOUND);
    let mut moved = grant_local().admission;
    moved.generation = nv_stx_types::generation::AdmissionGeneration::new(3).unwrap();
    w.admission = Some(Some(moved));
    assert_eq!(w.code(&request("repository")), auz::AUZ_POLICY_CHANGED);
}

#[test]
fn deny_a_bucket_the_root_does_not_own_is_the_owners_get_object_deny() {
    let mut w = World::new();
    seed_bucket(&mut w.store, &ns_a(), BUCKET_NAME, BUCKET, OTHER);
    assert_eq!(w.code(&request("repository")), auz::AUZ_DENIED);
}

#[test]
fn fail_closed_without_policy_state_or_quorum() {
    let mut w = World::new();
    w.fx = fixture(None, false);
    assert_eq!(
        w.code(&request("repository")),
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    );
    let mut w = World::new();
    w.store.set_down(true);
    assert_eq!(w.code(&request("repository")), md::MD_QUORUM_UNAVAILABLE);
}

#[test]
fn an_object_over_the_bound_or_not_released_is_refused_never_bytes() {
    let w = World::new();
    for (code, status) in [
        (err::ERR_LIMIT_EXCEEDED, None),
        (nv_stx_errors::io::IO_NOT_RELEASED, None),
        (nv_stx_errors::io::IO_NOT_FOUND, Some(404)),
    ] {
        let a = w.serve(&request("ckpt/0000000000000001.seal")).unwrap();
        let fake = Fake {
            objects: vec![(full("ckpt/0000000000000001.seal"), Err(code))],
            ..Fake::default()
        };
        let r = answer(read(&fake, a), &[0x41; 16]);
        assert!(r.status >= 400, "{code}");
        if let Some(s) = status {
            assert_eq!(r.status, s);
        }
        let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(p["detail_code"].as_str(), code.name(), "{code}");
    }
}

#[test]
fn the_kernels_repository_root_is_seam_24s_byte_for_byte() {
    for prefix in ["", "a", "backups/a/b"] {
        let p = DestinationProfile::development_loopback_v1(
            EgressGrantId::from_bytes([0x49; 16]).unwrap(),
            BucketName::new(BUCKET_NAME).unwrap(),
            prefix,
        );
        assert_eq!(
            backup_repository_root(&p.prefix, repository()),
            repository_root(&p, repository())
        );
    }
}

#[test]
fn only_cp005_names_the_repository_read_and_only_under_0x0102() {
    let o = |code, name: &str| Origin::Provider {
        code,
        provider: name.into(),
        release_digest: [0xc2; 32],
    };
    let op = dispatch::OPERATION_REPOSITORY_GET;
    assert!(crate::scc_metadata::allowed(
        &o(HOST_METHOD_REPOSITORY_GET, "cp-005"),
        op
    ));
    assert!(!crate::scc_metadata::allowed(
        &o(HOST_METHOD_METADATA_DISPATCH, "cp-005"),
        op
    ));
    assert!(!crate::scc_metadata::allowed(
        &o(HOST_METHOD_REPOSITORY_GET, "cp-023"),
        op
    ));
    assert!(!crate::scc_metadata::allowed(&Origin::Host, op));
    // cp-005 under 0x0102 names nothing else
    assert!(!crate::scc_metadata::allowed(
        &o(HOST_METHOD_REPOSITORY_GET, "cp-005"),
        crate::scc_metadata::backup_policy::OP_BACKUP_POLICY_CREATE
    ));
}
