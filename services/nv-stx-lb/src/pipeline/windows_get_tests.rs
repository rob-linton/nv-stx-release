//! S4.7 (WP-D3-07; XO ruling and SEAM-03 owner agreement of 13 November 2026): the folder ACL layer (SEAM-14 §3.10 L3)
//! of GetObject and HeadObject through `Pipeline::answer`, SigV4-signed by the independent client signer, over a real
//! session whose storage double answers `ReadPolicyState` as CP-019's `read_folders` does (`double::Double::folders`,
//! `folders_ever`, `mappings`). The descriptors are written by hand here (MS-DTYP self-relative form), never by
//! CP-018's encoder: the independent oracle. Each DENY has its ALLOW on the same fixture.
//!
//! A GetObject is "authorized" when it reaches the relay (no EXEC pool: the not-ready 503, as every GET test here); a
//! HeadObject is served from the double's plan.

use prost::Message as _;

use super::*;

/// `FILE_READ_DATA`.
const READ: u32 = 1;
/// `OBJECT_INHERIT_ACE`.
const OI: u8 = 0x01;
/// `ACCESS_ALLOWED_ACE_TYPE`, `ACCESS_DENIED_ACE_TYPE`.
const ALLOW: u8 = 0;
const DENY: u8 = 1;

/// `S-1-5-21-111-222-333-<rid>` in binary form, by hand.
fn acct(rid: u32) -> Vec<u8> {
    let mut s = vec![1, 5, 0, 0, 0, 0, 0, 5];
    for sub in [21u32, 111, 222, 333, rid] {
        s.extend_from_slice(&sub.to_le_bytes());
    }
    s
}

/// `S-1-1-0` (Everyone).
fn everyone() -> Vec<u8> {
    vec![1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
}

/// A self-relative descriptor with only a DACL of `aces` (type, flags, mask, SID), by hand: the 20-byte header
/// (revision 1, control `SE_SELF_RELATIVE | SE_DACL_PRESENT`, the DACL at offset 20), then the ACL.
fn sd(aces: &[(u8, u8, u32, Vec<u8>)]) -> Vec<u8> {
    let mut acl_body = Vec::new();
    for (t, f, mask, sid) in aces {
        let size = u16::try_from(8 + sid.len()).unwrap();
        acl_body.extend_from_slice(&[*t, *f]);
        acl_body.extend_from_slice(&size.to_le_bytes());
        acl_body.extend_from_slice(&mask.to_le_bytes());
        acl_body.extend_from_slice(sid);
    }
    let acl_size = u16::try_from(8 + acl_body.len()).unwrap();
    let count = u16::try_from(aces.len()).unwrap();
    let mut b = vec![1, 0, 0x04, 0x80];
    for off in [0u32, 0, 0, 20] {
        b.extend_from_slice(&off.to_le_bytes());
    }
    b.extend_from_slice(&[2, 0]);
    b.extend_from_slice(&acl_size.to_le_bytes());
    b.extend_from_slice(&count.to_le_bytes());
    b.extend_from_slice(&[0, 0]);
    b.extend_from_slice(&acl_body);
    b
}

/// The caller's own SID (the owner principal's mapping).
fn user() -> Vec<u8> {
    acct(1001)
}

/// One folder row of bucket `own` in namespace A.
fn row(prefix: &[u8], guard: u64, canonical: Vec<u8>) -> double::FolderRow {
    double::FolderRow {
        namespace: A,
        bucket: b"own".to_vec(),
        prefix: prefix.to_vec(),
        descriptor: 0x5D,
        generation: 1,
        guard,
        canonical,
    }
}

/// The plan-serving world with bucket `own`'s gate open, folder `dir/` holding `canonical`, and the owner mapped (or
/// not) to [`user`].
fn folder_world(canonical: Vec<u8>, mapped: bool) -> Double {
    let mut d = world().serving_plan();
    d.folders_ever = vec![(A, b"own".to_vec())];
    d.folders = vec![row(b"dir/", 7, canonical)];
    if mapped {
        d.mappings = vec![(
            A,
            OWNER,
            user(),
            nv_stx_metadata::lb_adapter::SidRowState::Active,
        )];
    }
    d
}

fn get_dir() -> Vec<u8> {
    signed("GET", "/own/dir/k", &[])
}

fn head_dir() -> Vec<u8> {
    signed("HEAD", "/own/dir/k", &[])
}

/// The rendered 403 AccessDenied of a HEAD (the status alone).
fn assert_head_denied(a: &Answer, what: &str) {
    assert_eq!(
        (a.response.status, a.code, a.head_only),
        (403, auz::AUZ_DENIED.into(), true),
        "DENY {what}"
    );
}

/// The bucket `own`'s ID.
fn own_id() -> nv_stx_types::id::BucketId {
    nv_stx_types::id::BucketId::from_bytes(double::bucket_id(&A, b"own")).unwrap()
}

fn dir_guard() -> nv_stx_types::PolicyGuardKey {
    nv_stx_types::PolicyGuardKey::Folder {
        bucket: own_id(),
        prefix: nv_stx_types::FolderPrefix::new(b"dir/").unwrap(),
    }
}

/// DENY: a folder deny ACE naming another account SID (possibly a group the caller is in; groups are not held) denies
/// GET and HEAD, rendered exactly as the evaluator's AccessDenied. ALLOW: an allow ACE for the user serves both, and the
/// decision binds the folder's guard at its guard generation.
#[test]
fn s47_a_folder_deny_naming_another_account_denies_and_an_allow_for_the_user_serves() {
    let allow = sd(&[(ALLOW, OI, READ, user())]);
    let (a, d, probed) = answers_probed(
        "p-s47-allow",
        folder_world(allow, true),
        directory(NAME),
        true,
        vec![(NAME, get_dir()), (NAME, head_dir())],
    );
    assert_authorized(&a[0], "GET under an allow ACE for the user");
    assert_head_served(&a[1], "PRESERVE HEAD under an allow ACE for the user");
    for (i, pairs) in probed.accepted.iter().enumerate() {
        assert!(
            pairs.contains(&(dir_guard(), 7)),
            "decision {i} binds the folder at its guard generation: {pairs:?}"
        );
    }
    // read #2 named the key's one candidate folder; read #1 none
    let sent = d.folder_requests.lock().unwrap().clone();
    assert_eq!(sent[0], Vec::<Vec<u8>>::new(), "read #1 names no prefix");
    assert_eq!(sent[1], vec![b"dir/".to_vec()], "read #2 names the chain");

    let foreign = sd(&[(DENY, OI, READ, acct(2002)), (ALLOW, OI, READ, user())]);
    let (a, _) = answers(
        "p-s47-deny-foreign",
        folder_world(foreign, true),
        directory(NAME),
        true,
        vec![(NAME, get_dir()), (NAME, head_dir())],
    );
    assert_refused(
        &a[0],
        403,
        "AccessDenied",
        "GET under a foreign-account deny ACE",
    );
    assert_eq!(a[0].code.error(), Some(auz::AUZ_DENIED));
    assert_head_denied(&a[1], "HEAD under a foreign-account deny ACE");
    // the Windows deny renders byte for byte as the product deny of another principal's GET of the same key
    let other = signed_at("GET", NAME, "/own/dir/k", &[], OTHER_KEY, OTHER_SECRET, 0);
    let (product, _) = one("p-s47-deny-product", world().serving_plan(), other);
    assert_refused(&product, 403, "AccessDenied", "the product deny");
    assert_eq!(masked(&a[0]), masked(&product), "the same AccessDenied");
}

/// DENY: under a Present folder that grants Everyone, a caller with no mapping is denied (no token, no Windows grant).
/// ALLOW: the same folder with the caller mapped serves GET and HEAD.
#[test]
fn s47_no_mapping_under_a_present_folder_denies_and_a_mapping_allows() {
    let open = sd(&[(ALLOW, OI, READ, everyone())]);
    let (a, _) = answers(
        "p-s47-unmapped",
        folder_world(open.clone(), false),
        directory(NAME),
        true,
        vec![(NAME, get_dir()), (NAME, head_dir())],
    );
    assert_refused(&a[0], 403, "AccessDenied", "GET with no mapping");
    assert_head_denied(&a[1], "HEAD with no mapping");
    let (a, _) = answers(
        "p-s47-mapped",
        folder_world(open, true),
        directory(NAME),
        true,
        vec![(NAME, get_dir()), (NAME, head_dir())],
    );
    assert_authorized(&a[0], "GET with a mapping");
    assert_head_served(&a[1], "PRESERVE HEAD with a mapping");
    // PRESERVE: a key outside every folder (no Present prefix) is decided by the product layer alone, mapping or not
    let (a, _) = answers(
        "p-s47-outside",
        folder_world(sd(&[(DENY, OI, READ, everyone())]), false),
        directory(NAME),
        true,
        vec![(NAME, signed("HEAD", "/own/elsewhere/k", &[]))],
    );
    assert_head_served(&a[0], "a key under no folder");
}

/// Tenancy (SEAM-14 INV-AUZ-26): namespace B's bucket `b`, its gate open and a folder in it, is concealed from A's
/// endpoint exactly as a bucket that exists nowhere (no read #2, so no prefix is ever sent for it).
#[test]
fn s47_another_namespaces_same_name_bucket_is_concealed() {
    let mut d = world().serving_plan();
    d.folders_ever = vec![(B, b"b".to_vec())];
    d.folders = vec![double::FolderRow {
        namespace: B,
        bucket: b"b".to_vec(),
        ..row(b"dir/", 3, sd(&[(ALLOW, OI, READ, everyone())]))
    }];
    let (a, d) = answers(
        "p-s47-tenancy",
        d,
        directory(NAME),
        true,
        vec![
            (NAME, signed("GET", "/b/dir/k", &[])),
            (NAME, signed("GET", "/nowhere/dir/k", &[])),
        ],
    );
    assert_eq!(a[0].response.status, 404, "B's bucket from A's endpoint");
    assert_eq!(
        (
            a[0].response.status,
            s3_code(&a[0]),
            message(&a[0]),
            a[0].code
        ),
        (
            a[1].response.status,
            s3_code(&a[1]),
            message(&a[1]),
            a[1].code
        ),
        "the concealed answer of a bucket that exists nowhere"
    );
    assert!(
        d.folder_requests.lock().unwrap().iter().all(Vec::is_empty),
        "no prefix was sent for a bucket absent in the endpoint's namespace"
    );
}

/// DENY: a key with 129 candidate folders is refused by the lb before any read (403, never truncated). PRESERVE: 128
/// candidates are sent on read #2, every one, in order.
#[test]
fn s47_a_key_with_129_candidate_folders_is_refused_before_any_read() {
    let deep = |n: usize| format!("/own/{}k", "a/".repeat(n));
    let (a, d) = answers(
        "p-s47-129",
        world().serving_plan(),
        directory(NAME),
        true,
        vec![(NAME, signed("HEAD", &deep(129), &[]))],
    );
    assert_head_denied(&a[0], "129 candidate folders");
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        0,
        "refused before any read"
    );
    let (a, d) = answers(
        "p-s47-128",
        world().serving_plan(),
        directory(NAME),
        true,
        vec![(NAME, signed("HEAD", &deep(128), &[]))],
    );
    assert_head_served(&a[0], "PRESERVE 128 candidate folders");
    let sent = d.folder_requests.lock().unwrap().clone();
    let want: Vec<Vec<u8>> = (1..=128).map(|i| b"a/".repeat(i)).collect();
    assert_eq!(
        sent.last(),
        Some(&want),
        "read #2 names all 128, shortest first"
    );
}

/// DENY: a read under 28 Present folders would bind 33 guard pairs (the five of read #2 and 28 folders) and is denied,
/// never cut short. PRESERVE: 27 folders bind 32 and are served.
#[test]
fn s47_a_binding_over_32_guard_pairs_is_denied() {
    let world_of = |n: usize| {
        let mut d = folder_world(Vec::new(), true);
        let chain = |i: usize| b"a/".repeat(i);
        d.folders = (1..=n)
            .map(|i| row(&chain(i), 2, sd(&[(ALLOW, OI, READ, user())])))
            .collect();
        (d, format!("/own/{}k", "a/".repeat(n)))
    };
    let (d, key) = world_of(27);
    let (a, _, probed) = answers_probed(
        "p-s47-27",
        d,
        directory(NAME),
        true,
        vec![(NAME, signed("HEAD", &key, &[]))],
    );
    assert_head_served(&a[0], "PRESERVE 27 folders");
    assert_eq!(probed.accepted[0].len(), 32, "the accepted set is full");
    let (d, key) = world_of(28);
    let (a, _) = answers(
        "p-s47-28",
        d,
        directory(NAME),
        true,
        vec![(NAME, signed("HEAD", &key, &[]))],
    );
    assert_head_denied(&a[0], "28 folders");
}

/// Staleness (SEAM-14 INV-AUZ-29): a HEAD decided while the bucket had no folder is cached; the bucket's first folder is
/// then created (here: `folders_from`, from the third read on). The cached decision's ResolveRead finds the policy
/// moved (`AUZ_POLICY_CHANGED`: the double's scripted refusal standing for CP-019's `check_context`, whose own refusal
/// of a moved guard is CP-019's `s47_a_bound_folder_guard_is_re_read_and_a_deleted_folder_is_policy_changed`), so it is
/// decided again on a fresh read, which applies the folder's deny ACE: 403. A folder bucket's answer is never cached:
/// the next HEAD reads again and is denied again.
#[test]
fn s47_a_cached_no_folder_decision_is_refused_stale_after_the_first_create() {
    let mut d = folder_world(sd(&[(DENY, OI, READ, everyone())]), true);
    d.folders_from = 2;
    d.resolve_refusals = vec![(1, auz::AUZ_POLICY_CHANGED)];
    let (a, d) = answers(
        "p-s47-stale",
        d,
        directory(NAME),
        true,
        vec![(NAME, head_dir()), (NAME, head_dir()), (NAME, head_dir())],
    );
    assert_head_served(&a[0], "PRESERVE the HEAD before any folder");
    assert_head_denied(&a[1], "the cached decision, re-decided after the create");
    assert_head_denied(&a[2], "the next HEAD, read afresh");
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        6,
        "two reads, none for the cached decision, two for its re-decision, two for the uncached third"
    );
    assert_eq!(
        d.calls(double::RESOLVE_READ),
        2,
        "the denied decisions never resolve"
    );
}

/// Hot path: a bucket that never had a folder reads exactly as before S4.7: two reads for the first GET, none for the
/// cached second; read #1 names no prefix; and a PutObject's read #2 names none either.
#[test]
fn s47_a_bucket_that_never_had_a_folder_reads_as_before() {
    let (a, d) = answers(
        "p-s47-hot",
        world().serving_plan(),
        directory(NAME),
        true,
        vec![(NAME, get_dir()), (NAME, get_dir())],
    );
    assert_authorized(&a[0], "the first GET");
    assert_authorized(&a[1], "the cached GET");
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        2,
        "today's two reads, then the cache"
    );
    assert_eq!(
        *d.folder_requests.lock().unwrap(),
        vec![Vec::new(), vec![b"dir/".to_vec()]]
    );
    let put = signed("PUT", "/own/dir/k", &[("content-length", "0")]);
    let (_, d) = one("p-s47-hot-put", world(), put);
    assert!(
        d.folder_requests.lock().unwrap().iter().all(Vec::is_empty),
        "a PutObject sends no prefix"
    );
}

/// The policy cache never keeps a folder bucket's answer, and a refresh that finds the bucket now has folders lands
/// nothing and drops the slot. PRESERVE: a no-folder answer is kept.
#[test]
fn s47_the_policy_cache_keeps_only_no_folder_answers() {
    use nv_stx_metadata::lb_adapter::wire;
    let req = wire::decode_read_policy_state(&double::md_golden("read-policy-state")).unwrap();
    let plain =
        wire::decode_policy_state_answer(&double::md_golden("policy-state-answer-owners"), &req)
            .unwrap();
    assert!(!plain.bucket_has_folders);
    let mut folders = plain.clone();
    folders.bucket_has_folders = true;
    let slot: authz::SlotKey = ([0x0E; 16], 1, [0x0C; 16], 1, b"own".to_vec());
    let c = authz::PolicyCache::default();
    let t0 = Instant::now();
    c.put(slot.clone(), b"k", &folders, t0);
    assert_eq!(c.get(&slot, b"k", t0), None, "DENY: never kept");
    c.put(slot.clone(), b"k", &plain, t0);
    assert_eq!(c.get(&slot, b"k", t0), Some(plain.clone()), "PRESERVE");
    c.backdate(authz::POLICY_CACHE_TTL / 2);
    let (_, refresh) = c.lookup(&slot, b"k", Instant::now()).unwrap();
    let refresh = refresh.expect("a hit past half life claims a refresh");
    assert!(
        !c.refreshed(refresh, &folders),
        "DENY: a folder answer never lands"
    );
    assert_eq!(
        c.get(&slot, b"k", Instant::now()),
        None,
        "and the slot is gone"
    );
}

/// SEAM-08 §3.3 (S4.7's frame exception): the worst-case `ReadPolicyState` (a 1,024-byte key with 128 candidates, the
/// longest possible: 896..=1,023 bytes) and the worst-case `PolicyStateAnswer` (128 Present folders, the nearest with
/// a 61,440-byte descriptor, a 20,480-byte bucket policy, a 68-byte SID) each fit its carriage bound and, in its
/// envelope, one 128 KiB META frame; neither fits the 64 KiB default.
#[test]
fn s47_the_worst_case_policy_state_request_and_answer_fit_one_frame() {
    use nv_stx_metadata::lb_adapter::{
        CallerSidMapping, FolderAnswer, FolderDescriptor, FolderRead, SidRowState, folder_chain,
        wire,
    };
    use nv_stx_rpc::frame::FrameType;
    let key: Vec<u8> = [vec![b'x'; 895], vec![b'/'; 128], vec![b'k']].concat();
    assert_eq!(key.len(), 1_024);
    let prefixes = folder_chain(&key).unwrap();
    let prefix_bytes: usize = prefixes.iter().map(|p| p.as_bytes().len()).sum();
    assert_eq!((prefixes.len(), prefix_bytes), (128, 122_816));
    let golden = wire::decode_read_policy_state(&double::md_golden("read-policy-state")).unwrap();
    let mut req = golden.clone();
    req.bucket = Some(vec![b'b'; 63]);
    req.folder_prefixes = prefixes;
    let body = wire::encode_read_policy_state(&req).unwrap();
    let envelope = |b: nv_stx_rpc::proto::envelope::Body| {
        nv_stx_rpc::proto::Envelope {
            service: nv_stx_rpc::exec::service::META,
            method: 8,
            required: None,
            ids: Some(nv_stx_rpc::proto::RequestIds {
                request_id: vec![0x5A; 16],
                route_attempt: 1,
                ..Default::default()
            }),
            scope: Some(nv_stx_rpc::proto::EnvelopeScope {
                tenant: vec![1; 16],
                namespace: vec![2; 16],
                profile_id: vec![3; 16],
                profile_version: u64::MAX,
                policy_generation: u64::MAX,
                namespace_epoch: u64::MAX,
                storage_format_version: u32::MAX,
            }),
            budget_ms: u32::MAX,
            trace: vec![0x7E; 55],
            config_generation: u64::MAX,
            ext: Vec::new(),
            body: Some(b),
        }
        .encode_to_vec()
    };
    let request_frame = envelope(nv_stx_rpc::proto::envelope::Body::ReadPolicyState(
        body.clone(),
    ));
    let nz = |g: u64| core::num::NonZeroU64::new(g).unwrap();
    let mut answer =
        wire::decode_policy_state_answer(&double::md_golden("policy-state-answer-owners"), &golden)
            .unwrap();
    // the bucket policy at its own guard's generation, as check_against requires
    let policy_generation = answer
        .guards
        .iter()
        .find_map(|(k, g)| match (k, g) {
            (
                nv_stx_types::PolicyGuardKey::BucketPolicy { .. },
                nv_stx_metadata::lb_adapter::GuardRead::Present(n),
            ) => Some(*n),
            _ => None,
        })
        .expect("the golden answer reads BucketPolicy");
    answer.bucket_policy = Some(nv_stx_metadata::lb_adapter::BucketPolicyState {
        generation: policy_generation,
        document: Some(vec![
            b'{';
            nv_stx_metadata::lb_adapter::BUCKET_POLICY_DOCUMENT_MAX
        ]),
    });
    answer.bucket_has_folders = true;
    answer.folders = (0..128)
        .map(|i| FolderAnswer {
            read: FolderRead::Present {
                descriptor_id: nv_stx_types::id::DescriptorId::from_bytes([0xD0; 16]).unwrap(),
                descriptor_generation: nz(u64::MAX),
                guard_generation: nz(u64::MAX),
            },
            descriptor: (i == 127).then(|| FolderDescriptor {
                generation: nz(u64::MAX),
                canonical: vec![0xA5; 61_440],
            }),
        })
        .collect();
    let mut sid = vec![1, 15, 0, 0, 0, 0, 0, 5];
    sid.extend(std::iter::repeat_n(0xFF, 60));
    answer.caller_mapping = Some(CallerSidMapping {
        sid,
        sid_row: SidRowState::Active,
        valid_from_ms: u64::MAX - 1,
        valid_until_ms: u64::MAX,
    });
    // the answer is checked against the worst-case request (one answer per prefix)
    let answered = wire::encode_policy_state_answer(&answer, &req).unwrap();
    let response_frame = nv_stx_rpc::proto::ResponseEnvelope {
        status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
        error: None,
        required: None,
        body: Some(nv_stx_rpc::proto::response_envelope::Body::PolicyStateAnswer(answered.clone())),
    }
    .encode_to_vec();
    let bound = usize::try_from(nv_stx_rpc::exec::POLICY_STATE_BODY_MAX).unwrap();
    // the numbers this slice reports (stderr, `--nocapture`)
    let sub = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .finish();
    tracing::subscriber::with_default(sub, || {
        tracing::warn!(
            request_body = body.len(),
            request_frame = request_frame.len(),
            answer_body = answered.len(),
            answer_frame = response_frame.len(),
            carriage = nv_stx_rpc::meta::MAX_POLICY_STATE_ANSWER,
            frame = bound,
            "s47.frame: worst-case ReadPolicyState sizes"
        );
    });
    assert!(body.len() <= nv_stx_rpc::meta::MAX_READ_POLICY_STATE);
    assert!(answered.len() <= nv_stx_rpc::meta::MAX_POLICY_STATE_ANSWER);
    for (what, t, frame) in [
        ("request", FrameType::Request, &request_frame),
        ("answer", FrameType::Response, &response_frame),
    ] {
        assert!(frame.len() <= bound, "{what}: {} > {bound}", frame.len());
        assert!(frame.len() > 64 * 1_024, "{what} needs the exception");
        assert!(nv_stx_rpc::exec::body_within_bound(t, frame), "{what}");
    }
    // and the decoder takes both back
    assert_eq!(wire::decode_read_policy_state(&body).unwrap(), req);
    assert_eq!(
        wire::decode_policy_state_answer(&answered, &req).unwrap(),
        answer
    );
}

/// S4.7 measurement (XO: a zero-folder GET must not regress; no assertion on time): one pipeline over a real session,
/// a GetObject of `dir/sub/k` (two candidate prefixes) in a bucket that never had a folder, through authentication,
/// both policy reads and the decision to the relay (no EXEC pool: the not-ready 503, as every GET here). Uncached:
/// the policy cache emptied before every request (two `ReadPolicyState` each); cached: the cache kept (none after the
/// first). 3 repeats of 300 each, each repeat's p50 and p99 on stderr (`--nocapture`). The same test at the base is the
/// before.
#[test]
fn s47_timing_a_get_on_a_bucket_with_no_folder() {
    use std::io::Write as _;
    const N: usize = 300;
    let d = Arc::new(world());
    let (c, storage) = case("p-s47-timing");
    let sc = script(&storage, &d);
    let head = signed("GET", "/own/dir/sub/k", &[]);
    let (lines, _, _) = with_streams(&c, storage, sc, async move |client| {
        let mut p = pipeline(directory(NAME), true, client);
        let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
        let mut lines = Vec::new();
        for cached in [false, true] {
            for rep in 0..3 {
                let mut t = Vec::with_capacity(N);
                for _ in 0..N {
                    if !cached {
                        p.policy_cache = authz::PolicyCache::default();
                    }
                    let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                    let root = Root::unsampled(mint());
                    let start = Instant::now();
                    let a =
                        Box::pin(p.answer(&facts(NAME), &head, root, deadline, false, &mut conn))
                            .await;
                    t.push(start.elapsed());
                    assert!(authorized(&a));
                }
                t.sort_unstable();
                // the builder's 1-minute load average beside each repeat (the builder is shared by every lane)
                let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
                lines.push(format!(
                    "s47_timing get cached {cached} rep {rep}: p50 {:?} p99 {:?} (n {N}) load {}",
                    t[N / 2],
                    t[N * 99 / 100],
                    load.split(' ').next().unwrap_or("?")
                ));
            }
        }
        lines
    });
    // a measurement printed for the person who ran it (`--nocapture`), not a log line
    let mut err = std::io::stderr().lock();
    for l in lines {
        let _ = writeln!(err, "{l}");
    }
}
