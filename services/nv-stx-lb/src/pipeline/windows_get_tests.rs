//! S4.7 (WP-D3-07; XO ruling and SEAM-03 owner agreement of 13 November 2026): the folder ACL layer (SEAM-14 §3.10 L3)
//! of GetObject and HeadObject through `Pipeline::answer`, SigV4-signed by the independent client signer, over a real
//! session whose storage double answers `ReadPolicyState` as CP-019's `read_folders` does (`double::Double::folders`,
//! `folders_ever`, `mappings`). The descriptors are written by hand here (MS-DTYP self-relative form), never by
//! CP-018's encoder: the independent oracle. Each DENY has its ALLOW on the same fixture.
//!
//! A GetObject is "authorized" when it reaches the relay (no EXEC pool: the not-ready 503, as every GET test here); a
//! HeadObject is served from the double's plan.

use nv_stx_rpc::proto::exec::complete_target as px_cpin;
use nv_stx_rpc::proto::exec::put_target as px_pin;
use prost::Message as _;

use super::*;
use nv_stx_metadata::lb_adapter::EvaluatedSelection::{NoVersion, Version};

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

/// `NO_PROPAGATE_INHERIT_ACE`.
const NP: u8 = 0x04;

/// Pilot L1 (fail open): a directory-marker key's own trailing '/' is no level below its folder. DENY: an
/// OBJECT_INHERIT|NO_PROPAGATE deny for the user on `dir/` denies a GET and a HEAD of `dir/b/` (depth 0, a direct
/// child, where the NO_PROPAGATE ACE still applies; counting the trailing '/' made it depth 1 and dropped the deny).
/// ALLOW: the same key under the folder's allow ACE alone is served, and `dir/b/c` (depth 1) under the NO_PROPAGATE
/// deny is served (it does not propagate past the direct children).
#[test]
fn s47_a_no_propagate_deny_reaches_a_directory_marker_child_and_stops_below_it() {
    let np_deny = sd(&[(DENY, OI | NP, READ, user()), (ALLOW, OI, READ, user())]);
    let (a, _) = answers(
        "p-s47-np-marker",
        folder_world(np_deny.clone(), true),
        directory(NAME),
        true,
        vec![
            (NAME, signed("GET", "/own/dir/b/", &[])),
            (NAME, signed("HEAD", "/own/dir/b/", &[])),
            (NAME, signed("HEAD", "/own/dir/b/c", &[])),
        ],
    );
    assert_refused(
        &a[0],
        403,
        "AccessDenied",
        "GET of a marker under a NO_PROPAGATE deny",
    );
    assert_eq!(a[0].code.error(), Some(auz::AUZ_DENIED));
    assert_head_denied(&a[1], "HEAD of a marker under a NO_PROPAGATE deny");
    assert_head_served(&a[2], "a grandchild below a NO_PROPAGATE deny");
    let (a, _) = answers(
        "p-s47-np-marker-allow",
        folder_world(sd(&[(ALLOW, OI, READ, user())]), true),
        directory(NAME),
        true,
        vec![
            (NAME, signed("GET", "/own/dir/b/", &[])),
            (NAME, signed("HEAD", "/own/dir/b/", &[])),
        ],
    );
    assert_authorized(&a[0], "GET of a marker under an allow ACE");
    assert_head_served(&a[1], "HEAD of a marker under an allow ACE");
    // the rule itself: the trailing '/' at the key's end is no level, any other '/' below the prefix is one
    for (key, depth) in [
        (&b"dir/b/"[..], 0),
        (b"dir/k", 0),
        (b"dir/b/c", 1),
        (b"dir/b/c/", 1),
        (b"dir/b//", 1),
    ] {
        assert_eq!(
            authz::depth_below(key, 4),
            depth,
            "{}",
            String::from_utf8_lossy(key)
        );
    }
}

/// Pilot HIGH: a CopyObject's source read gets the folder ACL layer (FILE_READ_DATA on the source key, its own chain
/// and nearest descriptor). DENY: copying out of `dir/` under a deny ACE for the user is refused 403 AccessDenied at
/// the decision, before the source is resolved and before any EXEC session (so no PUT can be dispatched and nothing
/// is written). ALLOW: under the user's allow ACE the same copy is authorized: the source resolves once and the request
/// reaches the EXEC step (this harness's 503). Read #2 of the source names its chain.
#[test]
fn s47_a_copy_out_of_a_folder_denied_source_is_refused_before_anything_moves() {
    let src = "/own/dir/k";
    let copy = || copy_head(OWNER_KEY, SECRET, src, "/own/dst");
    let (a, d) = answers(
        "p-s47-copy-deny",
        folder_world(
            sd(&[(DENY, OI, READ, user()), (ALLOW, OI, READ, user())]),
            true,
        ),
        directory(NAME),
        true,
        vec![(NAME, copy())],
    );
    assert_refused(
        &a[0],
        403,
        "AccessDenied",
        "a copy out of a folder-denied source",
    );
    assert_eq!(a[0].code.error(), Some(auz::AUZ_DENIED));
    assert_eq!(a[0].stage, Stage::Authz, "refused at the decision");
    assert_eq!(
        resolve_calls(&d),
        0,
        "the source never resolves: nothing is read or written"
    );
    assert!(
        d.folder_requests
            .lock()
            .unwrap()
            .contains(&vec![b"dir/".to_vec()]),
        "the source's read #2 named its chain"
    );
    let (a, d) = answers(
        "p-s47-copy-allow",
        folder_world(sd(&[(ALLOW, OI, READ, user())]), true),
        directory(NAME),
        true,
        vec![(NAME, copy())],
    );
    assert_authorized(&a[0], "a copy out of a folder the user may read");
    assert_eq!(
        resolve_calls(&d),
        1,
        "the allowed copy resolves its source once"
    );
}

/// Pilot HIGH, the same pair for UploadPartCopy, whose source read shares CopyObject's (`copy_side`). DENY: a part
/// copied out of a folder-denied source is refused 403 at the decision, before the source resolves. ALLOW: under the
/// user's allow ACE it is authorized and reaches the EXEC step.
#[test]
fn s47_an_upload_part_copy_out_of_a_folder_denied_source_is_refused_before_anything_moves() {
    let part = || part_copy_head(OWNER_KEY, SECRET, "/own/dir/k", "/own/dst", None);
    let (a, d) = answers(
        "p-s47-part-copy-deny",
        folder_world(
            sd(&[(DENY, OI, READ, user()), (ALLOW, OI, READ, user())]),
            true,
        ),
        directory(NAME),
        true,
        vec![(NAME, part())],
    );
    assert_refused(
        &a[0],
        403,
        "AccessDenied",
        "a part copy out of a folder-denied source",
    );
    assert_eq!(a[0].code.error(), Some(auz::AUZ_DENIED));
    assert_eq!(a[0].op, Some(S3OperationId::UploadPartCopy));
    assert_eq!(a[0].stage, Stage::Authz, "refused at the decision");
    assert_eq!(
        resolve_calls(&d),
        0,
        "the source never resolves: nothing is read or written"
    );
    let (a, d) = answers(
        "p-s47-part-copy-allow",
        folder_world(sd(&[(ALLOW, OI, READ, user())]), true),
        directory(NAME),
        true,
        vec![(NAME, part())],
    );
    assert_authorized(&a[0], "a part copy out of a folder the user may read");
    assert_eq!(
        resolve_calls(&d),
        1,
        "the allowed part copy resolves its source once"
    );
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

/// Pilot M1 (no new denial in a bucket that never had a folder). ALLOW: in a bucket that never had a folder, a key with
/// 129 candidate folders is served exactly as before S4.7 (GET reaches the relay, HEAD is served) and read #2 names no
/// prefix. DENY: the same key in a bucket with folders is refused (403 AccessDenied, never decided on a truncated
/// chain), GET and HEAD alike. PRESERVE: 128 candidates are sent on read #2, every one, in order.
#[test]
fn s47_a_key_with_129_candidate_folders_is_served_without_folders_and_refused_with_them() {
    let deep = |n: usize| format!("/own/{}k", "a/".repeat(n));
    let (a, d) = answers(
        "p-s47-129-no-folders",
        world().serving_plan(),
        directory(NAME),
        true,
        vec![
            (NAME, signed("GET", &deep(129), &[])),
            (NAME, signed("HEAD", &deep(129), &[])),
        ],
    );
    assert_authorized(
        &a[0],
        "GET of 129 candidate folders in a bucket that never had one",
    );
    assert_head_served(
        &a[1],
        "HEAD of 129 candidate folders in a bucket that never had one",
    );
    assert!(
        d.folder_requests.lock().unwrap().iter().all(Vec::is_empty),
        "no prefix is sent for a key over the bound"
    );
    // DENY: the gate is open (bucket `own` has folders), so the over-long chain is refused, never truncated
    let (a, _) = answers(
        "p-s47-129-folders",
        folder_world(sd(&[(ALLOW, OI, READ, everyone())]), true),
        directory(NAME),
        true,
        vec![
            (NAME, signed("GET", &deep(129), &[])),
            (NAME, signed("HEAD", &deep(129), &[])),
        ],
    );
    assert_refused(
        &a[0],
        403,
        "AccessDenied",
        "GET of 129 candidate folders under folders",
    );
    assert_eq!(a[0].code.error(), Some(auz::AUZ_DENIED));
    assert_head_denied(&a[1], "HEAD of 129 candidate folders under folders");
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
/// cached second; read #1 names no prefix. (S4.7 folder ACL slice B) A PutObject is decided under a folder now, so,
/// as a GET's, its read #2 names the key's chain in every bucket (whether the bucket has a folder is that read's own
/// answer); still two reads, and the bucket that never had one is decided as before.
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
    assert_eq!(
        *d.folder_requests.lock().unwrap(),
        vec![Vec::new(), vec![b"dir/".to_vec()]],
        "a PutObject's read #1 names no prefix and its read #2 the key's chain, as a GET's"
    );
    assert_eq!(d.calls(double::READ_POLICY_STATE), 2, "still two reads");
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

/// SEAM-08 §3.3, S4.7 shape (B): the worst-case `ReadPolicyState` (a 1,024-byte key with 128 candidates, the longest
/// possible: 896..=1,023 bytes) carries the key once and 128 lengths, so it fits its 4,096-byte carriage bound and the
/// 64 KiB default frame with no exception. The worst-case `PolicyStateAnswer` (128 Present folders, the nearest with a
/// 61,440-byte descriptor, a 20,480-byte bucket policy, a 68-byte SID) fits its carriage bound and, in its envelope,
/// one 128 KiB frame; it needs the one response exception. ALLOW: a session machine takes that answer on a stream
/// opened for `ReadPolicyState`, as the lb's `open` opens it. DENY: the same answer on a stream opened for another
/// method (`ListObjects`) ends the session, refused from its header.
#[test]
fn s47_the_worst_case_policy_state_request_and_answer_fit_one_frame() {
    use nv_stx_metadata::lb_adapter::{
        CallerSidMapping, FolderAnswer, FolderChain, FolderDescriptor, FolderRead, SidRowState,
        wire,
    };
    use nv_stx_rpc::frame::{END_STREAM, FrameHeader, FrameType};
    let key: Vec<u8> = [vec![b'x'; 895], vec![b'/'; 128], vec![b'k']].concat();
    assert_eq!(key.len(), 1_024);
    let chain = FolderChain::of(&key).unwrap();
    let prefix_bytes: usize = chain.lengths().iter().map(|l| usize::from(*l)).sum();
    assert_eq!((chain.len(), prefix_bytes), (128, 122_816));
    let golden = wire::decode_read_policy_state(&double::md_golden("read-policy-state")).unwrap();
    let mut req = golden.clone();
    req.bucket = Some(vec![b'b'; 63]);
    req.folder_chain = chain;
    // S4.7 task 3: and a named version (the longest PublicVersionId, a Versioned token)
    req.version_id = Some(nv_stx_types::PublicVersionId::Versioned(
        nv_stx_types::VersionToken::of(
            nv_stx_types::id::InternalGenerationId::from_bytes([0xFF; 16]).unwrap(),
        ),
    ));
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
    // S4.7 task 3: and the owner comparison (field 12, present), with the M1 pin (field 13), which rides beside a
    // head-selected version only: so the answer is checked against the worst-case request naming `null` (its version
    // field is shorter than a token's, and the request's own bound is checked above with the token)
    answer.caller_is_owner = Some(true);
    answer.evaluated_selection = Some(Version(
        nv_stx_types::id::InternalGenerationId::from_bytes([0xFF; 16]).unwrap(),
    ));
    let mut null_req = req.clone();
    null_req.version_id = Some(nv_stx_types::PublicVersionId::Null);
    // the answer is checked against the worst-case request (one answer per prefix)
    let answered = wire::encode_policy_state_answer(&answer, &null_req).unwrap();
    let response_frame = nv_stx_rpc::proto::ResponseEnvelope {
        status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
        error: None,
        required: None,
        body: Some(nv_stx_rpc::proto::response_envelope::Body::PolicyStateAnswer(answered.clone())),
    }
    .encode_to_vec();
    let bound = usize::try_from(nv_stx_rpc::exec::POLICY_STATE_BODY_MAX).unwrap();
    let default = usize::try_from(nv_stx_rpc::exec::FRAME_BODY_MAX).unwrap();
    // the numbers this slice reports (stderr, `--nocapture`)
    let sub = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .finish();
    tracing::subscriber::with_default(sub, || {
        tracing::warn!(
            request_body = body.len(),
            request_frame = request_frame.len(),
            request_carriage = nv_stx_rpc::meta::MAX_READ_POLICY_STATE,
            answer_body = answered.len(),
            answer_frame = response_frame.len(),
            answer_carriage = nv_stx_rpc::meta::MAX_POLICY_STATE_ANSWER,
            frame = bound,
            "s47.frame: worst-case ReadPolicyState sizes"
        );
    });
    // the request: within its carriage bound and the default frame, no exception
    assert!(body.len() <= nv_stx_rpc::meta::MAX_READ_POLICY_STATE);
    assert!(request_frame.len() <= default);
    assert!(nv_stx_rpc::exec::body_within_bound(
        FrameType::Request,
        &request_frame
    ));
    // the answer: within its carriage bound and the exception's frame, over the default
    assert!(answered.len() <= nv_stx_rpc::meta::MAX_POLICY_STATE_ANSWER);
    assert!(response_frame.len() <= bound && response_frame.len() > default);
    // the machine takes it on a ReadPolicyState stream only, from the header
    let len = u32::try_from(response_frame.len()).unwrap();
    let ready = || {
        let mut s = nv_stx_rpc::machine::Session::new(
            nv_stx_rpc::session::Side::Initiator,
            nv_stx_rpc::machine::SessionConfig {
                hello_timeout_ms: 5_000,
                ping_interval_ms: 1_000,
                ping_miss_limit: 3,
                session_drain_ms: 30_000,
            },
            0,
        );
        let ack = FrameHeader::new(
            FrameType::HelloAck,
            0,
            0,
            0,
            nv_stx_rpc::frame::DecodeLimits::PRE_HELLO,
        )
        .unwrap();
        assert!(s.on_frame(ack, &[], 1).is_empty());
        s.send_finish(vec![0x30; 72]).unwrap();
        s.hello_verified(
            nv_stx_rpc::hello::Negotiated {
                major: 1,
                features: nv_stx_rpc::features::FeatureSet::EMPTY,
                limits: nv_stx_rpc::session::Limits {
                    max_frame_body: nv_stx_rpc::exec::POLICY_STATE_BODY_MAX,
                    max_streams: 8,
                    initial_event_credits: 4,
                },
            },
            2,
        )
        .unwrap();
        s
    };
    let mut s = ready();
    let id = s
        .open_stream_for(
            nv_stx_rpc::exec::service::META,
            nv_stx_rpc::meta::method::READ_POLICY_STATE,
        )
        .unwrap();
    let h = FrameHeader::new(FrameType::Response, END_STREAM, id, len, s.decode_limits()).unwrap();
    assert!(
        s.on_frame(h, &response_frame, 3).is_empty(),
        "ALLOW the worst-case answer"
    );
    let mut s = ready();
    let id = s
        .open_stream_for(
            nv_stx_rpc::exec::service::META,
            nv_stx_rpc::meta::method::LIST_OBJECTS,
        )
        .unwrap();
    let h = FrameHeader::new(FrameType::Response, END_STREAM, id, len, s.decode_limits()).unwrap();
    assert_eq!(
        s.on_frame(h, &response_frame, 3),
        vec![nv_stx_rpc::machine::Action::Close {
            status: nv_stx_rpc::status::RpcStatus::ProtocolViolation
        }],
        "DENY the same bytes on another kind's stream"
    );
    // and the decoder takes both back
    assert_eq!(wire::decode_read_policy_state(&body).unwrap(), req);
    assert_eq!(
        wire::decode_policy_state_answer(&answered, &null_req).unwrap(),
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

// --- S4.7 task 3 ("owner-at-GET"; the SEAM-14 owner's ruling: compare principals, not SIDs): CREATOR OWNER ---------

/// `S-1-3-0` (CREATOR OWNER).
fn creator_owner() -> Vec<u8> {
    vec![1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0]
}

/// The bucket `own` (owned by OWNER) with folder `dir/` whose only ACE is `CREATOR OWNER: FILE_READ_DATA`,
/// object-inheritable; OWNER mapped to [`user`] and OTHER to `S-1-5-21-111-222-333-2002`; CP-018 selected with a
/// bucket policy granting OTHER `s3:GetObject` and `s3:GetObjectVersion`, so the product layer allows both callers and
/// only the Windows layer tells them apart. `owners` are the versions' `owner_principal`s: the double holds no version
/// rows (its storage takes no real PUT), so each is seeded as CP-019 would read it from the PUT caller's
/// ObjectVersion (`publication.rs` sets `owner_principal` to the PUT caller), and the double compares each with the
/// caller's principal as CP-019 does.
fn creator_owner_world(owners: Vec<double::OwnerRow>) -> Double {
    creator_owner_world_of(sd(&[(ALLOW, OI, READ, creator_owner())]), owners)
}

/// [`creator_owner_world`] with folder `dir/` holding `canonical` instead.
fn creator_owner_world_of(canonical: Vec<u8>, owners: Vec<double::OwnerRow>) -> Double {
    assert!(authz::admit_cp018(double::cp018_release()));
    let other = nv_stx_types::id::PrincipalId::from_bytes(OTHER)
        .unwrap()
        .to_text();
    let mut d = folder_world(canonical, true);
    d.mappings.push((
        A,
        OTHER,
        acct(2002),
        nv_stx_metadata::lb_adapter::SidRowState::Active,
    ));
    d.selection = Sel::Cp018;
    d.policy_document = Some(
        format!(
            r#"{{"version":"nv-stx-bucket-policy/1","statements":[{{"effect":"allow","principals":[{{"principal":"{other}"}}],"actions":["s3:GetObject","s3:GetObjectVersion"],"resources":[{{"prefix":""}}]}}]}}"#
        )
        .into_bytes(),
    );
    d.object_owners = owners;
    d
}

/// `dir/k`'s version `version` (`None`: the current one) put by `by`.
fn put_by(version: Option<nv_stx_types::PublicVersionId>, by: [u8; 16]) -> double::OwnerRow {
    (A, b"own".to_vec(), b"dir/k".to_vec(), version, by)
}

fn as_other(method: &'static str, query: &str) -> Vec<u8> {
    signed_query_at(
        method,
        NAME,
        "/own/dir/k",
        query,
        &[],
        OTHER_KEY,
        OTHER_SECRET,
        0,
    )
}

fn as_owner(method: &'static str, query: &str) -> Vec<u8> {
    signed_query_at(method, NAME, "/own/dir/k", query, &[], OWNER_KEY, SECRET, 0)
}

/// Each `ReadPolicyState` with a folder chain sent `version`, and each without one sent none (SEAM-03 field 8 rides
/// beside the chain only).
fn assert_versions_sent(d: &Double, version: Option<nv_stx_types::PublicVersionId>) {
    let chains = d.folder_requests.lock().unwrap().clone();
    let versions = d.version_requests.lock().unwrap().clone();
    assert_eq!(chains.len(), versions.len());
    assert!(
        chains.iter().any(|c| !c.is_empty()),
        "a read #2 named the chain"
    );
    for (c, v) in chains.iter().zip(&versions) {
        let want = if c.is_empty() { None } else { version };
        assert_eq!(*v, want, "the version beside chain {c:?}");
    }
}

/// Through the real pipeline (SigV4, both policy reads, the product decision, the Windows layer, the relay), a folder
/// whose only ACE is `CREATOR OWNER: FILE_READ_DATA` with OBJECT_INHERIT:
/// - ALLOW: the object put by OWNER (A): A's GET is authorized and A's HEAD served;
/// - DENY: B (OTHER, mapped, granted by the bucket policy, not the owner) is refused 403 AccessDenied on both;
/// - PRESERVE: the same B is authorized once the bucket has no folder (so the deny is the Windows layer's alone);
/// - the owner is the object's, not the bucket's or the caller's: the object put by B serves B and refuses A, the
///   bucket's own owner;
/// - DENY: an object whose owner is unknown (no version row answered) refuses both, A included.
#[test]
fn s47_creator_owner_a_get_by_the_owner_is_allowed_and_by_another_subject_denied() {
    let (a, d) = answers(
        "p-s47co-a",
        creator_owner_world(vec![put_by(None, OWNER)]),
        directory(NAME),
        true,
        vec![
            (NAME, as_owner("GET", "")),
            (NAME, as_owner("HEAD", "")),
            (NAME, as_other("GET", "")),
            (NAME, as_other("HEAD", "")),
        ],
    );
    assert_authorized(&a[0], "the owner's GET under CREATOR OWNER");
    assert_head_served(&a[1], "the owner's HEAD under CREATOR OWNER");
    assert_refused(&a[2], 403, "AccessDenied", "another subject's GET");
    assert_eq!(a[2].code.error(), Some(auz::AUZ_DENIED));
    assert_head_denied(&a[3], "another subject's HEAD");
    assert_versions_sent(&d, None);
    // PRESERVE: the product layer grants B; without a folder the same GET is authorized
    let mut no_folder = creator_owner_world(vec![put_by(None, OWNER)]);
    no_folder.folders_ever.clear();
    let (b, _) = one("p-s47co-nofolder", no_folder, as_other("GET", ""));
    assert_authorized(&b, "B's GET in a bucket without folders");
    // the object put by B: B is served, A (the bucket's owner) is refused
    let (a, _) = answers(
        "p-s47co-b",
        creator_owner_world(vec![put_by(None, OTHER)]),
        directory(NAME),
        true,
        vec![(NAME, as_other("GET", "")), (NAME, as_owner("GET", ""))],
    );
    assert_authorized(&a[0], "B's GET of the object B put");
    assert_refused(
        &a[1],
        403,
        "AccessDenied",
        "the bucket owner's GET of B's object",
    );
    // the owner unknown: CREATOR OWNER grants nobody
    let (a, _) = answers(
        "p-s47co-unknown",
        creator_owner_world(Vec::new()),
        directory(NAME),
        true,
        vec![(NAME, as_owner("GET", "")), (NAME, as_other("GET", ""))],
    );
    assert_refused(&a[0], 403, "AccessDenied", "A's GET with the owner unknown");
    assert_refused(&a[1], 403, "AccessDenied", "B's GET with the owner unknown");
}

/// A GET naming a version (`?versionId=`) resolves CREATOR OWNER to that version's owner, never the current one's:
/// read #2 carries the version beside the chain (SEAM-03 field 8). The current version put by B, an older version put
/// by A: ALLOW A's GET of the older version and B's GET of the current one; DENY B's GET of the older version and A's
/// GET of the current one.
#[test]
fn s47_creator_owner_an_explicit_version_resolves_its_own_owner() {
    use nv_stx_types::version::{PublicVersionId, VersionToken};
    let older = PublicVersionId::Versioned(VersionToken::of(
        nv_stx_types::id::InternalGenerationId::from_bytes([0x42; 16]).unwrap(),
    ));
    let q = format!("versionId={older}");
    let world = || {
        let mut d = creator_owner_world(vec![put_by(None, OTHER), put_by(Some(older), OWNER)]);
        d.versioning = Some(nv_stx_metadata::records::policy_state::Versioning::Enabled);
        d
    };
    let (a, d) = answers(
        "p-s47co-v",
        world(),
        directory(NAME),
        true,
        vec![(NAME, as_owner("GET", &q)), (NAME, as_other("GET", &q))],
    );
    assert_authorized(&a[0], "A's GET of the version A put");
    assert_refused(&a[1], 403, "AccessDenied", "B's GET of the version A put");
    assert_versions_sent(&d, Some(older));
    let (a, d) = answers(
        "p-s47co-cur",
        world(),
        directory(NAME),
        true,
        vec![(NAME, as_other("GET", "")), (NAME, as_owner("GET", ""))],
    );
    assert_authorized(&a[0], "B's GET of the current version B put");
    assert_refused(
        &a[1],
        403,
        "AccessDenied",
        "A's GET of the current version B put",
    );
    assert_versions_sent(&d, None);
}

/// Another owner's `CREATOR OWNER` deny leaves a third party unaffected. Folder `dir/` holds, in order, `CREATOR OWNER`
/// deny, then explicit allows for A ([`user`]) and for B (`S-1-5-21-111-222-333-2002`); the object put by A:
/// - ALLOW: B's GET and HEAD (the deny names the owner A, never B, so it is left out for B);
/// - DENY: A's GET (the deny names A's own SID, ahead of A's allow);
/// - DENY: with the owner unknown (a read error on the owner's rows: the double answers no owner), the deny cannot be
///   resolved, so B is refused as well.
#[test]
fn s47_creator_owner_another_owners_deny_leaves_a_third_party_allowed() {
    let canonical = || {
        sd(&[
            (DENY, OI, READ, creator_owner()),
            (ALLOW, OI, READ, user()),
            (ALLOW, OI, READ, acct(2002)),
        ])
    };
    let (a, _) = answers(
        "p-s47co-third",
        creator_owner_world_of(canonical(), vec![put_by(None, OWNER)]),
        directory(NAME),
        true,
        vec![
            (NAME, as_other("GET", "")),
            (NAME, as_other("HEAD", "")),
            (NAME, as_owner("GET", "")),
        ],
    );
    assert_authorized(&a[0], "B's own allow beside the owner's CREATOR OWNER deny");
    assert_head_served(&a[1], "B's HEAD beside the owner's CREATOR OWNER deny");
    assert_refused(
        &a[2],
        403,
        "AccessDenied",
        "the owner's own CREATOR OWNER deny",
    );
    let (a, _) = answers(
        "p-s47co-third-unknown",
        creator_owner_world_of(canonical(), Vec::new()),
        directory(NAME),
        true,
        vec![(NAME, as_other("GET", ""))],
    );
    assert_refused(&a[0], 403, "AccessDenied", "B's GET with the owner unknown");
}

// --- S4.7 task 3, the M1 pin (graded MAJOR by the orchestrator; shape agreed with the SEAM-03 owners): the version
// served is the one whose owner resolved CREATOR OWNER, or nothing -----------------------------------------------------

/// The generation `g` × 16.
fn pin_gen(g: u8) -> nv_stx_types::id::InternalGenerationId {
    nv_stx_types::id::InternalGenerationId::from_bytes([g; 16]).unwrap()
}

/// One GET `head` through the real pipeline and an EXEC storage that serves it ([`one_served_get_on`]): the answer,
/// the double and the bytes written on the connection.
fn served_get(tag: &str, d: Double, head: Vec<u8>) -> (Answer, Arc<Double>, Vec<u8>) {
    let w = Arc::new(DirectRecorder(std::sync::Mutex::new(Vec::new())));
    one_served_get_on(tag, d, w, head)
}

/// DENY, end to end (SigV4, both policy reads, the product decision, the Windows layer, the pinned ResolveRead, the
/// EXEC read): the folder grants only `CREATOR OWNER`; A (OWNER) put the current version v1. B (OTHER) overwrites it
/// with v2 between A's policy read (which compared A with v1's owner, and pinned v1) and A's ResolveRead. CP-019's
/// pin refuses (`MD_SELECTION_MOVED`, nothing served), so A's request is decided once more, on v2's owner B, and denied:
/// A gets no byte of v2 under its CREATOR OWNER grant, and no read is dispatched. A HEAD likewise renders nothing of v2.
#[test]
fn s47_creator_owner_pin_deny_an_overwrite_after_the_policy_read_serves_no_byte_of_it() {
    let world = || {
        let d = creator_owner_world(vec![put_by(None, OWNER)]);
        d.overwrites.lock().unwrap().push((pin_gen(0x92), OTHER));
        d
    };
    let (a, d, written) = served_get("p-s47pin-get", world(), as_owner("GET", ""));
    assert_refused(&a, 403, "AccessDenied", "A's GET after B's overwrite");
    assert_eq!(a.code.error(), Some(auz::AUZ_DENIED));
    assert!(
        !written
            .windows(SERVED_BYTES.len())
            .any(|w| w == SERVED_BYTES),
        "no byte of the object reached A: {written:?}"
    );
    assert_eq!(
        *d.expected_requests.lock().unwrap(),
        vec![Some(Version(double::golden_generation()))],
        "one ResolveRead, pinned to v1, the version whose owner was compared"
    );
    let (a, d) = answers(
        "p-s47pin-head",
        world(),
        directory(NAME),
        true,
        vec![(NAME, as_owner("HEAD", ""))],
    );
    assert_head_denied(&a[0], "A's HEAD after B's overwrite");
    assert_eq!(
        *d.expected_requests.lock().unwrap(),
        vec![Some(Version(double::golden_generation()))]
    );
}

/// DENY, retry bounded: the head moves again after the one re-decision (B overwrites with v2 as A's own version, then
/// overwrites that with v3 put by B before the second ResolveRead), so the second pinned ResolveRead is refused too
/// and A gets a retryable 503 SlowDown, never a third attempt, never an unpinned read, and no byte.
#[test]
fn s47_creator_owner_pin_deny_a_head_that_moves_again_is_503_slowdown() {
    let d = creator_owner_world(vec![put_by(None, OWNER)]);
    d.overwrites
        .lock()
        .unwrap()
        .extend([(pin_gen(0x92), OWNER), (pin_gen(0x93), OTHER)]);
    let (a, d, written) = served_get("p-s47pin-twice", d, as_owner("GET", ""));
    assert_refused(&a, 503, "SlowDown", "a head that moved twice");
    assert_eq!(a.code.error(), Some(nv_stx_errors::md::MD_SELECTION_MOVED));
    assert!(
        !written
            .windows(SERVED_BYTES.len())
            .any(|w| w == SERVED_BYTES),
        "no byte: {written:?}"
    );
    assert_eq!(
        *d.expected_requests.lock().unwrap(),
        vec![
            Some(Version(double::golden_generation())),
            Some(Version(pin_gen(0x92)))
        ],
        "two ResolveReads, each pinned to the version its decision compared; no unpinned fallback"
    );
}

/// ALLOW, with no extra round trip:
/// - an unchanged head serves A's GET (200 and the object's bytes) through one ResolveRead pinned to the generation the
///   policy read compared, after the two policy reads every GET makes: no extra policy read and no retry;
/// - a HEAD under the pin costs exactly the C2 calls of the same HEAD in a bucket with no folder (two policy reads and
///   one ResolveRead), so the pin adds no round trip (the pinned ResolveRead's own store trips equal an unpinned one's:
///   cp-019 `s47_creator_owner_pin_a_matching_generation_serves_and_a_moved_head_refuses_unread`);
/// - a GET and a HEAD naming a version (`versionId`) carry no pin: the token pins itself;
/// - a GET in a bucket with no folder sends no pin and keeps B3's unresolved read (no ResolveRead), as before.
#[test]
fn s47_creator_owner_pin_allow_an_unchanged_head_is_served_with_no_extra_round_trip() {
    use nv_stx_types::version::{PublicVersionId, VersionToken};
    let (a, d, written) = served_get(
        "p-s47pin-allow",
        creator_owner_world(vec![put_by(None, OWNER)]),
        as_owner("GET", ""),
    );
    assert_eq!(a.response.status, 200, "{:?}", a.code.name());
    assert!(written.ends_with(SERVED_BYTES), "the body: {written:?}");
    assert_eq!(
        *d.expected_requests.lock().unwrap(),
        vec![Some(Version(double::golden_generation()))]
    );
    assert_eq!(
        (
            d.calls(double::READ_POLICY_STATE),
            d.calls(double::RESOLVE_READ)
        ),
        (2, 1),
        "the decision's two reads and one pinned ResolveRead"
    );
    // HEAD: pinned under the folder, unpinned without it, the same C2 calls
    let (a, pinned) = one(
        "p-s47pin-head-allow",
        creator_owner_world(vec![put_by(None, OWNER)]),
        as_owner("HEAD", ""),
    );
    assert_head_served(&a, "A's HEAD, pinned");
    let mut no_folder = creator_owner_world(vec![put_by(None, OWNER)]);
    no_folder.folders_ever.clear();
    let (a, unpinned) = one("p-s47pin-head-nofolder", no_folder, as_owner("HEAD", ""));
    assert_head_served(&a, "A's HEAD, no folder");
    assert_eq!(
        *pinned.expected_requests.lock().unwrap(),
        vec![Some(Version(double::golden_generation()))]
    );
    assert_eq!(*unpinned.expected_requests.lock().unwrap(), vec![None]);
    assert_eq!(
        (
            pinned.calls(double::READ_POLICY_STATE),
            pinned.calls(double::RESOLVE_READ)
        ),
        (
            unpinned.calls(double::READ_POLICY_STATE),
            unpinned.calls(double::RESOLVE_READ)
        ),
        "the pin adds no round trip"
    );
    // a named version carries no pin
    let older = PublicVersionId::Versioned(VersionToken::of(pin_gen(0x42)));
    let q = format!("versionId={older}");
    let versioned = || {
        let mut d = creator_owner_world(vec![put_by(None, OTHER), put_by(Some(older), OWNER)]);
        d.versioning = Some(nv_stx_metadata::records::policy_state::Versioning::Enabled);
        d
    };
    let (a, d) = one("p-s47pin-head-v", versioned(), as_owner("HEAD", &q));
    assert_head_served(&a, "A's HEAD of the version A put");
    assert_eq!(*d.expected_requests.lock().unwrap(), vec![None]);
    let (a, d, written) = served_get("p-s47pin-get-v", versioned(), as_owner("GET", &q));
    assert_eq!(a.response.status, 200, "{:?}", a.code.name());
    assert!(written.ends_with(SERVED_BYTES));
    assert_eq!(*d.expected_requests.lock().unwrap(), vec![None]);
    // PRESERVE: no folder, no owner answer, no pin: B3's unresolved GET, no ResolveRead
    let mut no_folder = creator_owner_world(vec![put_by(None, OWNER)]);
    no_folder.folders_ever.clear();
    let (a, d, written) = served_get("p-s47pin-get-nofolder", no_folder, as_owner("GET", ""));
    assert_eq!(a.response.status, 200, "{:?}", a.code.name());
    assert!(written.ends_with(SERVED_BYTES));
    assert_eq!(d.calls(double::RESOLVE_READ), 0);
}

/// DENY, fail closed without the HELLO bit (the SEAM-03 co-owner's condition 1): a storage that does not offer bit 24
/// `meta.resolve-pin` would drop a pin, so the lb uses no owner answer it cannot pin. The owner is then unknown: A's
/// CREATOR OWNER allow is dropped (GET and HEAD refused 403), and another owner's CREATOR OWNER deny cannot be resolved,
/// so the third party B is refused too; no ResolveRead carries a pin. PRESERVE: with the bit, the same requests are
/// served (A's HEAD; B's GET beside the owner's deny).
#[test]
fn s47_creator_owner_pin_deny_without_the_hello_bit_the_owner_is_unknown() {
    let old_storage = |mut d: Double| {
        d.no_resolve_pin = true;
        d
    };
    let (a, d) = answers(
        "p-s47pin-nobit",
        old_storage(creator_owner_world(vec![put_by(None, OWNER)])),
        directory(NAME),
        true,
        vec![(NAME, as_owner("GET", "")), (NAME, as_owner("HEAD", ""))],
    );
    assert_refused(&a[0], 403, "AccessDenied", "A's GET without bit 24");
    assert_head_denied(&a[1], "A's HEAD without bit 24");
    assert!(
        d.expected_requests
            .lock()
            .unwrap()
            .iter()
            .all(Option::is_none),
        "no pin is ever sent to a storage without bit 24"
    );
    let deny_then_allows = || {
        sd(&[
            (DENY, OI, READ, creator_owner()),
            (ALLOW, OI, READ, user()),
            (ALLOW, OI, READ, acct(2002)),
        ])
    };
    let (a, _) = one(
        "p-s47pin-nobit-third",
        old_storage(creator_owner_world_of(
            deny_then_allows(),
            vec![put_by(None, OWNER)],
        )),
        as_other("GET", ""),
    );
    assert_refused(
        &a,
        403,
        "AccessDenied",
        "B beside an unresolvable CREATOR OWNER deny",
    );
    // PRESERVE: with the bit
    let (a, _) = one(
        "p-s47pin-bit",
        creator_owner_world(vec![put_by(None, OWNER)]),
        as_owner("HEAD", ""),
    );
    assert_head_served(&a, "A's HEAD with bit 24");
    let (a, _) = one(
        "p-s47pin-bit-third",
        creator_owner_world_of(deny_then_allows(), vec![put_by(None, OWNER)]),
        as_other("GET", ""),
    );
    assert_authorized(&a, "B beside the owner's CREATOR OWNER deny, with bit 24");
}

// --- S4.7 task 3, the lineage pin (graded MAJOR by the XO; nv-stx5's conditions): a derived output's source is decided on
// the owner of the very version the plan found Released, or the read is refused ------------------------------------------

/// The derived source of these tests: `own/dir/src.jpg`, under folder `dir/` (CREATOR OWNER read), current in the plan's
/// snapshot at [`current_source_generation`].
const LINEAGE_SOURCE_KEY: &str = "dir/src.jpg";

/// [`creator_owner_world`] serving the derived version `/own/k` (outside every folder, so decided by the product layer
/// alone) whose one source is [`LINEAGE_SOURCE_KEY`], current; that source's head, when its policy is read, selects
/// `generation`, written by `writer`.
fn lineage_pin_world(
    generation: nv_stx_types::id::InternalGenerationId,
    writer: [u8; 16],
) -> Double {
    let mut d = creator_owner_world(Vec::new()).serving_lineage_sources(vec![lineage_source(
        b"own",
        LINEAGE_SOURCE_KEY,
        None,
    )]);
    d.key_heads.push((
        A,
        b"own".to_vec(),
        LINEAGE_SOURCE_KEY.as_bytes().to_vec(),
        generation,
        writer,
    ));
    d
}

/// A's (OWNER's) request of the derived version `/own/k`.
fn derived_as_owner(method: &'static str) -> Vec<u8> {
    signed_query_at(method, NAME, "/own/k", "", &[], OWNER_KEY, SECRET, 0)
}

fn no_served_byte(written: &[u8]) -> bool {
    !written
        .windows(SERVED_BYTES.len())
        .any(|w| w == SERVED_BYTES)
}

/// DENY, end to end: B (OTHER) owned the source's v1, from which the derived output was made; the plan names v1. A
/// overwrites the source with v2 after the plan was built and before the source's policy read, so that read compares
/// A with v2's owner, A, and names v2 in field 13. The lb refuses (`MD_SELECTION_MOVED`, 503 SlowDown, a fresh plan on
/// the client's retry) and A gets no byte of the derived output; a HEAD likewise renders nothing. Context: with the
/// source unchanged (still B's v1), A's CREATOR OWNER grant does not apply to it and the read is the lineage deny, so
/// without the compare the overwrite would have been A's way in.
#[test]
fn s47_creator_owner_lineage_an_overwritten_source_serves_no_derived_byte() {
    let moved = || lineage_pin_world(pin_gen(0x45), OWNER);
    let (a, d, written) = served_get("p-s47lin-moved", moved(), derived_as_owner("GET"));
    assert_refused(
        &a,
        503,
        "SlowDown",
        "A's derived GET after A overwrote B's source",
    );
    assert_eq!(a.code.error(), Some(nv_stx_errors::md::MD_SELECTION_MOVED));
    assert!(no_served_byte(&written), "no derived byte: {written:?}");
    assert_eq!(
        d.calls(double::RESOLVE_READ),
        1,
        "the derived plan's ResolveRead only: nothing re-decided, no source ResolveRead"
    );
    let (a, _) = one("p-s47lin-moved-head", moved(), derived_as_owner("HEAD"));
    assert_eq!(
        (a.response.status, a.head_only),
        (503, true),
        "A's derived HEAD after the overwrite: {:?}",
        a.code.name()
    );
    // the unchanged source, B's v1: A is not its creator, so the lineage deny
    let (a, _, written) = served_get(
        "p-s47lin-theirs",
        lineage_pin_world(current_source_generation(), OTHER),
        derived_as_owner("GET"),
    );
    assert_lineage_denied(&a, "A's derived GET of B's unchanged source");
    assert!(no_served_byte(&written));
}

/// DENY (nv-stx5's condition (a)): a source policy read that answers an owner (field 12) for the current source but no
/// generation (field 13) is refused `MD_SELECTION_MOVED` (503), never decided on: the owner it compared could be any
/// version's. A owns the source and it never moved, so the refusal is the missing field's alone.
#[test]
fn s47_creator_owner_lineage_field12_without_13_is_refused() {
    let mut d = lineage_pin_world(current_source_generation(), OWNER);
    d.omit_evaluated = true;
    let (a, _, written) = served_get("p-s47lin-12no13", d, derived_as_owner("GET"));
    assert_refused(&a, 503, "SlowDown", "field 12 without field 13");
    assert_eq!(a.code.error(), Some(nv_stx_errors::md::MD_SELECTION_MOVED));
    assert!(no_served_byte(&written), "no derived byte: {written:?}");
}

/// ALLOW: the source is unchanged and A wrote it, so A's CREATOR OWNER grant reads it and the derived output is served
/// whole, with one C2 call fewer than at eaa5f2935: the source is held to its generation by comparing field 13 with
/// `LineageSource` field 5, not by a pinned `ResolveRead` of it, so the derived plan's own `ResolveRead` is the only one.
#[test]
fn s47_creator_owner_lineage_an_unchanged_source_is_served_with_no_source_resolve() {
    let (a, d, written) = served_get(
        "p-s47lin-allow",
        lineage_pin_world(current_source_generation(), OWNER),
        derived_as_owner("GET"),
    );
    assert_eq!(a.response.status, 200, "{:?}", a.code.name());
    assert!(
        written.ends_with(SERVED_BYTES),
        "the derived bytes: {written:?}"
    );
    assert_eq!(d.calls(double::RESOLVE_READ), 1, "no source ResolveRead");
    assert_eq!(
        *d.expected_requests.lock().unwrap(),
        vec![None],
        "the derived plan's ResolveRead, unpinned (its key has no folder)"
    );
    assert_eq!(*d.lineage_aware.lock().unwrap(), vec![true]);
}

/// The compare itself, case by case (nv-stx5's (a), (b) and (c); a Versioned source is exact already; a `NoVersion`
/// answer, the source gone since the plan, is a move too): which answers a source may be decided on.
#[test]
fn s47_creator_owner_lineage_the_compare_follows_fields_12_and_13() {
    use nv_stx_types::version::{PublicVersionId, VersionToken};
    let moved = Err(nv_stx_errors::md::MD_SELECTION_MOVED);
    let current = lineage_source(b"own", LINEAGE_SOURCE_KEY, None);
    let mut null = current.clone();
    null.version_id = Some(PublicVersionId::Null);
    let g = current_source_generation();
    let other = pin_gen(0x45);
    for (what, s) in [("current", &current), ("null", &null)] {
        // (c) no owner answered: today's path
        assert_eq!(
            crate::pipeline::lineage::owner_pinned_to(s, None, None),
            Ok(()),
            "{what} (c)"
        );
        // (a) an owner without a generation
        assert_eq!(
            crate::pipeline::lineage::owner_pinned_to(s, Some(true), None),
            moved,
            "{what} (a)"
        );
        assert_eq!(
            crate::pipeline::lineage::owner_pinned_to(s, Some(false), None),
            moved,
            "{what} (a) false"
        );
        // (b) another generation
        assert_eq!(
            crate::pipeline::lineage::owner_pinned_to(s, Some(true), Some(Version(other))),
            moved,
            "{what} (b)"
        );
        // the source vanished since the plan (field 14, beside "Other")
        assert_eq!(
            crate::pipeline::lineage::owner_pinned_to(s, Some(false), Some(NoVersion)),
            moved,
            "{what} NoVersion"
        );
        // the source's own generation
        assert_eq!(
            crate::pipeline::lineage::owner_pinned_to(s, Some(true), Some(Version(g))),
            Ok(()),
            "{what} same"
        );
        assert_eq!(
            crate::pipeline::lineage::owner_pinned_to(s, Some(false), Some(Version(g))),
            Ok(()),
            "{what} same, not owner"
        );
    }
    let versioned = lineage_source(
        b"own",
        LINEAGE_SOURCE_KEY,
        Some(PublicVersionId::Versioned(VersionToken::of(other))),
    );
    assert_eq!(versioned.generation, other);
    assert_eq!(
        crate::pipeline::lineage::owner_pinned_to(&versioned, Some(true), None),
        Ok(()),
        "Versioned: exact already"
    );
}

// --- #2384's merge of main (XO ruling (a), 16 Nov 2026): S3.5's per-folder read cache under S4.7's owner pin. Read #2
// names one object's owner, so an answer that compared an owner is never decided on for another object in the folder;
// an owner-free answer is still shared (`tests.rs` s35_b_sixty_four_sources_in_one_bucket_cost_one_policy_read) -------

/// [`creator_owner_world`] serving `/own/k` whose sources are `keys` under folder `dir/` (CREATOR OWNER read), each
/// current at the plan's generation and written by its own writer.
fn lineage_folder_world(keys: &[(&str, [u8; 16])]) -> Double {
    let mut d = creator_owner_world(Vec::new()).serving_lineage_sources(
        keys.iter()
            .map(|(k, _)| lineage_source(b"own", k, None))
            .collect(),
    );
    for (k, writer) in keys {
        d.key_heads.push((
            A,
            b"own".to_vec(),
            k.as_bytes().to_vec(),
            current_source_generation(),
            *writer,
        ));
    }
    d
}

/// DENY: two sources in one folder, the first A's (CREATOR OWNER reads it), the second B's. The first source's read
/// answered "A owns it"; decided on for the second it would let A in. The second is read for itself and denied: the
/// lineage deny, no derived byte, and one read #2 per object.
#[test]
fn s35_merge_an_owner_answer_is_not_reused_for_another_object_in_the_folder() {
    let (a, d, written) = served_get(
        "p-s35own-deny",
        lineage_folder_world(&[("dir/mine.jpg", OWNER), ("dir/theirs.jpg", OTHER)]),
        derived_as_owner("GET"),
    );
    assert_lineage_denied(
        &a,
        "A's derived GET whose second source in the same folder is B's",
    );
    assert!(no_served_byte(&written), "no derived byte: {written:?}");
    let keys: Vec<Vec<u8>> = d
        .folder_requests
        .lock()
        .unwrap()
        .iter()
        .filter(|p| !p.is_empty())
        .map(|p| p.concat())
        .collect();
    assert!(
        keys.len() >= 2,
        "each source's folder chain is asked for itself: {keys:?}"
    );
}

/// ALLOW: the same folder with both sources A's: each is read for itself (an owner answer is per object) and the
/// derived output is served whole.
#[test]
fn s35_merge_owner_answers_per_object_still_serve_the_derived_output() {
    let (a, _, written) = served_get(
        "p-s35own-allow",
        lineage_folder_world(&[("dir/one.jpg", OWNER), ("dir/two.jpg", OWNER)]),
        derived_as_owner("GET"),
    );
    assert_eq!(a.response.status, 200, "{:?}", a.code.name());
    assert!(
        written.ends_with(SERVED_BYTES),
        "the derived bytes: {written:?}"
    );
}

/// The M1 bound on the reads made: 16 owner-answering sources in one folder (one folder slot, so the pre-check passes)
/// are 16 reads and served; a 17th is refused `EXT_LINEAGE_DENIED` (fail closed, nothing served).
#[test]
fn s35_merge_the_sixteen_read_cap_counts_owner_reads_and_fails_closed() {
    let names: Vec<String> = (0..17).map(|i| format!("dir/s{i}.jpg")).collect();
    let keys = |n: usize| -> Vec<(&str, [u8; 16])> {
        names.iter().take(n).map(|k| (k.as_str(), OWNER)).collect()
    };
    let (a, _, written) = served_get(
        "p-s35own-cap16",
        lineage_folder_world(&keys(16)),
        derived_as_owner("GET"),
    );
    assert_eq!(a.response.status, 200, "16 reads: {:?}", a.code.name());
    assert!(written.ends_with(SERVED_BYTES));
    let (a, _, written) = served_get(
        "p-s35own-cap17",
        lineage_folder_world(&keys(17)),
        derived_as_owner("GET"),
    );
    assert_lineage_denied(&a, "17 owner-answering sources in one folder");
    assert!(no_served_byte(&written), "no derived byte: {written:?}");
}

// --- S4.7 task 3, the existence-oracle fix (graded MAJOR by the XO; ruled by the SEAM-03 and SEAM-14 owners): no object
// is "Other", never unknown, and the pin holds "nothing" exactly as it holds a version ---------------------------------

/// The `CREATOR OWNER` deny ahead of explicit read allows for A ([`user`]) and for B (`S-1-5-21-111-222-333-2002`).
fn creator_owner_deny_then_allows() -> Vec<u8> {
    sd(&[
        (DENY, OI, READ, creator_owner()),
        (ALLOW, OI, READ, user()),
        (ALLOW, OI, READ, acct(2002)),
    ])
}

/// `d` with its key `own/dir/k` missing (no head) until an overwrite lands.
fn missing_key(d: Double) -> Double {
    *d.missing.lock().unwrap() = true;
    d
}

/// The rendered error document of `a` with its request and host IDs taken out (they differ per request by design).
fn error_body(a: &Answer) -> String {
    let wire = String::from_utf8_lossy(&render::frame(&a.response, a.head_only, !a.keep_alive))
        .into_owned();
    let body = wire
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or_default()
        .to_string();
    let cut = |s: &str, tag: &str| match (s.find(&format!("<{tag}>")), s.find(&format!("</{tag}>")))
    {
        (Some(a), Some(b)) => format!("{}{}", &s[..a], &s[b..]),
        _ => s.to_string(),
    };
    cut(&cut(&body, "RequestId"), "HostId")
}

/// DENY, no oracle: under a folder whose only read grant is `CREATOR OWNER`, B asking for a key A owns and B asking for
/// a key that does not exist are the same refusal, a caller denied by policy: 403 `AccessDenied` with the same code
/// and the same error document (request IDs aside), and the same HEAD. Before the fix a missing key's owner was
/// unknown, which a `CREATOR OWNER` deny turned into a 403 where another's existing key answered 200 (the oracle the
/// next test closes); here both are "Other".
#[test]
fn s47_creator_owner_oracle_a_missing_key_and_anothers_key_are_the_same_403() {
    let (exists, _, written) = served_get(
        "p-s47or-exists",
        creator_owner_world(vec![put_by(None, OWNER)]),
        as_other("GET", ""),
    );
    let (missing, d, missing_written) = served_get(
        "p-s47or-missing",
        missing_key(creator_owner_world(Vec::new())),
        as_other("GET", ""),
    );
    assert_refused(&exists, 403, "AccessDenied", "B, A's key");
    assert_refused(&missing, 403, "AccessDenied", "B, no such key");
    assert_eq!(exists.code, missing.code, "the same code");
    assert_eq!(
        error_body(&exists),
        error_body(&missing),
        "the same document"
    );
    assert!(no_served_byte(&written) && no_served_byte(&missing_written));
    assert_eq!(
        d.calls(double::RESOLVE_READ),
        0,
        "decided before any read: nothing tells the key's absence"
    );
    let (h_exists, _) = one(
        "p-s47or-exists-head",
        creator_owner_world(vec![put_by(None, OWNER)]),
        as_other("HEAD", ""),
    );
    let (h_missing, _) = one(
        "p-s47or-missing-head",
        missing_key(creator_owner_world(Vec::new())),
        as_other("HEAD", ""),
    );
    assert_head_denied(&h_exists, "B's HEAD, A's key");
    assert_head_denied(&h_missing, "B's HEAD, no such key");
}

/// S6.23 MAJOR-B, the XO's addendum (the held-key 503 comes only AFTER the caller's authorization on that key passes),
/// at the lb, the lowest level that holds the authorization decision. The held key is a missing key (no head) whose
/// ResolveRead CP-019 answers with its held-key refusal (`MD_AUTHORITY_UNAVAILABLE` carrying its Retry-After hint).
/// DENY: B denied by policy gets, for the held key, exactly what it gets for a missing key (same status, code and error
/// document), decided before any ResolveRead, so nothing tells a held key from an absent one. ALLOW: B authorized on the
/// key gets 503 `ServiceUnavailable` with `Retry-After` for the held key, and 404 `NoSuchKey` for the missing key.
#[test]
fn s623_majb_a_held_key_is_503_only_after_authorization_passes() {
    let held = |mut d: Double| {
        d.resolve_errors = vec![(
            0,
            nv_stx_errors::NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE)
                .retry_after(1_000)
                .build(),
        )];
        d
    };
    let retry_after = |a: &Answer| {
        a.response
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("retry-after"))
            .map(|(_, v)| v.clone())
    };
    // DENY: denied by policy (the CREATOR OWNER grant, B is Other): the held key and the missing key answer alike
    let (denied_held, d, w1) = served_get(
        "p-s623-held-denied",
        held(missing_key(creator_owner_world(Vec::new()))),
        as_other("GET", ""),
    );
    let (denied_missing, _, w2) = served_get(
        "p-s623-missing-denied",
        missing_key(creator_owner_world(Vec::new())),
        as_other("GET", ""),
    );
    assert_eq!(
        denied_held.response.status, denied_missing.response.status,
        "the same status"
    );
    assert_refused(&denied_held, 403, "AccessDenied", "B, the held key");
    assert_eq!(denied_held.code, denied_missing.code, "the same code");
    assert_eq!(
        error_body(&denied_held),
        error_body(&denied_missing),
        "the same document"
    );
    assert_eq!(
        retry_after(&denied_held),
        None,
        "no Retry-After tells it apart"
    );
    assert_eq!(d.calls(double::RESOLVE_READ), 0, "decided before any read");
    assert!(no_served_byte(&w1) && no_served_byte(&w2));
    // ALLOW: B authorized on the key (its own allow beside the CREATOR OWNER deny)
    let (allowed_held, d, w3) = served_get(
        "p-s623-held-allowed",
        held(missing_key(creator_owner_world_of(
            creator_owner_deny_then_allows(),
            Vec::new(),
        ))),
        as_other("GET", ""),
    );
    assert_refused(&allowed_held, 503, "ServiceUnavailable", "B, the held key");
    assert!(
        retry_after(&allowed_held).is_some(),
        "503 with Retry-After: {:?}",
        allowed_held.response.headers
    );
    assert_eq!(d.calls(double::RESOLVE_READ), 1);
    assert!(no_served_byte(&w3));
    let (allowed_missing, _, _) = served_get(
        "p-s623-missing-allowed",
        missing_key(creator_owner_world_of(
            creator_owner_deny_then_allows(),
            Vec::new(),
        )),
        as_other("GET", ""),
    );
    assert_refused(&allowed_missing, 404, "NoSuchKey", "B, a missing key");
}

/// ALLOW (the oracle itself): beside a `CREATOR OWNER` deny, B's own allow reads a key that does not exist and is never
/// created: B is "Other" (the deny names the owner, and there is none), so the decision allows, the `ResolveRead` is
/// pinned to `NoVersion`, still nothing is there, and B gets the plain 404 `NoSuchKey`, as for a key A owns B gets the
/// object (200), never the 403 an unknown owner gave. One ResolveRead, pinned to nothing.
#[test]
fn s47_creator_owner_oracle_an_unchanged_missing_key_is_404_for_a_reader() {
    let (a, d, written) = served_get(
        "p-s47or-404",
        missing_key(creator_owner_world_of(
            creator_owner_deny_then_allows(),
            Vec::new(),
        )),
        as_other("GET", ""),
    );
    assert_refused(&a, 404, "NoSuchKey", "B's GET of a key that does not exist");
    assert!(no_served_byte(&written));
    assert_eq!(*d.expected_requests.lock().unwrap(), vec![Some(NoVersion)]);
    assert_eq!(d.calls(double::RESOLVE_READ), 1, "one pinned ResolveRead");
    // and A's key, for B: the object
    let (a, _, written) = served_get(
        "p-s47or-200",
        creator_owner_world_of(creator_owner_deny_then_allows(), vec![put_by(None, OWNER)]),
        as_other("GET", ""),
    );
    assert_eq!(a.response.status, 200, "{:?}", a.code.name());
    assert!(written.ends_with(SERVED_BYTES));
}

/// DENY: a key created between the policy read and the `ResolveRead`. B is decided as "Other" on the missing key (its
/// own allow beside the `CREATOR OWNER` deny), its `ResolveRead` pinned to `NoVersion`; B's own PUT lands first, so
/// CP-019 finds a version where none was (`MD_SELECTION_MOVED`, nothing served). The retry decides on the new owner, B
/// itself, whose `CREATOR OWNER` deny now applies: 403, no byte, and no second ResolveRead.
#[test]
fn s47_creator_owner_oracle_a_key_created_after_the_policy_read_serves_nothing() {
    let d = missing_key(creator_owner_world_of(
        creator_owner_deny_then_allows(),
        Vec::new(),
    ));
    d.overwrites.lock().unwrap().push((pin_gen(0x93), OTHER));
    let (a, d, written) = served_get("p-s47or-created", d, as_other("GET", ""));
    assert_refused(&a, 403, "AccessDenied", "B after its own key appeared");
    assert!(no_served_byte(&written), "no byte: {written:?}");
    assert_eq!(
        *d.expected_requests.lock().unwrap(),
        vec![Some(NoVersion)],
        "one ResolveRead, pinned to nothing; the retry denied before any read"
    );
}

// --- S4.7 folder ACL slice A: DeleteObject (current and named version) and DeleteObjects under a folder (SEAM-14 §3.10
// L1504 [PROPOSED] "DELETE on object or FILE_DELETE_CHILD on parent") --------------------------------------------------

/// `DELETE`, `FILE_DELETE_CHILD`.
const DELETE: u32 = 0x0001_0000;
const DELETE_CHILD: u32 = 0x40;
/// `CONTAINER_INHERIT_ACE`.
const CI: u8 = 0x02;
/// The GOVERNANCE bypass header.
const BYPASS: (&str, &str) = ("x-amz-bypass-governance-retention", "true");

/// [`creator_owner_world_of`] whose bucket policy also grants OTHER `s3:DeleteObject` and `s3:DeleteObjectVersion`, and
/// both callers `s3:BypassGovernanceRetention`, so the product layer allows every DELETE here and only the Windows layer
/// tells the callers apart.
fn delete_world(canonical: Vec<u8>, owners: Vec<double::OwnerRow>) -> Double {
    let mut d = creator_owner_world_of(canonical, owners);
    let text = |p| {
        nv_stx_types::id::PrincipalId::from_bytes(p)
            .unwrap()
            .to_text()
    };
    let (owner, other) = (text(OWNER), text(OTHER));
    d.policy_document = Some(
        format!(
            r#"{{"version":"nv-stx-bucket-policy/1","statements":[{{"effect":"allow","principals":[{{"principal":"{other}"}}],"actions":["s3:GetObject","s3:GetObjectVersion","s3:DeleteObject","s3:DeleteObjectVersion"],"resources":[{{"prefix":""}}]}},{{"effect":"allow","principals":[{{"principal":"{owner}"}},{{"principal":"{other}"}}],"actions":["s3:BypassGovernanceRetention"],"resources":[{{"prefix":""}}]}}]}}"#
        )
        .into_bytes(),
    );
    d
}

/// What one run of DELETE requests left: the answers, the double, the keys storage was asked to DELETE at a resolved
/// generation, the keys of blind DELETEs (no generation: storage withdraws given-up records only and removes no head,
/// S6.23 D2-3), the accepted guard pairs per decision, and whether each accepted decision carried an allowed
/// GOVERNANCE bypass.
struct DeleteRun {
    answers: Vec<Answer>,
    double: Arc<Double>,
    deleted: Vec<Vec<u8>>,
    blind: Vec<Vec<u8>>,
    accepted: AcceptedPairs,
    bypass: Vec<bool>,
}

impl DeleteRun {
    /// Whether no DELETE at all reached storage.
    fn nothing_dispatched(&self) -> bool {
        self.deleted.is_empty() && self.blind.is_empty()
    }
}

/// `heads` through one pipeline with an EXEC pool whose storage answers DELETEs as storage does
/// ([`blind_delete_script`]: a resolved generation `Completed`, a blind one `IO_NOT_FOUND`) and offers bit 22
/// `exec.delete-version`, with the pipeline's probe.
fn delete_run(tag: &str, d: Double, heads: Vec<Vec<u8>>) -> DeleteRun {
    let d = Arc::new(d);
    let seen: BlindSeen = Arc::default();
    let (c, storage) = case(tag);
    let mut sc = blind_delete_script(&storage, &d, Arc::clone(&seen));
    sc.delete_version = true;
    let ((answers, accepted, bypass), held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            let mut out = Vec::new();
            for head in heads {
                let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                out.push(
                    Box::pin(p.answer(
                        &facts(NAME),
                        &head,
                        Root::unsampled(mint()),
                        deadline,
                        false,
                        &mut conn,
                    ))
                    .await,
                );
            }
            let accepted = p.probe.accepted.lock().unwrap().clone();
            let bypass = p.probe.bypass.lock().unwrap().clone();
            (out, accepted, bypass)
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    let seen = seen.lock().unwrap().clone();
    let keys = |blind: bool| {
        seen.iter()
            .filter(|(_, g, cap)| {
                assert!(*cap > 0, "every DELETE under a capability");
                g.is_empty() == blind
            })
            .map(|(k, _, _)| k.clone())
            .collect()
    };
    DeleteRun {
        answers,
        double: d,
        deleted: keys(false),
        blind: keys(true),
        accepted,
        bypass,
    }
}

fn del_as(akid: &str, secret: &str, query: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    signed_query_at("DELETE", NAME, "/own/dir/k", query, extra, akid, secret, 0)
}

fn del_owner(query: &str) -> Vec<u8> {
    del_as(OWNER_KEY, SECRET, query, &[])
}

fn del_other(query: &str) -> Vec<u8> {
    del_as(OTHER_KEY, OTHER_SECRET, query, &[])
}

fn assert_deleted(a: &Answer, what: &str) {
    assert_eq!(
        (a.response.status, a.stage),
        (204, Stage::Served),
        "ALLOW {what}: {:?} {}",
        a.code.name(),
        s3_code(a)
    );
}

/// Through the real pipeline (SigV4, both policy reads, the product decision, the Windows layer, the relay and an EXEC
/// storage):
/// - DENY: a folder granting the owner only `FILE_READ_DATA` refuses its DELETE 403 `AccessDenied`, rendered as the
///   product deny, before any `ResolveRead` and with no DELETE dispatched;
/// - ALLOW: a folder granting the owner `DELETE` (object-inheritable), or `FILE_DELETE_CHILD` on the parent
///   (container-inheritable: the folder itself is the parent of `dir/k`), deletes it, and the decision the dispatch
///   carries binds the folder's guard at its guard generation.
#[test]
fn s47_folder_delete_a_denied_delete_sends_no_dispatch_and_an_allowed_one_carries_the_folder_guard()
{
    let run = delete_run(
        "p-s47del-deny",
        delete_world(sd(&[(ALLOW, OI, READ, user())]), vec![put_by(None, OWNER)]),
        vec![del_owner("")],
    );
    assert_refused(
        &run.answers[0],
        403,
        "AccessDenied",
        "the owner's DELETE under a read-only folder",
    );
    assert_eq!(run.answers[0].code.error(), Some(auz::AUZ_DENIED));
    assert_eq!(
        run.double.calls(double::RESOLVE_READ),
        0,
        "decided before any read"
    );
    assert!(run.nothing_dispatched(), "no DELETE dispatched");
    for (what, canonical) in [
        ("DELETE on the object", sd(&[(ALLOW, OI, DELETE, user())])),
        (
            "FILE_DELETE_CHILD on the parent",
            sd(&[(ALLOW, CI, DELETE_CHILD, user())]),
        ),
    ] {
        let run = delete_run(
            "p-s47del-allow",
            delete_world(canonical, vec![put_by(None, OWNER)]),
            vec![del_owner("")],
        );
        assert_deleted(&run.answers[0], what);
        assert_eq!(run.deleted, vec![b"dir/k".to_vec()], "{what}");
        assert_eq!(run.accepted.len(), 1);
        assert!(
            run.accepted[0].contains(&(dir_guard(), 7)),
            "{what}: the decision binds the folder at its guard generation: {:?}",
            run.accepted[0]
        );
    }
}

/// The M1 pin on a current-version DELETE, under a folder whose only DELETE grant is `CREATOR OWNER`:
/// - DENY: the owner A is allowed on the version A put (v1), and B overwrites it with v2 before A's `ResolveRead`: the
///   pinned read is refused (`MD_SELECTION_MOVED`), the DELETE is decided once more on v2's owner B and denied, and
///   nothing is deleted (A never deletes B's v2 under A's CREATOR OWNER grant);
/// - ALLOW: an unchanged head deletes v1 through one `ResolveRead` pinned to it.
#[test]
fn s47_folder_delete_pin_a_moved_head_deletes_nothing_and_an_unchanged_head_deletes() {
    let co = || sd(&[(ALLOW, OI, DELETE, creator_owner())]);
    let d = delete_world(co(), vec![put_by(None, OWNER)]);
    d.overwrites.lock().unwrap().push((pin_gen(0x92), OTHER));
    let run = delete_run("p-s47del-moved", d, vec![del_owner("")]);
    assert_refused(
        &run.answers[0],
        403,
        "AccessDenied",
        "A's DELETE after B's overwrite",
    );
    assert!(
        run.nothing_dispatched(),
        "nothing deleted: {:?}",
        run.deleted
    );
    assert_eq!(
        *run.double.expected_requests.lock().unwrap(),
        vec![Some(Version(double::golden_generation()))],
        "one ResolveRead, pinned to v1; the re-decision denied before any read"
    );
    let run = delete_run(
        "p-s47del-unchanged",
        delete_world(co(), vec![put_by(None, OWNER)]),
        vec![del_owner("")],
    );
    assert_deleted(&run.answers[0], "A's DELETE of A's own unchanged object");
    assert_eq!(run.deleted, vec![b"dir/k".to_vec()]);
    assert_eq!(
        *run.double.expected_requests.lock().unwrap(),
        vec![Some(Version(double::golden_generation()))]
    );
    // DENY: B, not the owner, is refused before any read
    let run = delete_run(
        "p-s47del-other",
        delete_world(co(), vec![put_by(None, OWNER)]),
        vec![del_other("")],
    );
    assert_refused(
        &run.answers[0],
        403,
        "AccessDenied",
        "B's DELETE of A's object",
    );
    assert!(run.nothing_dispatched());
}

/// A DELETE of a missing key is pinned to "nothing" (`NoVersion`):
/// - ALLOW: still nothing there: the 204 of a key with no current version (the blind DELETE, which removes no head);
/// - DENY: a key created between the policy read and the `ResolveRead`, and again before the one retry's: nothing is
///   deleted under the decision made on "no object", and the client gets the retryable 503 SlowDown.
#[test]
fn s47_folder_delete_pin_a_missing_key_deletes_only_while_still_missing() {
    let granted = || sd(&[(ALLOW, OI, DELETE, user())]);
    let run = delete_run(
        "p-s47del-missing",
        missing_key(delete_world(granted(), Vec::new())),
        vec![del_owner("")],
    );
    assert_deleted(&run.answers[0], "the DELETE of a key still missing");
    assert_eq!(
        (run.deleted.len(), run.blind.clone()),
        (0, vec![b"dir/k".to_vec()]),
        "one blind DELETE, which removes no head"
    );
    assert_eq!(
        *run.double.expected_requests.lock().unwrap(),
        vec![Some(NoVersion)]
    );
    let d = missing_key(delete_world(granted(), Vec::new()));
    d.overwrites
        .lock()
        .unwrap()
        .extend([(pin_gen(0x92), OTHER), (pin_gen(0x93), OTHER)]);
    let run = delete_run("p-s47del-created", d, vec![del_owner("")]);
    assert_refused(
        &run.answers[0],
        503,
        "SlowDown",
        "a key created, twice, under the DELETE",
    );
    assert_eq!(
        run.answers[0].code.error(),
        Some(nv_stx_errors::md::MD_SELECTION_MOVED)
    );
    assert!(
        run.nothing_dispatched(),
        "nothing deleted: {:?}",
        run.deleted
    );
    assert_eq!(
        *run.double.expected_requests.lock().unwrap(),
        vec![Some(NoVersion), Some(Version(pin_gen(0x92)))],
        "each ResolveRead pinned to what its decision saw; no unpinned fallback"
    );
}

/// A DELETE naming a version resolves `CREATOR OWNER` to that version's owner (read #2 carries the version beside the
/// chain) and carries no pin (its token names the generation). The current version put by B, an older one by A:
/// ALLOW A's DELETE of the older version and B's of the current one; DENY B's DELETE of the older version and A's of
/// the current one, with nothing deleted.
#[test]
fn s47_folder_delete_a_named_version_uses_its_own_owner() {
    use nv_stx_types::version::{PublicVersionId, VersionToken};
    let older = PublicVersionId::Versioned(VersionToken::of(pin_gen(0x42)));
    let q = format!("versionId={older}");
    let world = || {
        let mut d = delete_world(
            sd(&[(ALLOW, OI, DELETE, creator_owner())]),
            vec![put_by(None, OTHER), put_by(Some(older), OWNER)],
        );
        d.versioning = Some(nv_stx_metadata::records::policy_state::Versioning::Enabled);
        d
    };
    let run = delete_run("p-s47del-v-a", world(), vec![del_owner(&q)]);
    assert_deleted(&run.answers[0], "A's DELETE of the version A put");
    assert_eq!(run.deleted, vec![b"dir/k".to_vec()]);
    assert_eq!(*run.double.expected_requests.lock().unwrap(), vec![None]);
    assert_versions_sent(&run.double, Some(older));
    let run = delete_run("p-s47del-v-b", world(), vec![del_other(&q)]);
    assert_refused(
        &run.answers[0],
        403,
        "AccessDenied",
        "B's DELETE of the version A put",
    );
    assert!(run.nothing_dispatched());
    let run = delete_run("p-s47del-cur-b", world(), vec![del_other("")]);
    assert_deleted(&run.answers[0], "B's DELETE of the current version B put");
    assert_versions_sent(&run.double, None);
    let run = delete_run("p-s47del-cur-a", world(), vec![del_owner("")]);
    assert_refused(
        &run.answers[0],
        403,
        "AccessDenied",
        "A's DELETE of the current version B put",
    );
    assert!(run.nothing_dispatched());
}

/// The GOVERNANCE bypass under a folder (required fix 1): the bypass's second decision binds the primary's folder pairs,
/// so the kernel's K2 (equal guard digests) issues `DELETE | RETENTION_BYPASS`.
/// - ALLOW: A's version DELETE with the header, granted the bypass by policy and `DELETE` by the folder: 204, the
///   bypass allowed, the folder's guard bound;
/// - DENY: the same request under a folder granting A only `FILE_READ_DATA`: 403, nothing deleted; the bypass never
///   stands in for the Windows layer.
#[test]
fn s47_folder_delete_the_governance_bypass_works_in_a_folder_bucket_and_a_windows_deny_still_denies()
 {
    use nv_stx_types::version::{PublicVersionId, VersionToken};
    let v = PublicVersionId::Versioned(VersionToken::of(pin_gen(0x42)));
    let q = format!("versionId={v}");
    let with_bypass = || del_as(OWNER_KEY, SECRET, &q, &[BYPASS]);
    let run = delete_run(
        "p-s47del-byp",
        delete_world(sd(&[(ALLOW, OI, DELETE, user())]), Vec::new()),
        vec![with_bypass()],
    );
    assert_deleted(
        &run.answers[0],
        "A's version DELETE with the bypass in a folder bucket",
    );
    assert_eq!(run.bypass, vec![true], "the bypass allowed");
    assert!(run.accepted[0].contains(&(dir_guard(), 7)));
    assert_eq!(run.deleted, vec![b"dir/k".to_vec()]);
    let run = delete_run(
        "p-s47del-byp-deny",
        delete_world(sd(&[(ALLOW, OI, READ, user())]), Vec::new()),
        vec![with_bypass()],
    );
    assert_refused(
        &run.answers[0],
        403,
        "AccessDenied",
        "the bypass under a Windows deny",
    );
    assert!(run.nothing_dispatched());
    assert!(run.bypass.is_empty(), "no decision was accepted");
}

/// PRESERVE: in a bucket that never had a folder (its folder rows are left in place, but `folders_ever` is clear) a
/// DELETE under `dir/` is decided by the product layer alone, exactly as a key outside every prefix: the same policy
/// reads and `ResolveRead`s, no owner answer, no pin, and the object deleted even though the folder would deny it.
#[test]
fn s47_folder_delete_a_bucket_with_no_folder_reads_and_deletes_as_before() {
    let no_folder = || {
        let mut d = delete_world(sd(&[(ALLOW, OI, READ, user())]), vec![put_by(None, OWNER)]);
        d.folders_ever.clear();
        d
    };
    let run = delete_run("p-s47del-nofolder", no_folder(), vec![del_owner("")]);
    assert_deleted(&run.answers[0], "a DELETE in a bucket with no folder");
    assert_eq!(run.deleted, vec![b"dir/k".to_vec()]);
    assert_eq!(
        *run.double.expected_requests.lock().unwrap(),
        vec![None],
        "no pin"
    );
    let flat = delete_run(
        "p-s47del-flat",
        no_folder(),
        vec![signed_query_at(
            "DELETE",
            NAME,
            "/own/k",
            "",
            &[],
            OWNER_KEY,
            SECRET,
            0,
        )],
    );
    assert_deleted(&flat.answers[0], "a DELETE of a key with no prefix");
    assert_eq!(
        (
            run.double.calls(double::READ_POLICY_STATE),
            run.double.calls(double::RESOLVE_READ)
        ),
        (
            flat.double.calls(double::READ_POLICY_STATE),
            flat.double.calls(double::RESOLVE_READ)
        ),
        "the same C2 calls"
    );
    assert!(
        run.accepted[0]
            .iter()
            .all(|(k, _)| !matches!(k, nv_stx_types::PolicyGuardKey::Folder { .. })),
        "no folder guard bound"
    );
}

/// The existence oracle (graded MAJOR by the XO) on DELETE: a caller denied by policy gets the same status and the same
/// error document for a key that does not exist and for a key another principal owns:
/// - the Windows layer's deny (B allowed by the bucket policy, the folder's only DELETE grant `CREATOR OWNER`): no object
///   is "Other", exactly as A's object is for B;
/// - the product layer's deny (B granted nothing to delete).
///
/// Neither reads the key before deciding, and neither deletes anything.
#[test]
fn s47_folder_delete_existence_a_missing_key_and_anothers_key_are_the_same_403() {
    let co = || sd(&[(ALLOW, OI, DELETE, creator_owner())]);
    let product_denied = |owners| creator_owner_world_of(co(), owners);
    for (what, exists, missing) in [
        (
            "the Windows layer's deny",
            delete_world(co(), vec![put_by(None, OWNER)]),
            missing_key(delete_world(co(), Vec::new())),
        ),
        (
            "the product layer's deny",
            product_denied(vec![put_by(None, OWNER)]),
            missing_key(product_denied(Vec::new())),
        ),
    ] {
        let e = delete_run("p-s47del-or-e", exists, vec![del_other("")]);
        let m = delete_run("p-s47del-or-m", missing, vec![del_other("")]);
        let (e0, m0) = (&e.answers[0], &m.answers[0]);
        assert_refused(e0, 403, "AccessDenied", what);
        assert_refused(m0, 403, "AccessDenied", what);
        assert_eq!(e0.code, m0.code, "{what}: the same code");
        assert_eq!(error_body(e0), error_body(m0), "{what}: the same document");
        assert_eq!(
            m.double.calls(double::RESOLVE_READ),
            0,
            "{what}: decided before any read"
        );
        assert!(e.nothing_dispatched() && m.nothing_dispatched(), "{what}");
    }
}

/// DeleteObjects under a folder: each entry is decided as its own DELETE, and a Windows deny is that entry's own
/// `AccessDenied` in the `DeleteResult`, never the whole request's, the first entry's included.
/// - DENY + ALLOW: the owner's `dir/k` (first), `free/k` (no folder) and `dir/j`, under a folder granting only
///   `FILE_READ_DATA`: 200, `dir/k` and `dir/j` `AccessDenied`, `free/k` deleted; storage got only `free/k`;
/// - ALLOW: the same batch under a folder granting `DELETE`: every key deleted;
/// - PRESERVE (the bucket gate): B, whose product decision denies, is refused 403 for the whole request, nothing
///   deleted.
#[test]
fn s47_folder_delete_delete_objects_answers_each_windows_deny_per_key_the_first_entry_included() {
    let body = b"<Delete><Object><Key>dir/k</Key></Object><Object><Key>free/k</Key></Object>\
<Object><Key>dir/j</Key></Object></Delete>"
        .to_vec();
    let md5 = content_md5(&body);
    let req = |akid: &str, secret: &str| {
        (
            delete_objects("own", akid, secret, &body, &md5),
            body.clone(),
        )
    };
    let doc = |a: &Answer| String::from_utf8(a.response.body.clone()).unwrap();
    let run = |tag: &str, canonical: Vec<u8>, akid: &str, secret: &str| {
        let d = Arc::new(delete_world(canonical, Vec::new()));
        let deleted = Arc::default();
        let a = exec_answers_bodies(tag, &d, &deleted, vec![req(akid, secret)]);
        let deleted = deleted.lock().unwrap().clone();
        (a, deleted)
    };
    let (a, deleted) = run(
        "p-s47dobj-mixed",
        sd(&[(ALLOW, OI, READ, user())]),
        OWNER_KEY,
        SECRET,
    );
    assert_eq!(
        (a[0].response.status, a[0].stage),
        (200, Stage::Served),
        "{:?} {}",
        a[0].code.name(),
        s3_code(&a[0])
    );
    let x = doc(&a[0]);
    assert!(
        x.contains("<Error><Key>dir/k</Key><Code>AccessDenied</Code>"),
        "{x}"
    );
    assert!(x.contains("<Deleted><Key>free/k</Key></Deleted>"), "{x}");
    assert!(
        x.contains("<Error><Key>dir/j</Key><Code>AccessDenied</Code>"),
        "{x}"
    );
    assert_eq!(deleted, vec![b"free/k".to_vec()], "only the allowed key");
    let (a, mut deleted) = run(
        "p-s47dobj-allow",
        sd(&[(ALLOW, OI, DELETE, user())]),
        OWNER_KEY,
        SECRET,
    );
    assert_eq!(a[0].response.status, 200, "{}", s3_code(&a[0]));
    let x = doc(&a[0]);
    for k in ["dir/k", "free/k", "dir/j"] {
        assert!(
            x.contains(&format!("<Deleted><Key>{k}</Key></Deleted>")),
            "{k}: {x}"
        );
    }
    deleted.sort();
    assert_eq!(
        deleted,
        vec![b"dir/j".to_vec(), b"dir/k".to_vec(), b"free/k".to_vec()]
    );
    // the bucket gate: B is granted nothing to delete by the product layer (creator_owner_world's policy: reads only)
    let d = Arc::new(creator_owner_world_of(
        sd(&[(ALLOW, OI, DELETE, acct(2002))]),
        Vec::new(),
    ));
    let deleted = Arc::default();
    let a = exec_answers_bodies(
        "p-s47dobj-gate",
        &d,
        &deleted,
        vec![req(OTHER_KEY, OTHER_SECRET)],
    );
    assert_eq!(
        (a[0].response.status, a[0].stage, a[0].code),
        (403, Stage::Authz, auz::AUZ_DENIED.into())
    );
    assert!(deleted.lock().unwrap().is_empty());
}

// --- S4.7 folder ACL slice B: PutObject, the CopyObject destination and CreateMultipartUpload under a folder (SEAM-14
// §3.10 L1501 [PROPOSED]: FILE_ADD_FILE on the parent for a new key, FILE_WRITE_DATA on the object for an overwrite),
// and the PUT pin (SEAM-08 PutTarget.expected_head, bit 25; SEAM-05 G3 HeadIs, IO_SELECTION_MOVED) ------------------

/// `FILE_WRITE_DATA`, which is `FILE_ADD_FILE` on a directory (MS-DTYP 2.4.3: one bit, 0x2).
const WRITE: u32 = 0x2;

/// [`creator_owner_world_of`] whose bucket policy also grants OTHER `s3:PutObject`, so the product layer allows every
/// PUT here (OWNER owns the bucket) and only the Windows layer tells the callers apart.
fn put_world(canonical: Vec<u8>, owners: Vec<double::OwnerRow>) -> Double {
    let mut d = creator_owner_world_of(canonical, owners);
    let other = nv_stx_types::id::PrincipalId::from_bytes(OTHER)
        .unwrap()
        .to_text();
    d.policy_document = Some(
        format!(
            r#"{{"version":"nv-stx-bucket-policy/1","statements":[{{"effect":"allow","principals":[{{"principal":"{other}"}}],"actions":["s3:GetObject","s3:GetObjectVersion","s3:PutObject"],"resources":[{{"prefix":""}}]}}]}}"#
        )
        .into_bytes(),
    );
    d
}

/// A PutObject of `own/dir/k` with `Expect: 100-continue` and a 5-byte body (never read: every answer here comes before
/// `Accepted`), signed for `akid`/`secret`.
fn put_as(akid: &str, secret: &str) -> Vec<u8> {
    signed_query_at(
        "PUT",
        NAME,
        "/own/dir/k",
        "",
        &[("content-length", "5"), ("expect", "100-continue")],
        akid,
        secret,
        0,
    )
}

fn put_owner() -> Vec<u8> {
    put_as(OWNER_KEY, SECRET)
}

fn put_other() -> Vec<u8> {
    put_as(OTHER_KEY, OTHER_SECRET)
}

/// `reqs` through one pipeline over a storage that answers each PutObject `Dispatch` with the next of `refusals` (past
/// them: [`ENDED`], "storage admitted it"); the answers, every `Dispatch` storage saw, and the double.
fn put_run(
    tag: &str,
    d: Double,
    refusals: Vec<(nv_stx_rpc::status::RpcStatus, ErrorCode)>,
    reqs: Vec<Vec<u8>>,
) -> (Vec<Answer>, Vec<PutSeen>, Arc<Double>) {
    let (a, seen, written, d) = put_through_storage(
        tag,
        d,
        refusals,
        1,
        reqs.into_iter().map(|r| (0, r)).collect(),
    );
    assert!(
        written.is_empty(),
        "no 100 Continue: {:?}",
        String::from_utf8_lossy(&written)
    );
    (a, seen, d)
}

/// The answer of a PUT storage admitted (the harness ends it with [`ENDED`]).
fn assert_put_dispatched(a: &Answer, what: &str) {
    assert_eq!(
        a.code,
        err::ERR_UNSUPPORTED,
        "ALLOW {what}: dispatched, got {} {:?} {}",
        a.response.status,
        a.code.name(),
        s3_code(a)
    );
}

fn pin_version(g: nv_stx_types::id::InternalGenerationId) -> Option<px_pin::ExpectedHead> {
    Some(px_pin::ExpectedHead::ExpectedGeneration(
        g.as_bytes().to_vec(),
    ))
}

/// A new key (no head) under a folder:
/// - ALLOW: `FILE_ADD_FILE` on the parent (the folder itself, an ACE that applies to it) lets the user put it; the
///   Dispatch is pinned to "no version" (`expected_none`), decided on reads #1 and #2 with no extra round trip;
/// - DENY: a folder granting the user only `FILE_READ_DATA` refuses it 403 `AccessDenied`, no Dispatch;
/// - DENY: on the allowing fixture, B (mapped, granted `s3:PutObject` by the bucket policy, not named by the ACE) is
///   refused 403, no Dispatch;
/// - DENY: an inherit-only ACE (it reaches the folder's children, never the folder) grants the parent nothing.
#[test]
fn s47_folder_put_a_new_key_needs_file_add_file_on_its_parent() {
    let (a, seen, d) = put_run(
        "p-s47put-new-allow",
        missing_key(put_world(sd(&[(ALLOW, CI, WRITE, user())]), Vec::new())),
        Vec::new(),
        vec![put_owner()],
    );
    assert_put_dispatched(&a[0], "a new key under FILE_ADD_FILE");
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].expected_head,
        Some(px_pin::ExpectedHead::ExpectedNone(true)),
        "pinned to no version"
    );
    assert_eq!(seen[0].reads, 2, "reads #1 and #2 only");
    assert_eq!(d.calls(double::READ_POLICY_STATE), 2, "no extra round trip");
    assert!(
        d.folder_requests
            .lock()
            .unwrap()
            .contains(&vec![b"dir/".to_vec()]),
        "read #2 named the key's chain"
    );
    for (what, canonical, req) in [
        (
            "FILE_READ_DATA only",
            sd(&[(ALLOW, OI | CI, READ, user())]),
            put_owner(),
        ),
        (
            "B, not named",
            sd(&[(ALLOW, CI, WRITE, user())]),
            put_other(),
        ),
        (
            "an inherit-only grant",
            sd(&[(ALLOW, CI | 0x08, WRITE, user())]),
            put_owner(),
        ),
    ] {
        let (a, seen, _) = put_run(
            "p-s47put-new-deny",
            missing_key(put_world(canonical, Vec::new())),
            Vec::new(),
            vec![req],
        );
        assert_refused(&a[0], 403, "AccessDenied", what);
        assert_eq!(a[0].code.error(), Some(auz::AUZ_DENIED), "{what}");
        assert!(seen.is_empty(), "{what}: no Dispatch");
    }
}

/// An overwrite (the key has a head) under a folder whose only write grant is `CREATOR OWNER: FILE_WRITE_DATA`,
/// object-inheritable:
/// - ALLOW: the owner A (who put the current version) overwrites it; the Dispatch is pinned to the version decided on;
/// - DENY: B (granted by the bucket policy, "Other" to the version) is refused 403 with no Dispatch;
/// - DENY: `FILE_ADD_FILE` on the parent alone (container-inheritable, so not on the object) does not let A overwrite;
/// - DENY: an existing key whose owner is not answered (no selection to pin) is refused, whatever the folder grants.
#[test]
fn s47_folder_put_an_overwrite_needs_file_write_data_with_creator_owner() {
    let (a, seen, _) = put_run(
        "p-s47put-over",
        put_world(
            sd(&[(ALLOW, OI, WRITE, creator_owner())]),
            vec![put_by(None, OWNER)],
        ),
        Vec::new(),
        vec![put_owner(), put_other()],
    );
    assert_put_dispatched(&a[0], "the owner's overwrite under CREATOR OWNER");
    assert_refused(&a[1], 403, "AccessDenied", "B's overwrite of A's version");
    assert_eq!(a[1].code.error(), Some(auz::AUZ_DENIED));
    assert_eq!(seen.len(), 1, "one Dispatch, the owner's: {seen:?}");
    assert_eq!(
        seen[0].expected_head,
        pin_version(double::golden_generation()),
        "pinned to the version decided on"
    );
    let (a, seen, _) = put_run(
        "p-s47put-over-parent",
        put_world(sd(&[(ALLOW, CI, WRITE, user())]), vec![put_by(None, OWNER)]),
        Vec::new(),
        vec![put_owner()],
    );
    assert_refused(
        &a[0],
        403,
        "AccessDenied",
        "an overwrite with FILE_ADD_FILE only",
    );
    assert!(seen.is_empty(), "no Dispatch");
    // DENY (fail closed): an existing key whose owner is not answered has no selection to pin, so it is never decided
    // under the folder, even for a user the folder grants FILE_WRITE_DATA outright
    let (a, seen, _) = put_run(
        "p-s47put-over-unknown",
        put_world(sd(&[(ALLOW, OI | CI, WRITE, user())]), Vec::new()),
        Vec::new(),
        vec![put_owner()],
    );
    assert_refused(&a[0], 403, "AccessDenied", "an overwrite with no selection");
    assert!(seen.is_empty(), "no Dispatch");
}

/// The PUT pin, under `CREATOR OWNER: FILE_WRITE_DATA`:
/// - DENY: storage's W6 finds the head moved off the pinned version (`IO_SELECTION_MOVED`: nothing published). The lb
///   decides once more on a fresh read #2 (A still owns the head: allowed) and does not send the PUT again (the body is
///   spent): 503 `ServiceUnavailable` with `IO_SELECTION_MOVED`, never 412; one Dispatch, one extra read;
/// - DENY: B's overwrite landed while A's PUT was in flight: the fresh decision finds B's version, so A is "Other" and
///   the answer is the refusal, 403 `AccessDenied`; still one Dispatch.
#[test]
fn s47_folder_put_pin_a_moved_head_publishes_nothing_redecides_once_then_503() {
    let moved = (
        nv_stx_rpc::status::RpcStatus::Failed,
        nv_stx_errors::io::IO_SELECTION_MOVED,
    );
    let world = || {
        put_world(
            sd(&[(ALLOW, OI, WRITE, creator_owner())]),
            vec![put_by(None, OWNER)],
        )
    };
    let (a, seen, d) = put_run("p-s47put-moved", world(), vec![moved], vec![put_owner()]);
    assert_refused(&a[0], 503, "ServiceUnavailable", "a moved head");
    assert_eq!(a[0].code, nv_stx_errors::io::IO_SELECTION_MOVED);
    assert_ne!(a[0].response.status, 412, "never PreconditionFailed");
    assert_eq!(seen.len(), 1, "never sent again: {seen:?}");
    assert_eq!(
        seen[0].expected_head,
        pin_version(double::golden_generation())
    );
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        2 + 2,
        "reads #1 and #2, then both once more, fresh"
    );
    let d = world();
    d.overwrites.lock().unwrap().push((pin_gen(0x94), OTHER));
    let (a, seen, _) = put_run("p-s47put-moved-other", d, vec![moved], vec![put_owner()]);
    assert_refused(&a[0], 403, "AccessDenied", "A after B's overwrite landed");
    assert_eq!(a[0].code.error(), Some(auz::AUZ_DENIED));
    assert_eq!(seen.len(), 1, "one Dispatch");
}

/// Bit 25 `exec.put-pin`, and the bucket with no folder:
/// - DENY: a folder decision on a session without bit 25 (an older storage) is refused 503 `AUZ_DEPENDENCY_UNAVAILABLE`
///   with no Dispatch: never sent unpinned;
/// - ALLOW: a bucket that never had a folder puts as before on the same session (no pin is needed), and with or
///   without the bit its PutTarget carries no field 9 or 10 and the same fields; two reads, one Dispatch.
#[test]
fn s47_folder_put_without_the_hello_bit_a_folder_put_refuses_and_a_no_folder_put_is_unpinned() {
    let mut d = put_world(sd(&[(ALLOW, CI, WRITE, user())]), vec![put_by(None, OWNER)]);
    d = missing_key(d);
    d.no_put_pin = true;
    let (a, seen, _) = put_run("p-s47put-nobit", d, Vec::new(), vec![put_owner()]);
    assert_eq!(
        (a[0].response.status, a[0].code),
        (503, nv_stx_errors::auz::AUZ_DEPENDENCY_UNAVAILABLE.into()),
        "DENY: {} {:?}",
        s3_code(&a[0]),
        a[0].code.name()
    );
    assert!(seen.is_empty(), "never sent unpinned");
    let mut runs = Vec::new();
    for no_bit in [true, false] {
        let mut d = put_world(sd(&[(ALLOW, CI, WRITE, user())]), vec![put_by(None, OWNER)]);
        d.folders_ever.clear();
        d.no_put_pin = no_bit;
        let (a, seen, d) = put_run("p-s47put-nofolder", d, Vec::new(), vec![put_owner()]);
        assert_put_dispatched(&a[0], "a PUT in a bucket with no folder");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].expected_head, None, "no pin field");
        assert_eq!(d.calls(double::READ_POLICY_STATE), 2);
        runs.push(seen[0].clone());
    }
    assert_eq!(
        (
            &runs[0].content_type,
            &runs[0].user_metadata,
            &runs[0].lock_token,
            &runs[0].guards
        ),
        (
            &runs[1].content_type,
            &runs[1].user_metadata,
            &runs[1].lock_token,
            &runs[1].guards
        ),
        "the same PutTarget with or without the bit"
    );
}

/// The CopyObject destination is decided as a PutObject is (its source reads `own/src`, outside any folder):
/// - DENY: a destination folder granting the user only `FILE_READ_DATA` refuses the copy 403 at the decision, before the
///   source is resolved (nothing read or written);
/// - ALLOW: `FILE_WRITE_DATA` on the object lets the same copy through: the source resolves once and the request reaches
///   the EXEC step (this harness's 503); the destination's read #2 named its chain.
#[test]
fn s47_folder_put_the_copy_destination_is_decided_as_a_put() {
    let copy = || copy_head(OWNER_KEY, SECRET, "/own/src", "/own/dir/k");
    let (a, d) = answers(
        "p-s47put-copy-deny",
        put_world(sd(&[(ALLOW, OI, READ, user())]), vec![put_by(None, OWNER)]),
        directory(NAME),
        true,
        vec![(NAME, copy())],
    );
    assert_refused(&a[0], 403, "AccessDenied", "a copy onto a write-denied key");
    assert_eq!(a[0].code.error(), Some(auz::AUZ_DENIED));
    assert_eq!(a[0].stage, Stage::Authz, "refused at the decision");
    assert_eq!(resolve_calls(&d), 0, "the source never resolves");
    let (a, d) = answers(
        "p-s47put-copy-allow",
        put_world(sd(&[(ALLOW, OI, WRITE, user())]), vec![put_by(None, OWNER)]),
        directory(NAME),
        true,
        vec![(NAME, copy())],
    );
    assert_authorized(&a[0], "a copy onto a key the user may write");
    assert_eq!(resolve_calls(&d), 1, "the source resolves once");
    assert!(
        d.folder_requests
            .lock()
            .unwrap()
            .contains(&vec![b"dir/".to_vec()]),
        "the destination's read #2 named its chain"
    );
}

/// CreateMultipartUpload is refused early by the same rights (advisory: the Complete is decided again, slice C):
/// - DENY: B's Create of a key A owns under `CREATOR OWNER: FILE_WRITE_DATA` is 403 at the decision;
/// - ALLOW: A's is authorized (it reaches the EXEC step: this harness's 503).
#[test]
fn s47_folder_put_create_multipart_upload_is_refused_early() {
    let cmu =
        |akid, secret| signed_query_at("POST", NAME, "/own/dir/k", "uploads", &[], akid, secret, 0);
    let (a, _) = answers(
        "p-s47put-cmu",
        put_world(
            sd(&[(ALLOW, OI, WRITE, creator_owner())]),
            vec![put_by(None, OWNER)],
        ),
        directory(NAME),
        true,
        vec![
            (NAME, cmu(OTHER_KEY, OTHER_SECRET)),
            (NAME, cmu(OWNER_KEY, SECRET)),
        ],
    );
    assert_refused(&a[0], 403, "AccessDenied", "B's Create under CREATOR OWNER");
    assert_eq!(a[0].code.error(), Some(auz::AUZ_DENIED));
    assert_eq!(a[0].stage, Stage::Authz);
    assert_authorized(&a[1], "A's Create");
}

/// (The SEAM-14 owner's ListParts ruling) A ListParts of `own/dir/k` takes the decision a PutObject of that key gets.
/// - DENY: under a folder that grants the owner only FILE_READ_DATA (no FILE_ADD_FILE for the new key), the owner's
///   ListParts is 403 `AccessDenied` before any ListParts reaches the metadata adapter;
/// - ALLOW: the folder grants FILE_ADD_FILE: the same ListParts is served, with one ListParts call;
/// - PRESERVE: in a bucket that never had a folder, a ListParts is served as before.
#[test]
fn s47_folder_list_parts_is_decided_as_a_put_of_its_key() {
    let parts = || {
        signed_query_at(
            "GET",
            NAME,
            "/own/dir/k",
            "uploadId=up_0123456789abcdefghjkmnpqrs",
            &[],
            OWNER_KEY,
            SECRET,
            0,
        )
    };
    let (a, d) = one(
        "p-s47lp-deny",
        missing_key(put_world(sd(&[(ALLOW, OI | CI, READ, user())]), Vec::new())),
        parts(),
    );
    assert_refused(&a, 403, "AccessDenied", "ListParts without FILE_ADD_FILE");
    assert_eq!(a.code.error(), Some(auz::AUZ_DENIED));
    assert_eq!(
        d.calls(double::LIST_PARTS),
        0,
        "refused before any ListParts"
    );

    let (a, d) = one(
        "p-s47lp-allow",
        missing_key(put_world(sd(&[(ALLOW, CI, WRITE, user())]), Vec::new())),
        parts(),
    );
    assert_eq!(
        (a.response.status, a.stage),
        (200, Stage::Served),
        "ListParts under FILE_ADD_FILE"
    );
    assert_eq!(d.calls(double::LIST_PARTS), 1);

    let (a, d) = one("p-s47lp-plain", world(), parts());
    assert_eq!(
        (a.response.status, a.stage),
        (200, Stage::Served),
        "PRESERVE: a bucket that never had a folder"
    );
    assert_eq!(d.calls(double::LIST_PARTS), 1);
}

/// DENY then ALLOW (S4.7 folder ACL; the SEAM-14 owner's multipart ruling, #2666 review L3): an UploadPart, an
/// UploadPartCopy's part write and an AbortMultipartUpload of `own/dir/k` each take the decision a PutObject of that key
/// gets. B, whom the folder refuses the key's write (CREATOR OWNER of A's version), is 403 on each with no part staged
/// and no Abort dispatched (never a part A's Complete would publish, never A's upload aborted); where the folder grants
/// B the write, each is dispatched to storage.
#[test]
fn s47_folder_upload_part_part_copy_and_abort_are_decided_as_a_put_of_their_key() {
    const UPLOAD: &str = "uploadId=up_0123456789abcdefghjkmnpqrs";
    let part = || {
        (
            signed_query_at(
                "PUT",
                NAME,
                "/own/dir/k",
                &format!("partNumber=1&{UPLOAD}"),
                &[("content-length", "5")],
                OTHER_KEY,
                OTHER_SECRET,
                0,
            ),
            b"hello".to_vec(),
        )
    };
    let part_copy = || {
        (
            part_copy_head(OTHER_KEY, OTHER_SECRET, "/own/src", "/own/dir/k", None),
            Vec::new(),
        )
    };
    let abort = || {
        (
            signed_query_at(
                "DELETE",
                NAME,
                "/own/dir/k",
                UPLOAD,
                &[],
                OTHER_KEY,
                OTHER_SECRET,
                0,
            ),
            Vec::new(),
        )
    };
    // the first Dispatch each sends: the part, the copy's source read (both decisions precede it; the scripted storage
    // ends the read, so the copy stops there), the Abort
    for (what, req, first) in [
        ("UploadPart", part(), MpuSeen::Part),
        ("UploadPartCopy", part_copy(), MpuSeen::Other),
        (
            "AbortMultipartUpload",
            abort(),
            MpuSeen::Upload(nv_stx_rpc::proto::exec::UPLOAD_OP_ABORT),
        ),
    ] {
        // B's bucket policy also grants the Abort (put_world's grants Get and Put only), so each 403 here is the folder's
        let world = |ace| {
            let mut d = put_world(sd(&[ace]), vec![put_by(None, OWNER)]);
            let doc = String::from_utf8(d.policy_document.take().unwrap()).unwrap();
            d.policy_document = Some(
                doc.replace(
                    r#""s3:PutObject""#,
                    r#""s3:PutObject","s3:AbortMultipartUpload""#,
                )
                .into_bytes(),
            );
            d
        };
        let (a, seen, _) = mpu_run(
            &format!("p-s47mpu-l3-deny-{what}"),
            world((ALLOW, OI, WRITE, creator_owner())),
            Vec::new(),
            vec![req.clone()],
        );
        assert_refused(&a[0], 403, "AccessDenied", &format!("B's {what}"));
        assert_eq!(a[0].code.error(), Some(auz::AUZ_DENIED), "{what}");
        assert!(
            seen.is_empty(),
            "DENY {what}: nothing dispatched (no part staged, no read, no Abort): {seen:?}"
        );

        let (a, seen, _) = mpu_run(
            &format!("p-s47mpu-l3-allow-{what}"),
            world((ALLOW, OI, WRITE, acct(2002))),
            Vec::new(),
            vec![req],
        );
        assert_ne!(a[0].response.status, 403, "ALLOW {what}");
        assert_eq!(seen, vec![first], "ALLOW {what}: dispatched");
    }
}

/// `d` whose key `own/dir/k` has a delete marker as its current version (SEAM-03 field 15 beside field 13), put by the
/// seeded owner, until an overwrite lands.
fn marker_head(mut d: Double) -> Double {
    d.head_marker = true;
    d
}

/// (The SEAM-14 owner's ruling, XO MAJOR) A key whose head is a delete marker does not visibly exist, so its PUT is a
/// creation (`FILE_ADD_FILE` on the parent, no owner), never an overwrite under the marker's owner. Under a folder whose
/// only write grant is `CREATOR OWNER: FILE_WRITE_DATA`, object-inheritable (what an overwrite by the owner needs):
/// - DENY: A, who left the marker, puts the key: 403 `AccessDenied`, no PutObject reaches storage;
/// - DENY: A's CreateMultipartUpload of the key is 403 at the decision (the same `Put` branch);
/// - PRESERVE: the same world with a live object of A's as the head: A's overwrite is still dispatched (so it is the
///   marker, and nothing else, that turns the decision into a creation).
#[test]
fn s47_folder_put_over_own_delete_marker_without_file_add_file_is_403() {
    let world = || {
        put_world(
            sd(&[(ALLOW, OI, WRITE, creator_owner())]),
            vec![put_by(None, OWNER)],
        )
    };
    let (a, seen, d) = put_run(
        "p-s47put-marker-deny",
        marker_head(world()),
        Vec::new(),
        vec![put_owner()],
    );
    assert_refused(
        &a[0],
        403,
        "AccessDenied",
        "A's PUT over A's own delete marker without FILE_ADD_FILE",
    );
    assert_eq!(a[0].code.error(), Some(auz::AUZ_DENIED));
    assert!(seen.is_empty(), "no PutObject Dispatch: {seen:?}");
    assert!(
        d.folder_requests
            .lock()
            .unwrap()
            .contains(&vec![b"dir/".to_vec()]),
        "read #2 named the key's chain"
    );
    let cmu = signed_query_at(
        "POST",
        NAME,
        "/own/dir/k",
        "uploads",
        &[],
        OWNER_KEY,
        SECRET,
        0,
    );
    let (a, _) = answers(
        "p-s47put-marker-cmu",
        marker_head(world()),
        directory(NAME),
        true,
        vec![(NAME, cmu)],
    );
    assert_refused(&a[0], 403, "AccessDenied", "A's Create over A's marker");
    assert_eq!(a[0].stage, Stage::Authz);
    // DENY: a direct FILE_WRITE_DATA for A on objects only (object-inheritable, so not on the parent), no CREATOR
    // OWNER: an overwrite would be granted, a creation is not
    let (a, seen, _) = put_run(
        "p-s47put-marker-deny-direct",
        marker_head(put_world(
            sd(&[(ALLOW, OI | 0x08, WRITE, user())]),
            vec![put_by(None, OWNER)],
        )),
        Vec::new(),
        vec![put_owner()],
    );
    assert_refused(
        &a[0],
        403,
        "AccessDenied",
        "A's PUT over a marker with object-only FILE_WRITE_DATA",
    );
    assert!(seen.is_empty(), "no PutObject Dispatch: {seen:?}");
    let (a, seen, _) = put_run(
        "p-s47put-marker-live",
        world(),
        Vec::new(),
        vec![put_owner()],
    );
    assert_put_dispatched(&a[0], "PRESERVE: A's overwrite of A's live object");
    assert_eq!(seen.len(), 1);
}

/// (The SEAM-14 owner's ruling, XO MAJOR) The other side: under a folder granting A `FILE_ADD_FILE`
/// (container-inheritable, so on the parent and not on any object), with B's delete marker as the key's head:
/// - ALLOW: A's PUT is a creation and is dispatched, its PutTarget pinned to the marker's generation (`expected_head`),
///   so an object recreated between decision and commit still moves the selection;
/// - DENY: B, who left the marker and holds no `FILE_ADD_FILE`, is refused 403 with no Dispatch;
/// - PRESERVE: with a live object of B's as the head, A's PUT is an overwrite and `FILE_ADD_FILE` alone does not
///   grant it (it still needs `FILE_WRITE_DATA` on the object).
#[test]
fn s47_folder_put_over_a_delete_marker_with_file_add_file_is_served_and_pinned() {
    let world = || put_world(sd(&[(ALLOW, CI, WRITE, user())]), vec![put_by(None, OTHER)]);
    let (a, seen, _) = put_run(
        "p-s47put-marker-allow",
        marker_head(world()),
        Vec::new(),
        vec![put_owner(), put_other()],
    );
    assert_put_dispatched(&a[0], "A's PUT over B's delete marker under FILE_ADD_FILE");
    assert_refused(
        &a[1],
        403,
        "AccessDenied",
        "B's PUT over B's own marker without FILE_ADD_FILE",
    );
    assert_eq!(a[1].code.error(), Some(auz::AUZ_DENIED));
    assert_eq!(seen.len(), 1, "one Dispatch, A's: {seen:?}");
    assert_eq!(
        seen[0].expected_head,
        pin_version(double::golden_generation()),
        "pinned to the marker's generation"
    );
    let (a, seen, _) = put_run(
        "p-s47put-marker-allow-live",
        world(),
        Vec::new(),
        vec![put_owner()],
    );
    assert_refused(
        &a[0],
        403,
        "AccessDenied",
        "PRESERVE: an overwrite of B's live object with FILE_ADD_FILE only",
    );
    assert!(seen.is_empty(), "no Dispatch");
}

/// DENY, no oracle: a caller denied a PUT gets the same status, code and error document (request IDs aside) whether
/// the key exists or not, and no Dispatch either way:
/// - by the Windows layer (`CREATOR OWNER: FILE_WRITE_DATA`; B is "Other" to A's version and to no version);
/// - by the product layer (a bucket policy granting B reads only).
#[test]
fn s47_folder_put_existence_a_missing_key_and_anothers_key_are_the_same_403() {
    for (what, world) in [
        (
            "the Windows layer",
            put_world as fn(Vec<u8>, Vec<double::OwnerRow>) -> Double,
        ),
        (
            "the product layer",
            creator_owner_world_of as fn(Vec<u8>, Vec<double::OwnerRow>) -> Double,
        ),
    ] {
        let canonical = || sd(&[(ALLOW, OI, WRITE, creator_owner())]);
        let (exists, seen, _) = put_run(
            "p-s47put-or-exists",
            world(canonical(), vec![put_by(None, OWNER)]),
            Vec::new(),
            vec![put_other()],
        );
        let (missing, missing_seen, _) = put_run(
            "p-s47put-or-missing",
            missing_key(world(canonical(), Vec::new())),
            Vec::new(),
            vec![put_other()],
        );
        assert_refused(&exists[0], 403, "AccessDenied", what);
        assert_refused(&missing[0], 403, "AccessDenied", what);
        assert_eq!(exists[0].code, missing[0].code, "{what}: the same code");
        assert_eq!(
            error_body(&exists[0]),
            error_body(&missing[0]),
            "{what}: the same document"
        );
        assert!(seen.is_empty() && missing_seen.is_empty(), "{what}");
    }
}

// --- S4.7 folder ACL slice B, multipart (the XO's ruling of 16 November 2026: a Complete that publishes with no folder
// decision is an authz MAJOR): CompleteMultipartUpload is decided afresh at Complete time, as a PutObject is, and
// pinned through SEAM-08 CompleteTarget.expected_head (fields 7/8, bit 25); the Create's decision never carries over ---

/// What the scripted storage saw of one EXEC `Dispatch`, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
enum MpuSeen {
    /// A multipart Create or Abort (`UploadTarget.op`).
    Upload(u32),
    /// An UploadPart (a staged part: never visible).
    Part,
    /// A CompleteMultipartUpload, with its `expected_head` and its `if_none_match_any` (S3 If-None-Match).
    Complete(Option<px_cpin::ExpectedHead>, bool),
    /// A PutObject (a publication).
    Put,
    /// Any other target (a copy's source read).
    Other,
}

impl MpuSeen {
    /// Whether this Dispatch could publish a version of the key.
    fn publishes(&self) -> bool {
        matches!(self, Self::Complete(..) | Self::Put)
    }
}

/// `reqs` (head, body) through one pipeline over an EXEC storage that records every `Dispatch` and answers each with
/// [`ENDED`] ("storage took it"), except the `n`th CompleteMultipartUpload, answered with the `n`th of `completes`;
/// each Complete first lands the next queued overwrite (another writer's PUT landing before its commit). Storage
/// offers bit 25 unless `Double::no_put_pin`.
fn mpu_run(
    tag: &str,
    d: Double,
    completes: Vec<(nv_stx_rpc::status::RpcStatus, ErrorCode)>,
    reqs: Vec<(Vec<u8>, Vec<u8>)>,
) -> (Vec<Answer>, Vec<MpuSeen>, Arc<Double>) {
    let (a, seen, _, d) = mpu_run_locked(tag, d, completes, reqs);
    (a, seen, d)
}

/// What storage received of one `Dispatch` for a writer lock (S5.12 step 2b): the target's `lock_token` (a multipart
/// step's or a PUT's; empty for none) and the capability's bytes.
type LockSeen = (Vec<u8>, Vec<u8>);

/// [`mpu_run`], also returning each `Dispatch`'s [`LockSeen`], in order.
fn mpu_run_locked(
    tag: &str,
    d: Double,
    completes: Vec<(nv_stx_rpc::status::RpcStatus, ErrorCode)>,
    reqs: Vec<(Vec<u8>, Vec<u8>)>,
) -> (Vec<Answer>, Vec<MpuSeen>, Vec<LockSeen>, Arc<Double>) {
    use nv_stx_rpc::proto::{self, exec as px};
    let d = Arc::new(d);
    let seen: Arc<std::sync::Mutex<Vec<MpuSeen>>> = Arc::default();
    let locks: Arc<std::sync::Mutex<Vec<LockSeen>>> = Arc::default();
    let (c, storage) = case(tag);
    let mut sc = Script::meta(&storage, Vec::new());
    sc.policy_state = true;
    sc.put_pin = !d.no_put_pin;
    sc.put_if_none_match = !d.no_put_inm;
    let (dd, log, lock_log) = (Arc::clone(&d), Arc::clone(&seen), Arc::clone(&locks));
    sc.responder = Some(Arc::new(
        move |m: &crate::session::tests::acceptor::MetaSeen, _| {
            let e = proto::Envelope::decode(m.envelope.as_slice()).expect("harness: an Envelope");
            if e.service != nv_stx_rpc::exec::service::EXEC {
                dd.record_envelope(&m.request_id, &m.trace);
                return dd.respond(m.method, &m.namespace, &m.body);
            }
            let refuse = |(status, code): (nv_stx_rpc::status::RpcStatus, ErrorCode)| {
                proto::ResponseEnvelope {
                    status: status.to_wire(),
                    error: Some(NvStxError::builder(code).build().to_status().into()),
                    required: None,
                    body: None,
                }
                .encode_to_vec()
            };
            let Some(proto::envelope::Body::Dispatch(x)) = &e.body else {
                return match &e.body {
                    Some(proto::envelope::Body::ReserveCredits(_)) => {
                        crate::session::tests::acceptor::golden_exec("response-credit-grant")
                    }
                    _ => refuse(ENDED),
                };
            };
            let mut log = log.lock().unwrap();
            let kind = x.target.as_ref().and_then(|t| t.kind.as_ref());
            let s = match kind {
                Some(px::target_identity::Kind::Upload(u)) => MpuSeen::Upload(u.op),
                Some(px::target_identity::Kind::Part(_)) => MpuSeen::Part,
                Some(px::target_identity::Kind::Complete(t)) => {
                    MpuSeen::Complete(t.expected_head.clone(), t.if_none_match_any)
                }
                Some(px::target_identity::Kind::Put(_)) => MpuSeen::Put,
                _ => MpuSeen::Other,
            };
            let lock_token = match kind {
                Some(px::target_identity::Kind::Upload(u)) => u.lock_token.clone(),
                Some(px::target_identity::Kind::Part(t)) => t.lock_token.clone(),
                Some(px::target_identity::Kind::Complete(t)) => t.lock_token.clone(),
                Some(px::target_identity::Kind::Put(t)) => t.lock_token.clone(),
                _ => Vec::new(),
            };
            lock_log
                .lock()
                .unwrap()
                .push((lock_token, x.capability.clone()));
            let nth_complete = log
                .iter()
                .filter(|s| matches!(s, MpuSeen::Complete(..)))
                .count();
            let is_complete = matches!(s, MpuSeen::Complete(..));
            log.push(s);
            if !is_complete {
                return refuse(ENDED);
            }
            {
                let mut queued = dd.overwrites.lock().unwrap();
                if !queued.is_empty() {
                    let (g, by) = queued.remove(0);
                    *dd.head.lock().unwrap() = (Some(g), Some(by));
                    *dd.missing.lock().unwrap() = false;
                }
            }
            refuse(completes.get(nth_complete).copied().unwrap_or(ENDED))
        },
    ));
    let (a, held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            let mut out = Vec::new();
            for (head, body) in reqs {
                let mut conn = tokio::io::join(body.as_slice(), Vec::new());
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                out.push(
                    Box::pin(p.answer(
                        &facts(NAME),
                        &head,
                        Root::unsampled(mint()),
                        deadline,
                        false,
                        &mut conn,
                    ))
                    .await,
                );
            }
            out
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    let seen = seen.lock().unwrap().clone();
    let locks = locks.lock().unwrap().clone();
    (a, seen, locks, d)
}

/// A CreateMultipartUpload of `own/dir/k` for `akid`/`secret`.
fn mpu_create(akid: &str, secret: &str) -> (Vec<u8>, Vec<u8>) {
    (
        signed_query_at("POST", NAME, "/own/dir/k", "uploads", &[], akid, secret, 0),
        Vec::new(),
    )
}

/// A CompleteMultipartUpload of `own/dir/k` listing one part, for `akid`/`secret`, with its body.
fn mpu_complete(akid: &str, secret: &str) -> (Vec<u8>, Vec<u8>) {
    let body = b"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"0123456789abcdef0123456789abcdef\"</ETag></Part></CompleteMultipartUpload>".to_vec();
    let len = body.len().to_string();
    (
        signed_query_at(
            "POST",
            NAME,
            "/own/dir/k",
            "uploadId=up_0123456789abcdefghjkmnpqrs",
            &[("content-length", len.as_str())],
            akid,
            secret,
            0,
        ),
        body,
    )
}

/// S5.12 step 2b (SEAM-06 §3.9 "Multipart on a held object"; SEAM-08 co-owner ruling, 20 November 2026) through the
/// pipeline and a scripted storage that records every `Dispatch` and answers it [`ENDED`] ("storage took it").
/// - ALLOW: the owner's CreateMultipartUpload, UploadPart and CompleteMultipartUpload presenting its signed
///   `x-nv-stx-lock-token` are each dispatched with the token's 210 bytes in the target's `lock_token`
///   (`UploadTarget` 7, `PartTarget` 8, `CompleteTarget` 10), and the step's capability carries the io bytes naming its
///   `lock_token_fp` (the length-prefixed `IoCapabilityFields`; the oracle is the fingerprint of the bytes sealed here),
///   as the PUT's (`the_holders_put_carries_its_token_and_the_io_fingerprint`).
/// - PRESERVE: each step without one is dispatched with an empty field and no io struct.
/// - DENY: a token of another namespace on each step is `400 InvalidArgument` (`LK_TOKEN_INVALID`) and is never
///   dispatched; an AbortMultipartUpload presenting the holder's token stays `501` (CP-021, owed) and is never
///   dispatched.
#[test]
fn the_holders_multipart_steps_carry_its_token_and_the_io_fingerprint() {
    use nv_stx_types::Cbe as _;
    use nv_stx_types::io_capability::IoCapabilityFields;
    const UP: &str = "uploadId=up_0123456789abcdefghjkmnpqrs";
    let token = super::sealed_lock_token(A);
    let text = token.to_text();
    let foreign = super::sealed_lock_token(B).to_text();
    let part = format!("partNumber=1&{UP}");
    let body = b"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"0123456789abcdef0123456789abcdef\"</ETag></Part></CompleteMultipartUpload>".to_vec();
    let len = body.len().to_string();
    let req = |method: &'static str, query: &str, extra: &[(&str, &str)], tok: Option<&str>| {
        let mut h = extra.to_vec();
        if let Some(t) = tok {
            h.push(("x-nv-stx-lock-token", t));
        }
        signed_query_at(method, NAME, "/own/k", query, &h, OWNER_KEY, SECRET, 0)
    };
    type Headers<'a> = &'a [(&'a str, &'a str)];
    let steps: [(&str, &'static str, &str, Headers<'_>, Vec<u8>); 3] = [
        ("Create", "POST", "uploads", &[], Vec::new()),
        (
            "UploadPart",
            "PUT",
            part.as_str(),
            &[("content-length", "5"), ("expect", "100-continue")],
            Vec::new(),
        ),
        (
            "Complete",
            "POST",
            UP,
            &[("content-length", len.as_str())],
            body.clone(),
        ),
    ];
    let mut reqs = Vec::new();
    for (_, method, query, extra, b) in &steps {
        reqs.push((req(method, query, extra, Some(&text)), b.clone()));
        reqs.push((req(method, query, extra, None), b.clone()));
        reqs.push((req(method, query, extra, Some(&foreign)), b.clone()));
    }
    reqs.push((req("DELETE", UP, &[], Some(&text)), Vec::new()));
    let (a, seen, locks, _) = mpu_run_locked("p-mpu-lock", world(), Vec::new(), reqs);
    let io = IoCapabilityFields {
        lock_token_fp: Some(nv_stx_locks::token::lock_token_fp(token.as_bytes())),
    }
    .to_cbe_vec();
    let mut prefixed = u16::try_from(io.len()).unwrap().to_be_bytes().to_vec();
    prefixed.extend_from_slice(&io);
    let holds = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    assert_eq!(
        seen,
        vec![
            MpuSeen::Upload(1),
            MpuSeen::Upload(1),
            MpuSeen::Part,
            MpuSeen::Part,
            MpuSeen::Complete(None, false),
            MpuSeen::Complete(None, false),
        ],
        "two dispatches a step (with and without the token); no foreign token, no Abort"
    );
    for (i, (what, ..)) in steps.iter().enumerate() {
        let (with, without, bad) = (&a[3 * i], &a[3 * i + 1], &a[3 * i + 2]);
        assert_put_dispatched(with, &format!("{what} with the holder's token"));
        assert_put_dispatched(without, &format!("{what} without a token"));
        assert_refused(
            bad,
            400,
            "InvalidArgument",
            &format!("{what}: a foreign token"),
        );
        assert_eq!(bad.code, nv_stx_errors::lk::LK_TOKEN_INVALID, "{what}");
        let (lock_with, cap_with) = &locks[2 * i];
        let (lock_without, cap_without) = &locks[2 * i + 1];
        assert_eq!(
            lock_with,
            &token.as_bytes().to_vec(),
            "ALLOW {what}: the field"
        );
        assert!(
            holds(cap_with, &prefixed),
            "ALLOW {what}: io names the fingerprint"
        );
        assert!(lock_without.is_empty(), "PRESERVE {what}: no token");
        assert!(
            !holds(cap_without, &io[..4]),
            "PRESERVE {what}: no io struct"
        );
    }
    assert_refused(&a[9], 501, "NotImplemented", "an Abort with the token");
    assert_eq!(a[9].code, s3_codes::S3_HEADER_UNSUPPORTED);
}

/// The Complete Dispatches storage saw, their pins in order.
fn completes_seen(seen: &[MpuSeen]) -> Vec<Option<px_cpin::ExpectedHead>> {
    seen.iter()
        .filter_map(|s| match s {
            MpuSeen::Complete(p, _) => Some(p.clone()),
            _ => None,
        })
        .collect()
}

/// The Complete Dispatches storage saw, their `if_none_match_any` (field 9) in order.
fn completes_inm(seen: &[MpuSeen]) -> Vec<bool> {
    seen.iter()
        .filter_map(|s| match s {
            MpuSeen::Complete(_, inm) => Some(*inm),
            _ => None,
        })
        .collect()
}

fn cpin_version(g: nv_stx_types::id::InternalGenerationId) -> Option<px_cpin::ExpectedHead> {
    Some(px_cpin::ExpectedHead::ExpectedGeneration(
        g.as_bytes().to_vec(),
    ))
}

/// Required (1) and (2), an overwrite: the owner A's Create is allowed under `CREATOR OWNER: FILE_WRITE_DATA`; then the
/// folder's ACL changes to read-only before A's Complete:
/// - DENY: the Complete is decided afresh on the new ACL and refused 403 `AccessDenied`; no Complete is dispatched,
///   so nothing is published (the Create's allow never carries over);
/// - ALLOW: with the ACL unchanged the same Complete is dispatched, pinned to the version decided on (field 7);
/// - DENY: B's Complete of A's version under the unchanged ACL is refused with no Complete Dispatch.
#[test]
fn s47_folder_put_complete_is_decided_afresh_and_an_overwrite_needs_file_write_data() {
    let co_write = || sd(&[(ALLOW, OI, WRITE, creator_owner())]);
    let mut d = put_world(co_write(), vec![put_by(None, OWNER)]);
    // reads #1/#2 are the Create's (calls 0 and 1); the Complete's (2 and 3) see write taken away
    d.refolder = Some((
        2,
        vec![row(b"dir/", 8, sd(&[(ALLOW, OI, READ, creator_owner())]))],
    ));
    let (a, seen, d) = mpu_run(
        "p-s47mpu-over-changed",
        d,
        Vec::new(),
        vec![
            mpu_create(OWNER_KEY, SECRET),
            mpu_complete(OWNER_KEY, SECRET),
        ],
    );
    assert_put_dispatched(&a[0], "A's Create under CREATOR OWNER: FILE_WRITE_DATA");
    assert_refused(
        &a[1],
        403,
        "AccessDenied",
        "A's Complete after write was taken away",
    );
    assert_eq!(a[1].code.error(), Some(auz::AUZ_DENIED));
    assert_eq!(seen, vec![MpuSeen::Upload(1)], "no Complete dispatched");
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        4,
        "the Complete read afresh"
    );
    let (a, seen, _) = mpu_run(
        "p-s47mpu-over-allow",
        put_world(co_write(), vec![put_by(None, OWNER)]),
        Vec::new(),
        vec![
            mpu_create(OWNER_KEY, SECRET),
            mpu_complete(OWNER_KEY, SECRET),
            mpu_complete(OTHER_KEY, OTHER_SECRET),
        ],
    );
    assert_put_dispatched(&a[0], "A's Create");
    assert_put_dispatched(&a[1], "A's Complete");
    assert_refused(&a[2], 403, "AccessDenied", "B's Complete of A's version");
    assert_eq!(
        completes_seen(&seen),
        vec![cpin_version(double::golden_generation())],
        "one Complete, A's, pinned to the version decided on"
    );
}

/// Required (1) and (2), a new key (no head): A's Create is allowed under `FILE_ADD_FILE` on the folder, which then
/// becomes read-only:
/// - DENY: the Complete is refused 403 at its own decision, no Complete dispatched;
/// - ALLOW: unchanged, the Complete is dispatched pinned to "no version" (field 8).
#[test]
fn s47_folder_put_complete_of_a_new_key_needs_file_add_file_at_complete_time() {
    let add = || sd(&[(ALLOW, CI, WRITE, user())]);
    let mut d = missing_key(put_world(add(), Vec::new()));
    d.refolder = Some((
        2,
        vec![row(b"dir/", 8, sd(&[(ALLOW, OI | CI, READ, user())]))],
    ));
    let (a, seen, _) = mpu_run(
        "p-s47mpu-new-changed",
        d,
        Vec::new(),
        vec![
            mpu_create(OWNER_KEY, SECRET),
            mpu_complete(OWNER_KEY, SECRET),
        ],
    );
    assert_put_dispatched(&a[0], "A's Create under FILE_ADD_FILE");
    assert_refused(
        &a[1],
        403,
        "AccessDenied",
        "A's Complete after FILE_ADD_FILE was taken away",
    );
    assert_eq!(seen, vec![MpuSeen::Upload(1)], "no Complete dispatched");
    let (a, seen, _) = mpu_run(
        "p-s47mpu-new-allow",
        missing_key(put_world(add(), Vec::new())),
        Vec::new(),
        vec![
            mpu_create(OWNER_KEY, SECRET),
            mpu_complete(OWNER_KEY, SECRET),
        ],
    );
    assert_put_dispatched(&a[1], "A's Complete of a new key");
    assert_eq!(
        completes_seen(&seen),
        vec![Some(px_cpin::ExpectedHead::ExpectedNone(true))]
    );
}

/// Required (3): an UploadPartCopy into a folder that refuses the caller's write never publishes. A part is staged,
/// never visible (SEAM-05 INV-IO-02); the only step that publishes it is the Complete, which is decided as the
/// destination: 403 with no Complete dispatched, and no Dispatch of the run can publish. ALLOW: under a folder granting
/// the write, the same sequence's Complete is dispatched.
#[test]
fn s47_folder_put_an_upload_part_copy_into_a_refused_folder_never_publishes() {
    let part_copy = || {
        (
            part_copy_head(OTHER_KEY, OTHER_SECRET, "/own/src", "/own/dir/k", None),
            Vec::new(),
        )
    };
    let reqs = || vec![part_copy(), mpu_complete(OTHER_KEY, OTHER_SECRET)];
    // B is "Other" to A's version: CREATOR OWNER grants B nothing
    let (a, seen, _) = mpu_run(
        "p-s47mpu-partcopy-deny",
        put_world(
            sd(&[(ALLOW, OI, WRITE, creator_owner())]),
            vec![put_by(None, OWNER)],
        ),
        Vec::new(),
        reqs(),
    );
    assert_refused(
        &a[1],
        403,
        "AccessDenied",
        "B's Complete of its copied part",
    );
    assert!(
        !seen.iter().any(MpuSeen::publishes),
        "nothing that publishes was dispatched: {seen:?}"
    );
    let (a, seen, _) = mpu_run(
        "p-s47mpu-partcopy-allow",
        put_world(
            sd(&[(ALLOW, OI, WRITE, acct(2002))]),
            vec![put_by(None, OWNER)],
        ),
        Vec::new(),
        reqs(),
    );
    assert_put_dispatched(&a[1], "B's Complete where B may write");
    assert_eq!(completes_seen(&seen).len(), 1);
}

/// The Complete pin:
/// - DENY: storage's Complete W6 finds the head moved (`IO_SELECTION_MOVED`, nothing published, the upload still open):
///   the lb decides once more on a fresh read (A still owns the head) and answers 503 `ServiceUnavailable`, never
///   412, without sending the Complete again;
/// - DENY: B's overwrite landed before A's commit: the fresh decision finds B's version and refuses 403;
/// - DENY: no bit 25 in a folder bucket: 503 `AUZ_DEPENDENCY_UNAVAILABLE`, no Complete dispatched (never unpinned);
/// - ALLOW: a bucket with no folder completes as before, with no pin field, with or without the bit.
#[test]
fn s47_folder_put_complete_pin_moved_head_and_hello_bit() {
    let moved = (
        nv_stx_rpc::status::RpcStatus::Failed,
        nv_stx_errors::io::IO_SELECTION_MOVED,
    );
    let world = || {
        put_world(
            sd(&[(ALLOW, OI, WRITE, creator_owner())]),
            vec![put_by(None, OWNER)],
        )
    };
    let (a, seen, d) = mpu_run(
        "p-s47mpu-moved",
        world(),
        vec![moved],
        vec![mpu_complete(OWNER_KEY, SECRET)],
    );
    assert_refused(&a[0], 503, "ServiceUnavailable", "a moved head at Complete");
    assert_eq!(a[0].code, nv_stx_errors::io::IO_SELECTION_MOVED);
    assert_eq!(completes_seen(&seen).len(), 1, "never sent again");
    assert_eq!(d.calls(double::READ_POLICY_STATE), 2 + 2);
    let d = world();
    d.overwrites.lock().unwrap().push((pin_gen(0x95), OTHER));
    let (a, seen, _) = mpu_run(
        "p-s47mpu-moved-other",
        d,
        vec![moved],
        vec![mpu_complete(OWNER_KEY, SECRET)],
    );
    assert_refused(
        &a[0],
        403,
        "AccessDenied",
        "A's Complete after B's overwrite",
    );
    assert_eq!(completes_seen(&seen).len(), 1);
    let mut d = world();
    d.no_put_pin = true;
    let (a, seen, _) = mpu_run(
        "p-s47mpu-nobit",
        d,
        Vec::new(),
        vec![mpu_complete(OWNER_KEY, SECRET)],
    );
    assert_eq!(
        (a[0].response.status, a[0].code),
        (503, nv_stx_errors::auz::AUZ_DEPENDENCY_UNAVAILABLE.into()),
        "DENY: {} {:?}",
        s3_code(&a[0]),
        a[0].code.name()
    );
    assert!(completes_seen(&seen).is_empty(), "never sent unpinned");
    for no_bit in [true, false] {
        let mut d = world();
        d.folders_ever.clear();
        d.no_put_pin = no_bit;
        let (a, seen, _) = mpu_run(
            "p-s47mpu-nofolder",
            d,
            Vec::new(),
            vec![mpu_complete(OWNER_KEY, SECRET)],
        );
        assert_put_dispatched(&a[0], "a Complete in a bucket with no folder");
        assert_eq!(completes_seen(&seen), vec![None], "no pin field");
    }
}

/// S3 If-None-Match (HELLO bit 26 `exec.put-if-none-match`) on PutObject and CompleteMultipartUpload, in a bucket with no
/// folder:
/// - DENY: `If-None-Match: *` on a session without bit 26 (an older storage) is 501 `NotImplemented`
///   (`S3_HEADER_UNSUPPORTED`, as before bit 26) with no Dispatch: never sent unconditional;
/// - ALLOW: with the bit, the PutTarget carries field 11 and the CompleteTarget field 9;
/// - PRESERVE: the same PUT and Complete without the header carry neither, on either session.
#[test]
fn s3_inm_put_and_complete_carry_if_none_match_and_an_unnegotiated_session_refuses_it() {
    let world = |no_bit: bool| {
        let mut d = put_world(
            sd(&[(ALLOW, OI, WRITE, creator_owner())]),
            vec![put_by(None, OWNER)],
        );
        d.folders_ever.clear();
        d.no_put_inm = no_bit;
        d
    };
    let inm_put = || {
        signed_query_at(
            "PUT",
            NAME,
            "/own/dir/k",
            "",
            &[
                ("content-length", "5"),
                ("expect", "100-continue"),
                ("if-none-match", "*"),
            ],
            OWNER_KEY,
            SECRET,
            0,
        )
    };
    let inm_complete = || {
        let (_, body) = mpu_complete(OWNER_KEY, SECRET);
        let len = body.len().to_string();
        (
            signed_query_at(
                "POST",
                NAME,
                "/own/dir/k",
                "uploadId=up_0123456789abcdefghjkmnpqrs",
                &[("content-length", len.as_str()), ("if-none-match", "*")],
                OWNER_KEY,
                SECRET,
                0,
            ),
            body,
        )
    };
    let unsupported = (501, nv_stx_errors::s3::S3_HEADER_UNSUPPORTED.into());
    // DENY: no bit 26
    let (a, seen, _) = put_run("p-inm-put-nobit", world(true), Vec::new(), vec![inm_put()]);
    assert_eq!(
        (a[0].response.status, a[0].code),
        unsupported,
        "PUT: {}",
        s3_code(&a[0])
    );
    assert!(seen.is_empty(), "a PUT never sent unconditional");
    let (a, seen, _) = mpu_run(
        "p-inm-mpu-nobit",
        world(true),
        Vec::new(),
        vec![inm_complete()],
    );
    assert_eq!(
        (a[0].response.status, a[0].code),
        unsupported,
        "Complete: {}",
        s3_code(&a[0])
    );
    assert!(
        completes_seen(&seen).is_empty(),
        "a Complete never sent unconditional"
    );
    // ALLOW: bit 26
    let (a, seen, _) = put_run("p-inm-put", world(false), Vec::new(), vec![inm_put()]);
    assert_put_dispatched(&a[0], "a PUT with If-None-Match: *");
    assert_eq!(seen.len(), 1);
    assert!(seen[0].if_none_match_any, "PutTarget field 11");
    let (a, seen, _) = mpu_run("p-inm-mpu", world(false), Vec::new(), vec![inm_complete()]);
    assert_put_dispatched(&a[0], "a Complete with If-None-Match: *");
    assert_eq!(completes_inm(&seen), vec![true], "CompleteTarget field 9");
    // PRESERVE: no header, either session
    for no_bit in [true, false] {
        let (a, seen, _) = put_run(
            "p-inm-put-none",
            world(no_bit),
            Vec::new(),
            vec![put_owner()],
        );
        assert_put_dispatched(&a[0], "a PUT without the header");
        assert!(!seen[0].if_none_match_any);
        let (a, seen, _) = mpu_run(
            "p-inm-mpu-none",
            world(no_bit),
            Vec::new(),
            vec![mpu_complete(OWNER_KEY, SECRET)],
        );
        assert_put_dispatched(&a[0], "a Complete without the header");
        assert_eq!(completes_inm(&seen), vec![false]);
    }
}

// --- S4.7 folder ACL slice C: ListObjects, ListObjectsV2 and ListObjectVersions in a folder bucket ------------------

/// `FILE_LIST_DIRECTORY` (MS-DTYP: the bit of `FILE_READ_DATA` on a directory).
const LIST_DIR: u32 = 1;

/// A listing of bucket `own` by the owner, with this (sorted) query.
fn list_q(query: &str) -> Vec<u8> {
    signed_query_at("GET", NAME, "/own", query, &[], OWNER_KEY, SECRET, 0)
}

/// The folder bucket `own` (gate open, the owner mapped to [`user`]) with these folder rows; `listed`: ListObjects
/// answers one object.
fn list_world(rows: Vec<double::FolderRow>, listed: bool) -> Double {
    let mut d = folder_world(sd(&[]), true);
    d.folders = rows;
    d.list_entry = listed;
    d
}

/// The registered message of `S3_FOLDER_LIST_UNSUPPORTED`, as the `<Message>` element carries it.
fn folder_list_message(a: &Answer) -> String {
    message(a).replace("&quot;", "\"")
}

/// DENY (the XO's slice C ruling): in a bucket with folder security, every listing that is not one container's is
/// refused before any ListObjects, 400 `InvalidRequest` carrying the registered message (never a bare AccessDenied):
/// a recursive ListObjectsV2 at the root, one under a folder with no delimiter, a delimiter "/" listing of a prefix not
/// ending in "/", another delimiter, and ListObjectVersions and ListObjects v1 with no delimiter. The bucket's folders
/// grant the owner everything, so nothing but the rule refuses. A product deny still stands first: another principal's
/// recursive listing is 403 AccessDenied.
#[test]
fn s47_folder_list_a_recursive_root_listing_in_a_folder_bucket_is_refused_with_its_message() {
    let open = sd(&[(ALLOW, OI | CI, 0x001F_01FF, user())]);
    let queries = [
        "list-type=2",
        "list-type=2&prefix=dir%2F",
        "delimiter=%2F&list-type=2&prefix=dir",
        "delimiter=-&list-type=2&prefix=dir%2F",
        "versions",
        "prefix=dir%2F",
    ];
    let reqs = queries.iter().map(|q| (NAME, list_q(q))).collect();
    let (a, d) = answers(
        "p-s47-list-recursive",
        list_world(vec![row(b"dir/", 7, open)], true),
        directory(NAME),
        true,
        reqs,
    );
    let want = "Recursive or non-delimiter listing is not yet supported in a bucket with folder security; list with \
                delimiter \"/\"";
    for (q, a) in queries.iter().zip(&a) {
        assert_refused(a, 400, "InvalidRequest", q);
        assert_eq!(
            a.code.error(),
            Some(nv_stx_errors::s3::S3_FOLDER_LIST_UNSUPPORTED),
            "{q}"
        );
        assert_eq!(folder_list_message(a), want, "{q}: the clear message");
    }
    assert_eq!(
        d.calls(double::LIST_OBJECTS),
        0,
        "refused before any listing"
    );
    // a recursive listing sends no container ask: nothing to read at a recursive prefix
    assert!(
        d.container_requests.lock().unwrap().iter().all(|c| !c),
        "no field 9 on a recursive listing"
    );
    // the product deny first: another principal's recursive listing is the evaluator's 403, not the folder refusal
    let other = signed_query_at(
        "GET",
        NAME,
        "/own",
        "list-type=2",
        &[],
        OTHER_KEY,
        OTHER_SECRET,
        0,
    );
    let (a, _) = one(
        "p-s47-list-recursive-product",
        list_world(vec![], true),
        other,
    );
    assert_refused(&a, 403, "AccessDenied", "the product deny stands first");
    assert_eq!(a.code.error(), Some(auz::AUZ_DENIED));
}

/// DENY: a delimiter "/" listing of `dir/`, whose descriptor denies the owner `FILE_LIST_DIRECTORY` container-
/// inheritably, is refused 403 AccessDenied (the evaluator's rendering) before any ListObjects, and so is its subfolder
/// `dir/sub/` (no record of its own: `dir/`'s at level 1). ALLOW on the same bucket: with the grant instead, both list
/// and are served, the decision binds `dir/`'s guard at its generation, and read #2 carried the container ask (field
/// 9) of each listed prefix, the prefix itself included, while read #1 named none. The root of the folder bucket (an
/// empty prefix, where no folder record can exist) is decided by the product layer alone, and lists.
#[test]
fn s47_folder_list_a_folder_denying_file_list_directory_is_refused_and_a_grant_lists() {
    let dir_q = "delimiter=%2F&list-type=2&prefix=dir%2F";
    let sub_q = "delimiter=%2F&list-type=2&prefix=dir%2Fsub%2F";
    let denies = sd(&[
        (DENY, CI, LIST_DIR, user()),
        (ALLOW, OI | CI, 0x001F_01FF, user()),
    ]);
    let (a, d) = answers(
        "p-s47-list-deny",
        list_world(vec![row(b"dir/", 7, denies)], true),
        directory(NAME),
        true,
        vec![(NAME, list_q(dir_q)), (NAME, list_q(sub_q))],
    );
    for (what, a) in [("dir/", &a[0]), ("dir/sub/", &a[1])] {
        assert_refused(a, 403, "AccessDenied", what);
        assert_eq!(a.code.error(), Some(auz::AUZ_DENIED), "{what}");
    }
    assert_eq!(d.calls(double::LIST_OBJECTS), 0, "nothing listed");

    let grants = sd(&[(ALLOW, CI, LIST_DIR, user())]);
    let (a, d, p) = answers_probed(
        "p-s47-list-allow",
        list_world(vec![row(b"dir/", 7, grants)], true),
        directory(NAME),
        true,
        vec![
            (NAME, list_q(dir_q)),
            (NAME, list_q(sub_q)),
            (NAME, list_q("delimiter=%2F&list-type=2")),
        ],
    );
    assert!(p.authorities > 0, "the probe built an authority");
    for (what, a) in [("dir/", &a[0]), ("dir/sub/", &a[1]), ("the root", &a[2])] {
        let body = String::from_utf8(a.response.body.clone()).unwrap();
        assert_eq!(
            (a.response.status, a.stage),
            (200, Stage::Served),
            "ALLOW {what}: {body}"
        );
        assert!(
            body.contains(&format!("<Key>{}</Key>", double::LIST_ENTRY_KEY)),
            "{what} lists: {body}"
        );
    }
    assert_eq!(d.calls(double::LIST_OBJECTS), 3);
    for (i, pairs) in p.accepted.iter().take(2).enumerate() {
        assert!(
            pairs.contains(&(dir_guard(), 7)),
            "listing {i} binds the folder at its guard generation: {pairs:?}"
        );
    }
    assert!(
        !p.accepted[2]
            .iter()
            .any(|(k, _)| matches!(k, nv_stx_types::PolicyGuardKey::Folder { .. })),
        "the root binds no folder"
    );
    // reads #1 and #2 of each listing: read #2 asked the listed prefix's own chain, with field 9
    let sent = d.folder_requests.lock().unwrap().clone();
    let containers = d.container_requests.lock().unwrap().clone();
    assert_eq!(
        sent,
        vec![
            vec![],
            vec![b"dir/".to_vec()],
            vec![],
            vec![b"dir/".to_vec(), b"dir/sub/".to_vec()],
            vec![],
            vec![],
        ]
    );
    assert_eq!(containers, vec![false, true, false, true, false, false]);
}

/// ALLOW (the SEAM-03 owner's ruling): the listed prefix's OWN folder row decides, over its ancestor's. `dir/` denies the
/// owner `FILE_LIST_DIRECTORY` container-inheritably; `dir/sub/` has its own record granting it (not inheritable). A
/// delimiter listing of `dir/sub/` lists (its own row, level 0) and binds both folders; one of `dir/` is still refused.
#[test]
fn s47_folder_list_the_listed_prefixs_own_row_is_chosen_over_its_ancestors() {
    let parent = sd(&[(DENY, CI, LIST_DIR, user())]);
    let own = sd(&[(ALLOW, 0, LIST_DIR, user())]);
    let (a, d, p) = answers_probed(
        "p-s47-list-own",
        list_world(
            vec![row(b"dir/", 7, parent), row(b"dir/sub/", 9, own)],
            true,
        ),
        directory(NAME),
        true,
        vec![
            (
                NAME,
                list_q("delimiter=%2F&list-type=2&prefix=dir%2Fsub%2F"),
            ),
            (NAME, list_q("delimiter=%2F&list-type=2&prefix=dir%2F")),
        ],
    );
    assert!(p.authorities > 0, "the probe built an authority");
    assert_eq!(
        (a[0].response.status, a[0].stage),
        (200, Stage::Served),
        "ALLOW the listed prefix's own row"
    );
    assert_refused(&a[1], 403, "AccessDenied", "the parent's own deny");
    let sub_guard = nv_stx_types::PolicyGuardKey::Folder {
        bucket: own_id(),
        prefix: nv_stx_types::FolderPrefix::new(b"dir/sub/").unwrap(),
    };
    assert!(
        p.accepted[0].contains(&(dir_guard(), 7)) && p.accepted[0].contains(&(sub_guard, 9)),
        "both Present folders are bound: {:?}",
        p.accepted[0]
    );
    assert_eq!(d.calls(double::LIST_OBJECTS), 1);
}

/// PRESERVE: a bucket that never had a folder lists exactly as before slice C. A recursive ListObjectsV2, a recursive
/// ListObjectVersions and a delimiter listing under a prefix are all served, and no `ReadPolicyState` carries a chain or
/// field 9 (read #1 found no folder, so read #2 sent no container ask).
#[test]
fn s47_folder_list_a_bucket_that_never_had_a_folder_lists_recursively_as_before() {
    let mut d = world();
    d.list_entry = true;
    let (a, d, p) = answers_probed(
        "p-s47-list-never",
        d,
        directory(NAME),
        true,
        vec![
            (NAME, list_q("list-type=2")),
            (NAME, list_q("versions")),
            (NAME, list_q("delimiter=%2F&list-type=2&prefix=dir%2F")),
        ],
    );
    assert!(p.authorities > 0, "the probe built an authority");
    for (i, a) in a.iter().enumerate() {
        assert_eq!(
            (a.response.status, a.stage),
            (200, Stage::Served),
            "PRESERVE listing {i}"
        );
    }
    assert!(
        d.folder_requests.lock().unwrap().iter().all(Vec::is_empty),
        "no chain sent"
    );
    assert!(
        d.container_requests.lock().unwrap().iter().all(|c| !c),
        "no field 9 sent"
    );
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        6,
        "two reads per listing, as before"
    );
}

/// (Slice C review H1) ListMultipartUploads takes no delimiter, so it lists upload keys across every folder.
/// - DENY: in a folder bucket whose folders grant the owner everything, the owner's `GET /?uploads` is refused 400
///   `S3_FOLDER_LIST_UNSUPPORTED` before any ListUploads, as a recursive ListObjects is.
/// - ALLOW: in a bucket that never had a folder, the same request is served, with one ListUploads.
#[test]
fn s47_folder_list_multipart_uploads_in_a_folder_bucket_is_refused_and_lists_without_folders() {
    let open = sd(&[(ALLOW, OI | CI, 0x001F_01FF, user())]);
    let (a, d) = one(
        "p-s47-list-uploads-deny",
        list_world(vec![row(b"dir/", 7, open)], true),
        list_q("uploads"),
    );
    assert_refused(&a, 400, "InvalidRequest", "uploads in a folder bucket");
    assert_eq!(
        a.code.error(),
        Some(nv_stx_errors::s3::S3_FOLDER_LIST_UNSUPPORTED)
    );
    assert_eq!(
        d.calls(double::LIST_UPLOADS),
        0,
        "refused before any listing"
    );

    let (a, d) = one("p-s47-list-uploads-allow", world(), list_q("uploads"));
    assert_eq!(
        (a.response.status, a.stage),
        (200, Stage::Served),
        "PRESERVE: a bucket that never had a folder lists its uploads"
    );
    assert_eq!(d.calls(double::LIST_UPLOADS), 1);
}

/// Existence (SEAM-14): a caller denied a folder listing gets the same answer, byte for byte, whether or not the listed
/// folder has a record of its own (here one with the same deny) and whether or not objects exist under it, and the same
/// as the product deny of another principal: 403 AccessDenied, decided before any ListObjects, so nothing about the
/// folder's contents reaches the response.
#[test]
fn s47_folder_list_a_denied_caller_learns_nothing_of_the_folder_or_its_objects() {
    let q = "delimiter=%2F&list-type=2&prefix=dir%2Fsub%2F";
    let denies = || sd(&[(DENY, CI, LIST_DIR, user())]);
    let mut outs = Vec::new();
    for (tag, rows, listed) in [
        ("p-s47-list-ex-none", vec![row(b"dir/", 7, denies())], false),
        (
            "p-s47-list-ex-objects",
            vec![row(b"dir/", 7, denies())],
            true,
        ),
        (
            "p-s47-list-ex-folder",
            vec![row(b"dir/", 7, denies()), row(b"dir/sub/", 9, denies())],
            true,
        ),
    ] {
        let (a, d) = one(tag, list_world(rows, listed), list_q(q));
        assert_refused(&a, 403, "AccessDenied", tag);
        assert_eq!(d.calls(double::LIST_OBJECTS), 0, "{tag}: nothing listed");
        outs.push(masked(&a));
    }
    assert!(outs.windows(2).all(|w| w[0] == w[1]), "the same bytes");
    let other = signed_query_at("GET", NAME, "/own", q, &[], OTHER_KEY, OTHER_SECRET, 0);
    let (product, _) = one("p-s47-list-ex-product", list_world(vec![], true), other);
    assert_refused(&product, 403, "AccessDenied", "the product deny");
    assert_eq!(
        masked(&product),
        outs[0],
        "the same AccessDenied as the product's"
    );
}
