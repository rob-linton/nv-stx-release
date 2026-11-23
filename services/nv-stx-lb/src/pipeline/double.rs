//! A storage double for the S3 front end's tests (P5-3d-2): it answers the lb's C2 META requests the way a CP-019
//! broker would, keyed by the envelope's namespace, with every body encoded by SEAM-03's own `wire::encode_*` over values
//! built here (or over SEAM-03's golden `md-lb-adapter` answers), never by the lb. Shared by path with
//! `tests/lb_ready.rs`, so it names only external crates.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    dead_code,
    reason = "test double; each harness uses part of it"
)]

use std::path::Path;
use std::sync::Mutex;

use nv_stx_errors::{ErrorCode, NvStxError};
use nv_stx_metadata::lb_adapter::{
    CallerSidMapping, CredentialAnswer, FolderAnswer, FolderDescriptor, FolderRead, GuardRead,
    ListBucketsAnswer, ListedBucket, MembershipFact, PolicyStateAnswer, SidRowState, SigningKey,
    wire,
};
use nv_stx_rpc::proto;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{BucketId, CredentialId, NamespaceId, PrincipalId};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use nv_stx_types::profile::Selection;
use nv_stx_types::{CredentialRef, PolicyGuardKey};
use prost::Message as _;

/// The META methods (SEAM-08 §3.28). `ResolveRead`: the relay's first call for an authorized GET (#735).
pub(crate) const RESOLVE_READ: u32 = 1;
/// `LookupCredential`.
pub(crate) const LOOKUP_CREDENTIAL: u32 = 4;
/// `ReadPolicyState`.
pub(crate) const READ_POLICY_STATE: u32 = 8;
/// (S4.20) `AppendMeterCheckpoint`.
pub(crate) const APPEND_METER_CHECKPOINT: u32 = 7;
/// (S4.21 5b-2b) `OwnMeterProducer` (15; 14 is S6.23 M5a's `ReadClusterMembership`).
pub(crate) const OWN_METER_PRODUCER: u32 = 15;
/// `ListObjects`: the call of an authorized ListObjectsV2 (XO ruling R1).
pub(crate) const LIST_OBJECTS: u32 = 10;
/// `ListBuckets`: the call of an authorized ListBuckets (bucket ops PR2a).
pub(crate) const LIST_BUCKETS: u32 = 11;
/// The creation time every listed bucket answers (2026-11-06T00:00:00.000Z).
pub(crate) const CREATED_AT_NS: i64 = 1_793_923_200_000_000_000;
pub(crate) const LIST_UPLOADS: u32 = 12;
pub(crate) const LIST_PARTS: u32 = 13;

/// One recorded `ListObjects` request: its (`start_after`, `continuation`).
pub(crate) type ListRequest = (Vec<u8>, Option<Vec<u8>>);

/// (S4.21 5b-2b) One scripted `OwnMeterProducer` answer: a producer (id bytes, index) or a refusal code.
pub(crate) type OwnAnswer = Result<([u8; 16], u16), ErrorCode>;

/// A credential's state at the double.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CredState {
    /// Granted.
    Active,
    /// `AUZ_CREDENTIAL_UNKNOWN`.
    Unknown,
    /// `AUZ_CREDENTIAL_REVOKED`.
    Revoked,
}

/// One access key.
#[derive(Clone, Debug)]
pub(crate) struct Cred {
    pub(crate) akid: String,
    pub(crate) secret: String,
    pub(crate) principal: [u8; 16],
    pub(crate) namespace: [u8; 16],
    pub(crate) state: CredState,
}

/// The authorization selection the namespace view answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sel {
    /// Explicit `none`: owner-only.
    None,
    /// A selected provider (SEAM-03's golden provider view).
    Provider,
    /// The view (wire field 6) left out of the answer.
    Missing,
    /// WP-D0-17: [`cp018_release`], the release the tests admit the linked CP-018 under.
    Cp018,
}

/// WP-D0-17: the provider release the pipeline tests admit the linked CP-018 under (never the golden provider view's,
/// which stays an unadmitted selection).
pub(crate) fn cp018_release() -> nv_stx_types::profile::ProviderRef {
    nv_stx_types::profile::ProviderRef {
        package: nv_stx_types::id::PackageId::from_bytes([0x18; 16]).expect("package"),
        release: nv_stx_types::id::ReleaseId::from_bytes([0x19; 16]).expect("release"),
        release_digest: nv_stx_types::ArtifactDigest([0x1a; 32]),
    }
}

/// The double's state.
pub(crate) struct Double {
    /// Its access keys.
    pub(crate) creds: Vec<Cred>,
    /// Its buckets: (namespace, name, owner).
    pub(crate) buckets: Vec<([u8; 16], Vec<u8>, [u8; 16])>,
    /// The authorization selection of every namespace.
    pub(crate) selection: Sel,
    /// The codes the first `ReadPolicyState` calls answer, in order; the later ones answer OK.
    pub(crate) policy_codes: Vec<ErrorCode>,
    /// After a mismatch: the answers to the later lookups of an access key, in order (a rotated secret, or a refusal).
    pub(crate) later: Mutex<Vec<(String, Result<String, ErrorCode>)>>,
    /// The credential restrictions its grants carry: (access key, bucket IDs, action texts); a key not listed is
    /// unrestricted (`None`).
    pub(crate) restrictions: Vec<(String, Vec<[u8; 16]>, Vec<String>)>,
    /// The restrictions its grants carry after a `later` secret was answered (a rotation): (access key, bucket IDs,
    /// action texts); a key not listed keeps its entry of `restrictions`.
    pub(crate) later_restrictions: Vec<(String, Vec<[u8; 16]>, Vec<String>)>,
    /// A broken peer: every credential answer names this namespace instead of the key's own (the lookup is still
    /// keyed by the envelope's namespace).
    pub(crate) answer_namespace: Option<[u8; 16]>,
    /// With `answer_namespace`: only the first this many credential answers name it, and the later ones are the key's
    /// own again (the peer repaired); `None`: every answer.
    pub(crate) answer_namespace_lookups: Option<usize>,
    /// A broken peer: every credential answer carries a 31-byte `k_signing` (outside its SEAM-03 shape).
    pub(crate) short_key: bool,
    /// What it saw: (method, namespace) per request.
    pub(crate) seen: Mutex<Vec<(u32, Vec<u8>)>>,
    /// (S4.20) Every `AppendMeterCheckpoint` request body (method 7), exactly as it arrived; each is answered
    /// `Committed` at order 1, 2, ... in arrival order.
    pub(crate) meter_bodies: Mutex<Vec<Vec<u8>>>,
    /// (S4.21 5b-2b) What the `OwnMeterProducer` requests (method 15) answer, in order: a producer (id bytes, index)
    /// or a refusal code; with none left, `BIL_EVIDENCE_REJECTED` (CP-019's answer to an lb not assigned yet).
    pub(crate) own_answers: Mutex<Vec<OwnAnswer>>,
    /// (S4.21 5b-2b) The producer IDs whose `AppendMeterCheckpoint` is answered `BIL_EVIDENCE_REJECTED` (a superseded
    /// producer CP-019's acceptance no longer maps); the body is captured either way.
    pub(crate) meter_refused: Mutex<Vec<[u8; 16]>>,
    /// (P5-3d-3a) Bucket IDs by name, over [`bucket_id`] (the stripe oracle's bucket IDs).
    pub(crate) ids: Vec<(Vec<u8>, [u8; 16])>,
    /// (P5-3d-3a) What the `n`th `ReadPolicyState` (0-based, failed ones counted) answers differently.
    pub(crate) tweaks: Vec<(usize, Tweak)>,
    /// (P5-3d-3a) The generation the `Credential(c)` guard is answered at.
    pub(crate) credential_generation: u64,
    /// (P5-3d-3a) The generation `LookupCredential` answers (the grant's, so the evidence's).
    pub(crate) answer_generation: u64,
    /// (SEAM-03 0.32) The membership every credential answer carries (field 9).
    pub(crate) membership: MembershipFact,
    /// (SEAM-03 0.32) The generation the `PrincipalMirror(p)` guard is answered at; every credential answer's field 10
    /// is 1, so anything else is a mirror that moved since the facts were read.
    pub(crate) mirror_generation: u64,
    /// (P5-3d-3a) The guard keys of every `ReadPolicyState`, in order.
    pub(crate) policy_keys: Mutex<Vec<Vec<PolicyGuardKey>>>,
    /// (P5-3d-3a) Every envelope's (`ids.request_id`, `trace`), as the acceptor decoded them.
    pub(crate) envelopes: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
    /// What the first `ResolveRead` calls answer, in order, framed as storage frames a META failure
    /// ([`refusal`]); the later ones answer `ERR_DEPENDENCY_UNAVAILABLE`.
    pub(crate) resolve_codes: Mutex<Vec<ErrorCode>>,
    /// (bucket ops PR2b) The namespace owner every `ReadPolicyState` answers instead of the golden answer's; `None`
    /// keeps the golden one.
    pub(crate) namespace_owner: Option<Option<[u8; 16]>>,
    /// (S4.7 slice 3) The NamespaceRoleBinding `0x43` bodies every `ReadPolicyState` of a namespace answers (field 11),
    /// as (namespace, body); CP-019 answers only the caller's own, so this double may answer more and the lb must still
    /// count only the caller's.
    pub(crate) role_bindings: Vec<(
        [u8; 16],
        nv_stx_metadata::records::role_binding::NamespaceRoleBinding,
    )>,
    /// `ResolveRead` answers [`resolved_plan`] (a released 5-byte version); otherwise the availability failure.
    pub(crate) serves_plan: bool,
    /// With `serves_plan`: `Some(true)`, the plan's version stores [`PLAN_CONTENT_TYPE`] and [`PLAN_USER_METADATA`];
    /// `Some(false)`, it stores neither; `None`, the golden plan's own.
    pub(crate) plan_metadata: Option<bool>,
    /// D503: with `serves_plan`, the plan names no holder (its pages carry no candidate: an inline version, which any
    /// storage serves).
    pub(crate) plan_holderless: bool,
    /// S4.32 S3: with `serves_plan`, page 0's candidates are these holders, in this order (`None`: the golden plan's).
    pub(crate) plan_holders: Option<Vec<nv_stx_types::topology::InstanceRef>>,
    /// With `serves_plan` (S4.6 slice 2): every `ResolveRead` answers the golden delete-marker plan.
    pub(crate) serves_marker: bool,
    /// (S3.5 slice 3a) With `serves_plan`: the version is a derived one (the plan carries `lineage_ref`); a request that
    /// is not `lineage_aware` is refused `EXT_LINEAGE_DENIED`, as CP-019 refuses it.
    pub(crate) plan_lineage: bool,
    /// (S3.5 slice 3a) With `serves_plan`: the version holds zero bytes.
    pub(crate) plan_empty: bool,
    /// (S3.5 slice 3b-i) With `plan_lineage`: the sources a lineage-aware plan carries (LbReadPlan field 18), as CP-019
    /// fills them once the version's lineage holds; empty, the golden lineage plan's none.
    pub(crate) plan_sources: Vec<nv_stx_metadata::lb_adapter::LineageSource>,
    /// (S3.5 slice 3a) With `serves_plan`: every `ResolveRead`'s `lineage_aware`, in order.
    pub(crate) lineage_aware: Mutex<Vec<bool>>,
    /// With `serves_plan`: the `ResolveRead` calls (0-based, over the whole run) refused with a code instead.
    pub(crate) resolve_refusals: Vec<(usize, ErrorCode)>,
    /// (S6.23 MAJOR-B) With `serves_plan`: the `ResolveRead` calls (0-based) refused with this whole error instead
    /// (checked before `resolve_refusals`).
    pub(crate) resolve_errors: Vec<(usize, NvStxError)>,
    /// (S6.23 D2-3) `ResolveRead` answers a current delete marker ([`marker_plan`]); before `serves_plan`.
    pub(crate) serves_marker_only: bool,
    /// With `serves_plan`: every `ResolveRead`'s version selector, in order.
    pub(crate) resolve_versions: Mutex<Vec<nv_stx_types::PublicVersionSelector>>,
    /// `ListObjects` answers one object ([`LIST_ENTRY_KEY`]) instead of an empty page.
    pub(crate) list_entry: bool,
    /// (WP-D3-02 task 7) What the first `ListObjects` calls answer, in order; the later ones answer as `list_entry` says.
    pub(crate) list_script: Mutex<Vec<nv_stx_metadata::lb_adapter::ListObjectsAnswer>>,
    /// (WP-D3-02 task 7) Every `ListObjects` request's (`start_after`, `continuation`), in order.
    pub(crate) list_requests: Mutex<Vec<ListRequest>>,
    /// (S6.28 short pages) Every `ListObjects` request's `max_keys`, in order.
    pub(crate) list_max_keys: Mutex<Vec<u16>>,
    /// (S6.28 short pages) The `ListObjects` calls (0-based, over the whole run) refused with a code instead.
    pub(crate) list_refusals: Vec<(usize, ErrorCode)>,
    /// WP-D0-17: the bucket policy document every answered bucket carries instead of the golden answer's.
    pub(crate) policy_document: Option<Vec<u8>>,
    /// (S4.6 slice 2) The versioning state every answered bucket carries instead of the golden answer's Unversioned.
    pub(crate) versioning: Option<nv_stx_metadata::records::policy_state::Versioning>,
    /// (S4.6 slice 3a) The version selector of each `ResolveRead` a plan-serving double answered, in order.
    pub(crate) resolved_versions: Mutex<Vec<nv_stx_types::PublicVersionSelector>>,
    /// (S4.6 slice 3b) Whether each `ListObjects` asked for the versions page, in order.
    pub(crate) list_versions_mode: Mutex<Vec<bool>>,
    /// (S4.6 slice 3b review H2) The storage serving this double offers no bit 21 `meta.list-versions` (a storage
    /// before slice 3b, which would answer a versions request with a head page).
    pub(crate) no_list_versions: bool,
    /// (P8) The validity bound every grant carries instead of [`NOT_AFTER_MS`].
    pub(crate) not_after_ms: Option<u64>,
    /// (WP-M0-20 4c slice 2b) The names of the buckets answered with an encrypted profile (AES-256-GCM v1) instead of
    /// the golden answer's `none`.
    pub(crate) encrypted: Vec<Vec<u8>>,
    /// (S4.8 task 3) The names of the buckets answered with the built-in CP-010 compression selected instead of the
    /// golden answer's `none`.
    pub(crate) compressed: Vec<Vec<u8>>,
    /// (S4.7) The FolderSecurity rows `ReadPolicyState` answers from, as CP-019's 0x40/0x41 records.
    pub(crate) folders: Vec<FolderRow>,
    /// (S4.7) The buckets whose `BucketRecord.folders_ever` is set: (namespace, name).
    pub(crate) folders_ever: Vec<([u8; 16], Vec<u8>)>,
    /// (S4.7) The first `ReadPolicyState` (0-based, failed ones counted) that sees `folders` and `folders_ever`: a
    /// bucket's first folder created between two requests.
    pub(crate) folders_from: usize,
    /// (S4.7 folder ACL slice B) From the given `ReadPolicyState` (0-based, as `folders_from`) on, these rows answer instead
    /// of `folders`: a folder's descriptor changed between two requests (say a multipart Create and its Complete).
    pub(crate) refolder: Option<(usize, Vec<FolderRow>)>,
    /// (S4.7) IdentityMapping subject rows: (namespace, principal, SID, its SID row's state), valid 1,000 ms onward.
    pub(crate) mappings: Vec<MappingRow>,
    /// (S4.7) Every `ReadPolicyState`'s folder prefixes, in order.
    pub(crate) folder_requests: Mutex<Vec<Vec<Vec<u8>>>>,
    /// (S4.7 folder ACL slice C) Every `ReadPolicyState`'s field 9 (`container`), in order.
    pub(crate) container_requests: Mutex<Vec<bool>>,
    /// (S4.7 task 3) The object versions' `owner_principal`s `ReadPolicyState` compares with the caller's principal, as
    /// CP-019 reads them (the double holds no version rows of its own, so a test seeds the PUT caller here).
    pub(crate) object_owners: Vec<OwnerRow>,
    /// (S4.7 task 3) Every `ReadPolicyState`'s `version_id`, in order.
    pub(crate) version_requests: Mutex<Vec<Option<nv_stx_types::PublicVersionId>>>,
    /// (S4.7 task 3, the M1 pin) The key's head now: the generation it selects for `Current` and `Null` (`None`: the
    /// golden plan's) and who overwrote it last (`None`: the seeded owners stand). [`Double::head_now`] reads it.
    pub(crate) head: Mutex<(
        Option<nv_stx_types::id::InternalGenerationId>,
        Option<[u8; 16]>,
    )>,
    /// (S4.7 task 3, the M1 pin) Overwrites still to land, in order: each is applied as the next plan-serving
    /// `ResolveRead` arrives, before it is answered (another writer's PUT landing between the caller's policy read and
    /// its ResolveRead): the head then selects the new generation, put by the given principal.
    pub(crate) overwrites: Mutex<Vec<(nv_stx_types::id::InternalGenerationId, [u8; 16])>>,
    /// (S4.7 task 3, the M1 pin) Every plan-serving `ResolveRead`'s `expected_selection`, in order.
    pub(crate) expected_requests:
        Mutex<Vec<Option<nv_stx_metadata::lb_adapter::EvaluatedSelection>>>,
    /// (S4.7 task 3, the existence-oracle fix) The key has no head (no object) until an overwrite lands
    /// ([`Double::overwrites`]): a head-selected policy read answers "Other" (`Some(false)`) and `NoVersion`, and a
    /// plan-serving `ResolveRead` answers CP-019's concealed no-such-key refusal (`ERR_CONCEALED_NOT_FOUND`).
    pub(crate) missing: Mutex<bool>,
    /// (S4.7 task 3) Storage offers no bit 24 `meta.resolve-pin` (a storage before the pin).
    pub(crate) no_resolve_pin: bool,
    /// (S4.7 folder ACL slice B) Storage offers no bit 25 `exec.put-pin` (a storage before the PUT pin).
    pub(crate) no_put_pin: bool,
    /// (S3 If-None-Match) Storage offers no bit 26 `exec.put-if-none-match` (a storage before the PUT condition).
    pub(crate) no_put_inm: bool,
    /// (S4.32 S5) The `retry_after_ms` the scripted storage's PutObject refusals carry (`put_script`); 0 carries none.
    pub(crate) put_retry_after_ms: u32,
    /// (S4.7 task 3, the lineage pin) Heads of other keys, as they stand when their policy is read: (namespace, bucket
    /// name, key, the generation the head selects, its writer). A policy read of such a key with no version ID, or
    /// `null`, compares the caller with that writer and answers that generation in field 13 (a lineage source written
    /// over after its derived output's plan was built).
    pub(crate) key_heads: Vec<KeyHead>,
    /// (S4.7 task 3, the lineage pin) Answer field 12 without field 13 (a storage that compared an owner and named no
    /// generation): the lb must not decide on that owner.
    pub(crate) omit_evaluated: bool,
    /// (S4.7 folder ACL, the SEAM-14 owner's ruling) The key's current version, as seeded (the golden generation, its
    /// writer the seeded owner), is a delete marker until an overwrite lands: a head-selected policy read answers
    /// SEAM-03 field 15 beside field 13.
    pub(crate) head_marker: bool,
    /// (S3.3 task 6) The answered bucket's binding-set head generation (SEAM-03 field 16); 0: no head row.
    pub(crate) binding_set_generation: u64,
}

/// (S4.7) One IdentityMapping subject row: (namespace, principal, SID, its SID row's state).
pub(crate) type MappingRow = ([u8; 16], [u8; 16], Vec<u8>, SidRowState);

/// (S4.7 task 3) One object version's owner: (namespace, bucket name, key, the version as a request names it (`None`:
/// the current version), its `owner_principal`).
/// (S4.7 task 3, the lineage pin) One [`Double::key_heads`] row.
pub(crate) type KeyHead = (
    [u8; 16],
    Vec<u8>,
    Vec<u8>,
    nv_stx_types::id::InternalGenerationId,
    [u8; 16],
);

pub(crate) type OwnerRow = (
    [u8; 16],
    Vec<u8>,
    Vec<u8>,
    Option<nv_stx_types::PublicVersionId>,
    [u8; 16],
);

/// (S4.7) One FolderSecurity `0x40` row with its SecurityDescriptor `0x41` row.
#[derive(Clone, Debug)]
pub(crate) struct FolderRow {
    /// The namespace whose bucket holds it.
    pub(crate) namespace: [u8; 16],
    /// The bucket's name.
    pub(crate) bucket: Vec<u8>,
    /// The exact prefix.
    pub(crate) prefix: Vec<u8>,
    /// The descriptor ID's byte (all 16 bytes).
    pub(crate) descriptor: u8,
    /// `descriptor_generation`, the descriptor row's `generation`.
    pub(crate) generation: u64,
    /// `guard_generation`.
    pub(crate) guard: u64,
    /// The canonical self-relative descriptor.
    pub(crate) canonical: Vec<u8>,
}

/// How one `ReadPolicyState` answer differs from the double's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tweak {
    /// The named bucket answers this ID.
    BucketId([u8; 16]),
    /// The named bucket is absent.
    BucketAbsent,
    /// The named bucket has this owner.
    Owner([u8; 16]),
    /// The namespace authority view's policy generation (and so every `NsPolicy` stripe) is this.
    PolicyGeneration(u64),
    /// The `TenantMirror` guard is answered `Absent`: bytes SEAM-03's encoder refuses to write, built from its prost
    /// mirror here, as a broken broker would send them.
    TenantMirrorAbsent,
    /// (D37 item C (b) step 2; #1151 review MED-3) This one read is refused with the code, as CP-019 refuses a read
    /// naming a guard key it has no record of (`MD_GUARD_KEY_UNKNOWN`, a stale bucket hint).
    Refuse(ErrorCode),
    /// (D37 item C (b) step 2) The `Credential(c)` guard is answered at this generation (a revoked or disabled
    /// credential has moved past the evidence's).
    CredentialGeneration(u64),
}

/// The validity bound of every grant the double answers (1 January 2100).
pub(crate) const NOT_AFTER_MS: u64 = 4_102_444_800_000;

/// SigV4's kSigning for `secret` on (date, region, "s3"), computed here with aws-lc-rs HMAC (AWS's published
/// derivation), never by the lb or CP-021.
pub(crate) fn k_signing(secret: &str, date: &str, region: &str) -> [u8; 32] {
    use aws_lc_rs::hmac;
    let mac = |k: &[u8], m: &[u8]| {
        let t = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k), m);
        t.as_ref().to_vec()
    };
    let k = mac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k = mac(&k, region.as_bytes());
    let k = mac(&k, b"s3");
    let k = mac(&k, b"aws4_request");
    k.try_into().expect("32 bytes")
}

/// One SEAM-03 golden `md-lb-adapter` case's bytes.
pub(crate) fn md_golden(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/rpc/fixtures/md-lb-adapter/v1/cases.hex");
    let t = std::fs::read_to_string(&p).expect("harness: the golden md-lb-adapter cases");
    let mut current: Option<&str> = None;
    let mut hex = String::new();
    for line in t.lines() {
        if let Some(n) = line.strip_prefix("# name: ") {
            if current == Some(name) {
                break;
            }
            current = Some(n.trim());
            hex.clear();
        } else if current == Some(name) && !line.starts_with('#') {
            hex.push_str(line.trim());
        }
    }
    assert!(
        current == Some(name) && !hex.is_empty(),
        "harness: no golden case {name}"
    );
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

/// A `ResponseEnvelope` answering OK with `body`.
fn ok(body: proto::response_envelope::Body) -> Vec<u8> {
    proto::ResponseEnvelope {
        status: RpcStatus::Ok.to_wire(),
        error: None,
        required: None,
        body: Some(body),
    }
    .encode_to_vec()
}

/// The double holds no objects: every `ListObjects` it is asked (a well-formed one) answers the empty, untruncated page.
/// The key of the one object a `list_entry` double lists.
pub(crate) const LIST_ENTRY_KEY: &str = "listed/k";

fn list_page(body: &[u8], one: bool) -> Vec<u8> {
    wire::decode_list_objects(body).expect("harness: the lb's ListObjects");
    let entries = if one {
        vec![nv_stx_metadata::lb_adapter::ListEntry {
            key: LIST_ENTRY_KEY.as_bytes().to_vec(),
            logical_length: 5,
            etag: PLAN_ETAG.as_bytes().to_vec(),
            last_modified_ms: 1_762_000_000_000,
            version: None,
        }]
    } else {
        Vec::new()
    };
    let a = nv_stx_metadata::lb_adapter::ListObjectsAnswer {
        entries,
        common_prefixes: Vec::new(),
        is_truncated: false,
        next_continuation: None,
    };
    let bytes = wire::encode_list_objects_answer(&a).expect("harness: a list answer");
    ok(proto::response_envelope::Body::ListObjectsAnswer(bytes))
}

/// The answer to every `ListUploads`: an empty page (the double holds no uploads).
fn uploads_page(body: &[u8]) -> Vec<u8> {
    wire::decode_list_uploads(body).expect("harness: the lb's ListUploads");
    let a = nv_stx_metadata::lb_adapter::ListUploadsAnswer {
        uploads: Vec::new(),
        is_truncated: false,
    };
    let bytes = wire::encode_list_uploads_answer(&a).expect("harness: an uploads answer");
    ok(proto::response_envelope::Body::ListUploadsAnswer(bytes))
}

/// The upload initiator every `ListParts` page names (not the bucket owner, so a document that swaps them shows).
pub(crate) const PARTS_INITIATOR: [u8; 16] = [0x5A; 16];

/// The answer to every `ListParts`: an empty page.
fn parts_page(body: &[u8]) -> Vec<u8> {
    wire::decode_list_parts(body).expect("harness: the lb's ListParts");
    let a = nv_stx_metadata::lb_adapter::ListPartsAnswer {
        initiator: nv_stx_types::id::PrincipalId::from_bytes(PARTS_INITIATOR)
            .expect("harness: a principal"),
        parts: Vec::new(),
        is_truncated: false,
        next_part_number_marker: 0,
    };
    let bytes = wire::encode_list_parts_answer(&a).expect("harness: a parts answer");
    ok(proto::response_envelope::Body::ListPartsAnswer(bytes))
}

/// The ETag of the version [`resolved_plan`] answers, as storage stores it (quoted).
pub(crate) const PLAN_ETAG: &str = "\"0123456789abcdef0123456789abcdef\"";
/// With [`Double::serving_plan_with_metadata`]: the version's stored Content-Type.
pub(crate) const PLAN_CONTENT_TYPE: &str = "image/jpeg";
/// With [`Double::serving_plan_with_metadata`]: the version's stored user metadata, in stored (ascending) order.
pub(crate) const PLAN_USER_METADATA: [(&str, &str); 2] =
    [("camera", "x100v"), ("color", "blue sky")];
/// With [`Double::serving_plan_with_metadata`] (S4.6): the version's stored tag set, ascending by key.
pub(crate) const PLAN_TAGS: [(&str, &str); 2] = [("env", "prod"), ("note", "a<b")];

/// The answer to every `ResolveRead`: SEAM-03's golden `lb-read-plan` (a released 5-byte object version), with a
/// printable stored ETag ([`PLAN_ETAG`]; the golden's is 16 raw bytes), at the request's window.
/// S3.5 slice 3a: with `lineage`, the version carries SEAM-03's golden `lb-read-plan-lineage` link (field 17) and
/// (slice 3b-i) the sources it names (field 18); with `empty`, it holds zero bytes.
fn resolved_plan(
    body: &[u8],
    metadata: Option<bool>,
    holderless: bool,
    holders: Option<&[nv_stx_types::topology::InstanceRef]>,
    lineage: Option<&[nv_stx_metadata::lb_adapter::LineageSource]>,
    empty: bool,
    head: Option<nv_stx_types::id::InternalGenerationId>,
) -> Vec<u8> {
    let req = wire::decode_resolve_read(body).expect("harness: the lb's ResolveRead");
    let golden = if lineage.is_some() {
        "lb-read-plan-lineage"
    } else {
        "lb-read-plan"
    };
    let mut plan =
        wire::decode_lb_read_plan(&md_golden(golden), 4).expect("harness: the golden plan");
    plan.lineage_sources = lineage.unwrap_or_default().to_vec();
    plan.etag = PLAN_ETAG.as_bytes().to_vec();
    if empty {
        plan.logical_length = 0;
        for p in &mut plan.pages {
            p.logical_len = 0;
        }
    }
    if holderless {
        for p in &mut plan.pages {
            p.candidates.clear();
        }
    }
    if let (Some(h), Some(p)) = (holders, plan.pages.first_mut()) {
        p.candidates = h
            .iter()
            .map(|w| nv_stx_metadata::lb_adapter::CandidateHolder {
                worker: *w,
                local_encoded_bytes: 5,
            })
            .collect();
    }
    // S4.6 slice 3a: a named version resolves to the generation its token names, as CP-019's `build_plan` selects it
    if let nv_stx_types::PublicVersionSelector::Id(t) = req.version {
        plan.generation = t.generation();
    } else if let Some(head) = head {
        // (S4.7 task 3) after an overwrite, `Current` and `Null` resolve to what the head selects now, the new version
        plan.generation = head;
        if plan.public_version.is_some() {
            plan.public_version = Some(nv_stx_types::PublicVersionId::Versioned(
                nv_stx_types::VersionToken::of(head),
            ));
        }
    }
    match metadata {
        Some(true) => {
            plan.content_type = PLAN_CONTENT_TYPE.as_bytes().to_vec();
            plan.user_metadata = PLAN_USER_METADATA
                .iter()
                .map(|(n, v)| nv_stx_metadata::lb_adapter::UserMetadataEntry {
                    name: n.as_bytes().to_vec(),
                    value: v.as_bytes().to_vec(),
                })
                .collect();
            plan.tags = PLAN_TAGS
                .iter()
                .map(|(k, v)| nv_stx_metadata::lb_adapter::TagEntry {
                    key: k.as_bytes().to_vec(),
                    value: v.as_bytes().to_vec(),
                })
                .collect();
        }
        Some(false) => {
            plan.content_type.clear();
            plan.user_metadata.clear();
            plan.tags.clear();
        }
        None => {}
    }
    let bytes = wire::encode_lb_read_plan(&plan, req.window_pages).expect("harness: a plan");
    ok(proto::response_envelope::Body::LbReadPlan(bytes))
}

/// (S6.23 D2-3) A current delete marker's answer: the golden plan with the marker's §3.16 shape (no token, pages,
/// length, etag, content type, metadata or tags).
fn marker_plan(body: &[u8]) -> Vec<u8> {
    let req = wire::decode_resolve_read(body).expect("harness: the lb's ResolveRead");
    let mut plan =
        wire::decode_lb_read_plan(&md_golden("lb-read-plan"), 4).expect("harness: the golden plan");
    plan.kind = nv_stx_types::version::VersionKind::DeleteMarker;
    plan.plan.0.clear();
    plan.pages.clear();
    plan.logical_length = 0;
    plan.etag.clear();
    plan.content_type.clear();
    plan.user_metadata.clear();
    plan.tags.clear();
    let bytes = wire::encode_lb_read_plan(&plan, req.window_pages).expect("harness: a marker plan");
    ok(proto::response_envelope::Body::LbReadPlan(bytes))
}

/// A `FAILED` `ResponseEnvelope` carrying `code`'s `ErrorStatus` (nv-stx-errors' encoder).
pub(crate) fn failed(code: ErrorCode) -> Vec<u8> {
    proto::ResponseEnvelope {
        status: RpcStatus::Failed.to_wire(),
        error: Some(NvStxError::builder(code).build().to_status().into()),
        required: None,
        body: None,
    }
    .encode_to_vec()
}

/// A META failure framed as storage's acceptor frames one (`acceptor.rs`): the status SEAM-08 §3.28's table gives
/// `code`'s kind for `method` (`meta_status_for`: a `ResolveRead` miss is `NOT_FOUND`), carrying `code`'s
/// `ErrorStatus`.
pub(crate) fn refusal(method: u32, code: ErrorCode) -> Vec<u8> {
    refusal_of(method, &NvStxError::builder(code).build())
}

/// [`refusal`] of the whole error `e` (its hints included).
pub(crate) fn refusal_of(method: u32, e: &NvStxError) -> Vec<u8> {
    proto::ResponseEnvelope {
        status: nv_stx_rpc::meta::meta_status_for(method, e.kind()).to_wire(),
        error: Some(e.to_status().into()),
        required: None,
        body: None,
    }
    .encode_to_vec()
}

/// `bytes` (a protobuf message) without its top-level field `field`: a hand walk of the wire format (varint and
/// length-delimited fields only, which is all a `PolicyStateAnswer` holds).
pub(crate) fn without_field(bytes: &[u8], field: u64) -> Vec<u8> {
    fn varint(b: &[u8], at: &mut usize) -> u64 {
        let mut v = 0u64;
        let mut shift = 0;
        loop {
            let x = b[*at];
            *at += 1;
            v |= u64::from(x & 0x7f) << shift;
            if x & 0x80 == 0 {
                return v;
            }
            shift += 7;
        }
    }
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let start = at;
        let key = varint(bytes, &mut at);
        match key & 7 {
            0 => {
                varint(bytes, &mut at);
            }
            2 => {
                let len = usize::try_from(varint(bytes, &mut at)).expect("len");
                at += len;
            }
            w => panic!("harness: wire type {w} in a PolicyStateAnswer"),
        }
        if key >> 3 != field {
            out.extend_from_slice(&bytes[start..at]);
        }
    }
    out
}

impl Double {
    /// A double with `creds` and `buckets`, owner-only selection, no refusals.
    pub(crate) fn new(creds: Vec<Cred>, buckets: Vec<([u8; 16], Vec<u8>, [u8; 16])>) -> Self {
        Self {
            creds,
            buckets,
            selection: Sel::None,
            policy_codes: Vec::new(),
            later: Mutex::new(Vec::new()),
            restrictions: Vec::new(),
            later_restrictions: Vec::new(),
            answer_namespace: None,
            answer_namespace_lookups: None,
            short_key: false,
            seen: Mutex::new(Vec::new()),
            meter_bodies: Mutex::new(Vec::new()),
            own_answers: Mutex::new(Vec::new()),
            meter_refused: Mutex::new(Vec::new()),
            ids: Vec::new(),
            tweaks: Vec::new(),
            credential_generation: 1,
            answer_generation: 1,
            membership: MembershipFact::Active,
            mirror_generation: 1,
            policy_keys: Mutex::new(Vec::new()),
            envelopes: Mutex::new(Vec::new()),
            resolve_codes: Mutex::new(Vec::new()),
            namespace_owner: None,
            role_bindings: Vec::new(),
            serves_plan: false,
            serves_marker: false,
            plan_lineage: false,
            plan_empty: false,
            plan_sources: Vec::new(),
            lineage_aware: Mutex::new(Vec::new()),
            plan_metadata: None,
            plan_holderless: false,
            plan_holders: None,
            resolve_refusals: Vec::new(),
            resolve_errors: Vec::new(),
            serves_marker_only: false,
            resolve_versions: Mutex::new(Vec::new()),
            list_entry: false,
            list_script: Mutex::new(Vec::new()),
            list_requests: Mutex::new(Vec::new()),
            list_max_keys: Mutex::new(Vec::new()),
            list_refusals: Vec::new(),
            policy_document: None,
            versioning: None,
            resolved_versions: Mutex::new(Vec::new()),
            list_versions_mode: Mutex::new(Vec::new()),
            no_list_versions: false,
            not_after_ms: None,
            encrypted: Vec::new(),
            compressed: Vec::new(),
            folders: Vec::new(),
            folders_ever: Vec::new(),
            folders_from: 0,
            refolder: None,
            mappings: Vec::new(),
            folder_requests: Mutex::new(Vec::new()),
            container_requests: Mutex::new(Vec::new()),
            object_owners: Vec::new(),
            version_requests: Mutex::new(Vec::new()),
            head: Mutex::new((None, None)),
            overwrites: Mutex::new(Vec::new()),
            expected_requests: Mutex::new(Vec::new()),
            missing: Mutex::new(false),
            no_resolve_pin: false,
            no_put_pin: false,
            no_put_inm: false,
            put_retry_after_ms: 0,
            key_heads: Vec::new(),
            omit_evaluated: false,
            head_marker: false,
            binding_set_generation: 0,
        }
    }

    /// (S6.23 D2-3) The same double, with `ResolveRead` answering a current delete marker ([`marker_plan`]).
    pub(crate) fn serving_marker(mut self) -> Self {
        self.serves_marker_only = true;
        self
    }

    /// The same double, with `ResolveRead` answering the released 5-byte version of [`resolved_plan`].
    pub(crate) fn serving_plan(mut self) -> Self {
        self.serves_plan = true;
        self
    }

    /// [`Double::serving_plan`], the key's current version a delete marker (S4.6 slice 2).
    pub(crate) fn serving_delete_marker(mut self) -> Self {
        self.serves_plan = true;
        self.serves_marker = true;
        self
    }

    /// (S3.5 slice 3a) [`Double::serving_plan`], the version a derived one (its plan carries `lineage_ref`), holding
    /// zero bytes when `empty`.
    pub(crate) fn serving_lineage_plan(mut self, empty: bool) -> Self {
        self.serves_plan = true;
        self.plan_lineage = true;
        self.plan_empty = empty;
        self
    }

    /// (S3.5 slice 3b-i) [`Double::serving_lineage_plan`] (5 bytes), the plan carrying `sources` (field 18).
    pub(crate) fn serving_lineage_sources(
        mut self,
        sources: Vec<nv_stx_metadata::lb_adapter::LineageSource>,
    ) -> Self {
        self.serves_plan = true;
        self.plan_lineage = true;
        self.plan_sources = sources;
        self
    }

    /// (S3.5 slice 3a) [`Double::serving_plan`], an ordinary version holding zero bytes.
    pub(crate) fn serving_empty_plan(mut self) -> Self {
        self.serves_plan = true;
        self.plan_empty = true;
        self
    }

    /// D503: [`Double::serving_plan`], the plan naming no holder (an inline version: any storage serves it).
    pub(crate) fn serving_plan_holderless(mut self) -> Self {
        self.serves_plan = true;
        self.plan_holderless = true;
        self
    }

    /// S4.32 S3: [`Double::serving_plan`], page 0 naming `holders` as its candidates, in that order.
    pub(crate) fn serving_plan_holders(
        mut self,
        holders: Vec<nv_stx_types::topology::InstanceRef>,
    ) -> Self {
        self.serves_plan = true;
        self.plan_holders = Some(holders);
        self
    }

    /// [`Double::serving_plan`], the version also storing a Content-Type and two user-metadata entries.
    pub(crate) fn serving_plan_with_metadata(mut self) -> Self {
        self.serves_plan = true;
        self.plan_metadata = Some(true);
        self
    }

    /// [`Double::serving_plan`], the version storing no Content-Type and no user metadata.
    pub(crate) fn serving_plan_without_metadata(mut self) -> Self {
        self.serves_plan = true;
        self.plan_metadata = Some(false);
        self
    }

    /// Records one envelope's request id and trace bytes (the harness calls it with the acceptor's decode).
    pub(crate) fn record_envelope(&self, request_id: &[u8], trace: &[u8]) {
        self.envelopes
            .lock()
            .unwrap()
            .push((request_id.to_vec(), trace.to_vec()));
    }

    /// The ID the double answers for bucket `name` of `namespace`.
    fn id_of(&self, namespace: &[u8], name: &[u8]) -> [u8; 16] {
        self.ids
            .iter()
            .find(|(n, _)| n == name)
            .map_or_else(|| bucket_id(namespace, name), |(_, id)| *id)
    }

    /// How many requests of `method` it answered.
    pub(crate) fn calls(&self, method: u32) -> usize {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _)| *m == method)
            .count()
    }

    /// Every envelope namespace it saw.
    pub(crate) fn namespaces(&self) -> Vec<Vec<u8>> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|(_, n)| n.clone())
            .collect()
    }

    /// One `ListObjects`: recorded, then a scripted refusal, the next scripted page, else [`list_page`].
    fn list_objects(&self, body: &[u8]) -> Vec<u8> {
        let req = wire::decode_list_objects(body).expect("harness: the lb's ListObjects");
        self.list_versions_mode
            .lock()
            .unwrap()
            .push(req.versions.is_some());
        self.list_max_keys.lock().unwrap().push(req.max_keys);
        let n = {
            let mut r = self.list_requests.lock().unwrap();
            r.push((req.start_after, req.continuation));
            r.len() - 1
        };
        if let Some((_, code)) = self.list_refusals.iter().find(|(i, _)| *i == n) {
            return refusal(LIST_OBJECTS, *code);
        }
        let mut script = self.list_script.lock().unwrap();
        if script.is_empty() {
            return list_page(body, self.list_entry);
        }
        let a = script.remove(0);
        let bytes = wire::encode_list_objects_answer(&a).expect("harness: a list answer");
        ok(proto::response_envelope::Body::ListObjectsAnswer(bytes))
    }

    /// The `ResponseEnvelope` for one META request: `method`, the envelope's `namespace`, the SEAM-03 `body`.
    pub(crate) fn respond(&self, method: u32, namespace: &[u8], body: &[u8]) -> Vec<u8> {
        // S6.23 M5a: a bed lb's membership poller reads the ClusterMembership record (C2 method 14) from its first
        // session on; the double holds none, so it answers as a bed storage with no record yet (the lb then routes
        // every configured target, C1). Not recorded in `seen`: it is no request of the test's.
        if method == nv_stx_rpc::meta::method::READ_CLUSTER_MEMBERSHIP {
            return ok(proto::response_envelope::Body::ClusterMembership(Vec::new()));
        }
        let policy_index = {
            let mut s = self.seen.lock().unwrap();
            s.push((method, namespace.to_vec()));
            s.iter().filter(|(m, _)| *m == READ_POLICY_STATE).count()
        };
        match method {
            LIST_OBJECTS => self.list_objects(body),
            LIST_BUCKETS => self.list_buckets(namespace, body),
            LIST_UPLOADS => uploads_page(body),
            LIST_PARTS => parts_page(body),
            RESOLVE_READ if self.serves_marker_only => marker_plan(body),
            // the nth ResolveRead (0-based) of a plan-serving double refused (a guard that moved since the decision)
            RESOLVE_READ if self.serves_plan => {
                let asked = wire::decode_resolve_read(body).expect("harness: the lb's ResolveRead");
                self.resolved_versions.lock().unwrap().push(asked.version);
                self.lineage_aware.lock().unwrap().push(asked.lineage_aware);
                let n = self
                    .seen
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|(m, _)| *m == RESOLVE_READ)
                    .count()
                    - 1;
                self.resolve_versions.lock().unwrap().push(
                    wire::decode_resolve_read(body)
                        .expect("harness: the lb's ResolveRead")
                        .version,
                );
                // (S4.7 task 3, the M1 pin) another writer's overwrite lands first, then the pin is held to the head
                // as CP-019's `build_plan` holds it: a mismatch serves nothing
                self.expected_requests
                    .lock()
                    .unwrap()
                    .push(asked.expected_selection);
                {
                    let mut queued = self.overwrites.lock().unwrap();
                    if !queued.is_empty() {
                        let (g, by) = queued.remove(0);
                        *self.head.lock().unwrap() = (Some(g), Some(by));
                        // (the existence-oracle fix) a key created: it has a head now
                        *self.missing.lock().unwrap() = false;
                    }
                }
                let missing = *self.missing.lock().unwrap();
                let selected = if missing {
                    nv_stx_metadata::lb_adapter::EvaluatedSelection::NoVersion
                } else {
                    nv_stx_metadata::lb_adapter::EvaluatedSelection::Version(self.head_now().0)
                };
                let by_head = !matches!(asked.version, nv_stx_types::PublicVersionSelector::Id(_));
                let moved = by_head && asked.expected_selection.is_some_and(|e| e != selected);
                let error = self
                    .resolve_errors
                    .iter()
                    .find(|(i, _)| *i == n)
                    .map(|(_, e)| e);
                match self.resolve_refusals.iter().find(|(i, _)| *i == n) {
                    // (S6.23 MAJOR-B) a refusal with its whole error (CP-019's held-key 503 and its Retry-After hint)
                    _ if error.is_some() => {
                        error.map_or_else(Vec::new, |e| refusal_of(RESOLVE_READ, e))
                    }
                    Some((_, c)) => refusal(RESOLVE_READ, *c),
                    None if moved => refusal(RESOLVE_READ, nv_stx_errors::md::MD_SELECTION_MOVED),
                    // (the existence-oracle fix) no head: CP-019's concealed miss, pinned to nothing or not
                    None if missing && by_head => {
                        refusal(RESOLVE_READ, nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND)
                    }
                    // S4.6 slice 2: the key's current version is a delete marker (SEAM-03's golden marker plan)
                    None if self.serves_marker => {
                        let req =
                            wire::decode_resolve_read(body).expect("harness: the lb's ResolveRead");
                        let mut plan =
                            wire::decode_lb_read_plan(&md_golden("lb-read-plan-delete-marker"), 4)
                                .expect("harness: the golden marker plan");
                        // S4.6 slice 3c: a named marker resolves to the generation its token names, as CP-019's
                        // `build_plan` selects it (`resolved_plan`'s rule)
                        if let nv_stx_types::PublicVersionSelector::Id(t) = req.version {
                            plan.generation = t.generation();
                        }
                        let bytes = wire::encode_lb_read_plan(&plan, req.window_pages)
                            .expect("harness: a plan");
                        ok(proto::response_envelope::Body::LbReadPlan(bytes))
                    }
                    // S3.5 slice 3a: CP-019 plans a lineage version only for a lineage-aware request
                    None if self.plan_lineage && !asked.lineage_aware => {
                        refusal(RESOLVE_READ, nv_stx_errors::ext::EXT_LINEAGE_DENIED)
                    }
                    None => resolved_plan(
                        body,
                        self.plan_metadata,
                        self.plan_holderless,
                        self.plan_holders.as_deref(),
                        self.plan_lineage.then_some(&self.plan_sources[..]),
                        self.plan_empty,
                        self.head.lock().unwrap().0,
                    ),
                }
            }
            LOOKUP_CREDENTIAL => self.lookup(namespace, body),
            READ_POLICY_STATE => self.policy(namespace, body, policy_index - 1),
            // S4.20: the body captured byte for byte (the lb half's oracle is the pinned golden), answered Committed
            APPEND_METER_CHECKPOINT => {
                let order = {
                    let mut b = self.meter_bodies.lock().unwrap();
                    b.push(body.to_vec());
                    u64::try_from(b.len()).unwrap()
                };
                // S4.21 5b-2b: a superseded producer is refused as CP-019's acceptance refuses it
                let req = wire::decode_append_meter_checkpoint(body)
                    .expect("harness: the lb's AppendMeterCheckpoint");
                if self
                    .meter_refused
                    .lock()
                    .unwrap()
                    .contains(req.producer_id.as_bytes())
                {
                    return refusal(
                        APPEND_METER_CHECKPOINT,
                        nv_stx_errors::bil::BIL_EVIDENCE_REJECTED,
                    );
                }
                ok(proto::response_envelope::Body::AppendMeterCheckpointAnswer(
                    wire::encode_append_meter_checkpoint_answer(
                        &nv_stx_metadata::lb_adapter::AppendMeterCheckpointResult::Committed {
                            commit_order: order,
                        },
                    )
                    .expect("harness: an answer"),
                ))
            }
            // S4.21 5b-2b: the next scripted answer; none left is CP-019's answer to an lb not assigned yet
            OWN_METER_PRODUCER => {
                wire::decode_own_meter_producer(body).expect("harness: the lb's OwnMeterProducer");
                let next = {
                    let mut q = self.own_answers.lock().unwrap();
                    (!q.is_empty()).then(|| q.remove(0))
                };
                match next {
                    Some(Ok((id, index))) => {
                        ok(proto::response_envelope::Body::OwnMeterProducerAnswer(
                            wire::encode_own_meter_producer_answer(
                                &nv_stx_metadata::lb_adapter::OwnMeterProducerAnswer {
                                    producer_id: nv_stx_types::id::ProducerId::from_bytes(id)
                                        .unwrap(),
                                    producer_index: index,
                                    assignment_generation: core::num::NonZeroU64::new(1).unwrap(),
                                },
                            ),
                        ))
                    }
                    Some(Err(code)) => refusal(OWN_METER_PRODUCER, code),
                    None => refusal(
                        OWN_METER_PRODUCER,
                        nv_stx_errors::bil::BIL_EVIDENCE_REJECTED,
                    ),
                }
            }
            // the double holds no objects and serves no read plan: its ResolveRead answers a queued refusal, else the
            // availability failure the relay passes through (`MetaError::resolve_code`), so an authorized GET that
            // reaches the relay is a 503
            RESOLVE_READ => {
                let mut queued = self.resolve_codes.lock().unwrap();
                if queued.is_empty() {
                    failed(nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE)
                } else {
                    refusal(RESOLVE_READ, queued.remove(0))
                }
            }
            m => panic!("harness: META method {m}"),
        }
    }

    /// A lookup keyed by (envelope namespace, access key), as CP-019's (SEAM-14 §3.8 binding check 1): a key that exists
    /// only in another namespace is unknown here, exactly as one that exists nowhere.
    fn lookup(&self, namespace: &[u8], body: &[u8]) -> Vec<u8> {
        let req = wire::decode_lookup_credential(body).expect("harness: the lb's LookupCredential");
        let akid = String::from_utf8(req.access_key_id.clone()).expect("ascii");
        let Some(c) = self
            .creds
            .iter()
            .find(|c| c.akid == akid && c.namespace.as_slice() == namespace)
        else {
            return failed(nv_stx_errors::auz::AUZ_CREDENTIAL_UNKNOWN);
        };
        let mut secret = c.secret.clone();
        let mut rotated = false;
        {
            let mut later = self.later.lock().unwrap();
            let seen_before = self
                .seen
                .lock()
                .unwrap()
                .iter()
                .filter(|(m, _)| *m == LOOKUP_CREDENTIAL)
                .count();
            if seen_before > 1
                && let Some(i) = later.iter().position(|(a, _)| *a == akid)
            {
                match later.remove(i).1 {
                    Ok(s) => {
                        secret = s;
                        rotated = true;
                    }
                    Err(code) => return failed(code),
                }
            }
        }
        match c.state {
            CredState::Unknown => return failed(nv_stx_errors::auz::AUZ_CREDENTIAL_UNKNOWN),
            CredState::Revoked => return failed(nv_stx_errors::auz::AUZ_CREDENTIAL_REVOKED),
            CredState::Active => {}
        }
        let date = std::str::from_utf8(&req.date).expect("date");
        // this lookup's ordinal (`respond` records it before answering)
        let nth = self
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _)| *m == LOOKUP_CREDENTIAL)
            .count();
        let answer_namespace = self
            .answer_namespace
            .filter(|_| self.answer_namespace_lookups.is_none_or(|n| nth <= n));
        let later_restriction = rotated
            .then(|| {
                self.later_restrictions
                    .iter()
                    .find(|(k, _, _)| *k == c.akid)
            })
            .flatten();
        let a = CredentialAnswer {
            k_signing: SigningKey::new(k_signing(&secret, date, &req.region)),
            credential: CredentialRef {
                id: CredentialId::from_bytes(cred_id(&c.akid)).expect("credential"),
                generation: CredentialGeneration::new(self.answer_generation).expect("generation"),
            },
            principal: PrincipalId::from_bytes(c.principal).expect("principal"),
            namespace_id: NamespaceId::from_bytes(answer_namespace.unwrap_or(c.namespace))
                .expect("namespace"),
            restriction: later_restriction
                .or_else(|| self.restrictions.iter().find(|(k, _, _)| *k == c.akid))
                .map(|(_, buckets, actions)| {
                    (
                        buckets
                            .iter()
                            .map(|b| BucketId::from_bytes(*b).expect("bucket"))
                            .collect(),
                        actions.clone(),
                    )
                }),
            not_after_ms: self.not_after_ms.unwrap_or(NOT_AFTER_MS),
            // the principal's facts (#719): the double's membership (Active unless a test says otherwise), read at
            // PrincipalMirror generation 1, which ReadPolicyState below answers unless `mirror_generation` moved it
            principal_kind: PrincipalKind::LocalUser,
            principal_home: PrincipalHome::System,
            membership: self.membership,
            principal_mirror_generation: core::num::NonZeroU64::MIN,
        };
        let bytes = wire::encode_credential_answer(&a).expect("harness: a credential answer");
        let bytes = if self.short_key {
            // the answer re-encoded through SEAM-03's prost mirror with one byte of the key cut off
            let mut m = wire::pb::CredentialAnswer::decode(bytes.as_slice()).expect("harness");
            m.k_signing.truncate(31);
            m.encode_to_vec()
        } else {
            bytes.to_vec()
        };
        ok(proto::response_envelope::Body::CredentialAnswer(bytes))
    }

    /// Every bucket of the envelope's namespace, in name order, each with its owner, as CP-019's catalog scan (the
    /// request's context must name the same namespace; another namespace's buckets are never answered).
    fn list_buckets(&self, namespace: &[u8], body: &[u8]) -> Vec<u8> {
        let req = wire::decode_list_buckets(body).expect("harness: the lb's ListBuckets");
        assert_eq!(
            req.ctx.scope.namespace.as_bytes().as_slice(),
            namespace,
            "harness: the context's namespace is the envelope's"
        );
        let mut buckets: Vec<ListedBucket> = self
            .buckets
            .iter()
            .filter(|(ns, _, _)| ns.as_slice() == namespace)
            .map(|(_, name, owner)| ListedBucket {
                bucket: BucketId::from_bytes(self.id_of(namespace, name)).expect("bucket id"),
                name: name.clone(),
                owner: PrincipalId::from_bytes(*owner).expect("owner"),
                // the bucket guard's generation, as the double's ReadPolicyState answers it
                policy_generation: core::num::NonZeroU64::new(1).expect("1"),
                created_at_ns: CREATED_AT_NS,
            })
            .collect();
        buckets.sort_by(|a, b| a.name.cmp(&b.name));
        let bytes = wire::encode_list_buckets_answer(&ListBucketsAnswer { buckets })
            .expect("harness: a bucket list");
        ok(proto::response_envelope::Body::ListBucketsAnswer(bytes))
    }

    fn policy(&self, namespace: &[u8], body: &[u8], index: usize) -> Vec<u8> {
        if let Some(code) = self.policy_codes.get(index) {
            return failed(*code);
        }
        let req = wire::decode_read_policy_state(body).expect("harness: the lb's ReadPolicyState");
        self.policy_keys
            .lock()
            .unwrap()
            .push(req.guard_keys.clone());
        let tweaks: Vec<Tweak> = self
            .tweaks
            .iter()
            .filter(|(i, _)| *i == index)
            .map(|(_, t)| *t)
            .collect();
        if let Some(code) = tweaks.iter().find_map(|t| match t {
            Tweak::Refuse(c) => Some(*c),
            _ => None,
        }) {
            return failed(code);
        }
        let credential_generation = tweaks
            .iter()
            .find_map(|t| match t {
                Tweak::CredentialGeneration(g) => Some(*g),
                _ => None,
            })
            .unwrap_or(self.credential_generation);
        // the golden request and answer, decoded once per process: SEAM-03's fixture file is read the first time only,
        // so a request's cost here is the double's own work, never the size of that file (S4.7 measurement)
        static GOLDEN: std::sync::OnceLock<(
            nv_stx_metadata::lb_adapter::ReadPolicyState,
            PolicyStateAnswer,
        )> = std::sync::OnceLock::new();
        let (golden_req, base) = GOLDEN.get_or_init(|| {
            let golden_req = wire::decode_read_policy_state(&md_golden("read-policy-state"))
                .expect("golden request");
            let base = wire::decode_policy_state_answer(
                &md_golden("policy-state-answer-owners"),
                &golden_req,
            )
            .expect("golden answer");
            (golden_req, base)
        });
        let mut a: PolicyStateAnswer = base.clone();
        // S3.3 task 6: field 16 beside an answered bucket only, as CP-019 answers it
        a.binding_set_generation = if a.bucket.is_some() {
            self.binding_set_generation
        } else {
            0
        };
        a.role_bindings = self
            .role_bindings
            .iter()
            .filter(|(ns, _)| ns.as_slice() == namespace)
            .map(|(_, b)| b.clone())
            .collect();
        if let Some(owner) = self.namespace_owner {
            a.namespace_owner = owner.map(|o| PrincipalId::from_bytes(o).expect("owner"));
        }
        for t in &tweaks {
            if let Tweak::PolicyGeneration(g) = t {
                a.namespace_authority.policy_generation =
                    nv_stx_types::generation::PolicyGeneration::new(*g).expect("g");
            }
        }
        let owner = req.bucket.as_ref().and_then(|name| {
            self.buckets
                .iter()
                .find(|(ns, b, _)| ns.as_slice() == namespace && b == name)
                .map(|(_, b, o)| (self.id_of(namespace, b), *o))
        });
        let owner = owner.and_then(|(id, o)| {
            let mut answered = (id, o);
            for t in &tweaks {
                match t {
                    Tweak::BucketId(other) => answered.0 = *other,
                    Tweak::Owner(other) => answered.1 = *other,
                    Tweak::BucketAbsent => return None,
                    _ => {}
                }
            }
            Some(answered)
        });
        match owner {
            Some((id, o)) => {
                a.bucket_owner = Some(PrincipalId::from_bytes(o).expect("owner"));
                // each bucket answers its own ID (the golden context otherwise unchanged)
                if let Some(ctx) = a.bucket.as_mut() {
                    ctx.bucket = BucketId::from_bytes(id).expect("bucket id");
                }
                if let Some(doc) = &self.policy_document {
                    let generation = a
                        .bucket_policy
                        .as_ref()
                        .map_or(core::num::NonZeroU64::MIN, |p| p.generation);
                    a.bucket_policy = Some(nv_stx_metadata::lb_adapter::BucketPolicyState {
                        generation,
                        document: Some(doc.clone()),
                    });
                }
                if let Some(v) = self.versioning {
                    a.bucket_versioning = Some(v);
                }
                if let (Some(ctx), Some(name)) = (a.bucket.as_mut(), req.bucket.as_ref())
                    && self.encrypted.contains(name)
                {
                    ctx.encryption.mode = nv_stx_types::context::EncryptionSummary::encrypted(
                        nv_stx_types::ReprTag {
                            code: 0x0202,
                            version: 1,
                        },
                    )
                    .expect("a payload suite");
                }
                if let (Some(ctx), Some(name)) = (a.bucket.as_mut(), req.bucket.as_ref())
                    && self.compressed.contains(name)
                {
                    ctx.compression = nv_stx_types::profile::Selection::Selected(
                        nv_stx_types::profile::CodecSelection::new(
                            nv_stx_types::profile::BUILTIN_CP010_PROVIDER,
                            nv_stx_types::profile::BUILTIN_CP010_CODEC,
                        )
                        .expect("the built-in codec is selectable"),
                    );
                }
            }
            None => {
                // absent in this namespace, whether it exists elsewhere or nowhere: the same answer (SEAM-03 §3.16)
                a.bucket = None;
                a.bucket_policy = None;
                a.bucket_owner = None;
                a.bucket_versioning = None;
            }
        }
        let generation = a.namespace_authority.policy_generation;
        let bucket_policy = a.bucket_policy.as_ref().map(|p| p.generation.get());
        a.guards = req
            .guard_keys
            .iter()
            .map(|k| {
                // the stripes equal the view's policy generation, the bucket guard the answered policy's generation
                // (SEAM-03 §3.16 check_against), the credential the double's credential generation
                let g = match k {
                    PolicyGuardKey::NsPolicy { .. } => generation.get(),
                    PolicyGuardKey::BucketPolicy { .. } => bucket_policy.unwrap_or(1),
                    PolicyGuardKey::Credential { .. } => credential_generation,
                    PolicyGuardKey::PrincipalMirror { .. } => self.mirror_generation,
                    _ => 1,
                };
                (
                    k.clone(),
                    GuardRead::Present(core::num::NonZeroU64::new(g).expect("g")),
                )
            })
            .collect();
        if self.selection == Sel::Provider {
            let view = wire::decode_policy_state_answer(
                &md_golden("policy-state-answer-provider-view"),
                golden_req,
            )
            .expect("golden provider view");
            a.namespace_authority.authz_selection = view.namespace_authority.authz_selection;
        } else if self.selection == Sel::Cp018 {
            a.namespace_authority.authz_selection = Selection::Selected(cp018_release());
        } else {
            a.namespace_authority.authz_selection = Selection::None;
        }
        self.answer_folders(&mut a, namespace, &req, index);
        let bytes = wire::encode_policy_state_answer(&a, &req).expect("harness: a policy answer");
        let bytes = if self.selection == Sel::Missing {
            without_field(&bytes, 6)
        } else {
            bytes
        };
        let bytes = if tweaks.contains(&Tweak::TenantMirrorAbsent) {
            // the prost mirror of SEAM-03, never its checked encoder: an Absent non-folder guard
            let mut pb = wire::pb::PolicyStateAnswer::decode(bytes.as_slice()).expect("own bytes");
            let tenant = nv_stx_types::Cbe::to_cbe_vec(&PolicyGuardKey::TenantMirror);
            for g in pb.guards.iter_mut().filter(|g| g.key == tenant) {
                g.state = wire::GUARD_ABSENT;
                g.generation = 0;
            }
            pb.encode_to_vec()
        } else {
            bytes
        };
        ok(proto::response_envelope::Body::PolicyStateAnswer(bytes))
    }
}

impl Double {
    /// (S4.7) The folder half of `a`, as CP-019's `read_folders` answers it: the gate is the answered bucket's
    /// `folders_ever` in the envelope's namespace; with it open, one answer per requested prefix in request order, the
    /// nearest Present one carrying its descriptor, and the caller's own mapping (by the verified credential's principal)
    /// only when some folder is Present. Another namespace's rows are never answered. (S4.7 task 3) Beside the
    /// caller's mapping, whether the caller owns the object: the seeded owner ([`Double::object_owners`]) of the
    /// request's key at its `version_id`, in the same namespace, compared with the caller's principal, else none.
    fn answer_folders(
        &self,
        a: &mut PolicyStateAnswer,
        namespace: &[u8],
        req: &nv_stx_metadata::lb_adapter::ReadPolicyState,
        index: usize,
    ) {
        let prefixes: Vec<Vec<u8>> = (0..req.folder_chain.len())
            .map(|i| {
                req.folder_chain
                    .prefix_bytes(i)
                    .expect("harness: a chain's prefix")
                    .to_vec()
            })
            .collect();
        self.folder_requests.lock().unwrap().push(prefixes.clone());
        self.version_requests.lock().unwrap().push(req.version_id);
        self.container_requests
            .lock()
            .unwrap()
            .push(req.folder_chain.is_container());
        let name = req.bucket.clone().unwrap_or_default();
        let gate = index >= self.folders_from
            && a.bucket.is_some()
            && self
                .folders_ever
                .iter()
                .any(|(ns, b)| ns.as_slice() == namespace && *b == name);
        a.bucket_has_folders = gate;
        a.folders = Vec::new();
        a.caller_mapping = None;
        a.caller_is_owner = None;
        a.evaluated_selection = None;
        a.evaluated_delete_marker = false;
        if !gate {
            return;
        }
        // (S4.7 folder ACL slice B) a folder's ACL changed between two requests: from that read on, the later rows
        let folders = match &self.refolder {
            Some((from, later)) if index >= *from => later,
            _ => &self.folders,
        };
        let rows: Vec<Option<&FolderRow>> = prefixes
            .iter()
            .map(|p| {
                folders.iter().find(|r| {
                    r.namespace.as_slice() == namespace && r.bucket == name && r.prefix == *p
                })
            })
            .collect();
        let nearest = rows.iter().rposition(Option::is_some);
        let nz = |g: u64| core::num::NonZeroU64::new(g).expect("harness: a generation");
        a.folders = rows
            .iter()
            .enumerate()
            .map(|(i, r)| match r {
                Some(r) => FolderAnswer {
                    read: FolderRead::Present {
                        descriptor_id: nv_stx_types::id::DescriptorId::from_bytes(
                            [r.descriptor; 16],
                        )
                        .expect("descriptor id"),
                        descriptor_generation: nz(r.generation),
                        guard_generation: nz(r.guard),
                    },
                    descriptor: (Some(i) == nearest).then(|| FolderDescriptor {
                        generation: nz(r.generation),
                        canonical: r.canonical.clone(),
                    }),
                },
                None => FolderAnswer {
                    read: FolderRead::Absent,
                    descriptor: None,
                },
            })
            .collect();
        if nearest.is_none() {
            return;
        }
        let principal = self
            .creds
            .iter()
            .find(|c| {
                cred_id(&c.akid) == *req.credential.id.as_bytes()
                    && c.namespace.as_slice() == namespace
            })
            .map(|c| c.principal);
        a.caller_mapping = principal.and_then(|p| {
            self.mappings
                .iter()
                .find(|m| m.0.as_slice() == namespace && m.1 == p)
                .map(|m| CallerSidMapping {
                    sid: m.2.clone(),
                    sid_row: m.3,
                    valid_from_ms: 1_000,
                    valid_until_ms: 0,
                })
        });
        // (S4.7 folder ACL slice C) a listing's container ask reads no owner and no version (fields 12-14 unanswered)
        if req.folder_chain.is_container() {
            return;
        }
        // (S4.7 task 3) the owner of the request's key at the version it names, in this namespace only, compared with
        // the caller's principal (no mapping of the owner is consulted); a caller with no principal, or no seeded
        // owner, answers an unknown owner
        let seeded = self
            .object_owners
            .iter()
            .find(|(ns, b, k, v, _)| {
                ns.as_slice() == namespace
                    && *b == name
                    && k.as_slice() == req.folder_chain.key()
                    && *v == req.version_id
            })
            .map(|r| r.4);
        // (S4.7 task 3, the M1 pin) the current version is the head's now: after an overwrite ([`Double::overwrites`]),
        // its writer's; and beside an answered owner of a head-selected version (no version_id, or Null), the generation
        // compared, as CP-019's field 13 (the double's head names one generation for both)
        let (head_generation, overwritten_by) = self.head_now();
        let mut selected =
            nv_stx_metadata::lb_adapter::EvaluatedSelection::Version(head_generation);
        let mut owner = match (req.version_id, overwritten_by) {
            (None, Some(by)) => Some(by),
            _ => seeded,
        };
        // (S4.7 task 3, the existence-oracle fix) no head: no object, so the caller is "Other" and nothing is selected
        let missing = *self.missing.lock().unwrap()
            && !matches!(
                req.version_id,
                Some(nv_stx_types::PublicVersionId::Versioned(_))
            );
        if missing {
            selected = nv_stx_metadata::lb_adapter::EvaluatedSelection::NoVersion;
        }
        // (S4.7 task 3, the lineage pin) another key's head, as it stands now, for a head-selected version
        if let (None | Some(nv_stx_types::PublicVersionId::Null), Some(h)) = (
            req.version_id,
            self.key_heads.iter().find(|(ns, b, k, _, _)| {
                ns.as_slice() == namespace && *b == name && k.as_slice() == req.folder_chain.key()
            }),
        ) {
            selected = nv_stx_metadata::lb_adapter::EvaluatedSelection::Version(h.3);
            owner = Some(h.4);
        }
        a.caller_is_owner = if missing {
            principal.map(|_| false)
        } else {
            principal.and_then(|p| owner.map(|o| o == p))
        };
        a.evaluated_selection = match req.version_id {
            Some(nv_stx_types::PublicVersionId::Versioned(_)) => None,
            None | Some(nv_stx_types::PublicVersionId::Null) => a
                .caller_is_owner
                .filter(|_| !self.omit_evaluated)
                .map(|_| selected),
        };
        // (S4.7 folder ACL, the SEAM-14 owner's ruling) field 15 beside the pinned version it describes: the key's
        // seeded current version is a delete marker until an overwrite lands
        a.evaluated_delete_marker = self.head_marker
            && overwritten_by.is_none()
            && matches!(
                a.evaluated_selection,
                Some(nv_stx_metadata::lb_adapter::EvaluatedSelection::Version(_))
            );
    }

    /// (S4.7 task 3, the M1 pin) The generation the key's head selects now, and the principal whose overwrite put it
    /// (`None`: no overwrite; the seeded owners stand). Before any overwrite the generation is the golden plan's.
    pub(crate) fn head_now(&self) -> (nv_stx_types::id::InternalGenerationId, Option<[u8; 16]>) {
        let h = self.head.lock().unwrap();
        (h.0.unwrap_or_else(golden_generation), h.1)
    }
}

/// The generation of SEAM-03's golden `lb-read-plan`, which [`resolved_plan`] answers for an unmoved head.
pub(crate) fn golden_generation() -> nv_stx_types::id::InternalGenerationId {
    wire::decode_lb_read_plan(&md_golden("lb-read-plan"), 4)
        .expect("harness: the golden plan")
        .generation
}

/// The bucket ID the double answers for (namespace, name): distinct per bucket, never zero.
pub(crate) fn bucket_id(namespace: &[u8], name: &[u8]) -> [u8; 16] {
    let mut id = [0x6Bu8; 16];
    for (i, b) in namespace.iter().chain(name.iter()).enumerate() {
        id[i % 16] ^= b.rotate_left(u32::try_from(i / 16).expect("small") % 8);
    }
    id[0] |= 1;
    id
}

/// A credential id derived from the access key (distinct per key, never zero).
pub(crate) fn cred_id(akid: &str) -> [u8; 16] {
    let mut id = [0x61u8; 16];
    for (i, b) in akid.bytes().enumerate() {
        id[i % 16] ^= b;
    }
    id[0] |= 1;
    id
}
