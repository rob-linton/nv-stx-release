//! CT-RPC-01 (SEAM-08 §10, golden-fixture), exec half (SEAM-08 0.5): the §3.4 request envelope and the exec service
//! bodies (`schemas/rpc/v1/envelope.proto`, `exec.proto`) against `schemas/rpc/v1/fixtures/exec.v1/cases.tsv`,
//! written by the independent encoder `tools/fixture-ref/nvrpc_exec.py` (M0 rule F24). Every case decodes, re-encodes
//! byte for byte, and gets the verdict the reference states for it from the matching `nv_stx_rpc::exec` validator,
//! under the reference's fixed context. A second test checks the prost mirror against both `.proto` files.
#![allow(clippy::expect_used, clippy::panic, clippy::indexing_slicing)] // test file (SEAM-01 §3.11)

use core::num::NonZeroU64;
use nv_stx_rpc::exec::{self as ex, ExecError, PermitContext, TargetKind};
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::meta::{self, MetaRequest};
use nv_stx_rpc::permit::{PermitKey, permit_mac_input, sign_permit};
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::proto::{Envelope, EnvelopeScope, ResponseEnvelope};
use prost::Message;

const CASES: &str = include_str!("../../../schemas/rpc/v1/fixtures/exec.v1/cases.tsv");
/// SEAM-03's own golden bodies (`tools/fixture-ref/md_lb_adapter.py`), the independent oracle of the META carriage.
const MD_CASES: &str = include_str!("../../../schemas/rpc/fixtures/md-lb-adapter/v1/cases.hex");

/// The bytes of SEAM-03 golden case `name`.
fn md_case(name: &str) -> Vec<u8> {
    let mut lines = MD_CASES
        .lines()
        .skip_while(|l| *l != format!("# name: {name}"));
    assert!(lines.next().is_some(), "SEAM-03 case {name} not found");
    let hexed: String = lines
        .skip_while(|l| l.starts_with('#'))
        .take_while(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    hex(&hexed)
}

/// `ok:<name>` when `got` equals SEAM-03's golden body `<name>` (named by the case's own verdict), else a mismatch.
fn same_as_seam_03(want: &str, got: &[u8]) -> String {
    match want.strip_prefix("ok:") {
        Some(md) if md_case(md) == got => want.to_owned(),
        _ => format!("ok, but the body is not SEAM-03's {want}"),
    }
}
const COMMIT: [u8; 16] = [0xC0; 16];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2).expect("even hex"), 16).expect("fixture hex"))
        .collect()
}

// The reference's fixed context.
fn negotiated() -> FeatureSet {
    FeatureSet::default()
        .with(Feature::CORE_V1)
        .with(Feature::TRANSPORT_LOCAL_OWNED)
        .with(Feature::PERMIT_SHA256)
}

fn scope() -> EnvelopeScope {
    EnvelopeScope {
        tenant: vec![0x11; 16],
        namespace: vec![0x22; 16],
        ..Default::default()
    }
}

fn exec_ref() -> px::ExecutionRef {
    px::ExecutionRef {
        worker: vec![0x99; 16],
        instance_generation: 3,
        execution_generation: (1 << 40) + 41,
    }
}

fn verdict(r: Result<(), ExecError>) -> String {
    match r {
        Ok(()) => "ok".to_owned(),
        Err(e) => e.name().to_owned(),
    }
}

fn round<M: Message + Default>(name: &str, bytes: &[u8]) -> M {
    let m = M::decode(bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
    let re = m.encode_to_vec();
    if name.ends_with("unknown-variant") {
        // The case carries a field number this release does not know (a reserved oneof member). prost drops it
        // (§5: a decoded message is never re-encoded and forwarded), so the re-encoding is strictly shorter.
        assert!(
            re.len() < bytes.len(),
            "{name}: the unknown field is dropped"
        );
    } else {
        assert_eq!(re, bytes, "{name} re-encodes byte-exact");
    }
    m
}

#[test]
fn ct_rpc_01_exec_bodies_golden_fixtures() {
    let s = scope();
    let x = exec_ref();
    // the reference's issuer (nvrpc_exec.py: 12*16, generation 1), standing for the session peer
    let issuer = nv_stx_rpc::proto::InstanceRef {
        instance_id: vec![0x12; 16],
        generation: 1,
    };
    let cx = PermitContext {
        scope: &s,
        exec: &x,
        commit_id: &COMMIT,
        total_len: 5,
        issuer: &issuer,
        digest_alg: ex::DIGEST_SHA256,
    };
    // The reference's session permit key (a fixed test vector, SEAM-08 0.6 §3.6 rule 14).
    let key = PermitKey::new(
        [0x6B; 16],
        NonZeroU64::new((1 << 33) + 3).expect("non-zero"),
        [0x4B; 32],
    );
    let (mut signed_ok, mut mac_input) = (None, None);
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for line in CASES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cols: Vec<&str> = line.split('\t').collect();
        let [name, message, body, want] = cols[..] else {
            panic!("bad fixture line {line:?}");
        };
        let bytes = hex(body);
        let got = match message {
            "envelope" => {
                let e: Envelope = round(name, &bytes);
                verdict(ex::validate_envelope(&e, negotiated()).map(|_| ()))
            }
            "response" => {
                let _: ResponseEnvelope = round(name, &bytes);
                "-".to_owned()
            }
            "accepted-put" | "accepted-read" => {
                let a: px::Accepted = round(name, &bytes);
                let k = if message == "accepted-put" {
                    TargetKind::Put
                } else {
                    TargetKind::Read
                };
                verdict(ex::validate_accepted(&a, k, &s))
            }
            "event" => verdict(ex::validate_event(&round(name, &bytes), 1 << 20)),
            "permit" => {
                let p: px::FinalValidationPermit = round(name, &bytes);
                if name == "permit-signed-ok" {
                    signed_ok = Some(p.clone());
                }
                verdict(ex::validate_permit(&p, &cx, &key))
            }
            "permit-mac-input" => {
                mac_input = Some(bytes.clone());
                "-".to_owned()
            }
            "permit-binding" => verdict(ex::validate_permit_binding(&round(name, &bytes), &cx)),
            "completed-put" => verdict(ex::validate_completed(
                &round(name, &bytes),
                TargetKind::Put,
                &COMMIT,
            )),
            "completed-read" => verdict(ex::validate_completed(
                &round(name, &bytes),
                TargetKind::Read,
                &COMMIT,
            )),
            // S1.14 task 3: unary, so no Accepted commit to compare (storage's own commit is checked as an ID)
            "completed-principal" => verdict(ex::validate_completed(
                &round(name, &bytes),
                TargetKind::Principal,
                &COMMIT,
            )),
            // S4.7: unary, so no Accepted commit to compare (storage's own commit is checked as an ID when present)
            "completed-identity" => verdict(ex::validate_completed(
                &round(name, &bytes),
                TargetKind::IdentityMapping,
                &COMMIT,
            )),
            // S4.7 (WP-D3-07): unary likewise
            "completed-folder" => verdict(ex::validate_completed(
                &round(name, &bytes),
                TargetKind::FolderSecurity,
                &COMMIT,
            )),
            "reconcile-fence" => verdict(ex::validate_reconcile_result(&round(name, &bytes), true)),
            "reconcile-nofence" => {
                verdict(ex::validate_reconcile_result(&round(name, &bytes), false))
            }
            "credit-grant" => verdict(ex::validate_credit_grant(&round(name, &bytes))),
            "cancel" => verdict(ex::validate_cancel(&round(name, &bytes))),
            // META bodies (0.7): an `ok:<name>` case's carried bytes must equal SEAM-03's golden body <name>
            "meta-envelope" | "meta-envelope-base" => {
                let e: Envelope = round(name, &bytes);
                let negotiated = if message == "meta-envelope" {
                    negotiated().with(Feature::META_POLICY_STATE)
                } else {
                    negotiated()
                };
                match meta::validate_meta_envelope(&e, negotiated) {
                    Ok(
                        MetaRequest::ResolveRead(b)
                        | MetaRequest::LookupCredential(b)
                        | MetaRequest::ReadPolicyState(b)
                        | MetaRequest::ListObjects(b)
                        | MetaRequest::ListBuckets(b)
                        | MetaRequest::ListUploads(b)
                        | MetaRequest::ListParts(b)
                        | MetaRequest::AppendMeterCheckpoint(b)
                        | MetaRequest::ReadClusterMembership(b)
                        | MetaRequest::OwnMeterProducer(b),
                    ) => same_as_seam_03(want, b),
                    Err(e) => e.name().to_owned(),
                }
            }
            "meta-response-1" | "meta-response-4" | "meta-response-8" => {
                let mut r: ResponseEnvelope = round(name, &bytes);
                let method: u32 = message
                    .rsplit('-')
                    .next()
                    .and_then(|m| m.parse().ok())
                    .expect("method");
                match meta::take_response_body(&mut r, method) {
                    Ok(b) => {
                        assert!(r.body.is_none(), "{name}: the body was moved out");
                        same_as_seam_03(want, &b)
                    }
                    Err(e) => e.name().to_owned(),
                }
            }
            other => panic!("{name}: message {other}"),
        };
        assert_eq!(got, want, "{name}");
        *seen.entry(message.to_owned()).or_default() += 1;
    }
    // 19 before S1.14 task 3 added completed-principal; 20 before S4.7 added completed-identity; 21 before S4.7's
    // WP-D3-07 added completed-folder
    assert_eq!(seen.len(), 22, "{seen:?}");
    // §3.28: the shared encoder writes exactly the reference's MAC input, and signing reproduces the reference's tag.
    let p = signed_ok.expect("permit-signed-ok");
    assert_eq!(
        Some(permit_mac_input(&p).expect("valid")),
        mac_input,
        "MAC input"
    );
    let mut resigned = p.clone();
    sign_permit(&mut resigned, &key).expect("sign");
    assert_eq!(resigned, p, "sign_permit reproduces the reference tag");
}

fn truncations<M: Message + Default + PartialEq>(name: &str, bytes: &[u8]) {
    let full = M::decode(bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
    for n in 0..bytes.len() {
        // Never a panic, and never the full message: a cut inside a field is a decode error, and a cut at a field
        // boundary decodes to a smaller message that the validators then judge on its own.
        if let Ok(m) = M::decode(bytes.get(..n).unwrap_or_default()) {
            assert!(
                m != full,
                "{name}: a {n}-byte prefix decodes to the whole message"
            );
        }
    }
}

/// CT-RPC-02 (SEAM-08 §10, unit half for the exec bodies): every prefix of every golden body is refused or decodes to a
/// different, smaller message, never panicking and never allocating beyond the input (prost bounds lengths by the
/// buffer).
#[test]
fn ct_rpc_02_exec_bodies_truncated() {
    let mut n = 0;
    for line in CASES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cols: Vec<&str> = line.split('\t').collect();
        let [name, message, body, _] = cols[..] else {
            panic!("bad fixture line {line:?}");
        };
        if name.ends_with("unknown-variant") {
            continue; // the decoded message drops the unknown field, so it is smaller than the body by design
        }
        let bytes = hex(body);
        match message {
            "envelope" | "meta-envelope" | "meta-envelope-base" => {
                truncations::<Envelope>(name, &bytes)
            }
            "response" | "meta-response-1" | "meta-response-4" | "meta-response-8" => {
                truncations::<ResponseEnvelope>(name, &bytes)
            }
            "accepted-put" | "accepted-read" => truncations::<px::Accepted>(name, &bytes),
            "event" => truncations::<px::StreamEvent>(name, &bytes),
            "permit" | "permit-binding" => truncations::<px::FinalValidationPermit>(name, &bytes),
            "completed-put"
            | "completed-read"
            | "completed-principal"
            | "completed-identity"
            | "completed-folder" => truncations::<px::Completed>(name, &bytes),
            "reconcile-fence" | "reconcile-nofence" => {
                truncations::<px::ReconcileResult>(name, &bytes)
            }
            "credit-grant" => truncations::<px::CreditGrant>(name, &bytes),
            "cancel" => truncations::<px::Cancel>(name, &bytes),
            "permit-mac-input" => continue, // raw MAC input bytes, not a protobuf message
            other => panic!("{name}: message {other}"),
        }
        n += 1;
    }
    // 93 before SEAM-08 0.10 added the four PUT-generation cases; 97 before 0.14 added the fourteen policy-guard cases;
    // 111 before 0.14's revision 2 added dispatch-guards-count-1025; 112 before S1.14 task 3's eight principal cases;
    // 120 before S4.7's thirteen identity-mapping cases; 133 before S4.6 Object Lock slice 2's five bucket-target
    // cases (BucketTarget.object_lock_enabled, tag 8); 138 before S4.7 WP-D3-07's twelve folder-security cases; 150
    // before S4.7 folder ACL slice B's six PUT-pin cases (PutTarget.expected_head, tags 9/10); 156 before its seven
    // Complete cases (CompleteTarget.expected_head, tags 7/8); 163 before S3 If-None-Match's three cases
    // (PutTarget.if_none_match_any tag 11, CompleteTarget.if_none_match_any tag 9); 166 before S4.25's two grant cases
    // (BucketTarget.grant_delete, tag 9)
    assert_eq!(
        n, 168,
        "every golden case but the two unknown-variant ones and the MAC input"
    );
}

/// (file, message, field, tag) for every field of the mirrored messages.
const FIELDS: &[(&str, &str, &str, u32)] = &[
    ("common", "InstanceRef", "instance_id", 1),
    ("common", "InstanceRef", "generation", 2),
    ("envelope", "RequestIds", "request_id", 1),
    ("envelope", "RequestIds", "route_attempt", 2),
    ("envelope", "RequestIds", "delegation_depth", 3),
    ("envelope", "RequestIds", "commit_id", 4),
    ("envelope", "EnvelopeScope", "tenant", 1),
    ("envelope", "EnvelopeScope", "namespace", 2),
    ("envelope", "EnvelopeScope", "profile_id", 3),
    ("envelope", "EnvelopeScope", "profile_version", 4),
    ("envelope", "EnvelopeScope", "policy_generation", 5),
    ("envelope", "EnvelopeScope", "namespace_epoch", 6),
    ("envelope", "EnvelopeScope", "storage_format_version", 7),
    ("envelope", "Envelope", "service", 1),
    ("envelope", "Envelope", "method", 2),
    ("envelope", "Envelope", "required", 3),
    ("envelope", "Envelope", "ids", 4),
    ("envelope", "Envelope", "scope", 5),
    ("envelope", "Envelope", "budget_ms", 6),
    ("envelope", "Envelope", "trace", 7),
    ("envelope", "Envelope", "config_generation", 8),
    ("envelope", "Envelope", "reserve_credits", 16),
    ("envelope", "Envelope", "release_credits", 17),
    ("envelope", "Envelope", "dispatch", 18),
    ("envelope", "Envelope", "reconcile", 19),
    ("envelope", "Envelope", "resolve_read", 20),
    ("envelope", "Envelope", "lookup_credential", 21),
    ("envelope", "Envelope", "read_policy_state", 22),
    ("envelope", "Envelope", "ext", 15),
    ("envelope", "ResponseEnvelope", "status", 1),
    ("envelope", "ResponseEnvelope", "error", 2),
    ("envelope", "ResponseEnvelope", "required", 3),
    ("envelope", "ResponseEnvelope", "credit_grant", 16),
    ("envelope", "ResponseEnvelope", "completed", 17),
    ("envelope", "ResponseEnvelope", "reconcile_result", 18),
    ("envelope", "ResponseEnvelope", "lb_read_plan", 19),
    ("envelope", "ResponseEnvelope", "credential_answer", 20),
    ("envelope", "ResponseEnvelope", "policy_state_answer", 21),
    ("exec", "ReserveCredits", "op_class", 1),
    ("exec", "ReserveCredits", "est_bytes", 2),
    ("exec", "ReserveCredits", "est_cpu_us", 3),
    ("exec", "ReserveCredits", "namespace", 4),
    ("exec", "CreditGrant", "grant_id", 1),
    ("exec", "CreditGrant", "credits", 2),
    ("exec", "CreditGrant", "staging_bytes", 3),
    ("exec", "CreditGrant", "ttl_ms", 4),
    ("exec", "ReleaseCredits", "grant_id", 1),
    ("exec", "BindRelayPool", "slots", 1),
    ("exec", "BindRelayPool", "slot_size", 2),
    ("exec", "Dispatch", "op", 1),
    ("exec", "Dispatch", "context", 2),
    ("exec", "Dispatch", "capability", 3),
    ("exec", "Dispatch", "capability_id", 4),
    ("exec", "Dispatch", "evidence", 5),
    ("exec", "Dispatch", "pins", 6),
    ("exec", "Dispatch", "target", 7),
    ("exec", "Dispatch", "credit", 8),
    ("exec", "Dispatch", "transport", 9),
    ("exec", "Dispatch", "route", 10),
    ("exec", "Dispatch", "policy_guards", 13),
    ("exec", "Dispatch", "early_windows", 14),
    ("exec", "OriginalRequestEvidence", "method", 1),
    ("exec", "OriginalRequestEvidence", "host", 2),
    ("exec", "OriginalRequestEvidence", "raw_path", 3),
    ("exec", "OriginalRequestEvidence", "raw_query", 4),
    ("exec", "OriginalRequestEvidence", "signed_header_names", 5),
    ("exec", "OriginalRequestEvidence", "signed_header_values", 6),
    ("exec", "OriginalRequestEvidence", "credential_scope", 7),
    ("exec", "PinnedGenerations", "bucket_pipeline", 1),
    ("exec", "PinnedGenerations", "provider_profile", 2),
    ("exec", "PinnedGenerations", "policy", 3),
    ("exec", "PinnedGenerations", "binding", 4),
    ("exec", "PinnedGenerations", "placement", 5),
    ("exec", "PinnedGenerations", "topology", 6),
    ("exec", "PinnedGenerations", "configuration", 7),
    ("exec", "PinnedGenerations", "namespace_epoch", 8),
    ("exec", "PinnedGenerations", "lock_policy", 9),
    ("exec", "PinnedGenerations", "writer_fence", 10),
    ("exec", "TargetIdentity", "read", 1),
    ("exec", "TargetIdentity", "put", 2),
    ("exec", "TargetIdentity", "delete", 3),
    ("exec", "TargetIdentity", "part", 4),
    ("exec", "TargetIdentity", "complete", 5),
    ("exec", "TargetIdentity", "upload", 8),
    ("exec", "PartTarget", "bucket", 1),
    ("exec", "PartTarget", "key", 2),
    ("exec", "PartTarget", "upload_id", 3),
    ("exec", "PartTarget", "part_number", 4),
    ("exec", "PartTarget", "declared_len", 5),
    ("exec", "PartTarget", "generation", 6),
    ("exec", "PartTarget", "checksum_alg", 7),
    // S5.12 step 2b: the holder's writer-lock token on the multipart steps (PutTarget.lock_token's rule)
    ("exec", "PartTarget", "lock_token", 8),
    ("exec", "CompleteTarget", "bucket", 1),
    ("exec", "CompleteTarget", "key", 2),
    ("exec", "CompleteTarget", "upload_id", 3),
    ("exec", "CompleteTarget", "generation", 4),
    ("exec", "CompleteTarget", "parts", 5),
    ("exec", "CompleteTarget", "continued", 6),
    ("exec", "CompleteTarget", "expected_generation", 7),
    ("exec", "CompleteTarget", "expected_none", 8),
    ("exec", "CompleteTarget", "if_none_match_any", 9),
    ("exec", "CompleteTarget", "lock_token", 10),
    ("exec", "CompleteParts", "parts", 1),
    ("exec", "CompleteParts", "last", 2),
    ("exec", "CompletedPart", "part_number", 1),
    ("exec", "CompletedPart", "etag", 2),
    ("exec", "CompletedPart", "checksum_alg", 3),
    ("exec", "CompletedPart", "checksum", 4),
    ("exec", "UploadTarget", "bucket", 1),
    ("exec", "UploadTarget", "key", 2),
    ("exec", "UploadTarget", "upload_id", 3),
    ("exec", "UploadTarget", "op", 4),
    ("exec", "UploadTarget", "generation", 5),
    ("exec", "UploadTarget", "checksum_alg", 6),
    ("exec", "UploadTarget", "lock_token", 7),
    ("exec", "TargetIdentity", "bucket", 9),
    ("exec", "BucketTarget", "op", 1),
    ("exec", "BucketTarget", "name", 2),
    ("exec", "BucketTarget", "bucket", 3),
    ("exec", "BucketTarget", "document", 4),
    // WP-D2-05 task 2 PR-2 (pilot): the destination-grant writes
    ("exec", "BucketTarget", "release_digest", 5),
    ("exec", "BucketTarget", "grant_id", 6),
    // Slice 1 of SEAM-21 (pilot): the bucket-limits write's If-Match generation
    ("exec", "BucketTarget", "expected_generation", 7),
    // S4.6 Object Lock slice 2 (SEAM-08 co-owner ruling, 10 November 2026): the CREATE-only lock flag (bit 23)
    ("exec", "BucketTarget", "object_lock_enabled", 8),
    // S4.25: the CREATE_GRANT-only delete action
    ("exec", "BucketTarget", "grant_delete", 9),
    // S3.9 1b: the CREATE_GRANT-only source bucket and grantee
    ("exec", "BucketTarget", "grant_source_bucket", 10),
    ("exec", "BucketTarget", "grant_grantee", 11),
    // S1.14 task 3 (pilot): CreateTenantPrincipal
    ("exec", "TargetIdentity", "principal", 10),
    ("exec", "PrincipalTarget", "op", 1),
    // S4.6 tagging slice 2: Put/DeleteObjectTagging (SEAM-08 §3.10 Metadata, the reserved tag 7)
    ("exec", "TargetIdentity", "metadata", 7),
    ("exec", "MetadataTarget", "op", 1),
    ("exec", "MetadataTarget", "bucket", 2),
    ("exec", "MetadataTarget", "key", 3),
    ("exec", "MetadataTarget", "generation", 4),
    ("exec", "MetadataTarget", "tags", 5),
    // S4.6 Object Lock slice 1: PutObjectLegalHold / GetObjectLegalHold
    ("exec", "MetadataTarget", "legal_hold", 6),
    ("exec", "Outcome", "legal_hold", 8),
    ("exec", "LegalHoldDone", "internal_generation", 1),
    ("exec", "LegalHoldDone", "status", 2),
    // S4.6 Object Lock slice 2: PutObjectRetention / GetObjectRetention
    ("exec", "MetadataTarget", "retention_mode", 7),
    ("exec", "MetadataTarget", "retain_until_ms", 8),
    ("exec", "MetadataTarget", "bypass_governance", 9),
    ("exec", "Outcome", "retention", 9),
    ("exec", "RetentionDone", "internal_generation", 1),
    ("exec", "RetentionDone", "mode", 2),
    ("exec", "RetentionDone", "retain_until_ms", 3),
    // S4.6 writer locks (pilot): WriterLock Acquire/Heartbeat/Release
    ("exec", "TargetIdentity", "writer_lock", 11),
    ("exec", "WriterLockTarget", "op", 1),
    ("exec", "WriterLockTarget", "bucket", 2),
    ("exec", "WriterLockTarget", "key", 3),
    ("exec", "WriterLockTarget", "lock_token", 4),
    // S4.6 writer locks slice 3: the break's expected counter and reason
    ("exec", "WriterLockTarget", "expected_counter", 5),
    ("exec", "WriterLockTarget", "reason", 6),
    // S4.7 (pilot): Put/Get/Delete/ListIdentityMappings
    ("exec", "TargetIdentity", "identity_mapping", 12),
    ("exec", "IdentityMappingTarget", "op", 1),
    ("exec", "IdentityMappingTarget", "subject_kind", 2),
    ("exec", "IdentityMappingTarget", "subject", 3),
    ("exec", "IdentityMappingTarget", "sid", 4),
    ("exec", "IdentityMappingTarget", "max_keys", 5),
    ("exec", "Outcome", "identity_mapping", 10),
    ("exec", "IdentityMappingDone", "mappings", 1),
    ("exec", "IdentityMappingDone", "truncated", 2),
    ("exec", "IdentityMappingDone", "commit_id", 3),
    ("exec", "IdentityMappingEntry", "subject_kind", 1),
    ("exec", "IdentityMappingEntry", "subject", 2),
    ("exec", "IdentityMappingEntry", "sid", 3),
    ("exec", "IdentityMappingEntry", "valid_from_ms", 4),
    ("exec", "IdentityMappingEntry", "valid_until_ms", 5),
    ("exec", "IdentityMappingEntry", "admin", 6),
    ("exec", "IdentityMappingEntry", "generation", 7),
    // S4.7 WP-D3-07 (pilot): Put/Get/DeleteFolderSecurity
    ("exec", "TargetIdentity", "folder_security", 13),
    ("exec", "FolderSecurityTarget", "op", 1),
    ("exec", "FolderSecurityTarget", "bucket", 2),
    ("exec", "FolderSecurityTarget", "prefix", 3),
    ("exec", "FolderSecurityTarget", "descriptor", 4),
    ("exec", "Outcome", "folder_security", 11),
    ("exec", "FolderSecurityDone", "descriptor", 1),
    ("exec", "FolderSecurityDone", "descriptor_generation", 2),
    ("exec", "FolderSecurityDone", "guard_generation", 3),
    ("exec", "FolderSecurityDone", "commit_id", 4),
    ("exec", "DeleteTarget", "bucket", 1),
    ("exec", "DeleteTarget", "key", 2),
    ("exec", "DeleteTarget", "generation", 3),
    ("exec", "ReadTarget", "bucket", 1),
    ("exec", "ReadTarget", "key", 2),
    ("exec", "ReadTarget", "generation", 3),
    ("exec", "ReadTarget", "range", 4),
    ("exec", "ReadTarget", "range_spec", 5),
    ("exec", "ReadTarget", "if_match", 6),
    ("exec", "RangeSpec", "first", 1),
    ("exec", "RangeSpec", "last", 2),
    ("exec", "RangeSpec", "suffix_len", 3),
    ("exec", "PutTarget", "bucket", 1),
    ("exec", "PutTarget", "key", 2),
    ("exec", "PutTarget", "declared_len", 3),
    ("exec", "PutTarget", "generation", 4),
    ("exec", "PutTarget", "content_type", 5),
    ("exec", "PutTarget", "user_metadata", 6),
    ("exec", "PutTarget", "tags", 7),
    // S4.6 slice 3: the holder's writer-lock token on its own PutObject
    ("exec", "PutTarget", "lock_token", 8),
    // S4.7 folder ACL slice B: the oneof expected_head, the folder decision's head pin (feature bit 25)
    ("exec", "PutTarget", "expected_generation", 9),
    ("exec", "PutTarget", "expected_none", 10),
    ("exec", "PutTarget", "if_none_match_any", 11),
    ("exec", "Tag", "key", 1),
    ("exec", "Tag", "value", 2),
    ("exec", "UserMetadataEntry", "name", 1),
    ("exec", "UserMetadataEntry", "value", 2),
    ("exec", "ByteRange", "start", 1),
    ("exec", "ByteRange", "end_exclusive", 2),
    ("exec", "CreditRef", "grant_id", 1),
    ("exec", "CreditRef", "reserve_inline", 2),
    ("exec", "TransportPlan", "kind", 1),
    ("exec", "TransportPlan", "protection", 2),
    ("exec", "TransportPlan", "suite", 3),
    ("exec", "TransportPlan", "window_size", 4),
    ("exec", "TransportPlan", "initial_window_credits", 5),
    ("exec", "TransportPlan", "class", 6),
    ("exec", "TransportPlan", "digest_alg", 7),
    ("exec", "TransportPlan", "release_token", 8),
    ("exec", "RouteDecisionRecord", "attempt", 1),
    ("exec", "RouteDecisionRecord", "chosen", 2),
    ("exec", "RouteDecisionRecord", "reason", 3),
    ("exec", "RouteDecisionRecord", "band_floor_us", 4),
    ("exec", "RouteDecisionRecord", "band_ceiling_us", 5),
    ("exec", "RouteDecisionRecord", "candidates_considered", 6),
    ("exec", "RouteDecisionRecord", "fallback", 7),
    ("exec", "Reconcile", "commit_id", 1),
    ("exec", "Reconcile", "fence_if_unpublished", 2),
    ("exec", "Reconcile", "bucket", 3),
    ("exec", "Reconcile", "key", 4),
    ("exec", "Reconcile", "generation", 5),
    ("exec", "ReconcileResult", "committed", 1),
    ("exec", "ReconcileResult", "fenced", 2),
    ("exec", "ReconcileResult", "pending", 3),
    ("exec", "Completed", "outcome", 1),
    ("exec", "Completed", "audit", 2),
    ("exec", "Outcome", "committed", 1),
    ("exec", "Outcome", "read_done", 2),
    ("exec", "Outcome", "part_staged", 3),
    ("exec", "Outcome", "meta", 4),
    ("exec", "PartStaged", "upload_id", 1),
    ("exec", "PartStaged", "part_number", 2),
    ("exec", "PartStaged", "part_generation", 3),
    ("exec", "PartStaged", "etag", 4),
    ("exec", "PartStaged", "commit_id", 5),
    ("exec", "MetaDone", "upload_id", 1),
    ("exec", "Outcome", "bucket", 5),
    ("exec", "BucketDone", "bucket", 1),
    ("exec", "BucketDone", "commit_id", 2),
    ("exec", "BucketDone", "grant_id", 3),
    ("exec", "BucketDone", "document", 4),
    ("exec", "BucketDone", "limits_generation", 5),
    // S4.6 Object Lock slice 2: GetObjectLockConfiguration's answer
    ("exec", "BucketDone", "object_lock", 6),
    ("exec", "Outcome", "principal", 6),
    ("exec", "PrincipalDone", "principal_id", 1),
    ("exec", "PrincipalDone", "access_key_id", 2),
    ("exec", "PrincipalDone", "secret", 3),
    ("exec", "PrincipalDone", "commit_id", 4),
    ("exec", "Outcome", "writer_lock", 7),
    ("exec", "WriterLockDone", "state", 1),
    ("exec", "WriterLockDone", "fencing_counter", 2),
    ("exec", "WriterLockDone", "namespace_epoch", 3),
    ("exec", "WriterLockDone", "heartbeat_seq", 4),
    ("exec", "WriterLockDone", "lock_token", 5),
    ("exec", "WriterLockDone", "commit_id", 6),
    ("exec", "CommittedOutcome", "internal_generation", 1),
    ("exec", "CommittedOutcome", "public_version_id", 2),
    ("exec", "CommittedOutcome", "etag", 3),
    ("exec", "CommittedOutcome", "commit_id", 4),
    ("exec", "CommittedOutcome", "delete_marker", 5),
    ("exec", "ReadDone", "bytes_sent", 1),
    ("exec", "ReadDone", "checksum_verified", 2),
    ("exec", "AuditEvidence", "required", 1),
    ("exec", "AuditEvidence", "persisted", 2),
    ("exec", "StreamEvent", "accepted", 1),
    ("exec", "StreamEvent", "window_grant", 2),
    ("exec", "StreamEvent", "window_posted", 3),
    ("exec", "StreamEvent", "window_released", 4),
    ("exec", "StreamEvent", "stream_end", 5),
    ("exec", "StreamEvent", "final_validation_permit", 7),
    ("exec", "StreamEvent", "complete_parts", 8),
    ("exec", "ExecutionRef", "worker", 1),
    ("exec", "ExecutionRef", "instance_generation", 2),
    ("exec", "ExecutionRef", "execution_generation", 3),
    ("exec", "Accepted", "exec", 1),
    ("exec", "Accepted", "commit_id", 2),
    ("exec", "Accepted", "windows", 3),
    ("exec", "Accepted", "head", 4),
    ("exec", "Accepted", "payload_bind", 5),
    ("exec", "Accepted", "served_inline", 6),
    ("exec", "Accepted", "first_granted_seq", 7),
    ("exec", "HeadConfirm", "internal_generation", 1),
    ("exec", "HeadConfirm", "length", 2),
    ("exec", "HeadConfirm", "representation", 3),
    ("exec", "HeadConfirm", "etag", 4),
    ("exec", "HeadConfirm", "public_version", 5),
    ("exec", "HeadConfirm", "last_modified_ms", 6),
    ("exec", "HeadConfirm", "content_type", 7),
    ("exec", "HeadConfirm", "served", 8),
    ("exec", "HeadConfirm", "user_metadata", 9),
    ("exec", "HeadConfirm", "tag_count", 10),
    ("exec", "PayloadChannelToken", "namespace", 1),
    ("exec", "PayloadChannelToken", "token", 2),
    ("exec", "PayloadChannelToken", "ttl_ms", 3),
    ("exec", "WindowGrantEntry", "window_seq", 1),
    ("exec", "WindowGrantEntry", "remote_window", 2),
    ("exec", "WindowGrant", "grants", 1),
    ("exec", "WindowPosted", "seq", 1),
    ("exec", "WindowPosted", "logical_offset", 2),
    ("exec", "WindowPosted", "len", 3),
    ("exec", "WindowPosted", "window", 4),
    ("exec", "WindowPosted", "crc32c", 5),
    ("exec", "WindowReleased", "seq", 1),
    ("exec", "StreamEnd", "total_len", 1),
    ("exec", "FinalValidationPermit", "permit_id", 1),
    ("exec", "FinalValidationPermit", "tenant", 2),
    ("exec", "FinalValidationPermit", "namespace", 3),
    ("exec", "FinalValidationPermit", "target", 4),
    ("exec", "FinalValidationPermit", "exec", 5),
    ("exec", "FinalValidationPermit", "actual_len", 6),
    ("exec", "FinalValidationPermit", "digest", 7),
    ("exec", "FinalValidationPermit", "content_md5", 8),
    ("exec", "FinalValidationPermit", "checksums", 9),
    ("exec", "FinalValidationPermit", "validated", 10),
    ("exec", "FinalValidationPermit", "issuer", 11),
    ("exec", "FinalValidationPermit", "auth", 12),
    ("exec", "PermitTarget", "put", 1),
    ("exec", "PermitPut", "commit_id", 1),
    ("exec", "PermitTarget", "part", 2),
    ("exec", "PermitPart", "commit_id", 1),
    ("exec", "PermitPart", "upload_id", 2),
    ("exec", "PermitPart", "part_number", 3),
    ("exec", "PermitPart", "generation", 4),
    ("exec", "PermitTarget", "complete", 3),
    ("exec", "PermitComplete", "commit_id", 1),
    ("exec", "PermitComplete", "upload_id", 2),
    ("exec", "PermitComplete", "generation", 3),
    ("exec", "Digest", "alg", 1),
    ("exec", "Digest", "value", 2),
    ("exec", "ChecksumValue", "algorithm", 1),
    ("exec", "ChecksumValue", "value", 2),
    ("exec", "PermitAuth", "alg", 1),
    ("exec", "PermitAuth", "key_ref", 2),
    ("exec", "PermitAuth", "value", 3),
    ("exec", "PermitAuth", "key_generation", 4),
    ("exec", "Cancel", "reason", 1),
    ("exec", "Cancel", "transport_reason", 2),
    ("exec", "Cancel", "fence_seq", 3),
    ("exec", "Cancel", "detail", 4),
];

fn proto(file: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/../../schemas/rpc/v1/{file}.proto",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("proto file")
}

fn numbered(block: &str) -> Vec<String> {
    block
        .lines()
        .map(|l| l.split("//").next().unwrap_or("").trim().to_owned())
        .filter(|l| l.ends_with(';') && l.contains(" = ") && !l.starts_with("reserved"))
        .collect()
}

#[test]
fn the_mirror_matches_the_proto_files() {
    for file in ["common", "exec"] {
        let p = proto(file);
        assert!(p.contains("// x-nv-stx-seam: SEAM-08\n"), "{file}");
        assert!(
            p.contains(&format!(
                "// x-nv-stx-seam-version: {}\n",
                nv_stx_rpc::SEAM_VERSION
            )),
            "{file}"
        );
    }
    let envelope = proto("envelope");
    assert!(envelope.contains(&format!(
        "// x-nv-stx-seam-version: {}\n",
        nv_stx_rpc::SEAM_VERSION
    )));
    for (file, message, field, tag) in FIELDS {
        let p = proto(file);
        let block = p
            .split(&format!("\nmessage {message} {{"))
            .nth(1)
            .and_then(|b| b.split("\n}").next())
            .unwrap_or_else(|| panic!("{file}: message {message}"));
        let found = numbered(block)
            .iter()
            .any(|l| l.ends_with(&format!(" {field} = {tag};")));
        assert!(
            found,
            "{file}.proto {message}.{field} = {tag} is not in the proto file"
        );
    }
    // Every numbered field of common.proto and exec.proto is mirrored (the session messages of envelope.proto are
    // held by the hello and session fixtures).
    for file in ["common", "exec"] {
        let p = proto(file);
        let all = p
            .split("\nmessage ")
            .skip(1)
            .map(|m| numbered(m.split("\n}").next().unwrap_or("")).len())
            .sum::<usize>();
        let mirrored = FIELDS.iter().filter(|f| f.0 == file).count();
        assert_eq!(all, mirrored, "{file}.proto fields vs mirror");
    }
    // The InstanceRef move kept the wire: envelope.proto no longer defines it and imports common.proto.
    assert!(!envelope.contains("\nmessage InstanceRef {"));
    assert!(envelope.contains("import \"rpc/v1/common.proto\";"));
    assert!(envelope.contains("import \"rpc/v1/exec.proto\";"));
}
