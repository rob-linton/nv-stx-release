//! S4.18 T2-1c-1 unit tests of the 0x0219 repository write's pure steps (module docs 1, 3, 6, the ticket decision and the
//! receipt). DENY: every refused request, Destination and ticket row; ALLOW: the in-prefix keys, the loopback, the live
//! ticket and the identical object. The publication itself is `serve::drive_tests::repository_write_e2e`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;
use nv_stx_backup::destination::DestinationProfile;
use nv_stx_metadata::records::backup_policy::{ENCRYPTION_NONE, STATE_ACTIVE};
use nv_stx_metadata::records::backup_state::{BackupState, KIND_FULL, TicketBody};
use nv_stx_metadata::records::destination::{
    CREDENTIAL_INJECTED, METHOD_GET, METHOD_HEAD, OWNER_PROVIDER, PURPOSE_E11_BACKUP,
};
use nv_stx_metadata::records::plugin_binding::BindingSetHead;
use nv_stx_types::id::{ClusterId, EgressGrantId, NamespaceId, RepositoryId, TenantId};
use nv_stx_types::name::BucketName;
use prost::Message as _;

const ATTEMPT: [u8; 16] = [0xBA; 16];
const CHECKPOINT: [u8; 16] = [0xC4; 16];
const POLICY: [u8; 16] = [0xB1; 16];
const DEST: [u8; 16] = [0xDE; 16];
const SEQ: u64 = 2;
const EXPIRES_MS: u64 = 90_000;

fn scope(t: u8, n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([t; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn attempt() -> BackupAttemptId {
    BackupAttemptId::from_bytes(ATTEMPT).unwrap()
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .try_into()
        .unwrap()
}

fn body(key: &str, bytes: &[u8], digest: &[u8]) -> Vec<u8> {
    PutRepositoryObjectRequest {
        attempt: ATTEMPT.to_vec(),
        key: key.into(),
        bytes: bytes.to_vec(),
        sha256: digest.to_vec(),
    }
    .encode_to_vec()
}

fn good(key: &str, bytes: &[u8]) -> Vec<u8> {
    body(key, bytes, &sha(bytes))
}

const INLINE: u64 = 1 << 20;

/// The attempt's segment `<seq:016x>-<ck:032x>` of [`CHECKPOINT`] at [`SEQ`].
const SEG: &str = "0000000000000002-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4";
/// This attempt's manifest key.
const MF: &str = "ckpt/0000000000000002-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4.mf";

#[test]
fn an_in_prefix_snapshot_inventory_or_manifest_key_is_accepted_with_its_sequence_and_checkpoint() {
    let other = "000000000000000a-c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5";
    for (key, seq, ck) in [
        (format!("snap/{SEG}/00000000.sp"), 2, CHECKPOINT),
        (format!("inv/{SEG}/00000000.iv"), 2, CHECKPOINT),
        (MF.to_owned(), 2, CHECKPOINT),
        (format!("ckpt/{other}.mf"), 10, [0xC5; 16]),
    ] {
        let key = key.as_str();
        let got = check_request(&good(key, b"part bytes"), INLINE).unwrap();
        assert_eq!(got.key, key);
        assert_eq!(
            got.scope,
            KeyScope::Attempt {
                seq,
                checkpoint: CheckpointId::from_bytes(ck).unwrap()
            },
            "{key}"
        );
        assert_eq!(got.attempt, attempt());
        assert_eq!(got.bytes, b"part bytes");
        assert_eq!(got.sha256, sha(b"part bytes"));
    }
}

#[test]
fn a_key_outside_the_writable_grammar_is_malformed_and_never_reaches_a_read() {
    let long = format!("snap/{SEG}/{}.sp", "0".repeat(KEY_MAX));
    let seg_seal = format!("ckpt/{SEG}.seal");
    for key in [
        // S4.18 T2-1d M2: never a seal from a provider (the kernel writes it after acceptance)
        "ckpt/0000000000000002.seal",
        "ckpt/000000000000000a.seal",
        seg_seal.as_str(),
        // M1: never the per-sequence forms (an attempt's objects carry its CheckpointId)
        "ckpt/0000000000000002.mf",
        "snap/0000000000000002/00000000.sp",
        "inv/0000000000000002/00000000.iv",
        // never a rec/ key outside the part form (S4.18 T2-1e), nor a segment, the ledger, sync or the repository
        // descriptor
        "rec/0000000000000002/r.rc",
        "rec/c4/c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4.rc",
        "rec/c5/c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4/00000000.rc",
        "seg/0000000000000002/s.sg",
        "ledger/0000000000000001.pl",
        "sync/0000000000000002/s.ss",
        "repository",
        // navigation and normalisation
        "/snap/0000000000000002-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4/00000000.sp",
        "snap/../snap/0000000000000002-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4/00000000.sp",
        "snap/0000000000000002-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4/../00000000.sp",
        "snap/./0000000000000002-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4/00000000.sp",
        "snap//0000000000000002-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4/00000000.sp",
        "snap/0000000000000002-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4/00000000.sp/",
        "snap\\0000000000000002-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4\\00000000.sp",
        "snap/0000000000000002-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4/0000 000.sp",
        // the full repository path (CP-005 names no namespace or repository root)
        "nvstx-bak/v1/b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2/snap/0000000000000002-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4/00000000.sp",
        // a sequence or checkpoint not as the writer formats it
        "ckpt/2-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4.mf",
        "ckpt/000000000000000A-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4.mf",
        "ckpt/0000000000000002-C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4.mf",
        "ckpt/0000000000000002-00000000000000000000000000000000.mf",
        "",
        long.as_str(),
    ] {
        assert_eq!(
            check_request(&good(key, b"x"), INLINE),
            Err(err::ERR_MALFORMED_MESSAGE),
            "{key:?}"
        );
    }
}

#[test]
fn a_body_over_the_bound_is_limit_exceeded_never_truncated() {
    let key = &format!("snap/{SEG}/00000000.sp");
    // the object bound: 960 KiB, and never above B4
    let at = vec![7u8; OBJECT_MAX];
    assert!(check_request(&good(key, &at), INLINE).is_ok());
    let over = vec![7u8; OBJECT_MAX + 1];
    assert_eq!(
        check_request(&good(key, &over), INLINE),
        Err(err::ERR_LIMIT_EXCEEDED)
    );
    let small_b4 = 4096u64;
    assert_eq!(object_bound(small_b4), 4096);
    assert_eq!(object_bound(u64::MAX), OBJECT_MAX);
    assert_eq!(
        check_request(&good(key, &[1u8; 4097]), small_b4),
        Err(err::ERR_LIMIT_EXCEEDED)
    );
    assert!(check_request(&good(key, &[1u8; 4096]), small_b4).is_ok());
    // the frame body itself past HARD_MAX_BODY, whatever it holds
    let hard = nv_stx_extension_api::provider_channel::frame::HARD_MAX_BODY as usize;
    assert_eq!(
        check_request(&vec![0u8; hard + 1], INLINE),
        Err(err::ERR_LIMIT_EXCEEDED)
    );
}

#[test]
fn a_digest_mismatch_is_integrity_and_a_bad_digest_or_attempt_is_malformed() {
    let key = MF;
    let mut wrong = sha(b"manifest");
    wrong[0] ^= 1;
    assert_eq!(
        check_request(&body(key, b"manifest", &wrong), INLINE),
        Err(bak::BAK_REPOSITORY_INTEGRITY)
    );
    assert_eq!(
        check_request(&body(key, b"manifest", &[0u8; 31]), INLINE),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
    let mut short_attempt = PutRepositoryObjectRequest::decode(&*good(key, b"m")).unwrap();
    short_attempt.attempt = vec![0xBA; 15];
    assert_eq!(
        check_request(&short_attempt.encode_to_vec(), INLINE),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
    assert_eq!(
        check_request(&[0xFF, 0xFF, 0xFF], INLINE),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
}

#[test]
fn the_writer_principal_is_per_tenant_namespace_and_attempt_and_never_all_zero() {
    let a = attempt();
    let p = writer_principal(&scope(1, 2), &a).unwrap();
    assert_eq!(writer_principal(&scope(1, 2), &a), Some(p), "deterministic");
    assert_ne!(
        writer_principal(&scope(9, 2), &a),
        Some(p),
        "another tenant"
    );
    assert_ne!(
        writer_principal(&scope(1, 9), &a),
        Some(p),
        "another namespace"
    );
    let other = BackupAttemptId::from_bytes([0xBB; 16]).unwrap();
    assert_ne!(
        writer_principal(&scope(1, 2), &other),
        Some(p),
        "another attempt"
    );
    // the SEAM-02 ruling's derivation, recomputed independently
    let mut pre = Vec::new();
    pre.extend_from_slice(b"nvstx-bak-writer-principal-v1");
    pre.extend_from_slice(&[1; 16]);
    pre.extend_from_slice(&[2; 16]);
    pre.extend_from_slice(&ATTEMPT);
    assert_eq!(p.as_bytes()[..], sha(&pre)[..16]);
    assert_eq!(principal_of([0u8; 16]), None);
    assert!(principal_of([1u8; 16]).is_some());
}

fn profile_bytes(kind_loopback: bool) -> Vec<u8> {
    let g = EgressGrantId::from_bytes([0x49; 16]).unwrap();
    let b = BucketName::new("bak-loop").unwrap();
    let p = if kind_loopback {
        DestinationProfile::development_loopback_v1(g, b, "loopback")
    } else {
        DestinationProfile::nvstx_reference_v1(g, b, "loopback")
    };
    nv_stx_backup::destination_codec::encode(&p)
}

fn destination(profile: Vec<u8>) -> Destination {
    Destination {
        dest_id: DEST.to_vec(),
        egress_grant: vec![0x49; 16],
        owner_kind: OWNER_PROVIDER,
        owner_provider: "cp-005".into(),
        owner_binding: Vec::new(),
        purpose: PURPOSE_E11_BACKUP,
        methods: METHOD_GET | METHOD_HEAD,
        path_prefix: "/loopback/nvstx-bak/v1/".into(),
        account: None,
        credential: None,
        credential_mode: CREDENTIAL_INJECTED,
        max_request_bytes: 1 << 20,
        max_response_bytes: 4 << 20,
        timeout_ms: 30_000,
        generation: 1,
        backup_profile: profile,
    }
}

#[test]
fn only_a_development_loopback_with_development_on_is_a_destination() {
    let p = loopback(&destination(profile_bytes(true)), true).unwrap();
    assert_eq!(p.kind, DestinationKind::DevelopmentLoopback);
    assert_eq!(p.bucket.as_str(), "bak-loop");
    for (d, dev, why) in [
        (destination(profile_bytes(true)), false, "development off"),
        (destination(profile_bytes(false)), true, "an nv-stx cluster"),
        (destination(vec![0xFF; 7]), true, "garbage"),
        (destination(Vec::new()), true, "no profile"),
    ] {
        assert_eq!(
            loopback(&d, dev).map(|_| ()),
            Err(bak::BAK_DESTINATION_NOT_QUALIFIED),
            "{why}"
        );
    }
}

fn policy() -> BackupPolicy {
    BackupPolicy {
        policy_id: POLICY.to_vec(),
        generation: 1,
        dest_id: DEST.to_vec(),
        egress_grant: vec![0x49; 16],
        repository_id: vec![0xB2; 16],
        interval_s: 3600,
        verify_every_s: 86_400,
        state: STATE_ACTIVE,
        required: false,
        backup_encryption: ENCRYPTION_NONE,
    }
}

fn ticket() -> TicketBody {
    TicketBody {
        attempt: ATTEMPT.to_vec(),
        checkpoint_id: CHECKPOINT.to_vec(),
        policy_generation: 1,
        repository_id: vec![0xB2; 16],
        seq: SEQ,
        kind: KIND_FULL,
        base_seq: SEQ,
        snapshot_lease: vec![0x5E; 16],
        builder_fence: 4,
        expires_at_tso_ms: EXPIRES_MS,
        ..TicketBody::default()
    }
}

fn state(open: Option<TicketBody>) -> BackupState {
    BackupState {
        policy_id: POLICY.to_vec(),
        accepted: None,
        open,
        builder_fence: 4,
    }
}

fn rows() -> TicketRows {
    TicketRows {
        policy_id: BackupPolicyId::from_bytes(POLICY).unwrap(),
        attempt: attempt(),
        checkpoint: CheckpointId::from_bytes(CHECKPOINT).unwrap(),
        seq: SEQ,
        policy: policy(),
        destination: destination(profile_bytes(true)),
        seal: false,
    }
}

/// The TSO of PD physical `ms`.
fn ts(ms: u64) -> u64 {
    ms << 18
}

#[test]
fn the_live_ticket_of_this_attempt_admits_and_every_changed_row_refuses() {
    let r = rows();
    let s = state(Some(ticket()));
    let p = policy();
    let d = destination(profile_bytes(true));
    let at = |state: Option<&BackupState>,
              policy: Option<&BackupPolicy>,
              dest: Option<&Destination>,
              head: Option<&BindingSetHead>,
              ms: u64| {
        r.decide(&BackupRows {
            state,
            policy,
            destination: dest,
            binding_head: head,
            start_ts: ts(ms),
            checkpoint: None,
        })
    };
    // ALLOW: the open ticket of this attempt, before expiry, its policy and Destination as read
    assert_eq!(
        at(Some(&s), Some(&p), Some(&d), None, EXPIRES_MS - 1),
        Ok(())
    );
    // the routing key: state, policy and Destination rows named by the binding
    assert_eq!(r.state().policy, r.policy_id);
    assert_eq!(r.policy().policy, r.policy_id);
    assert_eq!(r.destination().dest_id, DEST);

    let gone = Err(err::ERR_CONCEALED_NOT_FOUND);
    // a closed ticket (no open), or no BackupState row at all
    let closed = state(None);
    assert_eq!(at(Some(&closed), Some(&p), Some(&d), None, 1), gone);
    assert_eq!(at(None, Some(&p), Some(&d), None, 1), gone);
    // another attempt's, another checkpoint's or another sequence's ticket
    for t in [
        TicketBody {
            attempt: vec![0xBB; 16],
            ..ticket()
        },
        TicketBody {
            checkpoint_id: vec![0xC5; 16],
            ..ticket()
        },
        TicketBody {
            seq: SEQ + 1,
            ..ticket()
        },
    ] {
        let other = state(Some(t));
        assert_eq!(at(Some(&other), Some(&p), Some(&d), None, 1), gone);
    }
    // a state row of another policy
    let foreign = BackupState {
        policy_id: vec![0xB9; 16],
        ..state(Some(ticket()))
    };
    assert_eq!(at(Some(&foreign), Some(&p), Some(&d), None, 1), gone);
    // expired (PD TSO physical time)
    assert_eq!(at(Some(&s), Some(&p), Some(&d), None, EXPIRES_MS), gone);
    // the policy changed (another generation, paused, or gone) or the ticket's generation is not the policy's
    let bumped = BackupPolicy {
        generation: 2,
        ..policy()
    };
    assert_eq!(at(Some(&s), Some(&bumped), Some(&d), None, 1), gone);
    assert_eq!(at(Some(&s), None, Some(&d), None, 1), gone);
    let stale_ticket = state(Some(TicketBody {
        policy_generation: 2,
        ..ticket()
    }));
    assert_eq!(at(Some(&stale_ticket), Some(&p), Some(&d), None, 1), gone);
    // the Destination changed or is gone
    let moved = Destination {
        generation: 2,
        ..destination(profile_bytes(true))
    };
    assert_eq!(at(Some(&s), Some(&p), Some(&moved), None, 1), gone);
    assert_eq!(at(Some(&s), Some(&p), None, None, 1), gone);
    // a non-empty binding set on the destination bucket fails closed
    let head = BindingSetHead {
        binding_set_generation: 1,
    };
    assert_eq!(
        at(Some(&s), Some(&p), Some(&d), Some(&head), 1),
        Err(bak::BAK_DESTINATION_NOT_QUALIFIED)
    );
    // and through the trait, the same code
    let e = r
        .admit(&BackupRows {
            state: Some(&closed),
            policy: Some(&p),
            destination: Some(&d),
            binding_head: None,
            start_ts: ts(1),
            checkpoint: None,
        })
        .unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
}

/// S4.18 T2-1d M2: the seal's admission. ALLOW: the Checkpoint row Accepted with this attempt and BackupState.accepted
/// at this sequence, the ticket closed. DENY: a checkpoint not Accepted (open, rejected, abandoned), another attempt's
/// or checkpoint's acceptance, no row, an accepted sequence not this one; and any key other than the seal after the
/// accept (the ordinary branch on the closed ticket).
#[test]
fn only_the_seal_of_this_attempts_accepted_checkpoint_is_admitted_after_the_accept() {
    use nv_stx_metadata::records::backup_state::{AcceptedRefBody, Checkpoint, CheckpointState};
    let seal = TicketRows {
        seal: true,
        ..rows()
    };
    assert_eq!(
        seal.checkpoint().unwrap().checkpoint,
        CheckpointId::from_bytes(CHECKPOINT).unwrap()
    );
    assert!(
        rows().checkpoint().is_none(),
        "no Checkpoint row read for an ordinary object"
    );
    let accepted = Checkpoint {
        checkpoint_id: CHECKPOINT.to_vec(),
        attempt: ATTEMPT.to_vec(),
        policy_id: POLICY.to_vec(),
        seq: SEQ,
        state: CheckpointState::Accepted as i32,
        ..Checkpoint::default()
    };
    let after = BackupState {
        accepted: Some(AcceptedRefBody {
            seq: SEQ,
            ..AcceptedRefBody::default()
        }),
        ..state(None)
    };
    let p = policy();
    let d = destination(profile_bytes(true));
    let at = |r: &TicketRows, st: Option<&BackupState>, ck: Option<&Checkpoint>| {
        r.decide(&BackupRows {
            state: st,
            policy: Some(&p),
            destination: Some(&d),
            binding_head: None,
            start_ts: ts(EXPIRES_MS + 1),
            checkpoint: ck,
        })
    };
    // ALLOW: after the accept (the ticket closed, past its expiry), only the seal
    assert_eq!(at(&seal, Some(&after), Some(&accepted)), Ok(()));
    let gone = Err(err::ERR_CONCEALED_NOT_FOUND);
    // DENY: any other key after the accept, on the same rows
    assert_eq!(at(&rows(), Some(&after), Some(&accepted)), gone);
    // DENY: the seal of a checkpoint not accepted, or of another attempt's or checkpoint's acceptance, or no row
    for (why, ck) in [
        (
            "open",
            Checkpoint {
                state: CheckpointState::Open as i32,
                ..accepted.clone()
            },
        ),
        (
            "rejected",
            Checkpoint {
                state: CheckpointState::Rejected as i32,
                ..accepted.clone()
            },
        ),
        (
            "abandoned",
            Checkpoint {
                state: CheckpointState::Abandoned as i32,
                ..accepted.clone()
            },
        ),
        (
            "another attempt",
            Checkpoint {
                attempt: vec![0xBB; 16],
                ..accepted.clone()
            },
        ),
        (
            "another sequence",
            Checkpoint {
                seq: SEQ + 1,
                ..accepted.clone()
            },
        ),
    ] {
        assert_eq!(at(&seal, Some(&after), Some(&ck)), gone, "{why}");
    }
    assert_eq!(at(&seal, Some(&after), None), gone, "no Checkpoint row");
    // DENY: BackupState not accepted at this sequence (none yet, or a later one), or no state row
    let none = state(None);
    let later = BackupState {
        accepted: Some(AcceptedRefBody {
            seq: SEQ + 1,
            ..AcceptedRefBody::default()
        }),
        ..state(None)
    };
    assert_eq!(at(&seal, Some(&none), Some(&accepted)), gone);
    assert_eq!(at(&seal, Some(&later), Some(&accepted)), gone);
    assert_eq!(at(&seal, None, Some(&accepted)), gone);
    // DENY: the seal on the still-open ticket (before the accept)
    let open = state(Some(ticket()));
    assert_eq!(at(&seal, Some(&open), None), gone);
}

fn head(kind: EntryKind, current: [u8; 16]) -> ObjectHead {
    ObjectHead {
        current: current.to_vec(),
        current_kind: kind as i32,
        ..ObjectHead::default()
    }
}

fn version(generation: [u8; 16], len: u64, digest: [u8; 32]) -> ObjectVersion {
    ObjectVersion {
        generation: generation.to_vec(),
        kind: EntryKind::Object as i32,
        logical_length: len,
        payload_sha256: digest.to_vec(),
        etag: b"\"e1\"".to_vec(),
        ..ObjectVersion::default()
    }
}

#[test]
fn an_identical_object_is_the_answer_and_anything_else_at_the_key_is_integrity() {
    let g = [0x61; 16];
    let d = sha(b"same");
    let h = head(EntryKind::Object, g);
    // ALLOW: same length and payload_sha256 (field 21): the existing version, nothing published
    assert_eq!(
        existing_answer(Some(&h), Some(&version(g, 4, d)), 4, &d),
        Ok(Existing {
            generation: g.to_vec(),
            etag: b"\"e1\"".to_vec()
        })
    );
    let integrity = Err(bak::BAK_REPOSITORY_INTEGRITY);
    // other bytes: another digest, or another length with the same digest
    assert_eq!(
        existing_answer(Some(&h), Some(&version(g, 4, sha(b"diff"))), 4, &d),
        integrity
    );
    assert_eq!(
        existing_answer(Some(&h), Some(&version(g, 5, d)), 4, &d),
        integrity
    );
    // a delete marker at the key
    let dm = head(EntryKind::DeleteMarker, g);
    assert_eq!(existing_answer(Some(&dm), None, 4, &d), integrity);
    // a non-object version kind at the current generation
    let marker_version = ObjectVersion {
        kind: EntryKind::DeleteMarker as i32,
        ..version(g, 4, d)
    };
    assert_eq!(
        existing_answer(Some(&h), Some(&marker_version), 4, &d),
        integrity
    );
    // the head moved between the refusal and the read: retryable, never success
    let moved = Err(io::IO_PRECONDITION_FAILED);
    assert_eq!(existing_answer(None, None, 4, &d), moved);
    assert_eq!(existing_answer(Some(&h), None, 4, &d), moved);
    assert_eq!(
        existing_answer(Some(&h), Some(&version([0x62; 16], 4, d)), 4, &d),
        moved
    );
}

/// A test MAC: SHA-256 of the input under a fixed prefix.
struct TestMac(u8);

impl ReceiptMac for TestMac {
    fn mac(&self, input: &[u8]) -> [u8; 32] {
        let mut v = vec![self.0];
        v.extend_from_slice(input);
        sha(&v)
    }
}

fn binding(mac: u8) -> AttemptBinding {
    AttemptBinding::new(
        scope(1, 2),
        NamespaceEpoch::new(1).unwrap(),
        AuthorityScope::Cluster(ClusterId::from_bytes([0xC1; 16]).unwrap()),
        BackupPolicyId::from_bytes(POLICY).unwrap(),
        CheckpointId::from_bytes(CHECKPOINT).unwrap(),
        attempt(),
        SEQ,
        Arc::new(TestMac(mac)),
    )
    .unwrap()
}

#[test]
fn the_receipt_carries_the_attempts_kernel_mac_over_the_canonical_input() {
    let b = binding(1);
    assert_eq!(
        b.ticket.principal,
        writer_principal(&scope(1, 2), &attempt()).unwrap()
    );
    let repo = RepositoryId::from_bytes([0xB2; 16]).unwrap();
    let input = check_request(&good(MF, b"mf"), INLINE).unwrap();
    let stored = Stored {
        generation: vec![0x61; 16],
        etag: b"\"e1\"".to_vec(),
        replayed: false,
    };
    let r = receipt(&b, repo, &input, &stored);
    assert_eq!(r.key, MF);
    assert_eq!(r.size, 2);
    assert_eq!(r.sha256, sha(b"mf").to_vec());
    assert_eq!(r.etag, "\"e1\"");
    assert_eq!(r.durability, 1);
    let want = TestMac(1).mac(&mac_input(
        &ReceiptScope {
            namespace: scope(1, 2).namespace,
            repository: repo,
            attempt: attempt(),
            seq: SEQ,
        },
        &input.key,
        2,
        &input.sha256,
        None,
    ));
    assert_eq!(r.binding_mac, want.to_vec());
    // another attempt key gives another MAC; a replayed answer carries the same receipt
    assert_ne!(
        receipt(&binding(2), repo, &input, &stored).binding_mac,
        r.binding_mac
    );
    let replayed = Stored {
        replayed: true,
        ..stored
    };
    assert_eq!(receipt(&b, repo, &input, &replayed), r);
}

#[test]
fn open_attempts_hold_and_forget_by_attempt() {
    let held = OpenAttempts::default();
    assert!(held.get(&attempt()).is_none());
    held.insert(binding(1));
    assert_eq!(held.get(&attempt()).unwrap().seq, SEQ);
    held.remove(&attempt());
    assert!(held.get(&attempt()).is_none());
}

/// S4.18 T2-1d L4: a binding of the policy found closed is dropped; a new attempt of the policy replaces the old one;
/// another policy's binding stays.
#[test]
fn open_attempts_drop_a_binding_found_closed_or_replaced() {
    let held = OpenAttempts::default();
    held.insert(binding(1));
    let next = BackupAttemptId::from_bytes([0xBC; 16]).unwrap();
    let mut replaced = binding(2);
    replaced.attempt = next;
    let mut other_policy = binding(3);
    other_policy.attempt = BackupAttemptId::from_bytes([0xBD; 16]).unwrap();
    other_policy.policy = BackupPolicyId::from_bytes([0xB9; 16]).unwrap();
    held.insert(other_policy.clone());
    held.insert(replaced);
    assert!(
        held.get(&attempt()).is_none(),
        "replaced by the policy's next attempt"
    );
    assert!(held.get(&next).is_some());
    held.retain_policy(&BackupPolicyId::from_bytes(POLICY).unwrap(), Some(&next));
    assert!(held.get(&next).is_some(), "the open ticket's attempt stays");
    held.retain_policy(&BackupPolicyId::from_bytes(POLICY).unwrap(), None);
    assert!(held.get(&next).is_none(), "the ticket found closed");
    assert!(
        held.get(&other_policy.attempt).is_some(),
        "another policy's stays"
    );
}

/// T2-1c-2: the bucket key is the repository root (`<prefix>/nvstx-bak/v1/<repository_id>/`, the B3a reader's) and
/// then the relative key; another repository is another root.
#[test]
fn a_repository_object_lies_under_its_repositorys_root() {
    let p = nv_stx_backup::destination_codec::decode(&profile_bytes(true)).unwrap();
    let repo = RepositoryId::from_bytes([0xB2; 16]).unwrap();
    let k = bucket_key(&p, repo, "ckpt/0000000000000002.mf").unwrap();
    let want = format!("loopback/nvstx-bak/v1/{repo}/ckpt/0000000000000002.mf");
    assert_eq!(k.as_bytes(), want.as_bytes());
    let other = bucket_key(
        &p,
        RepositoryId::from_bytes([0xB3; 16]).unwrap(),
        "ckpt/0000000000000002.mf",
    )
    .unwrap();
    assert_ne!(other, k);
}

/// T2-1c-2 (A9's readback): ALLOW: the current object version's inline bytes. DENY (`None`): no head, a delete marker,
/// a version of another generation, a non-inline version.
#[test]
fn the_kernels_readback_is_the_current_inline_object_only() {
    let g = [0x61; 16];
    let mut v = version(g, 2, sha(b"mf"));
    v.inline_payload = b"mf".to_vec();
    assert_eq!(
        stored_bytes(Some(&head(EntryKind::Object, g)), Some(v.clone())),
        Some(b"mf".to_vec())
    );
    assert_eq!(stored_bytes(None, Some(v.clone())), None);
    assert_eq!(
        stored_bytes(Some(&head(EntryKind::DeleteMarker, g)), Some(v.clone())),
        None
    );
    assert_eq!(
        stored_bytes(Some(&head(EntryKind::Object, [0x62; 16])), Some(v.clone())),
        None
    );
    v.inline_payload.clear();
    assert_eq!(
        stored_bytes(Some(&head(EntryKind::Object, g)), Some(v)),
        None
    );
}

#[test]
fn a_moved_epoch_is_stale_and_any_other_mint_refusal_is_concealed() {
    assert_eq!(
        mint_refused(DomainError::StaleGeneration),
        lk::LK_NAMESPACE_EPOCH_STALE
    );
    assert_eq!(
        mint_refused(DomainError::ScopeMismatch),
        err::ERR_CONCEALED_NOT_FOUND
    );
}

// S4.18 T2-1c-2: Open → Put → Propose → Accepted through the real writer path, on a store double and a real CP-014 pool
#[cfg(test)]
pub(crate) mod e2e;
