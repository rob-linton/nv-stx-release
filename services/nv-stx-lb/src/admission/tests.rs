//! Both halves of the bed admission load check (SEAM-13 §3.15a; WP-D0-16 P5-3c-1). The files are written by the
//! independent writers in `fixtures.rs`; every DENY case breaks one rule of a bed that the PRESERVE case accepts, and
//! states the refusal it expects.
#![allow(clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;

use super::fixtures::{
    Bed, CLUSTER, Member, NOW_MS, TD, TTL_MS, lb_decision, raw_signers_file, service_id,
    signers_file, write,
};
use super::*;
use crate::config::{IdentityFiles, process_uids};
use nv_stx_net::proc_ids::ProcessIds;

/// This process's own uid, and an overflow uid that never equals it: each rule is proven in every environment, the
/// aarch64 ci leg's unmapped user namespace included (as `config/tests.rs`).
fn mapped(key: &'static str) -> Result<ProcessIds, LbConfigError> {
    let me = process_uids(key)?.euid;
    Ok(ProcessIds {
        euid: me,
        overflow: u32::MAX,
    })
}

/// The view of another uid: every file this process wrote is then foreign.
fn other_uid(key: &'static str) -> Result<ProcessIds, LbConfigError> {
    let me = process_uids(key)?.euid;
    Ok(ProcessIds {
        euid: me.wrapping_add(1),
        overflow: u32::MAX,
    })
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-lb-admission-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch");
    d
}

fn files(b: &Bed) -> IdentityFiles {
    IdentityFiles {
        service_cert_chain: b.service_cert_chain.clone(),
        service_key: b.service_key.clone(),
        trust_bundle: b.trust_bundle.clone(),
        s3_cert_chain: b.s3_cert_chain.clone(),
        s3_key: b.s3_key.clone(),
        admission_result: b.admission_result.clone(),
        admission_signers: b.admission_signers.clone(),
        endpoints: None,
        stage_spool: None,
    }
}

fn bed(tag: &str) -> Bed {
    Bed::new(&scratch(tag), NOW_MS)
}

fn refused(b: &Bed) -> LbConfigError {
    load(&files(b), mapped, NOW_MS + 1).expect_err("refused")
}

fn field_rule(e: LbConfigError) -> (&'static str, &'static str) {
    match e {
        LbConfigError::Field { key, rule } => (key, rule),
        other => panic!("expected a field refusal, got {other:?}"),
    }
}

fn decision_refusal(e: LbConfigError) -> (&'static str, &'static str) {
    match e {
        LbConfigError::Admission { rule, id_code } => (rule, id_code),
        other => panic!("expected a decision refusal, got {other:?}"),
    }
}

/// Re-signs the bed's decision after `edit`, by the bed's own member unless `by` is given, and writes it.
fn resign(
    b: &Bed,
    by: Option<&Member>,
    edit: impl FnOnce(&mut nv_stx_identity::decision::AdmissionDecision),
) {
    let mut d = b.decision.clone();
    edit(&mut d);
    let m = by.unwrap_or(&b.member);
    write(&b.dir, "admission.cose", &m.sign(&d), 0o600);
}

#[test]
fn a_valid_bed_loads_and_derives_its_admission_ref() {
    // PRESERVE: the bed the fixtures write is accepted, and admission_ref is the payload's lineage, never configured.
    let b = bed("ok");
    let id = load(&files(&b), mapped, NOW_MS + 1).expect("valid");
    let c = &b.decision.common;
    assert_eq!(id.admission_ref.admission.as_bytes(), &c.admission_id);
    assert_eq!(id.admission_ref.generation.get(), c.generation);
    assert_eq!(id.admission_ref.service.node.as_bytes(), &c.node_id);
    assert_eq!(id.admission_ref.service.role, ServiceRole::Lb);
    assert_eq!(id.not_after_ms, c.not_after_ms);
    assert_eq!(
        id.admission_result, b.decision_bytes,
        "sent verbatim as HELLO admission_result"
    );
    assert_eq!(id.signers.trust_domain(), TD);
    assert_eq!(id.signers.cluster_id(), &CLUSTER);
    assert_eq!(id.service_cert_chain.len(), 2, "leaf and issuer");
    // the key store is the leaf's key: a proof it signs verifies under the leaf's SPKI
    let spki =
        nv_stx_identity::peer_binding::leaf_spki(id.service_cert_chain[0].as_ref()).expect("spki");
    assert_eq!(
        id.service_key
            .public_key_spki(SERVICE_KEY_NAME)
            .expect("pub"),
        spki
    );
    // the last millisecond before not_after is still valid
    load(&files(&b), mapped, c.not_after_ms - 1).expect("valid until not_after");
    // the Debug form carries no bytes
    let dbg = format!("{id:?}");
    assert!(!dbg.contains("PRIVATE") && !dbg.contains("pkcs8"), "{dbg}");
}

#[test]
fn missing_bad_or_oversized_files_are_refused() {
    // DENY: a missing decision and a missing signers file
    let mut b = bed("missing");
    b.admission_result = b.dir.join("absent.cose");
    assert_eq!(field_rule(refused(&b)), (K_RESULT, "does not exist"));
    let mut b = bed("missing-signers");
    b.admission_signers = b.dir.join("absent.cbor");
    assert_eq!(field_rule(refused(&b)), (K_SIGNERS, "does not exist"));
    // DENY: not a COSE_Sign1
    let b = bed("bad-cose");
    write(&b.dir, "admission.cose", b"not a COSE_Sign1", 0o600);
    assert_eq!(
        decision_refusal(refused(&b)),
        (
            "not a v1 COSE_Sign1 admission decision",
            "ID_ADMISSION_MISSING"
        )
    );
    // DENY: one byte over 4,096, for each file; exactly 4,096 is read and judged by the decoder
    let b = bed("big");
    write(
        &b.dir,
        "admission.cose",
        &[0xA0; ADMISSION_RESULT_CAP + 1],
        0o600,
    );
    assert_eq!(
        field_rule(refused(&b)),
        (K_RESULT, "larger than 4096 bytes")
    );
    write(
        &b.dir,
        "admission.cose",
        &[0xA0; ADMISSION_RESULT_CAP],
        0o600,
    );
    assert!(matches!(refused(&b), LbConfigError::Admission { .. }));
    let b = bed("big-signers");
    write(&b.dir, "signers.cbor", &[0xA0; SIGNERS_FILE_CAP + 1], 0o600);
    assert_eq!(
        field_rule(refused(&b)),
        (K_SIGNERS, "larger than 4096 bytes")
    );
}

#[test]
fn the_private_file_rule_holds_on_the_opened_file() {
    for (name, key) in [
        ("admission.cose", K_RESULT),
        ("signers.cbor", K_SIGNERS),
        ("service.key", K_KEY),
    ] {
        // DENY: group-writable, group-readable and other-readable
        for mode in [0o620, 0o640, 0o604] {
            let b = bed(&format!("mode-{mode:o}-{name}"));
            let bytes = std::fs::read(b.dir.join(name)).expect("read");
            write(&b.dir, name, &bytes, mode);
            assert_eq!(
                field_rule(refused(&b)),
                (key, "must be mode 0600 or tighter"),
                "{name} {mode:o}"
            );
        }
        // DENY: a symlink to the valid file (O_NOFOLLOW)
        let mut b = bed(&format!("link-{name}"));
        let link = b.dir.join(format!("link-{name}"));
        std::os::unix::fs::symlink(b.dir.join(name), &link).expect("symlink");
        match key {
            K_RESULT => b.admission_result = link,
            K_SIGNERS => b.admission_signers = link,
            _ => b.service_key = link,
        }
        assert_eq!(
            field_rule(refused(&b)),
            (key, "must be a regular file (no symlink)"),
            "{name}"
        );
        // DENY: a directory in its place
        let mut b = bed(&format!("dir-{name}"));
        let d = b.dir.join(format!("dir-{name}"));
        std::fs::create_dir(&d).expect("dir");
        match key {
            K_RESULT => b.admission_result = d,
            K_SIGNERS => b.admission_signers = d,
            _ => b.service_key = d,
        }
        assert_eq!(
            field_rule(refused(&b)),
            (key, "must be a regular file (no symlink)"),
            "{name}"
        );
    }
    // DENY: a file another uid owns (the view of another uid; environment-independent)
    let b = bed("foreign");
    assert_eq!(
        field_rule(load(&files(&b), other_uid, NOW_MS + 1).expect_err("foreign")),
        (K_KEY, "must be owned by the lb's uid")
    );
    // DENY: ownership that cannot be established (an unmapped uid reads as the overflow uid)
    let unmapped = |key: &'static str| -> Result<ProcessIds, LbConfigError> {
        let me = process_uids(key)?.euid;
        Ok(ProcessIds {
            euid: me,
            overflow: me,
        })
    };
    assert_eq!(
        field_rule(load(&files(&b), unmapped, NOW_MS + 1).expect_err("unmapped")),
        (
            K_KEY,
            "cannot establish file ownership (this process's uid is unmapped)"
        )
    );
    // PRESERVE: 0400 is tighter than 0600; the certificate chain is not private (0644 above)
    let b = bed("ro");
    for name in ["admission.cose", "signers.cbor", "service.key"] {
        let bytes = std::fs::read(b.dir.join(name)).expect("read");
        write(&b.dir, name, &bytes, 0o400);
    }
    load(&files(&b), mapped, NOW_MS + 1).expect("0400 is accepted");
}

#[test]
fn the_key_must_be_the_certificates_and_the_decision_must_bind_it() {
    // DENY (A4): the key file holds another key than the certificate's leaf
    let b = bed("key-mismatch");
    let other = service_id(NOW_MS / 1000);
    write(&b.dir, "service.key", other.key_pem.as_bytes(), 0o600);
    assert_eq!(
        field_rule(refused(&b)),
        (K_KEY, "is not the key of the service certificate's leaf")
    );
    // DENY: the certificate and key are another service's matching pair, but the decision binds the first key
    let b = bed("spki");
    write(&b.dir, "service.pem", other.chain_pem.as_bytes(), 0o644);
    write(&b.dir, "service.key", other.key_pem.as_bytes(), 0o600);
    assert_eq!(
        decision_refusal(refused(&b)),
        (
            "binds another key than the service certificate's",
            "ID_KEY_POSSESSION_FAILED"
        )
    );
    // DENY: the decision is re-signed for the other key while the files keep the first
    let b = bed("spki-2");
    resign(&b, None, |d| {
        d.service.as_mut().expect("service").service_key_spki_sha256 = other.spki_sha256;
    });
    assert_eq!(
        decision_refusal(refused(&b)).0,
        "binds another key than the service certificate's"
    );
    // DENY: a key file that is not a PKCS#8 PEM, and a certificate file with no certificate
    let b = bed("not-pem");
    write(&b.dir, "service.key", b"-----BEGIN NOTHING-----\n", 0o600);
    assert_eq!(
        field_rule(refused(&b)),
        (K_KEY, "not a PEM PKCS#8 private key")
    );
    let b = bed("no-cert");
    write(&b.dir, "service.pem", b"no certificate here\n", 0o644);
    assert_eq!(field_rule(refused(&b)), (K_CERT, "holds no certificate"));
    // DENY: a symlinked certificate chain
    let mut b = bed("cert-link");
    let link = b.dir.join("link.pem");
    std::os::unix::fs::symlink(&b.service_cert_chain, &link).expect("symlink");
    b.service_cert_chain = link;
    assert_eq!(
        field_rule(refused(&b)),
        (K_CERT, "must be a regular file (no symlink)")
    );
}

#[test]
fn every_decision_rule_refuses() {
    // DENY: a device decision (kind 1) where a service decision is expected
    let b = bed("kind");
    resign(&b, None, |d| d.service = None);
    assert_eq!(
        decision_refusal(refused(&b)),
        ("not a service decision (kind 2)", "ID_ADMISSION_MISSING")
    );
    // DENY: another trust domain, and another cluster
    let b = bed("td");
    resign(&b, None, |d| d.common.trust_domain = "dev-other".to_owned());
    assert_eq!(
        decision_refusal(refused(&b)),
        (
            "names another trust domain or cluster than the signers file",
            "ID_TRUST_DOMAIN_MISMATCH"
        )
    );
    let b = bed("cluster");
    resign(&b, None, |d| d.common.cluster_id = [0xC8; 16]);
    assert_eq!(
        decision_refusal(refused(&b)).0,
        "names another trust domain or cluster than the signers file"
    );
    // DENY: expired at not_after on the given clock
    let b = bed("expired");
    assert_eq!(
        decision_refusal(load(&files(&b), mapped, NOW_MS + TTL_MS).expect_err("expired")),
        ("expired on the system clock", "ID_ADMISSION_EXPIRED")
    );
    // DENY: signed by a key the signers file does not list (the decision names that signer)
    let b = bed("non-member");
    let stranger = Member::new(0x77);
    resign(&b, Some(&stranger), |d| d.common.verifier.0 = stranger.id);
    assert_eq!(
        decision_refusal(refused(&b)),
        (
            "signed by no member of the signers file",
            "ID_ADMISSION_MISSING"
        )
    );
    // DENY: a listed member signs, but the decision names another member
    let b = bed("verifier");
    resign(&b, None, |d| d.common.verifier.0 = [0x32; 16]);
    assert_eq!(
        decision_refusal(refused(&b)).0,
        "names another member than the one whose key verified"
    );
    // DENY: another audience
    let b = bed("audience");
    resign(&b, None, |d| d.common.audience = vec!["kms".to_owned()]);
    assert_eq!(
        decision_refusal(refused(&b)).0,
        "does not list the audience peers"
    );
    // DENY: a valid decision for another role (storage)
    let b = bed("role");
    resign(&b, None, |d| d.service.as_mut().expect("service").role = 3);
    assert_eq!(
        field_rule(refused(&b)),
        (K_RESULT, "the decision does not admit the lb role")
    );
}

#[test]
fn every_signers_file_rule_refuses() {
    let b = bed("signers");
    let m = &b.member;
    let m2 = Member::new(0x32);
    #[rustfmt::skip]
    let deny: Vec<(&str, Vec<u8>, &str)> = vec![
        ("prod", raw_signers_file("prod", &[(m.id, m.point)]),
            "names a non-development trust domain (only dev-<id>, INV-ID-56)"),
        ("dev-a-b", raw_signers_file("dev-a-b", &[(m.id, m.point)]), SIGNERS_MALFORMED),
        ("duplicate member", raw_signers_file(TD, &[(m.id, m.point), (m.id, m2.point)]),
            "lists a member or a key twice"),
        ("duplicate key", raw_signers_file(TD, &[(m.id, m.point), (m2.id, m.point)]),
            "lists a member or a key twice"),
        ("17 members", raw_signers_file(TD, &(1..=17u8).map(|i| ([i; 16], Member::new(i).point)).collect::<Vec<_>>()),
            "must list 1 to 16 signers"),
        ("no members", raw_signers_file(TD, &[]), "must list 1 to 16 signers"),
        ("not cbor", b"not a signers file".to_vec(), SIGNERS_MALFORMED),
    ];
    for (what, bytes, rule) in deny {
        write(&b.dir, "signers.cbor", &bytes, 0o600);
        assert_eq!(field_rule(refused(&b)), (K_SIGNERS, rule), "{what}");
    }
    // PRESERVE: the oracle writer's two-member file (the bed's member listed second) and a 16-member one verify the
    // decision: the member set, not the position, decides
    write(&b.dir, "signers.cbor", &signers_file(&[&m2, m]), 0o600);
    load(&files(&b), mapped, NOW_MS + 1).expect("two members");
    let many: Vec<Member> = (1..=15u8).map(Member::new).collect();
    let mut refs: Vec<&Member> = many.iter().collect();
    refs.push(m);
    write(&b.dir, "signers.cbor", &signers_file(&refs), 0o600);
    load(&files(&b), mapped, NOW_MS + 1).expect("sixteen members");
    // and the dcbor writer agrees with the oracle encoder on the valid one-member file
    assert_eq!(raw_signers_file(TD, &[(m.id, m.point)]), signers_file(&[m]));
}

#[test]
fn a_decision_written_for_another_bed_is_refused() {
    // DENY: a whole valid bed whose decision file is swapped for one written for another service's key
    let b = bed("swap");
    let other = service_id(NOW_MS / 1000);
    let d = lb_decision(other.spki_sha256, &b.member, NOW_MS);
    write(&b.dir, "admission.cose", &b.member.sign(&d), 0o600);
    assert_eq!(
        decision_refusal(refused(&b)).0,
        "binds another key than the service certificate's"
    );
}

#[test]
fn the_system_clock_is_after_the_epoch() {
    // PRESERVE: the bed clock reads a plausible Unix time (after 2026-01-01, before 2100)
    let now = system_now_ms().expect("clock");
    assert!(
        (1_767_225_600_000..4_102_444_800_000).contains(&now),
        "{now}"
    );
}
