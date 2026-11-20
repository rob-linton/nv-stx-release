//! `serve --member-approvals DIR --admin-approval-key FILE` (S5.4 P1, WP-D4-04 task 0; SEAM-13 INV-ID-40): the
//! operator's way to admit (or replace) a verifier member on the replicated journal.
//!
//! * **Inputs.** `--admin-approval-key` is the security administrator's public key, a `PUBLIC KEY` PEM (P-256): no
//!   secret, but it decides who may become a member, so the file is used only when it is this process's private regular
//!   file (SEAM-13 INV-ID-58, as `--member-key`). `DIR` holds the approvals, one signed
//!   [`nv_stx_identity::member_approval`] statement (COSE_Sign1 bytes) per regular file; the directory and every file
//!   in it must be this process's and private. Both flags go together and need `--journal-raft`.
//! * **When.** At start and on every SIGHUP (as `--associations`). Every file is read and checked first: one that is
//!   not private, not regular or too large refuses the whole pass (at start: the start, exit 78; on SIGHUP: the reload,
//!   logged, nothing applied). Then each file not seen unchanged before is verified under the administrator key and
//!   applied once through the journal's admission flow (`journal::raft::MemberControl::admit`), with one tracing line
//!   per outcome (member ID, raft node, code; never key bytes). A file that does not verify is not tried again until it
//!   changes; one the journal's rules refused, or whose step did not commit, is judged again at the next pass.
//! * **The administrator key here is a pre-check** (S5.4 P3). After the bootstrap ceremony the journal pins the
//!   approval key the root-signed artefact names, and every member re-verifies each admission's approval under that key
//!   when the v2 record applies; an approval that verifies under `--admin-approval-key` but not under the pinned key is
//!   refused before anything is proposed (`ID_POLICY_UNAUTHORIZED`).
//! * **Development (one member).** The admission record commits, and the candidate's voter step stays **pending**
//!   (logged): a one-member group has no peer transport. Before a ceremony, the journal refuses every further admission
//!   (`ID_POLICY_UNAUTHORIZED`, `NoCeremony`) once the registry holds a member besides this one. Multi-card admission
//!   and the ceremony across cards are release-gate evidence (D24).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aws_lc_rs::digest;
use nv_stx_identity::member_approval::{APPROVAL_CAP, p256_point_of_spki, verify_member_approval};
use rustls::pki_types::SubjectPublicKeyInfoDer;
use rustls::pki_types::pem::PemObject as _;

use super::{MAX_PEM, hex, read_checked};
use crate::journal::raft::{Admitted, MemberControl, MemberError};

/// The most approval files one pass reads.
const MAX_FILES: usize = 256;

/// The security administrator's P-256 point from the `PUBLIC KEY` PEM at `path` (this process's private regular file).
pub(super) fn load_admin_key(path: &Path) -> Result<[u8; 65], String> {
    let pem = read_checked(path, MAX_PEM, true, "--admin-approval-key")?;
    let spki = SubjectPublicKeyInfoDer::from_pem_slice(&pem).map_err(|_| {
        format!(
            "--admin-approval-key {}: not a PUBLIC KEY PEM",
            path.display()
        )
    })?;
    p256_point_of_spki(spki.as_ref()).ok_or_else(|| {
        format!(
            "--admin-approval-key {}: not a P-256 public key",
            path.display()
        )
    })
}

/// The approvals directory and what was applied from it.
pub(super) struct Approvals {
    pub(super) dir: PathBuf,
    pub(super) admin_key: [u8; 65],
    pub(super) trust_domain: String,
    pub(super) cluster_id: [u8; 16],
    pub(super) control: MemberControl,
    /// Each file handled, by the SHA-256 of its bytes when handled: an unchanged file is not applied again.
    seen: Mutex<HashMap<PathBuf, [u8; 32]>>,
}

/// What one pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Pass {
    pub(super) voters: usize,
    pub(super) pending: usize,
    pub(super) refused: usize,
    pub(super) not_committed: usize,
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut d = [0u8; 32];
    d.copy_from_slice(digest::digest(&digest::SHA256, b).as_ref());
    d
}

/// Every regular file of `dir` (this process's private directory) with its bytes, sorted by path; refused whole when
/// the directory or any entry is not private, not regular or too large.
fn read_dir_checked(dir: &Path) -> Result<Vec<(PathBuf, Vec<u8>)>, String> {
    use std::os::unix::fs::MetadataExt as _;
    let err = |why: &str| format!("--member-approvals {}: {why}", dir.display());
    let m = std::fs::symlink_metadata(dir).map_err(|e| err(&e.to_string()))?;
    if !m.file_type().is_dir() {
        return Err(err("not a directory"));
    }
    // SEAM-13 INV-ID-58: an operator input that admits members is used only when it is this process's and private
    nv_stx_identity::keystore::check_owned_by_process(&m).map_err(|e| err(&e.to_string()))?;
    if m.mode() & 0o077 != 0 {
        return Err(err("readable or writable by group or others"));
    }
    let mut paths = Vec::new();
    for e in std::fs::read_dir(dir).map_err(|e| err(&e.to_string()))? {
        paths.push(e.map_err(|e| err(&e.to_string()))?.path());
        if paths.len() > MAX_FILES {
            return Err(err("too many files"));
        }
    }
    paths.sort();
    let cap = u64::try_from(APPROVAL_CAP).unwrap_or(u64::MAX);
    paths
        .into_iter()
        .map(|p| read_checked(&p, cap, true, "member approval").map(|b| (p, b)))
        .collect()
}

impl Approvals {
    pub(super) fn new(
        dir: PathBuf,
        admin_key: [u8; 65],
        trust_domain: String,
        cluster_id: [u8; 16],
        control: MemberControl,
    ) -> Approvals {
        Approvals {
            dir,
            admin_key,
            trust_domain,
            cluster_id,
            control,
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// One pass over the directory at `now_ms` (module docs, "When").
    ///
    /// # Errors
    /// The directory or a file in it is not private, not regular or too large: nothing was applied.
    pub(super) fn apply(&self, now_ms: u64) -> Result<Pass, String> {
        let files = read_dir_checked(&self.dir)?;
        let mut seen = self.seen.lock().map_err(|_| "approvals lock".to_owned())?;
        let mut pass = Pass::default();
        for (path, bytes) in files {
            let h = sha256(&bytes);
            if seen.get(&path) == Some(&h) {
                continue;
            }
            let file = path
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            let v = match verify_member_approval(
                &bytes,
                &self.admin_key,
                &self.trust_domain,
                self.cluster_id,
                now_ms,
            ) {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(
                        file = %file,
                        code = e.code().as_str(),
                        reason = ?e,
                        "verifier member approval refused: it does not verify under the administrator key"
                    );
                    pass.refused += 1;
                    seen.insert(path, h);
                    continue;
                }
            };
            let a = v.approval();
            let (member, node) = (hex(&a.member_id), a.raft_node);
            match self.control.admit(&v) {
                Ok(Admitted::Voter) => {
                    pass.voters += 1;
                    tracing::info!(file = %file, member = %member, raft.node = node,
                        replaced = a.replaces.is_some(), "verifier member admitted: a voter");
                }
                Ok(Admitted::Pending) => {
                    pass.pending += 1;
                    tracing::warn!(file = %file, member = %member, raft.node = node,
                        "verifier member admitted; voter step pending (no peer transport in this group)");
                }
                Ok(Admitted::AlreadyApplied) => {
                    tracing::info!(file = %file, member = %member, raft.node = node,
                        "verifier member approval already applied; nothing to do");
                }
                Err(MemberError::Refused(r)) => {
                    pass.refused += 1;
                    tracing::warn!(file = %file, member = %member, raft.node = node,
                        code = r.code().as_str(), reason = ?r, "verifier member admission refused");
                    // a journal-state refusal can change (a sponsor promoted later): judged again at the next pass
                    continue;
                }
                Err(MemberError::Journal(e)) => {
                    pass.not_committed += 1;
                    tracing::error!(file = %file, member = %member, raft.node = node, error = %e,
                        "verifier member admission not completed; retried at the next reload");
                    continue;
                }
            }
            seen.insert(path, h);
        }
        Ok(pass)
    }
}

/// Re-applies the directory on every SIGHUP; a refused pass is logged and applies nothing.
pub(super) fn spawn_on_hangup(a: Arc<Approvals>) -> Result<(), String> {
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|e| format!("SIGHUP handler: {e}"))?;
    tokio::spawn(async move {
        while hup.recv().await.is_some() {
            match a.apply(super::now_ms()) {
                Ok(p) => tracing::info!(
                    voters = p.voters,
                    pending = p.pending,
                    refused = p.refused,
                    not_committed = p.not_committed,
                    "verifier member approvals reloaded"
                ),
                Err(e) => {
                    tracing::error!(error = %e, "verifier member approvals reload refused; nothing applied")
                }
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

    use std::os::unix::fs::PermissionsExt as _;

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
    use nv_stx_identity::member_approval::{
        MemberApproval, p256_spki_sha256, sign_member_approval,
    };

    use super::*;
    use crate::journal::raft::ReplicatedJournal;

    const TD: &str = "prod";
    const CL: [u8; 16] = [0xC5; 16];
    const NOW: u64 = 7_000_000;

    /// The DER prefix of a P-256 SubjectPublicKeyInfo (written out here, independently of the identity crate's).
    const SPKI_PREFIX: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn base64(b: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in b.chunks(3) {
            let n = c
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, x)| n | (u32::from(*x) << (16 - 8 * i)));
            for i in 0..4 {
                out.push(if i <= c.len() {
                    char::from(A[((n >> (18 - 6 * i)) & 63) as usize])
                } else {
                    '='
                });
            }
        }
        out
    }

    fn write_private(p: &Path, b: &[u8]) {
        std::fs::write(p, b).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn sign(k: &EcdsaKeyPair, a: &MemberApproval) -> Vec<u8> {
        let rng = SystemRandom::new();
        sign_member_approval(a, |tbs| k.sign(&rng, tbs).ok().map(|s| s.as_ref().to_vec())).unwrap()
    }

    /// S5.4 P1, the `--member-approvals` pass on a one-member journal (the development case) and
    /// `--admin-approval-key`. ALLOW: the administrator key loads from this process's private `PUBLIC KEY` PEM; an
    /// approval of member 2 sponsored by this member is applied once (its voter step pending: no peer transport) and an
    /// unchanged file is not applied again. DENY: a file that does not verify (garbage, another key) is refused and
    /// nothing is admitted; an approval file or the directory readable by others refuses the whole pass (the start, or
    /// a SIGHUP reload); a key file readable by others, or not a P-256 PEM, is refused.
    #[test]
    fn s54_p1_member_approvals_apply_once_and_refuse_what_is_not_private_or_not_signed() {
        let base = std::env::temp_dir().join(format!("nvstx-approvals-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let admin = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        // the administrator key file
        let mut spki = unhex(SPKI_PREFIX);
        spki.extend_from_slice(admin.public_key().as_ref());
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            base64(&spki)
        );
        let key_file = base.join("admin.pem");
        write_private(&key_file, pem.as_bytes());
        let point = load_admin_key(&key_file).unwrap();
        assert_eq!(point.as_slice(), admin.public_key().as_ref());
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            load_admin_key(&key_file)
                .unwrap_err()
                .contains("readable by group or others")
        );
        write_private(
            &key_file,
            b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        );
        assert!(load_admin_key(&key_file).is_err(), "not a P-256 key");
        // the journal, founded by this member
        let (j, _) = ReplicatedJournal::open(&base.join("raft"), TD, CL).unwrap();
        let control = j.members().unwrap();
        let me = [0x01; 16];
        control.found(me, p256_spki_sha256(&[0x04; 65])).unwrap();
        let dir = base.join("approvals");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let a = Approvals::new(dir.clone(), point, TD.to_owned(), CL, control.clone());
        assert_eq!(a.apply(NOW).unwrap(), Pass::default(), "an empty directory");
        let approval = MemberApproval {
            trust_domain: TD.to_owned(),
            cluster_id: CL,
            member_id: [0x02; 16],
            member_key_spki_sha256: [0x22; 32],
            raft_node: 2,
            sponsor_member_id: me,
            replaces: None,
            issued_at_ms: NOW - 1,
            not_after_ms: NOW + 1_000,
        };
        // DENY first: garbage and another key's signature admit nobody
        let other = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        write_private(&dir.join("a-garbage.cose"), b"not an approval");
        write_private(&dir.join("b-other-key.cose"), &sign(&other, &approval));
        let p = a.apply(NOW).unwrap();
        assert_eq!((p.refused, p.pending, p.voters), (2, 0, 0));
        assert!(!control.registry().current.contains_key(&[0x02; 16]));
        // ALLOW: the administrator's approval, applied once
        write_private(&dir.join("c-member-2.cose"), &sign(&admin, &approval));
        let p = a.apply(NOW).unwrap();
        assert_eq!(
            (p.refused, p.pending, p.voters, p.not_committed),
            (0, 1, 0, 0)
        );
        assert!(control.registry().current.contains_key(&[0x02; 16]));
        assert_eq!(a.apply(NOW).unwrap(), Pass::default(), "nothing new");
        // DENY: a file readable by others refuses the whole pass; then the directory
        let late = dir.join("d-late.cose");
        write_private(
            &late,
            &sign(
                &admin,
                &MemberApproval {
                    member_id: [0x03; 16],
                    raft_node: 3,
                    member_key_spki_sha256: [0x33; 32],
                    ..approval.clone()
                },
            ),
        );
        std::fs::set_permissions(&late, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = a.apply(NOW).unwrap_err();
        assert!(
            e.contains("d-late.cose") && e.contains("readable by group or others"),
            "{e}"
        );
        assert!(
            !control.registry().current.contains_key(&[0x03; 16]),
            "nothing applied"
        );
        std::fs::set_permissions(&late, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = a.apply(NOW).unwrap_err();
        assert!(
            e.contains("--member-approvals") && e.contains("group or others"),
            "{e}"
        );
        assert!(
            !control.registry().current.contains_key(&[0x03; 16]),
            "nothing applied"
        );
        // private again, the pass runs: the late approval reaches the journal, which (S5.4 P3; member 2 is now in the
        // registry and no ceremony pinned an approval key) refuses it with NoCeremony, and it is judged again later
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let p = a.apply(NOW).unwrap();
        assert_eq!((p.refused, p.pending), (1, 0));
        assert!(!control.registry().current.contains_key(&[0x03; 16]));
        assert_eq!(
            a.apply(NOW).unwrap().refused,
            1,
            "judged again at the next pass"
        );
        drop(a);
        drop(control);
        j.close().unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }
}
