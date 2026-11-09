//! Test fixtures shared by `serve`'s in-crate tests ([`crate::tests`]) and the end-to-end test that runs the real
//! binary (`tests/client_e2e.rs`, which includes this file and [`crate::dev_state`] by `#[path]`): scratch directories,
//! the development genesis of the stand-in state (the #1429 genesis, through kms-core's public APIs), and PEM writing.
//! Test code only: compiled under `#[cfg(test)]` here and in the integration test crate.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::num::NonZeroU32;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU32;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_kms_core::hierarchy::{
    ArrCommitContext, EscrowContext, EscrowSecret, Id16, commitment, kwp_ctx_v1_wrap,
};
use nv_stx_kms_core::seal::manifest::{
    EscrowRecord, EscrowScope, OfficerEntry, ReleaseFloor, SecretKind, UnsealManifest,
};
use nv_stx_kms_core::seal::shamir::{self, ShamirParams};
use nv_stx_kms_proto::keyref::KeyDomain;
use nv_stx_kms_proto::registry::KeyPurpose;
use nv_stx_types::id::{NamespaceId, SecurityDomainId, TenantId};
use nv_stx_types::scope::NamespaceScope;
use zeroize::Zeroizing;

use crate::dev_state::{KEY_STATE_HEADER, KEY_STATE_IDS, key_state_path, manifest_path};

// ---- scratch directories

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A fresh 0700 directory under the temp root, removed on drop.
pub(crate) struct Scratch(pub(crate) PathBuf);

impl Scratch {
    pub(crate) fn new(tag: &str) -> Scratch {
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("nvkms-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        // whatever the umask
        fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        Scratch(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn write_file(path: &Path, bytes: &[u8], mode: u32) {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
}

pub(crate) fn random16() -> [u8; 16] {
    let mut b = [0u8; 16];
    loop {
        SystemRandom::new().fill(&mut b).unwrap();
        if b != [0u8; 16] {
            return b;
        }
    }
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---- the persisted state (the #1429 genesis, through kms-core's public APIs)

/// The development genesis's facts the client needs.
pub(crate) struct Fixture {
    pub(crate) ids: [[u8; 16]; KEY_STATE_IDS.len()],
    pub(crate) ausk_public: Vec<u8>,
}

impl Fixture {
    pub(crate) fn node(&self) -> [u8; 16] {
        self.ids[2]
    }
    pub(crate) fn instance(&self) -> [u8; 16] {
        self.ids[3]
    }
    pub(crate) fn scope(&self) -> NamespaceScope {
        NamespaceScope {
            tenant: TenantId::from_bytes(self.ids[5]).unwrap(),
            namespace: NamespaceId::from_bytes(self.ids[6]).unwrap(),
        }
    }
    pub(crate) fn domain(&self) -> KeyDomain {
        KeyDomain::new(
            self.scope(),
            Some(SecurityDomainId::from_bytes(self.ids[7]).unwrap()),
            KeyPurpose::ObjectRecord,
        )
        .unwrap()
    }
    pub(crate) fn key_id(&self) -> nv_stx_types::id::KeyId {
        nv_stx_types::id::KeyId::from_bytes(self.ids[8]).unwrap()
    }
}

/// Writes `unseal/manifest.v1` (AuSK-signed, development 1-of-1 escrow) and `feasibility/keys.v1` with `versions`.
pub(crate) fn genesis(state_dir: &Path, versions: &[&str], revocation_seq: u64) -> Fixture {
    let rng = SystemRandom::new();
    let key = || {
        let mut k = Zeroizing::new([0u8; 32]);
        rng.fill(k.as_mut_slice()).unwrap();
        k
    };
    let (arr, sek, canary) = (key(), key(), key());
    let authority_id = Id16(random16());
    let (epoch, recovery_generation) = (1u32, 1u64);
    let ctx = |secret| EscrowContext {
        authority_id,
        authority_epoch: epoch,
        secret,
        recovery_generation,
    };
    let sek_generation = NonZeroU32::MIN;
    let sek_ctx = ctx(EscrowSecret::Sek {
        generation: sek_generation,
    });
    let canary_ctx = ctx(EscrowSecret::Canary);
    let wrap = |c: &EscrowContext, k: &[u8]| -> [u8; 40] {
        kwp_ctx_v1_wrap(&arr, c, k).unwrap().try_into().unwrap()
    };
    let params = ShamirParams::development();
    let shares = shamir::split(&arr, params, &rng).unwrap();
    let officers = shares
        .iter()
        .map(|s| OfficerEntry {
            officer_id: Id16(random16()),
            principal_id: Id16(random16()),
            share_x: s.x(),
        })
        .collect();
    let mut manifest = UnsealManifest {
        authority_id,
        epoch,
        recovery_generation,
        threshold: params.k(),
        share_count: params.n(),
        officers,
        arr_commitment: commitment(
            arr.as_slice(),
            &ArrCommitContext {
                authority_id,
                authority_epoch: epoch,
                recovery_generation,
            },
        ),
        sek_escrows: vec![EscrowRecord {
            scope: EscrowScope::Authority,
            secret_kind: SecretKind::Sek,
            recovery_generation,
            secret_generation: Some(sek_generation),
            wrapped: wrap(&sek_ctx, sek.as_slice()),
            commitment: commitment(sek.as_slice(), &sek_ctx),
        }],
        canary_escrow: EscrowRecord {
            scope: EscrowScope::Authority,
            secret_kind: SecretKind::Canary,
            recovery_generation,
            secret_generation: None,
            wrapped: wrap(&canary_ctx, canary.as_slice()),
            commitment: commitment(canary.as_slice(), &canary_ctx),
        },
        min_software: ReleaseFloor {
            artifact_name: "kms-feasibility".to_owned(),
            security_version: 1,
        },
        store_format: 1,
        signatures: Vec::new(),
    };
    let ausk = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).unwrap();
    manifest
        .sign_ecdsa_p384(&ausk, Id16(random16()), &rng)
        .unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(state_dir.join("unseal"))
        .unwrap();
    write_file(
        &manifest_path(state_dir),
        &manifest.to_cbe_bytes().unwrap(),
        0o600,
    );
    let mut ids = [[0u8; 16]; KEY_STATE_IDS.len()];
    for (i, id) in ids.iter_mut().enumerate() {
        *id = if i == 0 { authority_id.0 } else { random16() };
    }
    let mut text = format!("{KEY_STATE_HEADER}\n");
    for (name, id) in KEY_STATE_IDS.iter().zip(&ids) {
        text.push_str(&format!("{name} {}\n", hex(id)));
    }
    text.push_str(&format!("revocation_seq {revocation_seq}\n"));
    for (i, st) in versions.iter().enumerate() {
        text.push_str(&format!("version {} {st}\n", i + 1));
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .create(state_dir.join("feasibility"))
        .unwrap();
    write_file(&key_state_path(state_dir), text.as_bytes(), 0o600);
    Fixture {
        ids,
        ausk_public: ausk.public_key().as_ref().to_vec(),
    }
}

// ---- PEM

fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in input.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= c.len() {
                char::from(T[((n >> shift) & 63) as usize])
            } else {
                '='
            });
        }
    }
    out
}

pub(crate) fn pem(label: &str, der: &[u8]) -> String {
    let b = base64(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for line in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}
