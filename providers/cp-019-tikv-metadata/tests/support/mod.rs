//! Shared harness of the bed seed tests (`bed_seed`, `bed_seed_bucket`): a private directory, a meta-plane test PKI,
//! a PD stand-in that counts connections, a test credential, an in-memory [`SeedTxn`] standing in for one TiKV
//! transaction, and a stored-value decoder that is nv-stx-metadata's own (§3.5 header, owner stamp and body rules),
//! never the seed's encoder.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use nv_stx_auth::s3cred::seal::seal_secret;
use nv_stx_auth::s3cred::{CredentialKind, CredentialState, S3CredentialRecord, SECRET_LEN};
use nv_stx_cp_019_tikv_metadata::bed_source::SeedTxn;
use nv_stx_metadata::authority::{MdError, Record};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::KeyHeader;
use nv_stx_metadata::value::decode_value;
use nv_stx_types::NamespaceScope;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ClusterId, CredentialId, NodeId, PrincipalId};
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use zeroize::Zeroizing;

/// A private 0700 directory, removed on drop.
pub(crate) struct Dir(pub(crate) PathBuf);

impl Dir {
    pub(crate) fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("nvstx-bed-seed-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
    pub(crate) fn file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dn(cn: &str) -> DistinguishedName {
    let mut d = DistinguishedName::new();
    d.push(DnType::CommonName, cn);
    d
}

/// A meta-issuing CA and one client leaf of `domain` (SEAM-13 §3.12 URI 1, role `storage/q/cp-019.t1`), as PEM
/// files `ca.pem`, `cert.pem`, `key.pem` (0600) in `d`.
pub(crate) fn pki_files(d: &Dir, domain: &str) -> (PathBuf, PathBuf, PathBuf) {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = dn("meta-issuing-test");
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = CertifiedIssuer::self_signed(p, ca_key).unwrap();
    let uri = format!(
        "nvstx://{domain}/{}/node/{}/role/storage/q/cp-019.t1",
        ClusterId::from_bytes([0x31; 16]).unwrap().to_text(),
        NodeId::from_bytes([0x42; 16]).unwrap().to_text()
    );
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut l = CertificateParams::default();
    l.distinguished_name = dn("storage/q/cp-019.t1");
    l.subject_alt_names = vec![SanType::URI(Ia5String::try_from(uri).unwrap())];
    l.is_ca = IsCa::ExplicitNoCa;
    l.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    l.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    l.use_authority_key_identifier_extension = true;
    let i: &Issuer<'_, KeyPair> = &ca;
    let cert = l.signed_by(&key, i).unwrap();
    (
        d.file("ca.pem", pem("CERTIFICATE", ca.der()).as_bytes(), 0o644),
        d.file("cert.pem", pem("CERTIFICATE", cert.der()).as_bytes(), 0o644),
        d.file(
            "key.pem",
            pem("PRIVATE KEY", &key.serialize_der()).as_bytes(),
            0o600,
        ),
    )
}

/// RFC 7468 PEM of `der` (rcgen is built without its `pem` feature here).
pub(crate) fn pem(label: &str, der: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for c in der.chunks(3) {
        let n = c.len();
        let v = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            b64.push(if i <= n {
                char::from(A[((v >> (18 - 6 * i)) & 63) as usize])
            } else {
                '='
            });
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Polls a future of the in-memory transaction to completion: it never waits, so a pending poll is a harness bug.
pub(crate) fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("harness: the in-memory seed transaction waited"),
    }
}

/// The committed state of the in-memory store.
pub(crate) type Stored = BTreeMap<Vec<u8>, Vec<u8>>;

/// One transaction over `base`: reads see its own staged inserts first; an insert of a key that exists (stored or
/// staged) fails, like TiKV's insert-if-absent; nothing reaches `base` until [`MemTxn::commit`].
pub(crate) struct MemTxn<'a> {
    base: &'a mut Stored,
    pub(crate) staged: Stored,
    /// Every key read, in order.
    pub(crate) reads: Vec<Vec<u8>>,
    /// Every key an insert was attempted on, in order (also the refused ones).
    pub(crate) inserts: Vec<Vec<u8>>,
    /// Stored keys this transaction deleted (a later put or insert of the key takes it out again).
    deleted: std::collections::BTreeSet<Vec<u8>>,
}

impl<'a> MemTxn<'a> {
    pub(crate) fn new(base: &'a mut Stored) -> Self {
        Self {
            base,
            staged: Stored::new(),
            reads: Vec::new(),
            inserts: Vec::new(),
            deleted: std::collections::BTreeSet::new(),
        }
    }
    /// Applies the staged deletes, then the staged writes, to the store.
    pub(crate) fn commit(self) {
        for k in &self.deleted {
            self.base.remove(k);
        }
        self.base.extend(self.staged);
    }
    fn visible(&self, key: &[u8]) -> Option<&Vec<u8>> {
        self.staged.get(key).or_else(|| {
            if self.deleted.contains(key) {
                None
            } else {
                self.base.get(key)
            }
        })
    }
}

impl SeedTxn for MemTxn<'_> {
    async fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, MdError> {
        self.reads.push(key.to_vec());
        Ok(self.visible(key).cloned())
    }
    async fn insert(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), MdError> {
        self.inserts.push(key.clone());
        if self.visible(&key).is_some() {
            return Err(nv_stx_errors::NvStxError::builder(nv_stx_errors::md::MD_CONFLICT).build());
        }
        self.deleted.remove(&key);
        self.staged.insert(key, value);
        Ok(())
    }
}

impl nv_stx_cp_019_tikv_metadata::bed_source::BindingChangeTxn for MemTxn<'_> {
    async fn put(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), MdError> {
        self.deleted.remove(&key);
        self.staged.insert(key, value);
        Ok(())
    }
    async fn delete(&mut self, key: Vec<u8>) -> Result<(), MdError> {
        self.staged.remove(&key);
        self.deleted.insert(key);
        Ok(())
    }
    async fn scan(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MdError> {
        let mut keys: Vec<Vec<u8>> = self
            .base
            .range(start.clone()..end.clone())
            .map(|(k, _)| k.clone())
            .chain(self.staged.range(start..end).map(|(k, _)| k.clone()))
            .collect();
        keys.sort();
        keys.dedup();
        Ok(keys
            .into_iter()
            .filter_map(|k| self.visible(&k).cloned().map(|v| (k, v)))
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .collect())
    }
}

/// A PD stand-in that counts connections and closes each at once: a refusal before any connection leaves it at 0.
pub(crate) fn pd_stub() -> (String, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let n = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&n);
    std::thread::spawn(move || {
        for s in l.incoming() {
            c.fetch_add(1, Ordering::SeqCst);
            drop(s);
        }
    });
    (addr, n)
}

/// Waits briefly for the stub to see what it will see (a refused run sees nothing; give a connection time to land).
pub(crate) fn settle() {
    std::thread::sleep(Duration::from_millis(200));
}

/// One active permanent credential of `principal` in `scope`, its secret sealed under a test ring key, with the
/// record-form access key ID `NX` + 18 × `tag` (an RFC 4648 base32 letter).
pub(crate) fn credential(
    scope: NamespaceScope,
    principal: PrincipalId,
    credential: [u8; 16],
    tag: char,
) -> S3CredentialRecord {
    let credential_id = CredentialId::from_bytes(credential).unwrap();
    let sealed = seal_secret(
        &Zeroizing::new([0x6B; 32]),
        1,
        scope,
        credential_id,
        &Zeroizing::new([0x5A; SECRET_LEN]),
        &SystemRandom::new(),
    )
    .unwrap();
    let access_key_id = format!("NX{}", tag.to_string().repeat(18));
    assert!(
        nv_stx_auth::s3cred::is_record_access_key_id(&access_key_id),
        "harness: the test access key ID is not the record form"
    );
    S3CredentialRecord {
        credential_id,
        access_key_id,
        scope,
        principal_id: principal,
        kind: CredentialKind::Permanent,
        restriction: None,
        sealed_secret: sealed,
        state: CredentialState::Active,
        credential_generation: CredentialGeneration::new(1).unwrap(),
        created_at_ms: 1,
        expires_at_ms: None,
    }
}

/// The header of a stored key, through nv-stx-metadata's key registry.
pub(crate) fn key_header(key: &[u8]) -> KeyHeader {
    validate_key(key).unwrap().0
}

/// The stored value at `key` decoded as an `R` by nv-stx-metadata's reader: the §3.5 header (the owner stamp checked
/// against the key, INV-MD-05), family and schema, then the body rules.
pub(crate) fn decode<R: Record>(key: &[u8], value: &[u8]) -> R {
    let (kh, _) = validate_key(key).unwrap();
    let v = decode_value(&kh, value, &[]).unwrap();
    assert_eq!(v.header.family, R::FAMILY, "family");
    assert_eq!(v.header.schema_id, R::SCHEMA_ID, "schema");
    R::decode_body(&v.body, v.header.schema_version).unwrap()
}
