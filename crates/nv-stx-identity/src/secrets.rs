//! Service secret rings and their delivery envelope (SEAM-13 §3.19 rules 1-5; P9r 9r-1). Schema:
//! `schemas/records/id/secret-ring.v1.cddl`.
//!
//! A ring (`ServiceSecretRing`) is a purpose's AES-256-GCM keys for one scope, at one generation. It travels to its one
//! holder (`storage/q/cp-019`) as an envelope that only that holder can open and only the admission signer can make:
//!
//! - **Confidential to one recipient (rules 1-3).** The key list is sealed with HPKE base mode, DHKEM(P-256,
//!   HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM (rustls's `DH_KEM_P256_HKDF_SHA256_AES_256`; this module is its only
//!   caller), to the recipient's dedicated ring-recipient key in its role key store, never the `svc` leaf key. HPKE
//!   `info` and the AEAD AAD both bind the purpose, the scope, the generation and the recipient leaf serial
//!   ([`binding`]), so an envelope opens only for that recipient, that ring and that generation.
//! - **Signed by the admission signer (rule 4).** Base mode authenticates no sender, so the whole envelope is an
//!   untagged COSE_Sign1 (`nvstx-dcbor-v1`), ES256, content type [`CONTENT_TYPE`], with only `alg` and the content type
//!   in the protected header. The recipient tries every usable `admission-sign` member key of its current trust bundle
//!   and exactly one must verify (OD-ID-30 (a), as decisions), before anything is opened. A decision's bytes never
//!   pass: its content type differs.
//! - **Never rolled back (rule 5).** [`install_ring`] keeps the installed generation per (purpose, scope) beside the
//!   ring-recipient key ([`FileKeyStore`]'s 0600 floor file, written atomically): a higher generation installs and
//!   advances it, an equal one is an idempotent re-delivery that changes nothing (the ring is still returned, since
//!   ring members live in memory only, SEAM-14 §3.8, and a restarted holder must reload them), and a lower one is
//!   refused with `ID_FLOOR_ROLLBACK`. A signature or open failure is `ID_KEY_POSSESSION_FAILED`. Either refusal
//!   leaves the floor unchanged and refuses only that envelope.
//!
//! Secret bytes are held in [`Zeroizing`] buffers; every intermediate CBOR value that carried one is wiped before it
//! is dropped, and no `Debug` output names them (SEAM-13 INV-ID-14).

use core::fmt;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use nv_stx_dcbor::DValue;
use nv_stx_dcbor::cose::{CoseAlg, Sign1Error, Sign1Header, sign1, verify1};
use rustls::crypto::aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_256 as SUITE;
use rustls::crypto::hpke::{Hpke, HpkePublicKey};
use zeroize::Zeroize;

use crate::cert::{P256_SPKI_LEN, P256_SPKI_PREFIX};
use crate::decision::codec::MAX_MEMBER_KEYS;
use crate::evidence::IdCode;
use crate::keystore::{FileKeyStore, KeyStoreError, Zeroizing};
use crate::trust::{Capability, VerifiedTrustBundle};

/// The protected-header content type of a v1 ring envelope.
pub const CONTENT_TYPE: &str = "application/nvstx-secret-ring+cbor;v=1";
/// The COSE `external_aad`: empty; the content type separates envelopes from decisions, bundles and statements.
pub const EXTERNAL_AAD: &[u8] = b"";
/// The largest encoded envelope.
pub const RING_CAP: usize = 4096;
/// The most keys one ring carries.
pub const MAX_RING_KEYS: usize = 8;
/// The longest recipient leaf serial (RFC 5280 §4.1.2.2: at most 20 octets).
pub const MAX_SERIAL_LEN: usize = 20;

/// The label of the HPKE `info` binding.
const INFO_LABEL: &str = "nv-stx/secret-ring/v1/info";
/// The label of the AEAD AAD binding.
const AAD_LABEL: &str = "nv-stx/secret-ring/v1/aad";
/// The DHKEM(P-256) encapsulated key: an uncompressed point.
const ENC_LEN: usize = 65;

const E_VERSION: u64 = 1;
const E_PURPOSE: u64 = 2;
const E_SCOPE: u64 = 3;
const E_GENERATION: u64 = 4;
const E_SERIAL: u64 = 5;
const E_ENC: u64 = 6;
const E_CT: u64 = 7;
const P_VERSION: u64 = 1;
const P_KEYS: u64 = 2;

/// A ring purpose (SEAM-13 §3.19 "Ring purposes").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingPurpose {
    /// `cp019-token-root`: the CP-019 continuation-token root.
    Cp019TokenRoot,
    /// `s3-credential-seal`: the SEAM-14 `sealed_secret` AEAD keys of the `CredentialAuthority`.
    S3CredentialSeal,
}

impl RingPurpose {
    /// The wire and schema name.
    pub fn name(self) -> &'static str {
        match self {
            RingPurpose::Cp019TokenRoot => "cp019-token-root",
            RingPurpose::S3CredentialSeal => "s3-credential-seal",
        }
    }

    fn of(name: &str) -> Option<Self> {
        [RingPurpose::Cp019TokenRoot, RingPurpose::S3CredentialSeal]
            .into_iter()
            .find(|p| p.name() == name)
    }
}

/// A ring scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingScope {
    /// The whole cluster.
    Cluster,
    /// One namespace (its SEAM-02 `NamespaceId` bytes).
    Namespace([u8; 16]),
}

impl RingScope {
    fn value(self) -> DValue {
        match self {
            RingScope::Cluster => DValue::Array(vec![DValue::Uint(0)]),
            RingScope::Namespace(ns) => {
                DValue::Array(vec![DValue::Uint(1), DValue::Bytes(ns.to_vec())])
            }
        }
    }

    fn of(v: &DValue) -> Result<Self, RingError> {
        let DValue::Array(a) = v else {
            return Err(RingError::Malformed("scope is not an array"));
        };
        match a.as_slice() {
            [DValue::Uint(0)] => Ok(RingScope::Cluster),
            [DValue::Uint(1), DValue::Bytes(b)] => b
                .as_slice()
                .try_into()
                .map(RingScope::Namespace)
                .map_err(|_| RingError::Malformed("namespace scope is not 16 bytes")),
            _ => Err(RingError::Malformed("unknown scope")),
        }
    }

    fn label(self) -> String {
        match self {
            RingScope::Cluster => "cluster".to_owned(),
            RingScope::Namespace(ns) => ns.iter().map(|b| format!("{b:02x}")).collect(),
        }
    }
}

/// A ring member's state (SEAM-13 §3.19 rotation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingKeyState {
    /// Seals and opens.
    Active,
    /// Opens only.
    VerifyOnly,
    /// Neither; kept until the holder forgets it.
    Retired,
}

impl RingKeyState {
    fn code(self) -> u64 {
        match self {
            RingKeyState::Active => 1,
            RingKeyState::VerifyOnly => 2,
            RingKeyState::Retired => 3,
        }
    }

    fn of(n: u64) -> Option<Self> {
        match n {
            1 => Some(RingKeyState::Active),
            2 => Some(RingKeyState::VerifyOnly),
            3 => Some(RingKeyState::Retired),
            _ => None,
        }
    }
}

/// One ring member: an AES-256-GCM key (the only `alg` of v1).
pub struct RingKey {
    /// Selects the member (for `s3-credential-seal`, the SEAM-14 `sealed_secret` `key_id`).
    pub key_id: u32,
    /// Its state.
    pub state: RingKeyState,
    /// The end of its use, milliseconds since the Unix epoch.
    pub not_after_ms: u64,
    /// The key, zeroized on drop.
    pub secret: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for RingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-13 INV-ID-14: never the key bytes
        f.debug_struct("RingKey")
            .field("key_id", &self.key_id)
            .field("state", &self.state)
            .field("not_after_ms", &self.not_after_ms)
            .finish_non_exhaustive()
    }
}

/// `ServiceSecretRing { purpose, scope, keys, generation }` (SEAM-13 §3.19).
#[derive(Debug)]
pub struct ServiceSecretRing {
    /// The purpose.
    pub purpose: RingPurpose,
    /// The scope.
    pub scope: RingScope,
    /// The ring generation, from 1.
    pub generation: u64,
    /// 1 to [`MAX_RING_KEYS`] members, `key_id`s distinct, exactly one `Active`.
    pub keys: Vec<RingKey>,
}

/// The recipient side: the role key store holding the ring-recipient key, that key's name, and the serial of the
/// recipient's active leaf the ring-recipient key is recorded with (§3.19 rule 2).
#[derive(Debug, Clone, Copy)]
pub struct RingRecipient<'a> {
    /// The role key store.
    pub store: &'a FileKeyStore,
    /// The ring-recipient key's name in it.
    pub key_name: &'a str,
    /// The recipient leaf serial.
    pub leaf_serial: &'a [u8],
}

/// What an accepted envelope did.
#[derive(Debug)]
pub enum RingInstall {
    /// A higher generation than the installed one (or none installed): install it; the floor advances.
    Advanced(ServiceSecretRing),
    /// The installed generation again: an idempotent re-delivery; the floor is unchanged.
    Unchanged(ServiceSecretRing),
}

impl RingInstall {
    /// The ring, either way.
    pub fn ring(&self) -> &ServiceSecretRing {
        match self {
            RingInstall::Advanced(r) | RingInstall::Unchanged(r) => r,
        }
    }
}

/// Why an envelope was refused or could not be made. Messages name no key bytes.
#[derive(Debug)]
#[non_exhaustive]
pub enum RingError {
    /// Larger than [`RING_CAP`].
    TooLarge,
    /// Not a v1 envelope, or a field breaks the schema.
    Malformed(&'static str),
    /// The content type is not [`CONTENT_TYPE`] (a decision's bytes, for one).
    WrongContentType,
    /// Not ES256.
    UnsupportedAlg,
    /// The protected header carries more than `alg` and the content type.
    HeaderNotAllowed,
    /// The bundle lists more `admission-sign` keys than a verifier tries.
    TooManyMemberKeys,
    /// No current `admission-sign` member key verifies the signature.
    UnknownSigner,
    /// More than one member key verifies it.
    AmbiguousSigner,
    /// The envelope names another recipient leaf.
    NotForRecipient,
    /// The envelope is for another purpose or scope than the one asked for.
    PurposeOrScopeMismatch,
    /// The generation is below the installed one (`ID_FLOOR_ROLLBACK`).
    Rollback {
        /// The installed generation.
        installed: u64,
        /// The envelope's.
        offered: u64,
    },
    /// HPKE open failed: the envelope was not sealed to this key with these bindings, or was altered.
    OpenFailed,
    /// The ring's `Active` key is already past its `not_after_ms` at install.
    ActiveKeyExpired,
    /// The recipient key or the floor could not be used.
    Store(KeyStoreError),
    /// The signer callback gave no signature (sealing side).
    SignerFailed,
    /// HPKE seal failed (sealing side).
    SealFailed,
    /// The recipient's SubjectPublicKeyInfo is not a P-256 key (sealing side).
    BadRecipientKey,
}

impl fmt::Display for RingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RingError::TooLarge => f.write_str("ring envelope too large"),
            RingError::Malformed(why) => write!(f, "ring envelope malformed: {why}"),
            RingError::WrongContentType => f.write_str("not a ring envelope content type"),
            RingError::UnsupportedAlg => f.write_str("ring envelope algorithm is not ES256"),
            RingError::HeaderNotAllowed => f.write_str("ring envelope header carries extra labels"),
            RingError::TooManyMemberKeys => f.write_str("too many admission-sign member keys"),
            RingError::UnknownSigner => {
                f.write_str("no admission-sign member verifies the envelope")
            }
            RingError::AmbiguousSigner => f.write_str("more than one member verifies the envelope"),
            RingError::NotForRecipient => f.write_str("ring envelope names another recipient leaf"),
            RingError::PurposeOrScopeMismatch => {
                f.write_str("ring envelope purpose or scope mismatch")
            }
            RingError::Rollback { installed, offered } => {
                write!(
                    f,
                    "ring generation {offered} is below the installed {installed}"
                )
            }
            RingError::OpenFailed => f.write_str("ring envelope does not open"),
            RingError::ActiveKeyExpired => f.write_str("ring Active key is past not_after_ms"),
            RingError::Store(e) => write!(f, "ring recipient store: {e}"),
            RingError::SignerFailed => f.write_str("signer gave no signature"),
            RingError::SealFailed => f.write_str("HPKE seal failed"),
            RingError::BadRecipientKey => f.write_str("recipient key is not P-256"),
        }
    }
}

impl std::error::Error for RingError {}

impl RingError {
    /// The SEAM-13 §6.1 code (§3.19 rule 5): a rollback is `ID_FLOOR_ROLLBACK`; every other refusal of an envelope is
    /// `ID_KEY_POSSESSION_FAILED`.
    pub fn code(&self) -> IdCode {
        match self {
            RingError::Rollback { .. } => IdCode::FloorRollback,
            _ => IdCode::KeyPossessionFailed,
        }
    }
}

/// Wipes every byte string inside `v` (the CBOR trees that carried ring secrets).
fn wipe(v: &mut DValue) {
    match v {
        DValue::Bytes(b) => b.zeroize(),
        DValue::Array(a) => a.iter_mut().for_each(wipe),
        DValue::Map(m) => m.iter_mut().for_each(|(k, v)| {
            wipe(k);
            wipe(v);
        }),
        _ => {}
    }
}

/// The deterministic-CBOR binding of §3.19 rule 3: `[label, purpose, scope, generation, recipient_leaf_serial]`, with
/// [`INFO_LABEL`] for HPKE `info` and [`AAD_LABEL`] for the AEAD AAD.
fn binding(
    label: &str,
    purpose: RingPurpose,
    scope: RingScope,
    generation: u64,
    serial: &[u8],
) -> Result<Vec<u8>, RingError> {
    nv_stx_dcbor::encode(&DValue::Array(vec![
        DValue::text(label),
        DValue::text(purpose.name()),
        scope.value(),
        DValue::Uint(generation),
        DValue::Bytes(serial.to_vec()),
    ]))
    .map_err(|_| RingError::Malformed("binding not encodable"))
}

fn check_ring(ring: &ServiceSecretRing) -> Result<(), RingError> {
    if ring.generation == 0 {
        return Err(RingError::Malformed("generation 0"));
    }
    check_keys(&ring.keys)
}

fn check_keys(keys: &[RingKey]) -> Result<(), RingError> {
    if keys.is_empty() || keys.len() > MAX_RING_KEYS {
        return Err(RingError::Malformed("ring key count"));
    }
    // An installed ring with no Active key would leave the sealer nothing to seal (nv-stx7, 9r-1)
    if keys
        .iter()
        .filter(|k| k.state == RingKeyState::Active)
        .count()
        != 1
    {
        return Err(RingError::Malformed("not exactly one Active key"));
    }
    for (i, k) in keys.iter().enumerate() {
        if keys.iter().skip(i + 1).any(|o| o.key_id == k.key_id) {
            return Err(RingError::Malformed("duplicate key_id"));
        }
    }
    Ok(())
}

fn check_serial(serial: &[u8]) -> Result<(), RingError> {
    if serial.is_empty() || serial.len() > MAX_SERIAL_LEN {
        return Err(RingError::Malformed("leaf serial length"));
    }
    Ok(())
}

/// Seals `ring` to the recipient whose ring-recipient key is `recipient_spki` (a P-256 SubjectPublicKeyInfo) and whose
/// leaf serial is `recipient_leaf_serial`, and signs the envelope with `sign` (the admission signer's member key, ES256
/// fixed `r || s` over the COSE `Sig_structure`). The signer side, for the provisioning tool and tests.
pub fn seal_ring(
    ring: &ServiceSecretRing,
    recipient_spki: &[u8],
    recipient_leaf_serial: &[u8],
    sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, RingError> {
    check_ring(ring)?;
    check_serial(recipient_leaf_serial)?;
    if recipient_spki.len() != P256_SPKI_LEN || !recipient_spki.starts_with(&P256_SPKI_PREFIX) {
        return Err(RingError::BadRecipientKey);
    }
    let point = HpkePublicKey(recipient_spki[P256_SPKI_PREFIX.len()..].to_vec());
    let keys = ring
        .keys
        .iter()
        .map(|k| {
            DValue::Array(vec![
                DValue::Uint(u64::from(k.key_id)),
                DValue::Uint(k.state.code()),
                DValue::Uint(k.not_after_ms),
                DValue::Bytes(k.secret.to_vec()),
            ])
        })
        .collect();
    let mut plain = DValue::Map(vec![
        (DValue::Uint(P_VERSION), DValue::Uint(1)),
        (DValue::Uint(P_KEYS), DValue::Array(keys)),
    ]);
    let encoded = nv_stx_dcbor::encode(&plain).map(Zeroizing::new);
    wipe(&mut plain);
    let pt = encoded.map_err(|_| RingError::Malformed("ring not encodable"))?;
    let (purpose, scope, generation) = (ring.purpose, ring.scope, ring.generation);
    let info = binding(
        INFO_LABEL,
        purpose,
        scope,
        generation,
        recipient_leaf_serial,
    )?;
    let aad = binding(AAD_LABEL, purpose, scope, generation, recipient_leaf_serial)?;
    let (enc, ct) = SUITE
        .seal(&info, &aad, &pt, &point)
        .map_err(|_| RingError::SealFailed)?;
    let payload = DValue::Map(vec![
        (DValue::Uint(E_VERSION), DValue::Uint(1)),
        (DValue::Uint(E_PURPOSE), DValue::text(purpose.name())),
        (DValue::Uint(E_SCOPE), scope.value()),
        (DValue::Uint(E_GENERATION), DValue::Uint(generation)),
        (
            DValue::Uint(E_SERIAL),
            DValue::Bytes(recipient_leaf_serial.to_vec()),
        ),
        (DValue::Uint(E_ENC), DValue::Bytes(enc.0)),
        (DValue::Uint(E_CT), DValue::Bytes(ct)),
    ]);
    let mut header = Sign1Header::new(CoseAlg::Es256);
    header.content_type = Some(CONTENT_TYPE.to_owned());
    let out = sign1(&header, &payload, EXTERNAL_AAD, sign).map_err(|e| match e {
        Sign1Error::SignerFailed | Sign1Error::SignatureLength => RingError::SignerFailed,
        _ => RingError::Malformed("envelope not encodable"),
    })?;
    if out.len() > RING_CAP {
        return Err(RingError::TooLarge);
    }
    Ok(out)
}

#[derive(Default)]
struct Trial {
    content_type_ok: bool,
    alg_ok: bool,
    header_ok: bool,
    matched: Vec<usize>,
}

fn field(entries: &[(DValue, DValue)], key: u64) -> Result<&DValue, RingError> {
    entries
        .iter()
        .find_map(|(k, v)| match k {
            DValue::Uint(n) if *n == key => Some(v),
            _ => None,
        })
        .ok_or(RingError::Malformed("required key missing"))
}

fn uint(v: &DValue) -> Result<u64, RingError> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(RingError::Malformed("expected uint")),
    }
}

fn bytes(v: &DValue) -> Result<&[u8], RingError> {
    match v {
        DValue::Bytes(b) => Ok(b),
        _ => Err(RingError::Malformed("expected bytes")),
    }
}

/// A map with exactly the keys `1..=n`.
fn strict_map(v: &DValue, n: u64) -> Result<&[(DValue, DValue)], RingError> {
    let DValue::Map(entries) = v else {
        return Err(RingError::Malformed("not a map"));
    };
    let exact = entries.len() as u64 == n
        && entries
            .iter()
            .all(|(k, _)| matches!(k, DValue::Uint(x) if (1..=n).contains(x)));
    if !exact {
        return Err(RingError::Malformed("unexpected or missing keys"));
    }
    Ok(entries)
}

/// Decodes the opened plaintext; the caller wipes `plain` afterwards.
fn decode_keys(plain: &DValue) -> Result<Vec<RingKey>, RingError> {
    let m = strict_map(plain, P_KEYS)?;
    if uint(field(m, P_VERSION)?)? != 1 {
        return Err(RingError::Malformed("ring version"));
    }
    let DValue::Array(items) = field(m, P_KEYS)? else {
        return Err(RingError::Malformed("keys is not an array"));
    };
    let mut keys = Vec::with_capacity(items.len().min(MAX_RING_KEYS));
    for item in items.iter().take(MAX_RING_KEYS + 1) {
        let DValue::Array(f) = item else {
            return Err(RingError::Malformed("key is not an array"));
        };
        let [id, state, not_after, secret] = f.as_slice() else {
            return Err(RingError::Malformed("key arity"));
        };
        let key_id =
            u32::try_from(uint(id)?).map_err(|_| RingError::Malformed("key_id over u32"))?;
        let state = RingKeyState::of(uint(state)?).ok_or(RingError::Malformed("key state"))?;
        let mut s = Zeroizing::new([0u8; 32]);
        let src = bytes(secret)?;
        if src.len() != 32 {
            return Err(RingError::Malformed("key is not 32 bytes"));
        }
        s.copy_from_slice(src);
        keys.push(RingKey {
            key_id,
            state,
            not_after_ms: uint(not_after)?,
            secret: s,
        });
    }
    check_keys(&keys)?;
    Ok(keys)
}

/// Verifies and opens a ring envelope for `recipient`, expecting `purpose` and `scope`, against the installed
/// generation `installed` (`None`: nothing installed yet), at `now_ms` (the caller's trusted time, SEAM-06; no clock is
/// read here). In order, first failure wins: size; the COSE object, content type, algorithm and header; the signature
/// with exactly one current `admission-sign` member key (a retired member's key is not current); the envelope fields,
/// the purpose among the registered ones; purpose and scope; the recipient leaf serial; the generation against
/// `installed`; the HPKE open; the key list (exactly one `Active`, not past its `not_after_ms`). An equal generation
/// passes every check before it is `Unchanged`. Persists nothing: [`install_ring`] is the floor-keeping entry.
pub fn open_ring(
    bytes_in: &[u8],
    bundle: &VerifiedTrustBundle,
    recipient: &RingRecipient<'_>,
    purpose: RingPurpose,
    scope: RingScope,
    now_ms: u64,
    installed: Option<u64>,
) -> Result<RingInstall, RingError> {
    if bytes_in.len() > RING_CAP {
        return Err(RingError::TooLarge);
    }
    let members = bundle.member_keys(Capability::AdmissionSign);
    if members.len() > MAX_MEMBER_KEYS {
        return Err(RingError::TooManyMemberKeys);
    }
    let mut trial = Trial::default();
    let verified = verify1(
        bytes_in,
        RING_CAP,
        EXTERNAL_AAD,
        |header, tbs, signature| {
            trial.content_type_ok = header.content_type.as_deref() == Some(CONTENT_TYPE);
            trial.alg_ok = header.alg == CoseAlg::Es256;
            trial.header_ok = header.x5chain.is_empty();
            if !trial.content_type_ok || !trial.alg_ok || !trial.header_ok {
                return false;
            }
            // SEAM-13 OD-ID-30: default (a), §3.19 rule 4: every usable admission-sign key is tried, no early exit; exactly one.
            for (i, k) in members.iter().enumerate() {
                if UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, k.public_key)
                    .verify(tbs, signature)
                    .is_ok()
                {
                    trial.matched.push(i);
                }
            }
            trial.matched.len() == 1
        },
    );
    let verified = match verified {
        Ok(v) => v,
        Err(Sign1Error::BadSignature) => {
            return Err(if !trial.content_type_ok {
                RingError::WrongContentType
            } else if !trial.alg_ok {
                RingError::UnsupportedAlg
            } else if !trial.header_ok {
                RingError::HeaderNotAllowed
            } else if trial.matched.is_empty() {
                RingError::UnknownSigner
            } else {
                RingError::AmbiguousSigner
            });
        }
        Err(Sign1Error::UnknownAlg) => return Err(RingError::UnsupportedAlg),
        Err(_) => return Err(RingError::Malformed("not a v1 COSE_Sign1")),
    };
    let e = strict_map(&verified.payload, E_CT)?;
    if uint(field(e, E_VERSION)?)? != 1 {
        return Err(RingError::Malformed("envelope version"));
    }
    let DValue::Text(p) = field(e, E_PURPOSE)? else {
        return Err(RingError::Malformed("purpose is not text"));
    };
    let got_purpose = RingPurpose::of(p).ok_or(RingError::Malformed("unknown purpose"))?;
    let got_scope = RingScope::of(field(e, E_SCOPE)?)?;
    if got_purpose != purpose || got_scope != scope {
        return Err(RingError::PurposeOrScopeMismatch);
    }
    let serial = bytes(field(e, E_SERIAL)?)?;
    check_serial(serial)?;
    if serial != recipient.leaf_serial {
        return Err(RingError::NotForRecipient);
    }
    let generation = uint(field(e, E_GENERATION)?)?;
    if generation == 0 {
        return Err(RingError::Malformed("generation 0"));
    }
    // §3.19 rule 5 (the SEAM-13 secret ring): a lower generation is refused before anything is opened
    match installed {
        Some(installed) if generation < installed => {
            return Err(RingError::Rollback {
                installed,
                offered: generation,
            });
        }
        _ => {}
    }
    let enc = bytes(field(e, E_ENC)?)?;
    if enc.len() != ENC_LEN {
        return Err(RingError::Malformed("enc is not a P-256 point"));
    }
    let ct = bytes(field(e, E_CT)?)?;
    let info = binding(INFO_LABEL, purpose, scope, generation, serial)?;
    let aad = binding(AAD_LABEL, purpose, scope, generation, serial)?;
    let pt = recipient
        .store
        .hpke_open(recipient.key_name, SUITE, enc, &info, &aad, ct)
        .map_err(|e| match e {
            KeyStoreError::Crypto => RingError::OpenFailed,
            other => RingError::Store(other),
        })?;
    let mut plain =
        nv_stx_dcbor::decode(&pt, RING_CAP).map_err(|_| RingError::Malformed("ring plaintext"))?;
    let keys = decode_keys(&plain);
    wipe(&mut plain);
    let keys = keys?;
    if keys
        .iter()
        .any(|k| k.state == RingKeyState::Active && k.not_after_ms <= now_ms)
    {
        return Err(RingError::ActiveKeyExpired);
    }
    let ring = ServiceSecretRing {
        purpose,
        scope,
        generation,
        keys,
    };
    Ok(match installed {
        Some(i) if i == generation => RingInstall::Unchanged(ring),
        _ => RingInstall::Advanced(ring),
    })
}

/// The floor file's name for (`purpose`, `scope`) in the role key store: `ring-<purpose>-<cluster | namespace hex>`.
pub fn floor_name(purpose: RingPurpose, scope: RingScope) -> String {
    format!("ring-{}-{}", purpose.name(), scope.label())
}

/// [`open_ring`] against the floor persisted in the recipient's key store, advancing the floor when the envelope's
/// generation is higher (SEAM-13 §3.19 rule 5). A refusal leaves the floor unchanged. The floor is keyed on (purpose,
/// scope) only, never on the recipient key, so a ring-recipient key rotation never resets it. Callers serialise
/// installs of one (purpose, scope): the read-open-write is not locked here.
pub fn install_ring(
    bytes_in: &[u8],
    bundle: &VerifiedTrustBundle,
    recipient: &RingRecipient<'_>,
    purpose: RingPurpose,
    scope: RingScope,
    now_ms: u64,
) -> Result<RingInstall, RingError> {
    let name = floor_name(purpose, scope);
    let installed = recipient
        .store
        .read_floor(&name)
        .map_err(RingError::Store)?;
    let out = open_ring(
        bytes_in, bundle, recipient, purpose, scope, now_ms, installed,
    )?;
    if let RingInstall::Advanced(r) = &out {
        recipient
            .store
            .write_floor(&name, r.generation)
            .map_err(RingError::Store)?;
    }
    Ok(out)
}
