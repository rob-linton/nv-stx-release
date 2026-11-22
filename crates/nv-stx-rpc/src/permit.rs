//! The final-validation permit MAC (SEAM-08 0.6, §3.6 rule 14 and §3.28; OD-RPC-08 decided, D14).
//!
//! `auth.alg` 1 is HMAC-SHA256 (aws-lc-rs) under the session's 32-byte permit key (0.8), which a `Storage` acceptor
//! sends to an `Lb` initiator in `HELLO_ACK`. [`permit_mac_input`] is the one encoder of the MAC input: the signer
//! ([`sign_permit`], the lb) and the verifier ([`verify_permit`], storage) both call it, so the two cannot drift.

use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroize;

use crate::exec::{
    self, ExecError, ID_LEN, MAX_CHECKSUM_ALGORITHM, MAX_CHECKSUM_VALUE, MAX_CHECKSUMS, MD5_LEN,
    PermitContext, VALIDATED_KNOWN,
};
use crate::proto::exec as px;

/// `PermitAuth.alg` 1: HMAC-SHA256 over [`permit_mac_input`] (§3.28).
pub const PERMIT_ALG_HMAC_SHA256: u32 = 1;
/// The MAC input's domain label, NUL included (§3.28).
pub const PERMIT_MAC_LABEL: &[u8; 17] = b"nv-stx/permit/v1\0";
/// Permit key length (§3.6 rule 14). 0.8: the SHA-256 output length, L = 32 (RFC 2104 §3 strongly discourages a
/// shorter HMAC key); 0.6 and 0.7 had 16.
pub const PERMIT_KEY_LEN: usize = 32;
/// Permit key reference length (§3.6 rule 14).
pub const PERMIT_KEY_REF_LEN: usize = 16;
/// HMAC-SHA256 tag length.
pub const PERMIT_TAG_LEN: usize = 32;
/// `PermitTarget` kind code of a Put in the MAC input.
const TARGET_PUT: u8 = 1;
/// `PermitTarget` kind code of a multipart part in the MAC input (pilot).
const TARGET_PART: u8 = 2;
/// `PermitTarget` kind code of a bit-27 Complete in the MAC input (S1.16, G4 PR-2).
const TARGET_COMPLETE: u8 = 3;

/// The system RNG failed while generating a permit key ([`PermitKey::generate`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RandomUnavailable;

/// A session's permit key, named by (`key_ref`, `generation`). The key bytes are secret: `Debug` never shows them,
/// and they are zeroized on drop (§3.6 rule 14, §7).
#[derive(Clone)]
pub struct PermitKey {
    key_ref: [u8; PERMIT_KEY_REF_LEN],
    generation: core::num::NonZeroU64,
    key: [u8; PERMIT_KEY_LEN],
}

impl PermitKey {
    /// A key from its parts.
    pub fn new(
        key_ref: [u8; PERMIT_KEY_REF_LEN],
        generation: core::num::NonZeroU64,
        key: [u8; PERMIT_KEY_LEN],
    ) -> Self {
        Self {
            key_ref,
            generation,
            key,
        }
    }

    /// A key from its name, generation and key bytes, copied straight into the zeroizing struct, so the caller keeps
    /// no key copy on the stack (SEAM-08 §3.6 rule 14). `None` unless `key` is exactly [`PERMIT_KEY_LEN`] bytes: this
    /// is the receiving (Lb) side's length check, and a 0.6-length (16-byte) key is refused.
    pub fn from_slices(
        key_ref: &[u8; PERMIT_KEY_REF_LEN],
        generation: core::num::NonZeroU64,
        key: &[u8],
    ) -> Option<Self> {
        if key.len() != PERMIT_KEY_LEN {
            return None;
        }
        let mut k = Self {
            key_ref: *key_ref,
            generation,
            key: [0; PERMIT_KEY_LEN],
        };
        k.key.copy_from_slice(key);
        Some(k)
    }

    /// A fresh key for a new session (storage, the acceptor): a random name and a random key from the system RNG
    /// (aws-lc-rs `SystemRandom`), at the given session epoch. An RNG failure is an error, never a fallback: the
    /// session then has no permit key and storage must not accept the session (§3.6 rule 14).
    pub fn generate(generation: core::num::NonZeroU64) -> Result<Self, RandomUnavailable> {
        let rng = SystemRandom::new();
        let mut key = Self {
            key_ref: [0; PERMIT_KEY_REF_LEN],
            generation,
            key: [0; PERMIT_KEY_LEN],
        };
        rng.fill(&mut key.key_ref).map_err(|_| RandomUnavailable)?;
        rng.fill(&mut key.key).map_err(|_| RandomUnavailable)?;
        Ok(key)
    }

    /// Writes this key into `ack`'s permit-key fields 3-5 (SEAM-08 0.8 §3.6 rule 14). This is the one way a `Storage`
    /// acceptor fills them, so the key on the wire is always [`PERMIT_KEY_LEN`] bytes (the sending side's length
    /// check is the array type). Key bytes already in `ack` are wiped first, so no stale copy survives.
    pub fn write_to_ack(&self, ack: &mut crate::proto::HelloAck) {
        ack.wipe_secrets();
        ack.permit_key.reserve_exact(PERMIT_KEY_LEN);
        ack.permit_key.extend_from_slice(&self.key);
        ack.permit_key_ref = self.key_ref.to_vec();
        ack.permit_key_generation = self.generation.get();
    }

    /// The key's name (`HELLO_ACK.permit_key_ref`, `PermitAuth.key_ref`).
    pub fn key_ref(&self) -> &[u8; PERMIT_KEY_REF_LEN] {
        &self.key_ref
    }

    /// The session epoch (`HELLO_ACK.permit_key_generation`, `PermitAuth.key_generation`).
    pub fn generation(&self) -> core::num::NonZeroU64 {
        self.generation
    }

    fn hmac_key(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, &self.key)
    }
}

impl Drop for PermitKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl core::fmt::Debug for PermitKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-08 OD-RPC-08: the permit key is a secret and never appears in a log or trace
        f.debug_struct("PermitKey")
            .field("key_ref", &self.key_ref)
            .field("generation", &self.generation)
            .field("key", &"<redacted>")
            .finish()
    }
}

// SEAM-18 INV-TEL-07: the permit key has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for PermitKey {}

impl PartialEq for PermitKey {
    fn eq(&self, other: &Self) -> bool {
        // Constant-time over the key bytes; the name and generation are not secret.
        let diff = self
            .key
            .iter()
            .zip(other.key.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        self.key_ref == other.key_ref && self.generation == other.generation && diff == 0
    }
}

impl Eq for PermitKey {}

/// Storage's retained permit keys, looked up by (`key_ref`, `key_generation`) (§3.6 rule 14).
pub trait PermitKeys {
    /// The key named by `key_ref` and `generation`, if it is still retained.
    fn permit_key(&self, key_ref: &[u8], generation: u64) -> Option<&PermitKey>;
}

/// A live stream's permit keys: only its own session's key.
impl PermitKeys for PermitKey {
    fn permit_key(&self, key_ref: &[u8], generation: u64) -> Option<&PermitKey> {
        (key_ref == self.key_ref.as_slice() && generation == self.generation.get()).then_some(self)
    }
}

fn need<'a, T>(v: &'a Option<T>, field: &'static str) -> Result<&'a T, ExecError> {
    v.as_ref().ok_or(ExecError::Missing { field })
}

fn exact<'a>(b: &'a [u8], len: usize, field: &'static str) -> Result<&'a [u8], ExecError> {
    if b.len() == len {
        Ok(b)
    } else {
        Err(ExecError::Length { field })
    }
}

fn id<'a>(b: &'a [u8], field: &'static str) -> Result<&'a [u8], ExecError> {
    if b.len() == ID_LEN && b.iter().any(|x| *x != 0) {
        Ok(b)
    } else {
        Err(ExecError::BadId { field })
    }
}

fn nonzero(v: u64, field: &'static str) -> Result<u64, ExecError> {
    if v == 0 {
        Err(ExecError::Zero { field })
    } else {
        Ok(v)
    }
}

fn len_u8(b: &[u8], max: usize, field: &'static str) -> Result<u8, ExecError> {
    if b.is_empty() || b.len() > max {
        return Err(ExecError::Length { field });
    }
    u8::try_from(b.len()).map_err(|_| ExecError::Length { field })
}

/// Checks the `auth` fields that `alg` 1 fixes (§3.28): `key_ref` 16 bytes, `key_generation` non-zero. The tag length
/// is checked by the verifier.
fn auth_alg1(a: &px::PermitAuth) -> Result<(&[u8], u64), ExecError> {
    if a.alg != PERMIT_ALG_HMAC_SHA256 {
        return Err(ExecError::PermitAuthUnsupported { alg: a.alg });
    }
    let key_ref = exact(&a.key_ref, PERMIT_KEY_REF_LEN, "auth.key_ref").map_err(|_| {
        ExecError::PermitAuthMalformed {
            field: "auth.key_ref",
        }
    })?;
    let generation = nonzero(a.key_generation, "auth.key_generation").map_err(|_| {
        ExecError::PermitAuthMalformed {
            field: "auth.key_generation",
        }
    })?;
    Ok((key_ref, generation))
}

/// The §3.28 MAC input of a permit: it validates every field the input covers, then encodes them in the fixed order,
/// every integer big-endian at its stated width. `auth.alg` must be 1; `auth.value` is not covered.
pub fn permit_mac_input(p: &px::FinalValidationPermit) -> Result<Vec<u8>, ExecError> {
    let (key_ref, key_generation) = auth_alg1(need(&p.auth, "auth")?)?;
    // the target's bytes after its kind code: a Put's commit; a part's commit ‖ upload_id ‖ part_number u32 ‖
    // generation (pilot multipart)
    let mut target = Vec::with_capacity(1 + 3 * ID_LEN + 4);
    match &need(&p.target, "target")?.kind {
        Some(px::permit_target::Kind::Put(t)) => {
            target.push(TARGET_PUT);
            target.extend_from_slice(id(&t.commit_id, "target.commit_id")?);
        }
        Some(px::permit_target::Kind::Part(t)) => {
            target.push(TARGET_PART);
            target.extend_from_slice(id(&t.commit_id, "target.commit_id")?);
            target.extend_from_slice(id(&t.upload_id, "target.upload_id")?);
            if !(1..=exec::MAX_PART_NUMBER).contains(&t.part_number) {
                return Err(ExecError::BadCode {
                    field: "target.part_number",
                    code: t.part_number,
                });
            }
            target.extend_from_slice(&t.part_number.to_be_bytes());
            target.extend_from_slice(id(&t.generation, "target.generation")?);
        }
        // S1.16 (G4 PR-2): a Complete's commit ‖ upload_id ‖ generation
        Some(px::permit_target::Kind::Complete(t)) => {
            target.push(TARGET_COMPLETE);
            target.extend_from_slice(id(&t.commit_id, "target.commit_id")?);
            target.extend_from_slice(id(&t.upload_id, "target.upload_id")?);
            target.extend_from_slice(id(&t.generation, "target.generation")?);
        }
        None => return Err(ExecError::UnknownVariant { field: "target" }),
    }
    let e = need(&p.exec, "exec")?;
    let d = need(&p.digest, "digest")?;
    let Some(digest_len) = exec::digest_len(d.alg) else {
        return Err(ExecError::BadCode {
            field: "digest.alg",
            code: d.alg,
        });
    };
    if p.checksums.len() > MAX_CHECKSUMS {
        return Err(ExecError::Length { field: "checksums" });
    }
    let count =
        u8::try_from(p.checksums.len()).map_err(|_| ExecError::Length { field: "checksums" })?;
    if p.validated & !VALIDATED_KNOWN != 0 {
        return Err(ExecError::BadCode {
            field: "validated",
            code: p.validated,
        });
    }
    let i = need(&p.issuer, "issuer")?;

    let mut m = Vec::with_capacity(512);
    m.extend_from_slice(PERMIT_MAC_LABEL);
    m.extend_from_slice(id(&p.permit_id, "permit_id")?);
    m.extend_from_slice(id(&p.tenant, "tenant")?);
    m.extend_from_slice(id(&p.namespace, "namespace")?);
    m.extend_from_slice(&target);
    m.extend_from_slice(id(&e.worker, "exec.worker")?);
    m.extend_from_slice(&nonzero(e.instance_generation, "exec.instance_generation")?.to_be_bytes());
    m.extend_from_slice(
        &nonzero(e.execution_generation, "exec.execution_generation")?.to_be_bytes(),
    );
    m.extend_from_slice(&p.actual_len.to_be_bytes());
    // the algorithm is inside the MAC, so a permit cannot be relabelled from one digest form to the other (bit 18)
    m.extend_from_slice(&d.alg.to_be_bytes());
    m.extend_from_slice(exact(&d.value, digest_len, "digest.value")?);
    m.extend_from_slice(exact(&p.content_md5, MD5_LEN, "content_md5")?);
    m.extend_from_slice(&p.validated.to_be_bytes());
    m.push(count);
    for c in &p.checksums {
        if !c.algorithm.is_ascii() {
            return Err(ExecError::Length {
                field: "checksums.algorithm",
            });
        }
        m.push(len_u8(
            &c.algorithm,
            MAX_CHECKSUM_ALGORITHM,
            "checksums.algorithm",
        )?);
        m.extend_from_slice(&c.algorithm);
        m.push(len_u8(&c.value, MAX_CHECKSUM_VALUE, "checksums.value")?);
        m.extend_from_slice(&c.value);
    }
    m.extend_from_slice(id(&i.instance_id, "issuer.instance_id")?);
    m.extend_from_slice(&nonzero(i.generation, "issuer.generation")?.to_be_bytes());
    m.extend_from_slice(key_ref);
    m.extend_from_slice(&key_generation.to_be_bytes());
    Ok(m)
}

/// Signs a permit (the lb): sets `auth` to `alg` 1 under `key` and fills `auth.value` with the 32-byte tag. On an
/// error the permit's previous `auth` is restored, so a half-signed permit never leaves this function.
pub fn sign_permit(p: &mut px::FinalValidationPermit, key: &PermitKey) -> Result<(), ExecError> {
    let previous = p.auth.replace(px::PermitAuth {
        alg: PERMIT_ALG_HMAC_SHA256,
        key_ref: key.key_ref.to_vec(),
        value: Vec::new(),
        key_generation: key.generation.get(),
    });
    let input = match permit_mac_input(p) {
        Ok(input) => input,
        Err(e) => {
            p.auth = previous;
            return Err(e);
        }
    };
    let tag = hmac::sign(&key.hmac_key(), &input);
    if let Some(a) = p.auth.as_mut() {
        a.value = tag.as_ref().to_vec();
    }
    Ok(())
}

/// Checks a permit completely (storage, §3.28): the structure and stream binding
/// ([`exec::validate_permit_binding`]), then `alg` 1 and its field rules, then the key named by (`key_ref`,
/// `key_generation`) in `keys`, then a constant-time tag comparison. Every refusal is `PERMIT_MISMATCH` (or the binding
/// check's own status); there is no unauthenticated default.
pub fn verify_permit(
    p: &px::FinalValidationPermit,
    cx: &PermitContext<'_>,
    keys: &impl PermitKeys,
) -> Result<(), ExecError> {
    exec::validate_permit_binding(p, cx)?;
    let a = need(&p.auth, "auth")?;
    let (key_ref, generation) = auth_alg1(a)?;
    if a.value.len() != PERMIT_TAG_LEN {
        return Err(ExecError::PermitAuthMalformed {
            field: "auth.value",
        });
    }
    let key = keys
        .permit_key(key_ref, generation)
        .ok_or(ExecError::PermitKeyUnknown)?;
    let input = permit_mac_input(p)?;
    // SEAM-08 OD-RPC-08: constant-time tag comparison (aws-lc-rs hmac::verify)
    hmac::verify(&key.hmac_key(), &input, &a.value).map_err(|_| ExecError::PermitTagInvalid)
}

#[cfg(test)]
mod tests;
