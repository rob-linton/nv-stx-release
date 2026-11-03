//! The bed admission-signers file (SEAM-13 §3.15a, 0.22): an **unsigned** list of the admission-signer member keys a
//! `bed-file-identity` build of nv-stx-lb verifies its own admission decision against at load.
//!
//! It is the development stand-in for the signed §3.4 `TrustBundle` (whose codec does not exist yet), so it is
//! accepted only for a `dev-*` trust domain (INV-ID-56) and only in builds that enable this crate's feature
//! `bed-files`. A production trust root comes only through authenticated enrollment as a signed bundle.
//!
//! Format: one `nvstx-dcbor-v1` map (SEAM-02 §3.16b), decoded by the strict decoder (duplicate or unsorted keys,
//! non-canonical heads and trailing bytes are refused), at most [`SIGNERS_FILE_CAP`] bytes:
//!
//! ```text
//! { 1: 1,                                   ; version
//!   2: tstr,                                ; trust_domain, "dev-<id>"
//!   3: bstr .size 16,                       ; cluster_id, not all zero
//!   4: [ 1*16 { 1: bstr .size 16,           ;   member_id, not all zero, distinct
//!               2: bstr .size 65 } ] }      ;   public_key: uncompressed SEC 1 P-256 point, valid, distinct
//! ```

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ParsedPublicKey};
use nv_stx_dcbor::DValue;

use super::codec::{MAX_MEMBER_KEYS, MemberKey};
use crate::names;

/// Largest admission-signers file (16 members are about 1.4 KiB).
pub const SIGNERS_FILE_CAP: usize = 4096;
/// The only `version` value.
pub const SIGNERS_FILE_VERSION: u64 = 1;
/// Largest `<id>` of a `dev-<id>` trust domain (SEAM-13 §3.12 URI ABNF: `"dev-" 1*16( %x61-7A / DIGIT )`); the one
/// definition is [`crate::names`]'s.
pub use crate::names::MAX_DEV_ID_LEN;

/// The decoded file. Built only by [`decode_admission_signers`] or [`AdmissionSigners::new`], so every value has passed
/// the rules above.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionSigners {
    trust_domain: String,
    cluster_id: [u8; 16],
    signers: Vec<([u8; 16], [u8; 65])>,
}

/// Why a file was refused. The lb treats every refusal as a configuration refusal (SEAM-19 exit 78) and starts nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignersError {
    /// Larger than [`SIGNERS_FILE_CAP`].
    TooLarge,
    /// Not canonical `nvstx-dcbor-v1`, or not the map above (missing, extra or mistyped keys, bad lengths).
    Malformed,
    /// A `version` other than 1.
    UnsupportedVersion,
    /// A `trust_domain` that is not `dev-<id>` (INV-ID-56): the unsigned file never carries a production root.
    ProductionTrustDomain,
    /// Zero or more than 16 signers.
    SignerCount,
    /// An all-zero `cluster_id` or `member_id`.
    ZeroId,
    /// Two signers with the same `member_id` or the same key.
    Duplicate,
    /// A `public_key` that is not a valid uncompressed P-256 point.
    InvalidKey,
}

impl core::fmt::Display for SignersError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            SignersError::TooLarge => "admission-signers file too large",
            SignersError::Malformed => "admission-signers file malformed",
            SignersError::UnsupportedVersion => "admission-signers file version unsupported",
            SignersError::ProductionTrustDomain => {
                "admission-signers file names a non-development trust domain"
            }
            SignersError::SignerCount => "admission-signers file must list 1 to 16 signers",
            SignersError::ZeroId => "admission-signers file has an all-zero id",
            SignersError::Duplicate => "admission-signers file lists a member or key twice",
            SignersError::InvalidKey => "admission-signers file has an invalid P-256 key",
        };
        f.write_str(s)
    }
}

impl std::error::Error for SignersError {}

impl AdmissionSigners {
    /// Builds a file value, applying every rule [`decode_admission_signers`] applies.
    ///
    /// # Errors
    /// The [`SignersError`] of the first broken rule.
    pub fn new(
        trust_domain: &str,
        cluster_id: [u8; 16],
        signers: Vec<([u8; 16], [u8; 65])>,
    ) -> Result<Self, SignersError> {
        check_trust_domain(trust_domain)?;
        if cluster_id == [0; 16] {
            return Err(SignersError::ZeroId);
        }
        if signers.is_empty() || signers.len() > MAX_MEMBER_KEYS {
            return Err(SignersError::SignerCount);
        }
        for (i, (id, key)) in signers.iter().enumerate() {
            if *id == [0; 16] {
                return Err(SignersError::ZeroId);
            }
            // SEAM-13 INV-ID-56: every key is a valid P-256 point before it can be trusted
            if ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key).is_err() {
                return Err(SignersError::InvalidKey);
            }
            if signers
                .iter()
                .skip(i + 1)
                .any(|(id2, key2)| id2 == id || key2 == key)
            {
                return Err(SignersError::Duplicate);
            }
        }
        Ok(Self {
            trust_domain: trust_domain.to_owned(),
            cluster_id,
            signers,
        })
    }

    /// The trust domain (`dev-<id>`).
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// The cluster ID.
    pub fn cluster_id(&self) -> &[u8; 16] {
        &self.cluster_id
    }

    /// The member keys, in file order, for `VerifyContext.member_keys`.
    pub fn member_keys(&self) -> Vec<MemberKey<'_>> {
        self.signers
            .iter()
            .map(|(id, key)| MemberKey {
                member_id: *id,
                public_key: key,
            })
            .collect()
    }
}

/// `dev-<id>` exactly as the §3.12 URI ABNF writes a development domain: `"dev-" 1*16( %x61-7A / DIGIT )`, so `<id>`
/// is 1 to [`MAX_DEV_ID_LEN`] lowercase letters or digits (no `-`), and the name can appear in a SAN URI unchanged.
/// The rule itself is [`names::is_dev_trust_domain`]; this function only maps a refusal: a name without the `dev-`
/// prefix (`prod` included) is [`SignersError::ProductionTrustDomain`], a `dev-` name with a bad `<id>` is
/// [`SignersError::Malformed`].
fn check_trust_domain(td: &str) -> Result<(), SignersError> {
    if names::is_dev_trust_domain(td) {
        Ok(())
    } else if td.starts_with(names::DEV_TRUST_DOMAIN_PREFIX) {
        Err(SignersError::Malformed)
    } else {
        // SEAM-13 INV-ID-56: the unsigned signers file is a development trust root only
        Err(SignersError::ProductionTrustDomain)
    }
}

/// Encodes a file (the bed's writer).
///
/// # Errors
/// [`SignersError::Malformed`] if the encoder refuses the value (it cannot for a value [`AdmissionSigners`] holds).
pub fn encode_admission_signers(s: &AdmissionSigners) -> Result<Vec<u8>, SignersError> {
    let members = s
        .signers
        .iter()
        .map(|(id, key)| {
            DValue::Map(vec![
                (DValue::Uint(1), DValue::Bytes(id.to_vec())),
                (DValue::Uint(2), DValue::Bytes(key.to_vec())),
            ])
        })
        .collect();
    let v = DValue::Map(vec![
        (DValue::Uint(1), DValue::Uint(SIGNERS_FILE_VERSION)),
        (DValue::Uint(2), DValue::Text(s.trust_domain.clone())),
        (DValue::Uint(3), DValue::Bytes(s.cluster_id.to_vec())),
        (DValue::Uint(4), DValue::Array(members)),
    ]);
    let out = nv_stx_dcbor::encode(&v).map_err(|_| SignersError::Malformed)?;
    if out.len() > SIGNERS_FILE_CAP {
        return Err(SignersError::TooLarge);
    }
    Ok(out)
}

/// Decodes and checks a file. Every rule of the module documentation is applied; nothing is defaulted.
///
/// # Errors
/// The [`SignersError`] of the first broken rule.
pub fn decode_admission_signers(bytes: &[u8]) -> Result<AdmissionSigners, SignersError> {
    if bytes.len() > SIGNERS_FILE_CAP {
        return Err(SignersError::TooLarge);
    }
    let v = nv_stx_dcbor::decode(bytes, SIGNERS_FILE_CAP).map_err(|_| SignersError::Malformed)?;
    let DValue::Map(entries) = &v else {
        return Err(SignersError::Malformed);
    };
    // the strict decoder returns entries sorted by encoded key with no duplicates, so the exact key set is 1, 2, 3, 4
    let [
        (DValue::Uint(1), version),
        (DValue::Uint(2), td),
        (DValue::Uint(3), cluster),
        (DValue::Uint(4), members),
    ] = entries.as_slice()
    else {
        return Err(SignersError::Malformed);
    };
    match version {
        DValue::Uint(SIGNERS_FILE_VERSION) => {}
        DValue::Uint(_) => return Err(SignersError::UnsupportedVersion),
        _ => return Err(SignersError::Malformed),
    }
    let DValue::Text(td) = td else {
        return Err(SignersError::Malformed);
    };
    let cluster_id = fixed16(cluster)?;
    let DValue::Array(members) = members else {
        return Err(SignersError::Malformed);
    };
    if members.is_empty() || members.len() > MAX_MEMBER_KEYS {
        return Err(SignersError::SignerCount);
    }
    let mut signers = Vec::with_capacity(members.len());
    for m in members {
        let DValue::Map(fields) = m else {
            return Err(SignersError::Malformed);
        };
        let [(DValue::Uint(1), id), (DValue::Uint(2), key)] = fields.as_slice() else {
            return Err(SignersError::Malformed);
        };
        let DValue::Bytes(key) = key else {
            return Err(SignersError::Malformed);
        };
        let key: [u8; 65] = key
            .as_slice()
            .try_into()
            .map_err(|_| SignersError::Malformed)?;
        signers.push((fixed16(id)?, key));
    }
    AdmissionSigners::new(td, cluster_id, signers)
}

fn fixed16(v: &DValue) -> Result<[u8; 16], SignersError> {
    match v {
        DValue::Bytes(b) => b.as_slice().try_into().map_err(|_| SignersError::Malformed),
        _ => Err(SignersError::Malformed),
    }
}
