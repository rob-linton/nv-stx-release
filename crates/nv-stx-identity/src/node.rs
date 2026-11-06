//! Card identity helpers (SEAM-13 §3.2 `src/node.rs`, §3.5).
//!
//! This slice implements `NodeFingerprint` (SEAM-13 §3.5 "NodeFingerprint byte layout", [PROPOSED]):
//!
//! ```text
//! fingerprint = SHA-256( "nv-stx/node-fingerprint/v1" || 0x00
//!                        || node_id (16 bytes)
//!                        || u32_be(len(spki_der)) || spki_der(MK public key) )
//! display     = "nvfp1:" + Crockford-base32(fingerprint)[0..52] grouped by 4 with "-"
//! ```
//!
//! The node ID enters as its 16-byte binary form (SEAM-02 §3.2 `Id128`); this crate does not
//! define a `NodeId` type (SEAM-02 owns it). `NodeIdentityRecord` and the MK rotation statement
//! arrive with later slices. Golden vectors: `tests/vectors/node-fingerprint-v1.txt`, produced by the
//! independent reference `tools/fixture-ref/id_ref.py` (CT-ID-01, fingerprint part, crate level).

use core::fmt;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{Context, SHA256};

/// Domain-separation label of the v1 fingerprint (SEAM-13 §3.5).
pub const FINGERPRINT_LABEL_V1: &[u8] = b"nv-stx/node-fingerprint/v1";

/// Prefix of the display form.
pub const DISPLAY_PREFIX: &str = "nvfp1:";

/// Crockford base32 alphabet (no `I`, `L`, `O`, `U`).
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Base32 characters in the display form: ceil(256 / 5) = 52.
const DISPLAY_CHARS: usize = 52;
/// Characters per group in the display form.
const GROUP: usize = 4;
/// Total display length: prefix + 52 characters + 12 separators.
const DISPLAY_LEN: usize = DISPLAY_PREFIX.len() + DISPLAY_CHARS + DISPLAY_CHARS / GROUP - 1;

/// Why a fingerprint could not be computed or parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FingerprintError {
    /// The MK SPKI is empty: there is no key to bind.
    EmptySpki,
    /// The SPKI is longer than `u32::MAX` bytes and cannot be length-prefixed.
    SpkiTooLong,
    /// The display string is not the canonical `nvfp1:` form (prefix, length, grouping,
    /// alphabet, or non-zero pad bits).
    MalformedDisplay,
}

impl fmt::Display for FingerprintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FingerprintError::EmptySpki => "empty MK SPKI",
            FingerprintError::SpkiTooLong => "MK SPKI longer than u32::MAX bytes",
            FingerprintError::MalformedDisplay => "malformed nvfp1 fingerprint display",
        })
    }
}

impl std::error::Error for FingerprintError {}

/// The SHA-256 fingerprint binding a `NodeId` to its card management key `MK` (SEAM-13 §3.5).
///
/// Because the node ID is inside the digest, a rotated `MK` yields a new fingerprint while the
/// node ID stays stable. Equality is constant time.
#[derive(Clone, Copy)]
pub struct NodeFingerprint([u8; 32]);

impl NodeFingerprint {
    /// Compute the v1 fingerprint over the node ID's 16 bytes and the MK SubjectPublicKeyInfo DER.
    pub fn compute(node_id: &[u8; 16], mk_spki_der: &[u8]) -> Result<Self, FingerprintError> {
        if mk_spki_der.is_empty() {
            return Err(FingerprintError::EmptySpki);
        }
        let len = u32::try_from(mk_spki_der.len()).map_err(|_| FingerprintError::SpkiTooLong)?;
        let mut ctx = Context::new(&SHA256);
        ctx.update(FINGERPRINT_LABEL_V1);
        ctx.update(&[0x00]);
        ctx.update(node_id);
        ctx.update(&len.to_be_bytes());
        ctx.update(mk_spki_der);
        let digest = ctx.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        Ok(Self(out))
    }

    /// Wrap raw fingerprint bytes (for example read from a stored record).
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The 32 fingerprint bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The display form shown to the approving administrator and compared by `/nv-dev-core`
    /// (SEAM-13 §3.5): `nvfp1:` followed by 52 upper-case Crockford base32 characters in groups
    /// of four separated by `-`.
    pub fn display(&self) -> String {
        let chars = crockford_encode_256(&self.0);
        let mut out = String::with_capacity(DISPLAY_LEN);
        out.push_str(DISPLAY_PREFIX);
        for (i, c) in chars.iter().enumerate() {
            if i != 0 && i % GROUP == 0 {
                out.push('-');
            }
            out.push(char::from(*c));
        }
        out
    }

    /// Parse the canonical display form. Crockford letters are accepted in either case; the
    /// decoding aliases `O`, `I`, `L` and the excluded `U` are refused, as are non-zero pad bits,
    /// so each fingerprint has exactly one accepted spelling per case.
    pub fn parse_display(s: &str) -> Result<Self, FingerprintError> {
        let rest = s
            .strip_prefix(DISPLAY_PREFIX)
            .ok_or(FingerprintError::MalformedDisplay)?;
        if s.len() != DISPLAY_LEN {
            return Err(FingerprintError::MalformedDisplay);
        }
        let mut values = [0u8; DISPLAY_CHARS];
        let mut n = 0usize;
        for (i, b) in rest.bytes().enumerate() {
            // Every fifth byte (positions 4, 9, 14, ...) is the group separator.
            if (i + 1) % (GROUP + 1) == 0 {
                if b != b'-' {
                    return Err(FingerprintError::MalformedDisplay);
                }
                continue;
            }
            let v = crockford_value(b).ok_or(FingerprintError::MalformedDisplay)?;
            let slot = values
                .get_mut(n)
                .ok_or(FingerprintError::MalformedDisplay)?;
            *slot = v;
            n += 1;
        }
        if n != DISPLAY_CHARS {
            return Err(FingerprintError::MalformedDisplay);
        }
        crockford_decode_256(&values)
            .map(Self)
            .ok_or(FingerprintError::MalformedDisplay)
    }
}

impl PartialEq for NodeFingerprint {
    fn eq(&self, other: &Self) -> bool {
        verify_slices_are_equal(&self.0, &other.0).is_ok()
    }
}

impl Eq for NodeFingerprint {}

impl fmt::Debug for NodeFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("NodeFingerprint")
            .field(&self.display())
            .finish()
    }
}

impl fmt::Display for NodeFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display())
    }
}

/// Value of one Crockford character, upper or lower case; `None` for anything else, including
/// the aliases `O`, `I`, `L` and the excluded `U`.
fn crockford_value(b: u8) -> Option<u8> {
    let up = b.to_ascii_uppercase();
    CROCKFORD
        .iter()
        .position(|&c| c == up)
        .and_then(|p| u8::try_from(p).ok())
}

/// Encode 256 bits as 52 base32 digits, most significant bit first, the last digit padded with
/// four zero bits.
fn crockford_encode_256(bytes: &[u8; 32]) -> [u8; DISPLAY_CHARS] {
    let mut out = [b'0'; DISPLAY_CHARS];
    let mut acc: u16 = 0;
    let mut bits: u32 = 0;
    let mut n = 0usize;
    let emit = |v: u16, out: &mut [u8; DISPLAY_CHARS], n: &mut usize| {
        if let (Some(slot), Some(c)) = (out.get_mut(*n), CROCKFORD.get(usize::from(v & 0x1F))) {
            *slot = *c;
        }
        *n += 1;
    };
    for &b in bytes {
        acc = (acc << 8) | u16::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            emit(acc >> bits, &mut out, &mut n);
        }
        acc &= (1u16 << bits) - 1;
    }
    if bits > 0 {
        emit(acc << (5 - bits), &mut out, &mut n);
    }
    out
}

/// Decode 52 base32 digit values into 256 bits; `None` when the four pad bits are not zero.
fn crockford_decode_256(values: &[u8; DISPLAY_CHARS]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut n = 0usize;
    for &v in values {
        acc = (acc << 5) | u32::from(v & 0x1F);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            let byte = u8::try_from((acc >> bits) & 0xFF).ok()?;
            *out.get_mut(n)? = byte;
            n += 1;
            acc &= (1u32 << bits) - 1;
        }
    }
    // 52 * 5 = 260 bits: 256 data bits and 4 pad bits, which must be zero (canonical form).
    if n != 32 || bits != 4 || acc != 0 {
        return None;
    }
    Some(out)
}

/// Name of the card management key `MK` in the agent's role key store (SEAM-13 §3.5 baseline item 4).
pub const MK_KEY_NAME: &str = "mk";

/// The key material and identity bytes one activation produces (SEAM-13 §3.5 steps 1–2 and the key half of step
/// 3). The node ID is the 16 random bytes SEAM-02 §3.2 types as `NodeId` in nv-stx-agent (§3.5 baseline item 6).
#[derive(Clone)]
pub struct ActivatedIdentity {
    /// The 16 non-zero `NodeId` bytes.
    pub node_id: [u8; 16],
    /// The key epoch of the first `MK`: always 1.
    pub key_epoch: u64,
    /// The `MK` algorithm (OD-ID-02).
    pub algorithm: &'static str,
    /// The `MK` public key, DER SubjectPublicKeyInfo.
    pub mk_spki_der: Vec<u8>,
    /// `NodeFingerprint::compute(node_id, mk_spki_der)`.
    pub fingerprint: NodeFingerprint,
}

impl fmt::Debug for ActivatedIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Public material only: the private MK never leaves the key store (SEAM-13 INV-ID-14).
        f.debug_struct("ActivatedIdentity")
            .field("fingerprint", &self.fingerprint.display())
            .field("key_epoch", &self.key_epoch)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

/// Why activation failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum ActivationError {
    /// An `MK` already exists in the store: activation never creates a second `NodeId` or `MK` (INV-ID-13).
    AlreadyActivated,
    /// The system CSPRNG failed.
    Random,
    /// The key store refused or failed.
    KeyStore(crate::keystore::KeyStoreError),
    /// The fingerprint could not be computed.
    Fingerprint(FingerprintError),
}

impl fmt::Display for ActivationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ActivationError::AlreadyActivated => f.write_str("card already activated: MK exists"),
            ActivationError::Random => f.write_str("system CSPRNG failed"),
            ActivationError::KeyStore(e) => write!(f, "key store: {e}"),
            ActivationError::Fingerprint(e) => write!(f, "fingerprint: {e}"),
        }
    }
}

impl std::error::Error for ActivationError {}

/// Activates a card identity in `store` (SEAM-13 §3.5 baseline item 4): draws the 16 `NodeId` bytes from the
/// system CSPRNG (an all-zero draw is retried), creates `MK` once, and returns the public identity. An existing
/// `MK` is [`ActivationError::AlreadyActivated`] and is left unchanged.
pub fn activate(
    store: &impl crate::keystore::ServiceKeyStore,
) -> Result<ActivatedIdentity, ActivationError> {
    activate_as(store, draw_node_id()?)
}

/// Draws the 16 `NodeId` bytes of an activation from the system CSPRNG (§3.5 step 1; an all-zero draw is retried).
/// [`activate`] is `activate_as(store, draw_node_id()?)`; the two halves exist so the agent can open its host journal,
/// whose segment headers carry the `NodeId`, before `MK` exists.
///
/// # Errors
/// [`ActivationError::Random`] if the CSPRNG fails.
pub fn draw_node_id() -> Result<[u8; 16], ActivationError> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut node_id = [0u8; 16];
    // aws-lc seeds from getrandom(2), which blocks until the kernel CSPRNG is initialised (§3.5 step 1).
    while node_id == [0u8; 16] {
        rng.fill(&mut node_id)
            .map_err(|_| ActivationError::Random)?;
    }
    Ok(node_id)
}

/// The second half of [`activate`]: creates `MK` once for `node_id` (from [`draw_node_id`], or the `NodeId` a journal
/// opened for an activation that crashed before `MK` existed) and returns the public identity.
///
/// # Errors
/// [`ActivationError::AlreadyActivated`] when `MK` exists (left unchanged); [`ActivationError::Random`] for an all-zero
/// `node_id`; the key store's error.
pub fn activate_as(
    store: &impl crate::keystore::ServiceKeyStore,
    node_id: [u8; 16],
) -> Result<ActivatedIdentity, ActivationError> {
    if node_id == [0u8; 16] {
        return Err(ActivationError::Random);
    }
    // SEAM-13 INV-ID-13: one MK and one NodeId per card; the key store's no-replace create is the guard.
    let mk_spki_der = match store.generate(MK_KEY_NAME) {
        Ok(spki) => spki,
        Err(crate::keystore::KeyStoreError::Exists) => {
            return Err(ActivationError::AlreadyActivated);
        }
        Err(e) => return Err(ActivationError::KeyStore(e)),
    };
    let fingerprint =
        NodeFingerprint::compute(&node_id, &mk_spki_der).map_err(ActivationError::Fingerprint)?;
    Ok(ActivatedIdentity {
        node_id,
        key_epoch: 1,
        algorithm: crate::keystore::KEY_ALGORITHM,
        mk_spki_der,
        fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd hex length");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn to_hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// CT-ID-01 (fingerprint part, crate level): every vector computed by the independent Python
    /// reference (`tools/fixture-ref/id_ref.py`, stdlib `hashlib` + `base64.b32encode`) matches,
    /// and the display round-trips.
    #[test]
    fn ct_id_01_node_fingerprint_golden() {
        let text = include_str!("../tests/vectors/node-fingerprint-v1.txt");
        let mut count = 0;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(f.len(), 4, "vector line has 4 fields: {line}");
            let node: [u8; 16] = hex(f[0]).try_into().expect("16-byte node id");
            let spki = hex(f[1]);
            let fp = NodeFingerprint::compute(&node, &spki).expect("compute");
            assert_eq!(to_hex(fp.as_bytes()), f[2], "fingerprint for {}", f[0]);
            assert_eq!(fp.display(), f[3], "display for {}", f[0]);
            assert_eq!(NodeFingerprint::parse_display(f[3]), Ok(fp));
            assert_eq!(
                NodeFingerprint::parse_display(&f[3].to_ascii_lowercase()),
                Ok(fp),
                "lower case parses"
            );
            count += 1;
        }
        assert!(
            count >= 4,
            "vector file has at least 4 vectors, found {count}"
        );
    }

    /// DENY: a one-byte change of node ID or SPKI changes the fingerprint (MK rotation yields a new
    /// fingerprint; another card never shares one). PRESERVE: identical inputs agree.
    #[test]
    fn fingerprint_binds_node_and_key() {
        let node = [7u8; 16];
        let spki = vec![0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86];
        let a = NodeFingerprint::compute(&node, &spki).expect("a");
        assert_eq!(a, NodeFingerprint::compute(&node, &spki).expect("same"));

        let mut node2 = node;
        node2[15] ^= 1;
        assert_ne!(a, NodeFingerprint::compute(&node2, &spki).expect("node"));

        let mut spki2 = spki.clone();
        spki2[7] ^= 0x80;
        assert_ne!(a, NodeFingerprint::compute(&node, &spki2).expect("spki"));

        // The length prefix separates node bytes from key bytes.
        let mut longer = spki.clone();
        longer.push(0);
        assert_ne!(a, NodeFingerprint::compute(&node, &longer).expect("len"));

        assert_eq!(
            NodeFingerprint::compute(&node, &[]),
            Err(FingerprintError::EmptySpki)
        );
    }

    /// DENY: every non-canonical display is refused. PRESERVE: the canonical one parses.
    #[test]
    fn malformed_displays_refused() {
        let fp = NodeFingerprint::compute(&[1u8; 16], b"spki").expect("fp");
        let good = fp.display();
        assert_eq!(good.len(), DISPLAY_LEN);
        assert_eq!(NodeFingerprint::parse_display(&good), Ok(fp));

        let bad_prefix = good.replacen("nvfp1:", "nvfp2:", 1);
        let no_prefix = good.trim_start_matches("nvfp1:").to_string();
        let short = good[..good.len() - 1].to_string();
        let long = format!("{good}0");
        let no_dash = good.replacen('-', "0", 1);
        let mut moved: Vec<u8> = good.clone().into_bytes();
        // Swap the first separator with the next character: grouping wrong, length right.
        let sep = DISPLAY_PREFIX.len() + GROUP;
        moved.swap(sep, sep + 1);
        let moved = String::from_utf8(moved).expect("utf8");
        for alias in ['O', 'I', 'L', 'U', 'o', 'i', 'l', 'u', '*'] {
            let mut s: Vec<char> = good.chars().collect();
            s[DISPLAY_PREFIX.len()] = alias;
            let s: String = s.into_iter().collect();
            assert_eq!(
                NodeFingerprint::parse_display(&s),
                Err(FingerprintError::MalformedDisplay),
                "alias {alias} refused"
            );
        }
        for s in [&bad_prefix, &no_prefix, &short, &long, &no_dash, &moved] {
            assert_eq!(
                NodeFingerprint::parse_display(s),
                Err(FingerprintError::MalformedDisplay),
                "{s} refused"
            );
        }

        // Non-zero pad bits: the last character carries 1 data bit and 4 pad bits.
        let mut chars: Vec<char> = good.chars().collect();
        let last = chars.len() - 1;
        let v = crockford_value(chars[last] as u8).expect("valid");
        let padded = CROCKFORD[usize::from(v | 0x01)] as char;
        if padded != chars[last] {
            chars[last] = padded;
            let s: String = chars.into_iter().collect();
            assert_eq!(
                NodeFingerprint::parse_display(&s),
                Err(FingerprintError::MalformedDisplay),
                "non-zero pad bits refused"
            );
        } else {
            panic!("pad-bit mutation did not change the character");
        }
    }
}
