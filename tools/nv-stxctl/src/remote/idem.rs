//! The `Idempotency-Key` the CLI generates (WP-D1-14).
//!
//! Per SEAM-17 §3.24.1, a create or action command sends the caller's `--idempotency-key`, else one the CLI generates:
//! `ik_` and 26 lowercase Crockford base32 digits of 16 bytes from the OS CSPRNG (SEAM-20 §3.16). The 128 bits are
//! read as a 130-bit big-endian value whose top 2 bits are zero, the spelling SEAM-02's `TypedId` text uses, so the
//! first digit is `0`-`7`. The result is 29 bytes of `[0-9a-z_]`, inside the §3.14 validator's 16-128 bytes of
//! `[A-Za-z0-9._~-]`.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

/// The key's prefix.
pub(crate) const PREFIX: &str = "ik_";
/// Lowercase Crockford base32 (no `i`, `l`, `o`, `u`), the alphabet of SEAM-02's ID text.
pub(crate) const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
/// Base32 digits of the 130-bit value.
pub(crate) const DIGITS: u32 = 26;

/// `ik_` and the 26 digits of `bytes`: the first digit holds the top 3 bits, the next 25 five bits each.
pub(crate) fn encode(bytes: [u8; 16]) -> String {
    let v = u128::from_be_bytes(bytes);
    let mut key = String::with_capacity(PREFIX.len().saturating_add(DIGITS as usize));
    key.push_str(PREFIX);
    for i in 0..DIGITS {
        let shift = 125u32.saturating_sub(i.saturating_mul(5));
        let mask = if i == 0 { 0x07 } else { 0x1f };
        key.push(char::from(ALPHABET[((v >> shift) & mask) as usize]));
    }
    key
}

/// A key from the 16 bytes `fill` writes; `fill` failing is an error, and no key is made.
///
/// # Errors
/// A message naming the failed source.
pub(crate) fn generate_with(
    fill: impl FnOnce(&mut [u8; 16]) -> Result<(), ()>,
) -> Result<String, String> {
    let mut b = [0u8; 16];
    fill(&mut b)
        .map_err(|()| "the OS random source failed; no Idempotency-Key, nothing sent".to_owned())?;
    Ok(encode(b))
}

/// A key from the OS CSPRNG (`aws_lc_rs::rand::SystemRandom`).
///
/// # Errors
/// The random source failed (exit 1, nothing sent).
pub(crate) fn generate() -> Result<String, String> {
    generate_with(|b| SystemRandom::new().fill(b).map_err(|_| ()))
}
