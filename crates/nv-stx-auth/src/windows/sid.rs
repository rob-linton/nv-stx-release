//! `Sid` (SEAM-14 §3.14, 0.23): revision 1, a 6-byte big-endian identifier authority and 0..=15 little-endian
//! sub-authorities. Fixed storage and private fields: a `Sid` with another revision or more than 15 sub-authorities
//! cannot exist, and unused sub-authority slots are always zero, so the derived equality is value equality.

use core::fmt;

use super::descriptor::DescriptorError;

/// The most sub-authorities a SID may carry (MS-DTYP `SubAuthorityCount` ≤ 15).
pub const MAX_SUB_AUTHORITIES: usize = 15;

/// A security identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sid {
    revision: u8,
    authority: [u8; 6],
    sub: [u32; MAX_SUB_AUTHORITIES],
    sub_count: u8,
}

impl Sid {
    /// A SID from its identifier authority and sub-authorities, or `None` with more than 15 sub-authorities.
    #[must_use]
    pub fn new(authority: [u8; 6], sub_authorities: &[u32]) -> Option<Sid> {
        if sub_authorities.len() > MAX_SUB_AUTHORITIES {
            return None;
        }
        let mut sub = [0u32; MAX_SUB_AUTHORITIES];
        sub[..sub_authorities.len()].copy_from_slice(sub_authorities);
        Some(Sid {
            revision: 1,
            authority,
            sub,
            // At most 15, checked above.
            sub_count: sub_authorities.len() as u8,
        })
    }

    /// `S-1-<authority>-<rid>` for a one-byte authority and one sub-authority (the well-known SIDs).
    #[must_use]
    pub const fn well_known(authority: u8, rid: u32) -> Sid {
        let mut sub = [0u32; MAX_SUB_AUTHORITIES];
        sub[0] = rid;
        Sid {
            revision: 1,
            authority: [0, 0, 0, 0, 0, authority],
            sub,
            sub_count: 1,
        }
    }

    /// The revision, always 1.
    #[must_use]
    pub const fn revision(&self) -> u8 {
        self.revision
    }

    /// The 6-byte identifier authority, as stored (big-endian).
    #[must_use]
    pub const fn authority(&self) -> [u8; 6] {
        self.authority
    }

    /// The sub-authorities, in order.
    #[must_use]
    pub fn sub_authorities(&self) -> &[u32] {
        &self.sub[..usize::from(self.sub_count)]
    }

    /// The encoded size: `8 + 4 * sub_count`.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        8 + 4 * self.sub_count as usize
    }

    /// Decode one SID from the front of `bytes`, returning it and its encoded size.
    ///
    /// # Errors
    ///
    /// [`DescriptorError::Truncated`] when `bytes` is too short, [`DescriptorError::SidRevision`] for a revision other
    /// than 1 and [`DescriptorError::SidSubCount`] for more than 15 sub-authorities.
    pub fn decode(bytes: &[u8]) -> Result<(Sid, usize), DescriptorError> {
        let head = bytes.get(..8).ok_or(DescriptorError::Truncated)?;
        if head[0] != 1 {
            return Err(DescriptorError::SidRevision(head[0]));
        }
        let count = usize::from(head[1]);
        if count > MAX_SUB_AUTHORITIES {
            return Err(DescriptorError::SidSubCount(head[1]));
        }
        let len = 8 + 4 * count;
        let body = bytes.get(8..len).ok_or(DescriptorError::Truncated)?;
        let mut authority = [0u8; 6];
        authority.copy_from_slice(&head[2..8]);
        let mut sub = [0u32; MAX_SUB_AUTHORITIES];
        // body is exactly 4 * count bytes, so as_chunks leaves no remainder
        let (words, _) = body.as_chunks::<4>();
        for (slot, word) in sub.iter_mut().zip(words) {
            *slot = u32::from_le_bytes(*word);
        }
        Ok((
            Sid {
                revision: 1,
                authority,
                sub,
                sub_count: head[1],
            },
            len,
        ))
    }

    /// Append the encoded SID to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.revision);
        out.push(self.sub_count);
        out.extend_from_slice(&self.authority);
        for s in self.sub_authorities() {
            out.extend_from_slice(&s.to_le_bytes());
        }
    }
}

/// `S-1-<authority>-<sub>...`: the authority in decimal below 2^32, else as `0x` and twelve hex digits (MS-DTYP
/// §2.4.2.1 as read). Diagnostics only; SDDL text is the SDDL codec's.
impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let a = self.authority;
        let value = u64::from_be_bytes([0, 0, a[0], a[1], a[2], a[3], a[4], a[5]]);
        if value < (1 << 32) {
            write!(f, "S-{}-{}", self.revision, value)?;
        } else {
            write!(f, "S-{}-0x{:012X}", self.revision, value)?;
        }
        for s in self.sub_authorities() {
            write!(f, "-{s}")?;
        }
        Ok(())
    }
}

/// (S4.7, WP-D3-07 task 2) Why a SID's text form was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SidTextError;

impl fmt::Display for SidTextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a SID in its canonical text form")
    }
}

impl core::error::Error for SidTextError {}

/// A canonical decimal: `0`, or ASCII digits with no leading zero.
fn canonical_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

/// (S4.7, WP-D3-07 task 2) Exactly the text [`Display`](fmt::Display) writes: `S-1-`, the authority in decimal below
/// 2^32 or as `0x` and twelve upper-case hex digits at or above it, then 0..=15 decimal `u32` sub-authorities, every
/// number without a leading zero. Anything else is refused, so text, binary and text again round-trip.
impl core::str::FromStr for Sid {
    type Err = SidTextError;

    fn from_str(s: &str) -> Result<Sid, SidTextError> {
        let rest = s.strip_prefix("S-1-").ok_or(SidTextError)?;
        let mut parts = rest.split('-');
        let a = parts.next().ok_or(SidTextError)?;
        let value = match a.strip_prefix("0x") {
            Some(hex) => {
                let ok = hex.len() == 12
                    && hex
                        .bytes()
                        .all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(&c));
                let v = u64::from_str_radix(hex, 16).map_err(|_| SidTextError)?;
                if !ok || v < (1 << 32) {
                    return Err(SidTextError);
                }
                v
            }
            None => canonical_decimal(a)
                .filter(|v| *v < (1 << 32))
                .ok_or(SidTextError)?,
        };
        let mut authority = [0u8; 6];
        authority.copy_from_slice(&value.to_be_bytes()[2..]);
        let mut sub = Vec::with_capacity(MAX_SUB_AUTHORITIES);
        for p in parts {
            if sub.len() == MAX_SUB_AUTHORITIES {
                return Err(SidTextError);
            }
            let v = canonical_decimal(p)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or(SidTextError)?;
            sub.push(v);
        }
        Sid::new(authority, &sub).ok_or(SidTextError)
    }
}

impl fmt::Debug for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sid({self})")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
    use super::*;

    /// S4.7: the text form round-trips through `FromStr`, `encode_into` and `Display`. Oracles: MS-DTYP §2.4.2.1's
    /// well-known `S-1-5-32-544` (BUILTIN\Administrators), whose binary form is written as a literal, and the 2^32
    /// authority boundary. DENY every non-canonical spelling, on the same shapes.
    #[test]
    fn sid_text_round_trips_and_refuses_non_canonical_forms() {
        let sid: Sid = "S-1-5-32-544".parse().unwrap();
        let mut bin = Vec::new();
        sid.encode_into(&mut bin);
        assert_eq!(
            bin,
            [1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 0x02, 0, 0]
        );
        assert_eq!(Sid::decode(&bin).unwrap(), (sid, 16));
        let fifteen = format!("S-1-5{}", "-4294967295".repeat(15));
        for text in [
            "S-1-5-32-544",
            "S-1-0-0",
            "S-1-5",
            "S-1-4294967295-1",
            "S-1-0x000100000000-7",
            "S-1-0xFFFFFFFFFFFF-1",
            "S-1-5-21-3623811015-3361044348-30300820-1013",
            fifteen.as_str(),
        ] {
            let s: Sid = text.parse().expect(text);
            assert_eq!(s.to_string(), text);
        }
        let sixteen = format!("S-1-5{}", "-1".repeat(16));
        for bad in [
            "",
            "S-1-",
            "S-2-5-32",
            "s-1-5-32",
            "S-1-05-32",
            "S-1-5-032",
            "S-1-5-",
            "S-1--5",
            "S-1-4294967296-1",
            "S-1-0x0000FFFFFFFF-1",
            "S-1-0xffffffffffff-1",
            "S-1-0x1000000000000-1",
            "S-1-5-4294967296",
            "S-1-5-+1",
            " S-1-5-1",
            sixteen.as_str(),
        ] {
            assert_eq!(bad.parse::<Sid>(), Err(SidTextError), "{bad}");
        }
    }
}
