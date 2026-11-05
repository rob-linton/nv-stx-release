//! `Ace`, `Acl`, `SecurityDescriptor` and the self-relative binary codec (SEAM-14 §3.14 "Binary form (0.23)").
//!
//! Layout (MS-DTYP §2.4.6 as read; impacket 0.12.0 `SR_SECURITY_DESCRIPTOR`, `ACL`, `ACE` and Linux v6.8
//! `cifs_ntsd`, `cifs_acl`, `cifs_ace` agree): a 20-byte header `Revision u8, Sbz1 u8, Control u16le`, then the
//! owner, group, SACL and DACL offsets as `u32le`; an 8-byte ACL header `AclRevision u8, Sbz1 u8, AclSize u16le,
//! AceCount u16le, Sbz2 u16le`; a 4-byte ACE header `AceType u8, AceFlags u8, AceSize u16le`, then `Mask u32le` and
//! the SID.

use super::sid::Sid;
use super::{ace_flags, ace_type, control};
use crate::AuthError;

/// The largest accepted descriptor, in bytes (§3.14: canonical bytes ≤ 64 KiB).
pub const MAX_DESCRIPTOR_LEN: usize = 65_536;

const HEADER_LEN: usize = 20;
const ACL_HEADER_LEN: usize = 8;
const ACE_FIXED_LEN: usize = 8;
/// The smallest ACE: the fixed part and a SID with no sub-authority.
const MIN_ACE_LEN: usize = ACE_FIXED_LEN + 8;

/// The four optional components of a descriptor, for diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Component {
    /// The owner SID.
    Owner,
    /// The primary group SID.
    Group,
    /// The system ACL.
    Sacl,
    /// The discretionary ACL.
    Dacl,
}

/// Why a descriptor was refused. Every reason is the one §6 code `AUZ_DESCRIPTOR_UNSUPPORTED`
/// ([`AuthError::DescriptorUnsupported`]); the reason is for diagnostics only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DescriptorError {
    /// The bytes end before a structure they declare.
    Truncated,
    /// More than [`MAX_DESCRIPTOR_LEN`] bytes.
    TooLarge,
    /// Header `Revision` is not 1.
    Revision(u8),
    /// Header `Sbz1` is not 0.
    Sbz1,
    /// `SE_SELF_RELATIVE` is clear.
    NotSelfRelative,
    /// A control bit outside the seven supported ones (the unsupported bits).
    ControlBits(u16),
    /// A non-zero ACL offset with the ACL's `SE_*_PRESENT` bit clear.
    PresentFlag(Component),
    /// `SE_*_PROTECTED` or `SE_*_AUTO_INHERITED` set with the ACL's `SE_*_PRESENT` bit clear.
    FlagWithoutPresent(Component),
    /// A component offset that is not 4-byte aligned.
    Misaligned(Component),
    /// A component offset inside the header or past the end.
    OutOfBounds(Component),
    /// Two components share bytes.
    Overlap,
    /// Bytes between components that belong to none.
    Gap,
    /// Bytes after the last component.
    Trailing,
    /// A SID revision other than 1.
    SidRevision(u8),
    /// A SID with more than 15 sub-authorities.
    SidSubCount(u8),
    /// An ACL revision other than 2.
    AclRevision(u8),
    /// An ACL `Sbz1` or `Sbz2` that is not 0.
    AclSbz,
    /// `AclSize` is not 8 plus the sum of its ACE sizes (slack, or a size past the end).
    AclSize,
    /// An ACE whose `AceSize` is not 8 plus its SID's size, or runs past its ACL.
    AceSize {
        /// The ACE's index in its list.
        index: u16,
    },
    /// An ACE flag outside the seven supported ones.
    AceFlags {
        /// The ACE's index in its list.
        index: u16,
        /// The flags as stored.
        flags: u8,
    },
    /// An ACE type outside 0x00-0x02 (object, callback, mandatory-label and every other type).
    AceType {
        /// The ACE's index in its list.
        index: u16,
        /// The type as stored.
        ace_type: u8,
    },
    /// A supported ACE type in the wrong list (0x02 in a DACL, 0x00 or 0x01 in a SACL).
    AceTypeInWrongList {
        /// The list holding it.
        list: Component,
        /// The ACE's index in its list.
        index: u16,
        /// The type as stored.
        ace_type: u8,
    },
}

impl DescriptorError {
    /// The reason's name, without its fields (diagnostics and the CT-AUZ-23 vectors).
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Truncated => "Truncated",
            Self::TooLarge => "TooLarge",
            Self::Revision(_) => "Revision",
            Self::Sbz1 => "Sbz1",
            Self::NotSelfRelative => "NotSelfRelative",
            Self::ControlBits(_) => "ControlBits",
            Self::PresentFlag(_) => "PresentFlag",
            Self::FlagWithoutPresent(_) => "FlagWithoutPresent",
            Self::Misaligned(_) => "Misaligned",
            Self::OutOfBounds(_) => "OutOfBounds",
            Self::Overlap => "Overlap",
            Self::Gap => "Gap",
            Self::Trailing => "Trailing",
            Self::SidRevision(_) => "SidRevision",
            Self::SidSubCount(_) => "SidSubCount",
            Self::AclRevision(_) => "AclRevision",
            Self::AclSbz => "AclSbz",
            Self::AclSize => "AclSize",
            Self::AceSize { .. } => "AceSize",
            Self::AceFlags { .. } => "AceFlags",
            Self::AceType { .. } => "AceType",
            Self::AceTypeInWrongList { .. } => "AceTypeInWrongList",
        }
    }
}

impl From<DescriptorError> for AuthError {
    fn from(_: DescriptorError) -> AuthError {
        AuthError::DescriptorUnsupported
    }
}

impl core::fmt::Display for DescriptorError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AUZ_DESCRIPTOR_UNSUPPORTED: {self:?}")
    }
}

impl std::error::Error for DescriptorError {}

/// One access-control entry of type 0x00, 0x01 or 0x02: the body is exactly the mask and the SID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ace {
    ace_type: u8,
    flags: u8,
    mask: u32,
    sid: Sid,
}

impl Ace {
    /// An ACE for [`SecurityDescriptor::encode`], which validates it.
    #[must_use]
    pub const fn new(ace_type: u8, flags: u8, mask: u32, sid: Sid) -> Ace {
        Ace {
            ace_type,
            flags,
            mask,
            sid,
        }
    }

    /// `AceType`.
    #[must_use]
    pub const fn ace_type(&self) -> u8 {
        self.ace_type
    }

    /// `AceFlags`.
    #[must_use]
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// The access mask, as stored (generic bits unmapped).
    #[must_use]
    pub const fn mask(&self) -> u32 {
        self.mask
    }

    /// The trustee SID.
    #[must_use]
    pub const fn sid(&self) -> &Sid {
        &self.sid
    }

    fn encoded_len(&self) -> usize {
        ACE_FIXED_LEN + self.sid.encoded_len()
    }
}

/// An access-control list: revision 2, ACEs in stored order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acl {
    revision: u8,
    aces: Vec<Ace>,
}

impl Acl {
    /// A revision-2 ACL for [`SecurityDescriptor::encode`], which validates it.
    #[must_use]
    pub const fn new(aces: Vec<Ace>) -> Acl {
        Acl { revision: 2, aces }
    }

    /// `AclRevision`, always 2.
    #[must_use]
    pub const fn revision(&self) -> u8 {
        self.revision
    }

    /// The ACEs, in stored order (SEAM-14 INV-AUZ-24: the order is the evaluation order).
    #[must_use]
    pub fn aces(&self) -> &[Ace] {
        &self.aces
    }

    /// Decode one ACL of `list` from the front of `bytes`, returning it and its `AclSize`.
    fn decode(bytes: &[u8], list: Component) -> Result<(Acl, usize), DescriptorError> {
        let head = bytes
            .get(..ACL_HEADER_LEN)
            .ok_or(DescriptorError::Truncated)?;
        if head[0] != 2 {
            return Err(DescriptorError::AclRevision(head[0]));
        }
        let size = usize::from(u16::from_le_bytes([head[2], head[3]]));
        let count = u16::from_le_bytes([head[4], head[5]]);
        if head[1] != 0 || head[6] != 0 || head[7] != 0 {
            return Err(DescriptorError::AclSbz);
        }
        if size < ACL_HEADER_LEN || size > bytes.len() {
            return Err(DescriptorError::AclSize);
        }
        let body = &bytes[..size];
        // The ACL holds at most one ACE per MIN_ACE_LEN bytes, so a forged AceCount reserves no more than that.
        let mut aces =
            Vec::with_capacity(usize::from(count).min((size - ACL_HEADER_LEN) / MIN_ACE_LEN));
        let mut pos = ACL_HEADER_LEN;
        for index in 0..count {
            let h = body
                .get(pos..pos + 4)
                .ok_or(DescriptorError::AceSize { index })?;
            let (t, flags) = (h[0], h[1]);
            let ace_size = usize::from(u16::from_le_bytes([h[2], h[3]]));
            // SEAM-14 INV-AUZ-25: every other ACE type is refused losslessly, never stripped.
            let allowed_here = match list {
                Component::Dacl => t == ace_type::ACCESS_ALLOWED || t == ace_type::ACCESS_DENIED,
                _ => t == ace_type::SYSTEM_AUDIT,
            };
            if t > ace_type::SYSTEM_AUDIT {
                return Err(DescriptorError::AceType { index, ace_type: t });
            }
            if !allowed_here {
                return Err(DescriptorError::AceTypeInWrongList {
                    list,
                    index,
                    ace_type: t,
                });
            }
            if flags & !ace_flags::SUPPORTED != 0 {
                return Err(DescriptorError::AceFlags { index, flags });
            }
            if ace_size < ACE_FIXED_LEN + 8 || pos + ace_size > size {
                return Err(DescriptorError::AceSize { index });
            }
            let ace = &body[pos..pos + ace_size];
            let mask = u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]);
            let (sid, sid_len) = Sid::decode(&ace[ACE_FIXED_LEN..])?;
            if ACE_FIXED_LEN + sid_len != ace_size {
                return Err(DescriptorError::AceSize { index });
            }
            aces.push(Ace {
                ace_type: t,
                flags,
                mask,
                sid,
            });
            pos += ace_size;
        }
        if pos != size {
            return Err(DescriptorError::AclSize);
        }
        Ok((Acl { revision: 2, aces }, size))
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), DescriptorError> {
        let size = ACL_HEADER_LEN + self.aces.iter().map(Ace::encoded_len).sum::<usize>();
        let size = u16::try_from(size).map_err(|_| DescriptorError::TooLarge)?;
        let count = u16::try_from(self.aces.len()).map_err(|_| DescriptorError::TooLarge)?;
        out.push(self.revision);
        out.push(0);
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        for ace in &self.aces {
            let ace_size =
                u16::try_from(ace.encoded_len()).map_err(|_| DescriptorError::TooLarge)?;
            out.push(ace.ace_type);
            out.push(ace.flags);
            out.extend_from_slice(&ace_size.to_le_bytes());
            out.extend_from_slice(&ace.mask.to_le_bytes());
            ace.sid.encode_into(out);
        }
        Ok(())
    }
}

/// A self-relative security descriptor: the accepted bytes and the index parsed from them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityDescriptor {
    control: u16,
    owner: Option<Sid>,
    group: Option<Sid>,
    dacl: Option<Acl>,
    sacl: Option<Acl>,
    canonical: Box<[u8]>,
}

impl SecurityDescriptor {
    /// Accept a self-relative descriptor under §3.14 "Binary form (0.23)". The canonical bytes are `bytes`, byte for
    /// byte.
    ///
    /// # Errors
    ///
    /// A [`DescriptorError`] naming the first rule `bytes` breaks; it maps to `AUZ_DESCRIPTOR_UNSUPPORTED`. Nothing
    /// is constructed, and `bytes` is borrowed immutably, so the caller's descriptor is unchanged.
    pub fn from_self_relative(bytes: &[u8]) -> Result<SecurityDescriptor, DescriptorError> {
        if bytes.len() > MAX_DESCRIPTOR_LEN {
            return Err(DescriptorError::TooLarge);
        }
        let h = bytes.get(..HEADER_LEN).ok_or(DescriptorError::Truncated)?;
        if h[0] != 1 {
            return Err(DescriptorError::Revision(h[0]));
        }
        if h[1] != 0 {
            return Err(DescriptorError::Sbz1);
        }
        let ctl = u16::from_le_bytes([h[2], h[3]]);
        // SEAM-14 INV-AUZ-25: an unsupported control bit is refused, never cleared.
        if ctl & !control::SUPPORTED != 0 {
            return Err(DescriptorError::ControlBits(ctl & !control::SUPPORTED));
        }
        if ctl & control::SELF_RELATIVE == 0 {
            return Err(DescriptorError::NotSelfRelative);
        }
        let off = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
        let (o_owner, o_group, o_sacl, o_dacl) = (off(4), off(8), off(12), off(16));
        check_present(
            ctl,
            o_sacl,
            Component::Sacl,
            control::SACL_PRESENT,
            control::SACL_PROTECTED | control::SACL_AUTO_INHERITED,
        )?;
        check_present(
            ctl,
            o_dacl,
            Component::Dacl,
            control::DACL_PRESENT,
            control::DACL_PROTECTED | control::DACL_AUTO_INHERITED,
        )?;

        let mut spans: Vec<(usize, usize)> = Vec::with_capacity(4);
        let owner = match start(o_owner, Component::Owner, bytes.len())? {
            Some(at) => {
                let (sid, n) = Sid::decode(&bytes[at..])?;
                spans.push((at, n));
                Some(sid)
            }
            None => None,
        };
        let group = match start(o_group, Component::Group, bytes.len())? {
            Some(at) => {
                let (sid, n) = Sid::decode(&bytes[at..])?;
                spans.push((at, n));
                Some(sid)
            }
            None => None,
        };
        let sacl = match start(o_sacl, Component::Sacl, bytes.len())? {
            Some(at) => {
                let (acl, n) = Acl::decode(&bytes[at..], Component::Sacl)?;
                spans.push((at, n));
                Some(acl)
            }
            None => None,
        };
        let dacl = match start(o_dacl, Component::Dacl, bytes.len())? {
            Some(at) => {
                let (acl, n) = Acl::decode(&bytes[at..], Component::Dacl)?;
                spans.push((at, n));
                Some(acl)
            }
            None => None,
        };

        // The header and the components tile the buffer exactly: no overlap, no gap, no trailing byte.
        spans.sort_unstable();
        let mut cursor = HEADER_LEN;
        for (at, n) in spans {
            if at < cursor {
                return Err(DescriptorError::Overlap);
            }
            if at > cursor {
                return Err(DescriptorError::Gap);
            }
            cursor = at + n;
        }
        if cursor != bytes.len() {
            return Err(DescriptorError::Trailing);
        }

        Ok(SecurityDescriptor {
            control: ctl,
            owner,
            group,
            dacl,
            sacl,
            canonical: bytes.into(),
        })
    }

    /// Build a descriptor in the encoder layout: header, SACL, DACL, owner, group (§3.14, 0.23). A present ACL is
    /// written at a non-zero offset, so `SE_*_PRESENT` must be set for it; `None` with the bit set is a null ACL
    /// encoded as present at offset 0.
    ///
    /// # Errors
    ///
    /// Whatever [`SecurityDescriptor::from_self_relative`] would refuse in the result (the output is re-parsed),
    /// and [`DescriptorError::TooLarge`] for an ACL over 65,535 bytes.
    pub fn encode(
        control: u16,
        owner: Option<&Sid>,
        group: Option<&Sid>,
        sacl: Option<&Acl>,
        dacl: Option<&Acl>,
    ) -> Result<SecurityDescriptor, DescriptorError> {
        let mut body = Vec::new();
        let mut offsets = [0u32; 4]; // owner, group, sacl, dacl
        let at = |body: &Vec<u8>| {
            u32::try_from(HEADER_LEN + body.len()).map_err(|_| DescriptorError::TooLarge)
        };
        if let Some(acl) = sacl {
            offsets[2] = at(&body)?;
            acl.encode_into(&mut body)?;
        }
        if let Some(acl) = dacl {
            offsets[3] = at(&body)?;
            acl.encode_into(&mut body)?;
        }
        if let Some(sid) = owner {
            offsets[0] = at(&body)?;
            sid.encode_into(&mut body);
        }
        if let Some(sid) = group {
            offsets[1] = at(&body)?;
            sid.encode_into(&mut body);
        }
        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.extend_from_slice(&[1, 0]);
        out.extend_from_slice(&control.to_le_bytes());
        for o in offsets {
            out.extend_from_slice(&o.to_le_bytes());
        }
        out.extend_from_slice(&body);
        SecurityDescriptor::from_self_relative(&out)
    }

    /// The control bits.
    #[must_use]
    pub const fn control(&self) -> u16 {
        self.control
    }

    /// The owner SID, if present.
    #[must_use]
    pub const fn owner(&self) -> Option<&Sid> {
        self.owner.as_ref()
    }

    /// The primary group SID, if present.
    #[must_use]
    pub const fn group(&self) -> Option<&Sid> {
        self.group.as_ref()
    }

    /// The DACL: `None` is a null DACL (both encodings), `Some` with no ACEs an empty DACL (SEAM-14 INV-AUZ-24).
    #[must_use]
    pub const fn dacl(&self) -> Option<&Acl> {
        self.dacl.as_ref()
    }

    /// The SACL: `None` when absent or present at offset 0.
    #[must_use]
    pub const fn sacl(&self) -> Option<&Acl> {
        self.sacl.as_ref()
    }

    /// The canonical self-relative bytes: exactly the accepted input (SEAM-14 INV-AUZ-25).
    #[must_use]
    pub fn canonical(&self) -> &[u8] {
        &self.canonical
    }
}

/// The present-flag rules of one ACL: a non-zero offset needs the present bit, and so do its protected and
/// auto-inherited bits.
fn check_present(
    ctl: u16,
    offset: u32,
    which: Component,
    present: u16,
    dependent: u16,
) -> Result<(), DescriptorError> {
    if ctl & present == 0 {
        if offset != 0 {
            return Err(DescriptorError::PresentFlag(which));
        }
        if ctl & dependent != 0 {
            return Err(DescriptorError::FlagWithoutPresent(which));
        }
    }
    Ok(())
}

/// A component's start, or `None` for offset 0: inside the buffer, past the header and 4-byte aligned.
fn start(offset: u32, which: Component, len: usize) -> Result<Option<usize>, DescriptorError> {
    if offset == 0 {
        return Ok(None);
    }
    let at = usize::try_from(offset).map_err(|_| DescriptorError::OutOfBounds(which))?;
    if at < HEADER_LEN || at >= len {
        return Err(DescriptorError::OutOfBounds(which));
    }
    if at % 4 != 0 {
        return Err(DescriptorError::Misaligned(which));
    }
    Ok(Some(at))
}
