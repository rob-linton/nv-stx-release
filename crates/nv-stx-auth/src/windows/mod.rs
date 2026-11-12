//! Windows security descriptors for CP-018 (SEAM-14 §3.14; 0.23, WP-D3-07 S1): the types, the MS-DTYP constants
//! of the support matrix and the lossless self-relative binary codec. Evaluation is not here: the ordered access check
//! lives in `providers/cp-018-authz` (§3.1 `src/windows/`, "no evaluation").
//!
//! Every rule is [PROPOSED], following MS-DTYP as read; each is a qualification item for the reference Windows
//! environment (DEV-3 §9 Q10), never a Windows fact.

mod descriptor;
mod sid;

pub use descriptor::{
    Ace, Acl, Component, DescriptorError, MAX_DESCRIPTOR_LEN, SecurityDescriptor,
};
pub use sid::{MAX_SUB_AUTHORITIES, Sid, SidTextError};

/// ACE types (§3.14 support matrix): only these three are accepted, and each only in its own list.
pub mod ace_type {
    /// `ACCESS_ALLOWED_ACE_TYPE`, DACL only.
    pub const ACCESS_ALLOWED: u8 = 0x00;
    /// `ACCESS_DENIED_ACE_TYPE`, DACL only.
    pub const ACCESS_DENIED: u8 = 0x01;
    /// `SYSTEM_AUDIT_ACE_TYPE`, SACL only (stored and inherited; audit emission is the evaluator's).
    pub const SYSTEM_AUDIT: u8 = 0x02;
}

/// ACE flags (§3.14 support matrix): any other bit is refused.
pub mod ace_flags {
    /// `OBJECT_INHERIT_ACE`.
    pub const OBJECT_INHERIT: u8 = 0x01;
    /// `CONTAINER_INHERIT_ACE`.
    pub const CONTAINER_INHERIT: u8 = 0x02;
    /// `NO_PROPAGATE_INHERIT_ACE`.
    pub const NO_PROPAGATE_INHERIT: u8 = 0x04;
    /// `INHERIT_ONLY_ACE`: the ACE is skipped by the access check of the object that holds it.
    pub const INHERIT_ONLY: u8 = 0x08;
    /// `INHERITED_ACE`.
    pub const INHERITED: u8 = 0x10;
    /// `SUCCESSFUL_ACCESS_ACE_FLAG`.
    pub const SUCCESSFUL_ACCESS: u8 = 0x40;
    /// `FAILED_ACCESS_ACE_FLAG`.
    pub const FAILED_ACCESS: u8 = 0x80;
    /// The union of the seven supported flags.
    pub const SUPPORTED: u8 = OBJECT_INHERIT
        | CONTAINER_INHERIT
        | NO_PROPAGATE_INHERIT
        | INHERIT_ONLY
        | INHERITED
        | SUCCESSFUL_ACCESS
        | FAILED_ACCESS;
}

/// Security-descriptor control bits (§3.14 support matrix): any other bit is refused.
pub mod control {
    /// `SE_DACL_PRESENT`.
    pub const DACL_PRESENT: u16 = 0x0004;
    /// `SE_SACL_PRESENT`.
    pub const SACL_PRESENT: u16 = 0x0010;
    /// `SE_DACL_AUTO_INHERITED`.
    pub const DACL_AUTO_INHERITED: u16 = 0x0400;
    /// `SE_SACL_AUTO_INHERITED`.
    pub const SACL_AUTO_INHERITED: u16 = 0x0800;
    /// `SE_DACL_PROTECTED`.
    pub const DACL_PROTECTED: u16 = 0x1000;
    /// `SE_SACL_PROTECTED`.
    pub const SACL_PROTECTED: u16 = 0x2000;
    /// `SE_SELF_RELATIVE`: required (the canonical form is self-relative).
    pub const SELF_RELATIVE: u16 = 0x8000;
    /// The union of the seven supported bits.
    pub const SUPPORTED: u16 = DACL_PRESENT
        | SACL_PRESENT
        | DACL_AUTO_INHERITED
        | SACL_AUTO_INHERITED
        | DACL_PROTECTED
        | SACL_PROTECTED
        | SELF_RELATIVE;
}

/// Access-mask bits (MS-DTYP §2.4.3 values; §3.14 support matrix).
pub mod rights {
    /// `FILE_READ_DATA` / `FILE_LIST_DIRECTORY`.
    pub const FILE_READ_DATA: u32 = 0x0000_0001;
    /// `FILE_WRITE_DATA` / `FILE_ADD_FILE`.
    pub const FILE_WRITE_DATA: u32 = 0x0000_0002;
    /// `FILE_APPEND_DATA` / `FILE_ADD_SUBDIRECTORY`.
    pub const FILE_APPEND_DATA: u32 = 0x0000_0004;
    /// `FILE_READ_EA`.
    pub const FILE_READ_EA: u32 = 0x0000_0008;
    /// `FILE_WRITE_EA`.
    pub const FILE_WRITE_EA: u32 = 0x0000_0010;
    /// `FILE_EXECUTE` / `FILE_TRAVERSE`.
    pub const FILE_TRAVERSE: u32 = 0x0000_0020;
    /// `FILE_DELETE_CHILD`.
    pub const FILE_DELETE_CHILD: u32 = 0x0000_0040;
    /// `FILE_READ_ATTRIBUTES`.
    pub const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    /// `FILE_WRITE_ATTRIBUTES`.
    pub const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
    /// `DELETE`.
    pub const DELETE: u32 = 0x0001_0000;
    /// `READ_CONTROL`.
    pub const READ_CONTROL: u32 = 0x0002_0000;
    /// `WRITE_DAC`.
    pub const WRITE_DAC: u32 = 0x0004_0000;
    /// `WRITE_OWNER`.
    pub const WRITE_OWNER: u32 = 0x0008_0000;
    /// `SYNCHRONIZE`.
    pub const SYNCHRONIZE: u32 = 0x0010_0000;
    /// `ACCESS_SYSTEM_SECURITY`: never granted in M1 (no privilege is).
    pub const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
    /// `MAXIMUM_ALLOWED`: not a valid request (§3.14 "Access check details").
    pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    /// `GENERIC_ALL`.
    pub const GENERIC_ALL: u32 = 0x1000_0000;
    /// `GENERIC_EXECUTE`.
    pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
    /// `GENERIC_WRITE`.
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    /// `GENERIC_READ`.
    pub const GENERIC_READ: u32 = 0x8000_0000;
    /// Every specific and standard file right of the matrix (`0x1F01FF`), which is also `GENERIC_ALL`'s mapping.
    pub const FILE_ALL: u32 = 0x001F_01FF;
    /// The four generic bits.
    pub const GENERIC_BITS: u32 = GENERIC_ALL | GENERIC_EXECUTE | GENERIC_WRITE | GENERIC_READ;
    /// The file generic mapping of the matrix: `(generic bit, specific rights)`.
    pub const FILE_GENERIC_MAPPING: [(u32, u32); 4] = [
        (GENERIC_READ, 0x0012_0089),
        (GENERIC_WRITE, 0x0012_0116),
        (GENERIC_EXECUTE, 0x0012_00A0),
        (GENERIC_ALL, FILE_ALL),
    ];
}

/// The well-known SIDs §3.14 names (MS-DTYP §2.4.2.4 values).
pub mod well_known {
    use super::Sid;

    /// `S-1-1-0`, Everyone: matches every token (every nv-stx caller is authenticated).
    pub const EVERYONE: Sid = Sid::well_known(1, 0);
    /// `S-1-3-0`, Creator Owner: an inheritance placeholder; matches no caller in an effective ACE.
    pub const CREATOR_OWNER: Sid = Sid::well_known(3, 0);
    /// `S-1-3-1`, Creator Group: an inheritance placeholder; matches no caller in an effective ACE.
    pub const CREATOR_GROUP: Sid = Sid::well_known(3, 1);
    /// `S-1-3-4`, Owner Rights: matches the owner; any ACE naming it suppresses the owner's implicit rights.
    pub const OWNER_RIGHTS: Sid = Sid::well_known(3, 4);
    /// `S-1-5-11`, Authenticated Users: matches every token.
    pub const AUTHENTICATED_USERS: Sid = Sid::well_known(5, 11);
}
