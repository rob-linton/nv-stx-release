//! The SID resolver's token construction (SEAM-14 §3.14 "Mapping keys, lookups and SID lifecycle"; WP-D3-07, S4.7):
//! CP-018 builds a caller's [`SidToken`] by subject from the namespace's IdentityMapping rows (SEAM-03 §3.4.4 `0x07`),
//! the principal's row and the rows of its groups, each with the SID lookup row its SID names, all read under the
//! request's namespace scope at one snapshot. Pure: the caller does the reads and passes trusted time.
//!
//! A row confers its SID only when all of these hold (otherwise it confers nothing):
//! - the SID is an account SID `S-1-5-21-a-b-c-r` in its exact binary form. A well-known SID (`Everyone`, `CREATOR
//!   OWNER`, `OWNER RIGHTS`, `Authenticated Users`, a builtin alias) never enters a token: the access check matches
//!   those by rule, never by token membership (S3-SEC-1, §3.14 "Well-known SIDs");
//! - the SID lookup row is `Active` and names this subject. A `Retired` SID row, or one naming another subject, confers
//!   nothing, so an ACE naming a former subject's SID never matches a new one (ADMIN §3.1 L116, CT-AUZ-24);
//! - trusted time is inside the mapping's validity, `valid_from_ms <= now < valid_until_ms` (0 = no end).
//!
//! The principal's row must confer: there is no token, and so no Windows-layer grant, without it ([PROPOSED]: the seam
//! leaves the unmapped caller to the resolver; failing closed keeps the Windows layer from granting a principal that
//! has no SID, and the product layer still decides alone where no descriptor applies, INV-AUZ-23).
//!
//! A group row confers nothing for one of two kinds of reason, and they are handled apart (XO ruling, 13 Nov: review
//! M1 of #2122 is a HIGH, fail closed):
//! - a lifecycle reason: the SID row is `Retired`, or trusted time is outside the mapping's validity. The group is left
//!   out of the token;
//! - an integrity fault: no SID row, a SID row naming another subject, or a SID that is not an account SID. The whole
//!   token is refused ([`SidTokenRefused::GroupFault`]). Leaving that group out would silently stop a deny ACE naming
//!   it from applying: `[Deny READ to G, Allow READ to Everyone]` would grant READ to a member of G.
//!
//! Nothing crosses a namespace: the rows come from one namespace's scope (INV-AUZ-26).
use nv_stx_auth::windows::Sid;

use crate::access::SidToken;

/// The SID lookup row (`0xFF`, the mapping's SID) as read beside a subject row, at the same snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidRow {
    /// `Active` and naming this subject.
    Active,
    /// `Retired`: the SID once named this subject and confers nothing now.
    Retired,
    /// Naming another subject (the subject row is then inconsistent with the lookup row).
    OtherSubject,
    /// No SID lookup row.
    Absent,
}

/// One subject's mapping, as the resolver reads it.
#[derive(Debug, Clone, Copy)]
pub struct MappedSid<'a> {
    /// The subject row's SID, MS-DTYP binary form.
    pub sid: &'a [u8],
    /// The SID lookup row for `sid`.
    pub sid_row: SidRow,
    /// `valid_from_ms` of the subject row.
    pub valid_from_ms: u64,
    /// `valid_until_ms` of the subject row; 0 = no end.
    pub valid_until_ms: u64,
}

/// Why the principal's row confers no SID, so no token is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidTokenRefused {
    /// The principal has no IdentityMapping row in this namespace.
    Unmapped,
    /// The row's SID is not an account SID in its exact binary form.
    NotAccountSid,
    /// The SID lookup row is not `Active` for this principal.
    SidNotActive(SidRow),
    /// Trusted time is outside the mapping's validity.
    OutsideValidity,
    /// One of the principal's group rows has an integrity fault (no SID row, a SID row naming another subject, or a
    /// SID that is not an account SID): the token is refused rather than built without that group, so a deny ACE
    /// naming the group can never fail open. Holds that row's own reason.
    GroupFault(GroupFault),
}

/// Why a group row is an integrity fault ([`SidTokenRefused::GroupFault`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupFault {
    /// The row's SID is not an account SID in its exact binary form.
    NotAccountSid,
    /// The SID lookup row is absent or names another subject.
    SidRow(SidRow),
}

/// Whether `sid` is `S-1-5-21-a-b-c-r`: identifier authority 5 (NT), five sub-authorities, the first 21. Every
/// well-known SID the access check knows (`S-1-1-0`, `S-1-3-*`, `S-1-5-11`) and every builtin alias (`S-1-5-32-*`)
/// fails it.
pub(crate) fn is_account_sid(sid: &Sid) -> bool {
    sid.authority() == [0, 0, 0, 0, 0, 5] && matches!(sid.sub_authorities(), [21, _, _, _, _])
}

/// The SID `m` confers, or why it confers none.
fn confers(m: &MappedSid<'_>, now_ms: u64) -> Result<Sid, SidTokenRefused> {
    let sid = match Sid::decode(m.sid) {
        Ok((sid, len)) if len == m.sid.len() && is_account_sid(&sid) => sid,
        _ => return Err(SidTokenRefused::NotAccountSid),
    };
    // SEAM-14 INV-AUZ-26: a retired SID, or one whose lookup row names another subject, confers nothing (CT-AUZ-24)
    if m.sid_row != SidRow::Active {
        return Err(SidTokenRefused::SidNotActive(m.sid_row));
    }
    let ended = m.valid_until_ms != 0 && now_ms >= m.valid_until_ms;
    if now_ms < m.valid_from_ms || ended {
        return Err(SidTokenRefused::OutsideValidity);
    }
    Ok(sid)
}

/// Build the caller's token from its own mapping and its groups' mappings, at trusted time `now_ms`.
///
/// The groups are the principal's valid group memberships in this namespace, as the caller resolved them. A group
/// whose SID row is `Retired`, or whose mapping is outside its validity, is left out; the token holds each group SID
/// once and never the user's own SID.
///
/// # Errors
///
/// [`SidTokenRefused`] when the principal's own row confers no SID, or [`SidTokenRefused::GroupFault`] when a group
/// row has an integrity fault: the caller then has no token, and the Windows layer grants nothing.
pub fn sid_token(
    principal: Option<&MappedSid<'_>>,
    groups: &[MappedSid<'_>],
    now_ms: u64,
) -> Result<SidToken, SidTokenRefused> {
    let user = confers(principal.ok_or(SidTokenRefused::Unmapped)?, now_ms)?;
    let mut out: Vec<Sid> = Vec::with_capacity(groups.len());
    for g in groups {
        match confers(g, now_ms) {
            Ok(sid) => {
                if sid != user && !out.contains(&sid) {
                    out.push(sid);
                }
            }
            // a lifecycle reason: the group confers nothing and is left out
            Err(
                SidTokenRefused::SidNotActive(SidRow::Retired) | SidTokenRefused::OutsideValidity,
            ) => {}
            // SEAM-14 INV-AUZ-24: an integrity fault refuses the token, so a deny ACE naming the group never fails open
            Err(SidTokenRefused::NotAccountSid) => {
                return Err(SidTokenRefused::GroupFault(GroupFault::NotAccountSid));
            }
            Err(SidTokenRefused::SidNotActive(row)) => {
                return Err(SidTokenRefused::GroupFault(GroupFault::SidRow(row)));
            }
            Err(e @ (SidTokenRefused::Unmapped | SidTokenRefused::GroupFault(_))) => return Err(e),
        }
    }
    Ok(SidToken { user, groups: out })
}

#[cfg(test)]
#[path = "sid_token_tests.rs"]
mod tests;
