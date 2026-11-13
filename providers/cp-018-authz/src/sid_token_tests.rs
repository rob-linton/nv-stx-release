//! Both halves of the SID token (SEAM-14 §3.14, INV-AUZ-24/-26, CT-AUZ-24's unit part): a mapping that confers its SID
//! lets the ordered access check grant through it (ALLOW), and every mapping that must confer nothing leaves the same
//! descriptor denying (DENY). Each DENY has its ALLOW on the same descriptor and request.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_auth::windows::{
    Ace, Acl, SecurityDescriptor, Sid, ace_type, control, rights, well_known,
};

use super::{GroupFault, MappedSid, SidRow, SidTokenRefused, sid_token};
use crate::access::{AccessOutcome, access_check};

const NOW: u64 = 1_794_510_900_000;
const READ: u32 = rights::FILE_READ_DATA;

/// `S-1-5-21-111-222-333-<rid>`: an account SID in one namespace realm.
fn acct(rid: u32) -> Sid {
    Sid::new([0, 0, 0, 0, 0, 5], &[21, 111, 222, 333, rid]).unwrap()
}

fn bytes(sid: &Sid) -> Vec<u8> {
    let mut v = Vec::new();
    sid.encode_into(&mut v);
    v
}

fn row(sid: &[u8], sid_row: SidRow) -> MappedSid<'_> {
    MappedSid {
        sid,
        sid_row,
        valid_from_ms: 0,
        valid_until_ms: 0,
    }
}

/// Owned by RID 500, one allow ACE: `FILE_READ_DATA` to `trustee`.
fn allows_read_to(trustee: Sid) -> SecurityDescriptor {
    let dacl = Acl::new(vec![Ace::new(ace_type::ACCESS_ALLOWED, 0, READ, trustee)]);
    SecurityDescriptor::encode(
        control::SELF_RELATIVE | control::DACL_PRESENT,
        Some(&acct(500)),
        None,
        None,
        Some(&dacl),
    )
    .unwrap()
}

fn read_with(
    sd: &SecurityDescriptor,
    principal: &MappedSid<'_>,
    groups: &[MappedSid<'_>],
) -> AccessOutcome {
    let token = sid_token(Some(principal), groups, NOW).unwrap();
    access_check(sd, &token, READ).unwrap()
}

#[test]
fn an_active_principal_mapping_grants_through_its_acl_entry_and_a_retired_one_builds_no_token() {
    let user = bytes(&acct(1001));
    let sd = allows_read_to(acct(1001));
    // ALLOW: the Active row confers S-1-5-21-111-222-333-1001, which the ACE names
    assert_eq!(
        read_with(&sd, &row(&user, SidRow::Active), &[]),
        AccessOutcome::Allowed
    );
    // DENY: the same SID, its lookup row Retired (the mapping was deleted or moved), or naming another subject
    for state in [SidRow::Retired, SidRow::OtherSubject, SidRow::Absent] {
        assert_eq!(
            sid_token(Some(&row(&user, state)), &[], NOW),
            Err(SidTokenRefused::SidNotActive(state))
        );
    }
    // DENY: no mapping at all
    assert_eq!(sid_token(None, &[], NOW), Err(SidTokenRefused::Unmapped));
}

#[test]
fn a_group_grants_only_while_its_sid_row_is_active() {
    let user = bytes(&acct(1001));
    let group = bytes(&acct(2001));
    let sd = allows_read_to(acct(2001));
    let principal = row(&user, SidRow::Active);
    // ALLOW: the principal's group's Active row puts its SID in the token
    assert_eq!(
        read_with(&sd, &principal, &[row(&group, SidRow::Active)]),
        AccessOutcome::Allowed
    );
    // DENY: the group's SID row Retired: the group SID is left out, the ACE meets no SID
    let token = sid_token(Some(&principal), &[row(&group, SidRow::Retired)], NOW).unwrap();
    assert!(token.groups.is_empty());
    assert_eq!(
        access_check(&sd, &token, READ).unwrap(),
        AccessOutcome::Denied { ungranted: READ }
    );
    // DENY: the group's SID row absent or naming another subject is an integrity fault: no token at all
    for state in [SidRow::OtherSubject, SidRow::Absent] {
        assert_eq!(
            sid_token(Some(&principal), &[row(&group, state)], NOW),
            Err(SidTokenRefused::GroupFault(GroupFault::SidRow(state))),
            "{state:?}"
        );
    }
}

/// `[Deny READ to G, Allow READ to Everyone]`, owned by RID 500.
fn denies_read_to_then_allows_everyone(g: Sid) -> SecurityDescriptor {
    let dacl = Acl::new(vec![
        Ace::new(ace_type::ACCESS_DENIED, 0, READ, g),
        Ace::new(ace_type::ACCESS_ALLOWED, 0, READ, well_known::EVERYONE),
    ]);
    SecurityDescriptor::encode(
        control::SELF_RELATIVE | control::DACL_PRESENT,
        Some(&acct(500)),
        None,
        None,
        Some(&dacl),
    )
    .unwrap()
}

#[test]
fn a_faulty_group_row_never_lets_a_deny_ace_naming_the_group_fail_open() {
    // XO ruling 13 Nov (review M1 of #2122, HIGH): with [Deny READ G, Allow READ Everyone], dropping a faulty G would
    // grant READ to G's member. The token is refused instead, so the Windows layer grants nothing.
    let user = bytes(&acct(1001));
    let group = bytes(&acct(2001));
    let sd = denies_read_to_then_allows_everyone(acct(2001));
    let principal = row(&user, SidRow::Active);
    // ALLOW: a caller outside G reads through the Everyone ACE
    assert_eq!(read_with(&sd, &principal, &[]), AccessOutcome::Allowed);
    // DENY: G's member with G's row Active meets the deny ACE first
    assert_eq!(
        read_with(&sd, &principal, &[row(&group, SidRow::Active)]),
        AccessOutcome::Denied { ungranted: READ }
    );
    // DENY (fail closed): G's row absent, naming another subject, or holding a malformed SID builds no token, never
    // the Everyone allow
    let mut malformed = group.clone();
    malformed.push(0);
    for (sid, state) in [
        (&group, SidRow::Absent),
        (&group, SidRow::OtherSubject),
        (&malformed, SidRow::Active),
    ] {
        let r = sid_token(Some(&principal), &[row(sid, state)], NOW);
        assert!(
            matches!(r, Err(SidTokenRefused::GroupFault(_))),
            "{state:?}: {r:?}"
        );
    }
}

#[test]
fn a_mapping_to_a_well_known_or_malformed_sid_confers_nothing() {
    let user = bytes(&acct(1001));
    let principal = row(&user, SidRow::Active);
    let everyone = bytes(&well_known::EVERYONE);
    let owner_rights = bytes(&well_known::OWNER_RIGHTS);
    let builtin_admins = bytes(&Sid::new([0, 0, 0, 0, 0, 5], &[32, 544]).unwrap());
    let short_realm = bytes(&Sid::new([0, 0, 0, 0, 0, 5], &[21, 111, 222, 333]).unwrap());
    let other_authority = bytes(&Sid::new([0, 0, 0, 0, 0, 1], &[21, 111, 222, 333, 2001]).unwrap());
    let mut trailing = bytes(&acct(2001));
    trailing.push(0);
    let truncated = &bytes(&acct(2001))[..20];
    let bad: [&[u8]; 7] = [
        &everyone,
        &owner_rights,
        &builtin_admins,
        &short_realm,
        &other_authority,
        &trailing,
        truncated,
    ];
    // ALLOW control: a well-formed account group SID enters the token
    let good = bytes(&acct(2001));
    let token = sid_token(Some(&principal), &[row(&good, SidRow::Active)], NOW).unwrap();
    assert_eq!(token.groups, vec![acct(2001)]);
    // DENY: none of the others enters: as a group it refuses the token (an integrity fault), as the user too
    for b in bad {
        assert_eq!(
            sid_token(Some(&principal), &[row(b, SidRow::Active)], NOW),
            Err(SidTokenRefused::GroupFault(GroupFault::NotAccountSid)),
            "{b:02x?}"
        );
        assert_eq!(
            sid_token(Some(&row(b, SidRow::Active)), &[], NOW),
            Err(SidTokenRefused::NotAccountSid),
            "{b:02x?}"
        );
    }
}

#[test]
fn an_out_of_window_group_is_left_out_and_the_token_still_builds() {
    let user = bytes(&acct(1001));
    let group = bytes(&acct(2001));
    let sd = allows_read_to(acct(2001));
    let g = |from, until| MappedSid {
        sid: &group,
        sid_row: SidRow::Active,
        valid_from_ms: from,
        valid_until_ms: until,
    };
    let principal = row(&user, SidRow::Active);
    // ALLOW: inside the window
    assert_eq!(
        read_with(&sd, &principal, &[g(0, NOW + 1)]),
        AccessOutcome::Allowed
    );
    // DENY: ended, or not yet valid: a lifecycle reason, so the group is dropped (not a fault) and the ACE meets no SID
    for m in [g(0, NOW), g(NOW + 1, 0)] {
        let token = sid_token(Some(&principal), &[m], NOW).unwrap();
        assert!(token.groups.is_empty());
        assert_eq!(
            access_check(&sd, &token, READ).unwrap(),
            AccessOutcome::Denied { ungranted: READ }
        );
    }
}

#[test]
fn a_mapping_confers_only_inside_its_validity_on_trusted_time() {
    let user = bytes(&acct(1001));
    let sd = allows_read_to(acct(1001));
    let at = |from, until| MappedSid {
        sid: &user,
        sid_row: SidRow::Active,
        valid_from_ms: from,
        valid_until_ms: until,
    };
    // ALLOW: from <= now < until, and until 0 = no end
    for m in [at(NOW, NOW + 1), at(NOW - 1, 0), at(0, 0)] {
        assert_eq!(read_with(&sd, &m, &[]), AccessOutcome::Allowed);
    }
    // DENY: not yet valid, or ended (until is exclusive)
    for m in [at(NOW + 1, 0), at(0, NOW), at(0, NOW - 1)] {
        assert_eq!(
            sid_token(Some(&m), &[], NOW),
            Err(SidTokenRefused::OutsideValidity)
        );
    }
}

#[test]
fn the_token_holds_each_group_once_and_never_the_users_own_sid() {
    let user = bytes(&acct(1001));
    let g1 = bytes(&acct(2001));
    let g2 = bytes(&acct(2002));
    let groups = [
        row(&g1, SidRow::Active),
        row(&user, SidRow::Active),
        row(&g2, SidRow::Active),
        row(&g1, SidRow::Active),
    ];
    let token = sid_token(Some(&row(&user, SidRow::Active)), &groups, NOW).unwrap();
    assert_eq!(token.user, acct(1001));
    assert_eq!(token.groups, vec![acct(2001), acct(2002)]);
}
