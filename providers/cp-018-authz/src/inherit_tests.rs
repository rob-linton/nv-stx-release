//! The object's effective descriptor from its folder (SEAM-14 §3.14 inheritance, S4.7): each DENY has its ALLOW on the
//! same folder descriptor, decided by the ordered access check.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_auth::windows::{
    Ace, Acl, SecurityDescriptor, Sid, ace_flags, ace_type, control, rights, well_known,
};

use super::{InheritFault, container_descriptor, object_descriptor};
use crate::access::{AccessOutcome, SidToken, access_check};

const READ: u32 = rights::FILE_READ_DATA;
const OI: u8 = ace_flags::OBJECT_INHERIT;
const CI: u8 = ace_flags::CONTAINER_INHERIT;
const NP: u8 = ace_flags::NO_PROPAGATE_INHERIT;
const IO: u8 = ace_flags::INHERIT_ONLY;

fn acct(rid: u32) -> Sid {
    Sid::new([0, 0, 0, 0, 0, 5], &[21, 111, 222, 333, rid]).unwrap()
}

fn token(user: u32, groups: &[u32]) -> SidToken {
    SidToken {
        user: acct(user),
        groups: groups.iter().map(|g| acct(*g)).collect(),
    }
}

fn allow(flags: u8, sid: Sid) -> Ace {
    Ace::new(ace_type::ACCESS_ALLOWED, flags, READ, sid)
}

fn deny(flags: u8, sid: Sid) -> Ace {
    Ace::new(ace_type::ACCESS_DENIED, flags, READ, sid)
}

/// A folder descriptor owned by RID 500 with this DACL (`None`: a null DACL).
fn folder(aces: Option<Vec<Ace>>) -> SecurityDescriptor {
    let dacl = aces.map(Acl::new);
    SecurityDescriptor::encode(
        control::SELF_RELATIVE | control::DACL_PRESENT,
        Some(&acct(500)),
        None,
        None,
        dacl.as_ref(),
    )
    .unwrap()
}

fn read(
    folder: &SecurityDescriptor,
    depth: u32,
    owner: Option<&Sid>,
    t: &SidToken,
) -> AccessOutcome {
    let sd = object_descriptor(folder, depth, owner, None).unwrap();
    access_check(&sd, t, READ).unwrap()
}

const DENIED: AccessOutcome = AccessOutcome::Denied { ungranted: READ };

#[test]
fn an_object_inherit_allow_reaches_the_object_and_a_container_only_one_does_not() {
    let t = token(1001, &[]);
    // ALLOW: OBJECT_INHERIT (alone, with CONTAINER_INHERIT, or inherit-only on the folder) reaches a direct child
    for flags in [OI, OI | CI, OI | IO, OI | CI | IO] {
        let f = folder(Some(vec![allow(flags, acct(1001))]));
        assert_eq!(read(&f, 0, None, &t), AccessOutcome::Allowed, "{flags:#x}");
    }
    // DENY: a CONTAINER_INHERIT-only or non-inheritable allow never reaches an object, so its DACL is empty
    for flags in [0, CI, CI | IO] {
        let f = folder(Some(vec![allow(flags, acct(1001))]));
        assert_eq!(read(&f, 0, None, &t), DENIED, "{flags:#x}");
    }
}

#[test]
fn no_propagate_stops_at_the_first_level_of_implicit_folders() {
    let t = token(1001, &[]);
    let np = folder(Some(vec![allow(OI | NP, acct(1001))]));
    let deep = folder(Some(vec![allow(OI, acct(1001))]));
    // ALLOW: a direct child under NO_PROPAGATE, and any depth without it
    assert_eq!(read(&np, 0, None, &t), AccessOutcome::Allowed);
    assert_eq!(read(&deep, 3, None, &t), AccessOutcome::Allowed);
    // DENY: one implicit folder down, NO_PROPAGATE has stopped it
    assert_eq!(read(&np, 1, None, &t), DENIED);
}

#[test]
fn an_inherited_deny_keeps_its_place_before_the_everyone_allow() {
    // [Deny READ G, Allow READ Everyone], both object-inherit: inheritance keeps the folder's order
    let f = folder(Some(vec![
        deny(OI, acct(2001)),
        allow(OI, well_known::EVERYONE),
    ]));
    // ALLOW: a caller outside G
    assert_eq!(read(&f, 2, None, &token(1001, &[])), AccessOutcome::Allowed);
    // DENY: G's member meets the deny first
    assert_eq!(read(&f, 2, None, &token(1001, &[2001])), DENIED);
}

#[test]
fn a_null_folder_dacl_stays_null_and_an_empty_one_stays_empty() {
    let t = token(1001, &[]);
    // ALLOW (this layer only; product policy still applies): a null DACL is inherited as null
    let null = object_descriptor(&folder(None), 0, None, None).unwrap();
    assert!(null.dacl().is_none());
    assert_eq!(
        access_check(&null, &t, READ).unwrap(),
        AccessOutcome::Allowed
    );
    // DENY: an empty DACL is inherited as empty, never as null
    let empty = object_descriptor(&folder(Some(vec![])), 0, None, None).unwrap();
    assert!(empty.dacl().is_some_and(|d| d.aces().is_empty()));
    assert_eq!(access_check(&empty, &t, READ).unwrap(), DENIED);
}

#[test]
fn inherited_aces_are_effective_on_the_object_and_carry_only_the_inherited_flag() {
    let f = folder(Some(vec![
        allow(OI | CI | IO, acct(1001)),
        deny(OI | NP, acct(2001)),
    ]));
    let sd = object_descriptor(&f, 0, None, None).unwrap();
    let aces = sd.dacl().unwrap().aces();
    assert_eq!(aces.len(), 2);
    assert!(aces.iter().all(|a| a.flags() == ace_flags::INHERITED));
    assert_eq!(aces[0].ace_type(), ace_type::ACCESS_ALLOWED);
    assert_eq!(aces[1].ace_type(), ace_type::ACCESS_DENIED);
}

#[test]
fn creator_owner_is_the_objects_owner_and_never_matches_when_the_owner_is_unknown() {
    let owner = acct(1001);
    let f = folder(Some(vec![allow(OI, well_known::CREATOR_OWNER)]));
    // ALLOW: the object's owner reads through the substituted CREATOR OWNER
    assert_eq!(
        read(&f, 0, Some(&owner), &token(1001, &[])),
        AccessOutcome::Allowed
    );
    // DENY: another caller; and with no known owner the allow is left out
    assert_eq!(read(&f, 0, Some(&owner), &token(1002, &[])), DENIED);
    assert_eq!(read(&f, 0, None, &token(1001, &[])), DENIED);
}

#[test]
fn a_deny_whose_subject_cannot_be_resolved_refuses_the_descriptor() {
    let owner = acct(1001);
    for sid in [well_known::CREATOR_OWNER, well_known::OWNER_RIGHTS] {
        let f = folder(Some(vec![deny(OI, sid), allow(OI, well_known::EVERYONE)]));
        // ALLOW: with the owner known, a caller who is not the owner passes the deny and reads through Everyone
        assert_eq!(
            read(&f, 0, Some(&owner), &token(1002, &[])),
            AccessOutcome::Allowed
        );
        // DENY: the owner meets the deny
        assert_eq!(read(&f, 0, Some(&owner), &token(1001, &[])), DENIED);
        // DENY (fail closed): with no known owner the deny cannot be placed, so no descriptor at all
        assert_eq!(
            object_descriptor(&f, 0, None, None),
            Err(InheritFault::UnresolvedDeny)
        );
    }
    // CREATOR GROUP's deny with no known group refuses too
    let f = folder(Some(vec![deny(OI, well_known::CREATOR_GROUP)]));
    assert_eq!(
        object_descriptor(&f, 0, Some(&owner), None),
        Err(InheritFault::UnresolvedDeny)
    );
}

/// (S4.7 folder ACL slice A) The parent container's descriptor, read with `READ` on the container: level 0 is the
/// folder's own non-inherit-only ACEs; below it, `CONTAINER_INHERIT` ACEs (inherit-only included), a no-propagate one at
/// level 1 only; an `OBJECT_INHERIT`-only one never. A container's owner is unknown: no owner, a `CREATOR OWNER` allow
/// left out, a `CREATOR OWNER` or `OWNER RIGHTS` deny refused; a null DACL stays null.
#[test]
fn s47_folder_delete_the_container_descriptor_by_level() {
    let t = token(1001, &[]);
    let at = |f: &SecurityDescriptor, level| {
        let sd = container_descriptor(f, level).unwrap();
        assert!(sd.owner().is_none(), "a container has no known owner");
        access_check(&sd, &t, READ).unwrap()
    };
    // level 0: the folder's own effective ACEs
    for (flags, want) in [
        (0, true),
        (CI, true),
        (OI, true),
        (CI | IO, false),
        (OI | IO, false),
    ] {
        let f = folder(Some(vec![allow(flags, acct(1001))]));
        assert_eq!(
            at(&f, 0) == AccessOutcome::Allowed,
            want,
            "level 0 {flags:#x}"
        );
    }
    // level 1 and 2: CONTAINER_INHERIT only, NO_PROPAGATE to level 1 only
    for (flags, l1, l2) in [
        (CI, true, true),
        (CI | IO, true, true),
        (CI | NP, true, false),
        (OI, false, false),
        (OI | IO, false, false),
        (0, false, false),
    ] {
        let f = folder(Some(vec![allow(flags, acct(1001))]));
        assert_eq!(
            at(&f, 1) == AccessOutcome::Allowed,
            l1,
            "level 1 {flags:#x}"
        );
        assert_eq!(
            at(&f, 2) == AccessOutcome::Allowed,
            l2,
            "level 2 {flags:#x}"
        );
    }
    // the owner is unknown: CREATOR OWNER grants nobody, and a deny naming it or OWNER RIGHTS refuses
    let co = folder(Some(vec![allow(CI, well_known::CREATOR_OWNER)]));
    assert_eq!(at(&co, 1), DENIED);
    for sid in [
        well_known::CREATOR_OWNER,
        well_known::CREATOR_GROUP,
        well_known::OWNER_RIGHTS,
    ] {
        let f = folder(Some(vec![deny(CI, sid), allow(CI, acct(1001))]));
        assert_eq!(
            container_descriptor(&f, 1).unwrap_err(),
            InheritFault::UnresolvedDeny
        );
    }
    // a null DACL stays null (this layer restricts nothing); an empty DACL grants nothing
    assert!(
        container_descriptor(&folder(None), 3)
            .unwrap()
            .dacl()
            .is_none()
    );
    assert_eq!(at(&folder(Some(Vec::new())), 0), DENIED);
}
