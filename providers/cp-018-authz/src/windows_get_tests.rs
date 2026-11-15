//! The GET/HEAD Windows layer (SEAM-14 §3.10 L3 composed with L2, S4.7): each DENY has its ALLOW on the same folder
//! descriptor, mapping and clock.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_auth::decision::{DecisionEffect, DenyReason};
use nv_stx_auth::windows::{
    Ace, Acl, SecurityDescriptor, Sid, ace_flags, ace_type, control, rights, well_known,
};

use super::{GET_RIGHTS, NearestFolder, ObjectOwner, TrustedWindow, WindowsRefused};
use crate::access::AccessOutcome;
use crate::compose::{Composed, WindowsLayer};
use crate::inherit::InheritFault;
use crate::sid_token::{MappedSid, SidRow, SidTokenRefused};

/// The composed answer with the object's owner unknown (every test before S4.7 task 3).
fn windows_get(
    product: DecisionEffect,
    folder: Option<NearestFolder<'_>>,
    caller: Option<&MappedSid<'_>>,
    t: TrustedWindow,
) -> Composed {
    windows_get_owned(product, folder, caller, ObjectOwner::Unknown, t)
}

/// The layer with the object's owner unknown (every test before S4.7 task 3).
fn windows_layer(
    folder: NearestFolder<'_>,
    caller: Option<&MappedSid<'_>>,
    t: TrustedWindow,
) -> Result<WindowsLayer, WindowsRefused> {
    super::windows_layer(folder, caller, ObjectOwner::Unknown, t)
}

/// The composed answer for an object whose owner is `owner` relative to the caller; a refusal's reason is present
/// exactly when the layer refused (checked on every call).
fn windows_get_owned(
    product: DecisionEffect,
    folder: Option<NearestFolder<'_>>,
    caller: Option<&MappedSid<'_>>,
    owner: ObjectOwner,
    t: TrustedWindow,
) -> Composed {
    let (composed, why) = super::windows_get(product, folder, caller, owner, t);
    let refused = folder.is_some()
        && matches!(product, DecisionEffect::Allow)
        && super::windows_layer(folder.unwrap(), caller, owner, t).is_err();
    assert_eq!(
        why.is_some(),
        refused,
        "the reason travels with a refusal only"
    );
    composed
}

const READ: u32 = rights::FILE_READ_DATA;
const OI: u8 = ace_flags::OBJECT_INHERIT;
const T: TrustedWindow = TrustedWindow {
    lower_ms: 1_794_510_900_000,
    upper_ms: 1_794_510_900_250,
};

fn acct(rid: u32) -> Sid {
    Sid::new([0, 0, 0, 0, 0, 5], &[21, 111, 222, 333, rid]).unwrap()
}

fn bytes(sid: &Sid) -> Vec<u8> {
    let mut v = Vec::new();
    sid.encode_into(&mut v);
    v
}

fn mapped(sid: &[u8]) -> MappedSid<'_> {
    MappedSid {
        sid,
        sid_row: SidRow::Active,
        valid_from_ms: 1_000,
        valid_until_ms: 0,
    }
}

fn ace(kind: u8, flags: u8, sid: Sid) -> Ace {
    Ace::new(kind, flags, READ, sid)
}

/// A folder's canonical bytes, owned by RID 500, with this DACL.
fn canonical(aces: Vec<Ace>) -> Vec<u8> {
    SecurityDescriptor::encode(
        control::SELF_RELATIVE | control::DACL_PRESENT,
        Some(&acct(500)),
        None,
        None,
        Some(&Acl::new(aces)),
    )
    .unwrap()
    .canonical()
    .to_vec()
}

fn at(c: &[u8], depth: u32) -> Option<NearestFolder<'_>> {
    Some(NearestFolder {
        canonical: c,
        depth,
    })
}

const DENIED: Composed = Composed::WindowsDenied {
    ungranted: GET_RIGHTS,
};

#[test]
fn a_deny_ace_naming_another_account_sid_denies_and_an_allow_for_the_user_allows() {
    let user = bytes(&acct(1001));
    // ALLOW: an inheritable allow for the user
    let allow = canonical(vec![ace(ace_type::ACCESS_ALLOWED, OI, acct(1001))]);
    assert_eq!(
        windows_get(
            DecisionEffect::Allow,
            at(&allow, 0),
            Some(&mapped(&user)),
            T
        ),
        Composed::Allowed
    );
    // and deeper, through implicit folders
    assert_eq!(
        windows_get(
            DecisionEffect::Allow,
            at(&allow, 3),
            Some(&mapped(&user)),
            T
        ),
        Composed::Allowed
    );
    // DENY: the same allow after a deny naming another account SID (possibly a group the caller is in; groups are
    // not held, so it fails closed)
    let foreign = canonical(vec![
        ace(ace_type::ACCESS_DENIED, OI, acct(2002)),
        ace(ace_type::ACCESS_ALLOWED, OI, acct(1001)),
    ]);
    assert_eq!(
        windows_get(
            DecisionEffect::Allow,
            at(&foreign, 0),
            Some(&mapped(&user)),
            T
        ),
        DENIED
    );
    assert_eq!(
        windows_layer(at(&foreign, 0).unwrap(), Some(&mapped(&user)), T),
        Err(WindowsRefused::ForeignAccountDeny)
    );
    // ... even placed after the allow (the ordered walk would stop before it): the rule is not order-dependent
    let after = canonical(vec![
        ace(ace_type::ACCESS_ALLOWED, OI, acct(1001)),
        ace(ace_type::ACCESS_DENIED, OI, acct(2002)),
    ]);
    assert_eq!(
        windows_get(
            DecisionEffect::Allow,
            at(&after, 0),
            Some(&mapped(&user)),
            T
        ),
        DENIED
    );
    // PRESERVE: a deny that never reaches the object (not inheritable) does not trip the rule
    let local = canonical(vec![
        ace(ace_type::ACCESS_DENIED, 0, acct(2002)),
        ace(ace_type::ACCESS_ALLOWED, OI, acct(1001)),
    ]);
    assert_eq!(
        windows_get(
            DecisionEffect::Allow,
            at(&local, 0),
            Some(&mapped(&user)),
            T
        ),
        Composed::Allowed
    );
    // DENY: a deny naming the user denies through the ordered check; a deny naming Everyone too
    for who in [acct(1001), well_known::EVERYONE] {
        let own = canonical(vec![
            ace(ace_type::ACCESS_DENIED, OI, who),
            ace(ace_type::ACCESS_ALLOWED, OI, acct(1001)),
        ]);
        assert_eq!(
            windows_get(DecisionEffect::Allow, at(&own, 0), Some(&mapped(&user)), T),
            Composed::WindowsDenied { ungranted: READ }
        );
    }
}

#[test]
fn no_mapping_or_a_mapping_that_confers_nothing_denies_and_a_valid_mapping_allows() {
    let user = bytes(&acct(1001));
    let sd = canonical(vec![ace(
        ace_type::ACCESS_ALLOWED,
        OI,
        well_known::EVERYONE,
    )]);
    // ALLOW: a valid mapping, Everyone may read
    assert_eq!(
        windows_get(DecisionEffect::Allow, at(&sd, 0), Some(&mapped(&user)), T),
        Composed::Allowed
    );
    // DENY: no mapping at all, though Everyone may read
    assert_eq!(
        windows_get(DecisionEffect::Allow, at(&sd, 0), None, T),
        DENIED
    );
    assert_eq!(
        windows_layer(at(&sd, 0).unwrap(), None, T),
        Err(WindowsRefused::Token(SidTokenRefused::Unmapped))
    );
    // DENY: a retired SID row, one naming another subject, an absent one
    for row in [SidRow::Retired, SidRow::OtherSubject, SidRow::Absent] {
        let m = MappedSid {
            sid_row: row,
            ..mapped(&user)
        };
        assert_eq!(
            windows_get(DecisionEffect::Allow, at(&sd, 0), Some(&m), T),
            DENIED,
            "{row:?}"
        );
    }
    // DENY: a mapping that ends inside the trusted window (valid at its lower end, not at its upper)
    let ending = MappedSid {
        valid_until_ms: T.lower_ms + 1,
        ..mapped(&user)
    };
    assert_eq!(
        windows_layer(at(&sd, 0).unwrap(), Some(&ending), T),
        Err(WindowsRefused::Token(SidTokenRefused::OutsideValidity))
    );
    // and one that starts inside it
    let starting = MappedSid {
        valid_from_ms: T.upper_ms,
        ..mapped(&user)
    };
    assert_eq!(
        windows_get(DecisionEffect::Allow, at(&sd, 0), Some(&starting), T),
        DENIED
    );
    // PRESERVE: a mapping valid through the whole window allows
    let through = MappedSid {
        valid_until_ms: T.upper_ms + 1,
        ..mapped(&user)
    };
    assert_eq!(
        windows_get(DecisionEffect::Allow, at(&sd, 0), Some(&through), T),
        Composed::Allowed
    );
    // DENY: an inverted window
    let inverted = TrustedWindow {
        lower_ms: T.upper_ms,
        upper_ms: T.lower_ms,
    };
    assert_eq!(
        windows_layer(at(&sd, 0).unwrap(), Some(&mapped(&user)), inverted),
        Err(WindowsRefused::Clock)
    );
}

#[test]
fn the_layer_applies_only_under_a_present_folder_and_never_overrides_a_product_deny() {
    let user = bytes(&acct(1001));
    let deny_reason = DenyReason::ActionNotPermitted;
    let allow = canonical(vec![ace(ace_type::ACCESS_ALLOWED, OI, acct(1001))]);
    // no Present folder: L2 alone decides, with or without a mapping
    assert_eq!(
        windows_get(DecisionEffect::Allow, None, None, T),
        Composed::Allowed
    );
    assert_eq!(
        windows_get(
            DecisionEffect::Deny(deny_reason),
            None,
            Some(&mapped(&user)),
            T
        ),
        Composed::ProductDenied(deny_reason)
    );
    // a product deny stands though the DACL grants
    assert_eq!(
        windows_get(
            DecisionEffect::Deny(deny_reason),
            at(&allow, 0),
            Some(&mapped(&user)),
            T
        ),
        Composed::ProductDenied(deny_reason)
    );
    // an empty effective DACL grants nothing (the folder's only ACE is not object-inheritable)
    let container = canonical(vec![ace(
        ace_type::ACCESS_ALLOWED,
        ace_flags::CONTAINER_INHERIT,
        acct(1001),
    )]);
    assert_eq!(
        windows_layer(at(&container, 0).unwrap(), Some(&mapped(&user)), T),
        Ok(WindowsLayer::Checked(AccessOutcome::Denied {
            ungranted: READ
        }))
    );
}

#[test]
fn an_unparseable_descriptor_or_an_unresolvable_inherited_deny_denies() {
    let user = bytes(&acct(1001));
    let good = canonical(vec![ace(ace_type::ACCESS_ALLOWED, OI, acct(1001))]);
    // DENY: one trailing byte breaks the strict codec
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(matches!(
        windows_layer(at(&trailing, 0).unwrap(), Some(&mapped(&user)), T),
        Err(WindowsRefused::Descriptor(_))
    ));
    assert_eq!(
        windows_get(
            DecisionEffect::Allow,
            at(&trailing, 0),
            Some(&mapped(&user)),
            T
        ),
        DENIED
    );
    // DENY: an inherited deny naming CREATOR OWNER, with no known object owner
    let creator = canonical(vec![
        ace(ace_type::ACCESS_DENIED, OI, well_known::CREATOR_OWNER),
        ace(ace_type::ACCESS_ALLOWED, OI, acct(1001)),
    ]);
    assert_eq!(
        windows_layer(at(&creator, 0).unwrap(), Some(&mapped(&user)), T),
        Err(WindowsRefused::Inherit(InheritFault::UnresolvedDeny))
    );
    // PRESERVE: the same descriptor bytes without the trailing byte allow
    assert_eq!(
        windows_get(DecisionEffect::Allow, at(&good, 0), Some(&mapped(&user)), T),
        Composed::Allowed
    );
}

// --- S4.7 task 3 ("owner-at-GET"): CREATOR OWNER resolved to the object's owner -------------------------------------

/// A folder whose only ACE is `CREATOR OWNER: FILE_READ_DATA`, object-inheritable.
fn creator_owner_reads() -> Vec<u8> {
    canonical(vec![ace(
        ace_type::ACCESS_ALLOWED,
        OI,
        well_known::CREATOR_OWNER,
    )])
}

/// A folder whose `CREATOR OWNER: FILE_READ_DATA` deny comes first, then an explicit allow for the caller RID 1001.
fn creator_owner_denied_caller_allowed() -> Vec<u8> {
    canonical(vec![
        ace(ace_type::ACCESS_DENIED, OI, well_known::CREATOR_OWNER),
        ace(ace_type::ACCESS_ALLOWED, OI, acct(1001)),
    ])
}

/// ALLOW: the caller owns the object (SEAM-03 `caller_is_owner` true, for the current version or the one a `versionId`
/// names alike: CP-019 selects the version, the layer sees only the comparison), so `CREATOR OWNER` inherits as the
/// caller's own user SID, as a direct child and through implicit folders, and that SID is the effective descriptor's
/// owner. PRESERVE: a product deny still stands first; owning the object never stands in for a token (no caller
/// mapping is still refused).
#[test]
fn s47_creator_owner_the_owner_gets_the_creator_owner_allow() {
    use crate::inherit::{OwnerSid, descriptor_for};
    let user = bytes(&acct(1001));
    let allow = creator_owner_reads();
    for depth in [0, 3] {
        assert_eq!(
            windows_get_owned(
                DecisionEffect::Allow,
                at(&allow, depth),
                Some(&mapped(&user)),
                ObjectOwner::Caller,
                T
            ),
            Composed::Allowed,
            "depth {depth}"
        );
    }
    let sd = SecurityDescriptor::from_self_relative(&allow).unwrap();
    let caller_sid = acct(1001);
    let effective = descriptor_for(&sd, 0, OwnerSid::Known(&caller_sid), None).unwrap();
    assert_eq!(effective.owner(), Some(&caller_sid));
    assert_eq!(
        effective.dacl().unwrap().aces().first().map(|a| *a.sid()),
        Some(caller_sid),
        "CREATOR OWNER inherits as the caller's SID"
    );
    let reason = DenyReason::ActionNotPermitted;
    assert_eq!(
        windows_get_owned(
            DecisionEffect::Deny(reason),
            at(&allow, 0),
            Some(&mapped(&user)),
            ObjectOwner::Caller,
            T
        ),
        Composed::ProductDenied(reason)
    );
    assert_eq!(
        super::windows_layer(at(&allow, 0).unwrap(), None, ObjectOwner::Caller, T),
        Err(WindowsRefused::Token(SidTokenRefused::Unmapped))
    );
}

/// DENY: another principal owns the object (`caller_is_owner` false), so a `CREATOR OWNER` allow names someone else
/// and grants this caller nothing: with no other ACE the read is denied; the descriptor has no owner, so no implicit
/// owner rights either. The same holds while the owner is unknown (the allow is dropped).
#[test]
fn s47_creator_owner_another_owner_gets_no_creator_owner_allow() {
    use crate::inherit::{OwnerSid, descriptor_for};
    let user = bytes(&acct(1001));
    let allow = creator_owner_reads();
    for owner in [ObjectOwner::Other, ObjectOwner::Unknown] {
        assert_eq!(
            super::windows_layer(at(&allow, 0).unwrap(), Some(&mapped(&user)), owner, T),
            Ok(WindowsLayer::Checked(AccessOutcome::Denied {
                ungranted: READ
            })),
            "{owner:?}"
        );
        assert_eq!(
            windows_get_owned(
                DecisionEffect::Allow,
                at(&allow, 0),
                Some(&mapped(&user)),
                owner,
                T
            ),
            Composed::WindowsDenied { ungranted: READ },
            "{owner:?}"
        );
    }
    let sd = SecurityDescriptor::from_self_relative(&allow).unwrap();
    let effective = descriptor_for(&sd, 0, OwnerSid::Other, None).unwrap();
    assert_eq!(
        effective.owner(),
        None,
        "no owner, so no implicit owner rights"
    );
    assert!(
        effective.dacl().unwrap().aces().is_empty(),
        "the CREATOR OWNER ACE is left out"
    );
}

/// ALLOW: another principal owns the object, and the caller holds its own explicit allow: a `CREATOR OWNER` deny names
/// the owner, not this third party, so it is left out and the caller reads; so is an `OWNER RIGHTS` deny, which matches
/// nobody on a descriptor with no owner and never refuses the descriptor here. DENY on the same descriptors: with the
/// owner unknown either deny refuses the descriptor ([`InheritFault::UnresolvedDeny`]).
#[test]
fn s47_creator_owner_another_owners_deny_leaves_a_third_party_allowed() {
    let user = bytes(&acct(1001));
    let creator_deny = creator_owner_denied_caller_allowed();
    let owner_rights_deny = canonical(vec![
        ace(ace_type::ACCESS_DENIED, OI, well_known::OWNER_RIGHTS),
        ace(ace_type::ACCESS_ALLOWED, OI, acct(1001)),
    ]);
    for folder in [&creator_deny, &owner_rights_deny] {
        assert_eq!(
            windows_get_owned(
                DecisionEffect::Allow,
                at(folder, 0),
                Some(&mapped(&user)),
                ObjectOwner::Other,
                T
            ),
            Composed::Allowed
        );
        assert_eq!(
            super::windows_layer(
                at(folder, 0).unwrap(),
                Some(&mapped(&user)),
                ObjectOwner::Unknown,
                T
            ),
            Err(WindowsRefused::Inherit(InheritFault::UnresolvedDeny))
        );
    }
}

/// DENY: with the object's owner unknown (`caller_is_owner` absent), a `CREATOR OWNER` deny is refused (an
/// `InheritFault`), though Everyone may read; it is never read as "someone else". PRESERVE: with the owner known to be
/// another principal, the same descriptor lets Everyone's allow stand.
#[test]
fn s47_creator_owner_deny_with_the_owner_unknown_is_refused() {
    let user = bytes(&acct(1001));
    let deny = canonical(vec![
        ace(ace_type::ACCESS_DENIED, OI, well_known::CREATOR_OWNER),
        ace(ace_type::ACCESS_ALLOWED, OI, well_known::EVERYONE),
    ]);
    assert_eq!(
        super::windows_layer(
            at(&deny, 0).unwrap(),
            Some(&mapped(&user)),
            ObjectOwner::Unknown,
            T
        ),
        Err(WindowsRefused::Inherit(InheritFault::UnresolvedDeny))
    );
    assert_eq!(
        windows_get_owned(
            DecisionEffect::Allow,
            at(&deny, 0),
            Some(&mapped(&user)),
            ObjectOwner::Unknown,
            T
        ),
        DENIED
    );
    assert_eq!(ObjectOwner::from(None), ObjectOwner::Unknown);
    assert_eq!(
        windows_get_owned(
            DecisionEffect::Allow,
            at(&deny, 0),
            Some(&mapped(&user)),
            ObjectOwner::from(Some(false)),
            T
        ),
        Composed::Allowed
    );
}

/// DENY: the caller owns the object, so a `CREATOR OWNER` deny names the caller's own SID and the access check denies,
/// before the caller's explicit allow (ordered ACEs); not the foreign-account rule, since the SID is the token's.
#[test]
fn s47_creator_owner_the_owners_own_creator_owner_deny_denies() {
    let user = bytes(&acct(1001));
    let deny = creator_owner_denied_caller_allowed();
    assert_eq!(
        super::windows_layer(
            at(&deny, 0).unwrap(),
            Some(&mapped(&user)),
            ObjectOwner::from(Some(true)),
            T
        ),
        Ok(WindowsLayer::Checked(AccessOutcome::Denied {
            ungranted: READ
        }))
    );
    assert_eq!(
        windows_get_owned(
            DecisionEffect::Allow,
            at(&deny, 0),
            Some(&mapped(&user)),
            ObjectOwner::Caller,
            T
        ),
        Composed::WindowsDenied { ungranted: READ }
    );
}

// --- S4.7 folder ACL slice A: DeleteObject (SEAM-14 §3.10 L1504 [PROPOSED] "DELETE on object or FILE_DELETE_CHILD on
// parent") -----------------------------------------------------------------------------------------------------------

const DELETE: u32 = rights::DELETE;
const DELETE_CHILD: u32 = rights::FILE_DELETE_CHILD;
const CI: u8 = ace_flags::CONTAINER_INHERIT;
const NP: u8 = ace_flags::NO_PROPAGATE_INHERIT;
const IO: u8 = ace_flags::INHERIT_ONLY;
const DELETE_DENIED: Composed = Composed::WindowsDenied { ungranted: DELETE };

fn masked(kind: u8, flags: u8, mask: u32, sid: Sid) -> Ace {
    Ace::new(kind, flags, mask, sid)
}

/// The composed DELETE of an object `depth` implicit folders below folder `c`, by the user RID 1001, whose owner is
/// `owner`; the refusal's reason beside it.
fn delete(
    product: DecisionEffect,
    c: &[u8],
    depth: u32,
    owner: ObjectOwner,
) -> (Composed, Option<WindowsRefused>) {
    let user = bytes(&acct(1001));
    super::windows_decide(
        product,
        at(c, depth),
        Some(&mapped(&user)),
        owner,
        T,
        super::WindowsRequest::Delete,
    )
}

/// DENY: an object-inheritable deny of `DELETE` for the user, with nothing granting `FILE_DELETE_CHILD` on the parent,
/// denies the DELETE (`DELETE` ungranted). ALLOW: the same deny beside a container-inheritable grant of
/// `FILE_DELETE_CHILD` on the parent allows it (Windows: a parent's `FILE_DELETE_CHILD` deletes whatever the child's
/// DACL says), at depth 1 (an implicit parent) and at depth 0 (the explicit folder is the parent).
#[test]
fn s47_folder_delete_an_object_delete_deny_denies_and_delete_child_on_the_parent_allows() {
    let denied = canonical(vec![masked(
        ace_type::ACCESS_DENIED,
        OI,
        DELETE,
        acct(1001),
    )]);
    for depth in [0, 1] {
        assert_eq!(
            delete(DecisionEffect::Allow, &denied, depth, ObjectOwner::Other),
            (DELETE_DENIED, None),
            "DENY at depth {depth}"
        );
    }
    let child = canonical(vec![
        masked(ace_type::ACCESS_DENIED, OI, DELETE, acct(1001)),
        masked(ace_type::ACCESS_ALLOWED, CI, DELETE_CHILD, acct(1001)),
    ]);
    for depth in [0, 1] {
        assert_eq!(
            delete(DecisionEffect::Allow, &child, depth, ObjectOwner::Other),
            (Composed::Allowed, None),
            "ALLOW at depth {depth}"
        );
    }
    // ALLOW: DELETE granted on the object alone, with nothing on the parent
    let object = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        OI,
        DELETE,
        acct(1001),
    )]);
    assert_eq!(
        delete(DecisionEffect::Allow, &object, 2, ObjectOwner::Other),
        (Composed::Allowed, None)
    );
    // PRESERVE: a read grant is no delete grant, and a GET of the same object is unchanged
    let read = canonical(vec![ace(ace_type::ACCESS_ALLOWED, OI, acct(1001))]);
    assert_eq!(
        delete(DecisionEffect::Allow, &read, 0, ObjectOwner::Other),
        (DELETE_DENIED, None)
    );
    assert_eq!(
        windows_get(
            DecisionEffect::Allow,
            at(&read, 0),
            Some(&mapped(&bytes(&acct(1001)))),
            T
        ),
        Composed::Allowed
    );
}

/// A `CREATOR OWNER: DELETE` object-inheritable grant: DENY another owner's object (`Other`) and an unknown owner;
/// ALLOW the caller's own (`Caller`). On the parent a container's owner is unknown: a `CREATOR OWNER` grant of
/// `FILE_DELETE_CHILD` grants nobody (DENY even for the caller's own object), and a `CREATOR OWNER` deny refuses only
/// the parent side, so the object side's grant still allows.
#[test]
fn s47_folder_delete_creator_owner_grant_allows_the_owner_and_denies_another() {
    let co = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        OI,
        DELETE,
        well_known::CREATOR_OWNER,
    )]);
    assert_eq!(
        delete(DecisionEffect::Allow, &co, 0, ObjectOwner::Other),
        (DELETE_DENIED, None),
        "DENY another owner's object"
    );
    assert_eq!(
        delete(DecisionEffect::Allow, &co, 0, ObjectOwner::Unknown),
        (DELETE_DENIED, None),
        "DENY an unknown owner"
    );
    assert_eq!(
        delete(DecisionEffect::Allow, &co, 0, ObjectOwner::Caller),
        (Composed::Allowed, None),
        "ALLOW the caller's own object"
    );
    // the parent's CREATOR OWNER grant names no one
    let parent_co = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        CI,
        DELETE_CHILD,
        well_known::CREATOR_OWNER,
    )]);
    for depth in [0, 1] {
        assert_eq!(
            delete(
                DecisionEffect::Allow,
                &parent_co,
                depth,
                ObjectOwner::Caller
            ),
            (DELETE_DENIED, None),
            "DENY: a container's CREATOR OWNER grants nobody (depth {depth})"
        );
    }
    // a CREATOR OWNER deny on the parent refuses that side alone
    let parent_deny = canonical(vec![
        masked(
            ace_type::ACCESS_DENIED,
            CI,
            DELETE_CHILD,
            well_known::CREATOR_OWNER,
        ),
        masked(ace_type::ACCESS_ALLOWED, OI, DELETE, acct(1001)),
    ]);
    assert_eq!(
        delete(DecisionEffect::Allow, &parent_deny, 1, ObjectOwner::Other),
        (Composed::Allowed, None),
        "ALLOW on the object side beside a refused parent side"
    );
}

/// An object-inheritable-only grant of `FILE_DELETE_CHILD` never reaches an implicit (unrecorded) parent container
/// (DENY); a container-inheritable one does (ALLOW). At depth 0 the parent is the explicit folder, whose own
/// inherit-only ACE does not apply to it (DENY) while its effective one does (ALLOW).
#[test]
fn s47_folder_delete_an_oi_only_grant_does_not_reach_an_unrecorded_parent_and_a_ci_grant_does() {
    let oi = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        OI,
        DELETE_CHILD,
        acct(1001),
    )]);
    assert_eq!(
        delete(DecisionEffect::Allow, &oi, 1, ObjectOwner::Other),
        (DELETE_DENIED, None),
        "DENY: OI-only"
    );
    let ci = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        CI,
        DELETE_CHILD,
        acct(1001),
    )]);
    assert_eq!(
        delete(DecisionEffect::Allow, &ci, 1, ObjectOwner::Other),
        (Composed::Allowed, None),
        "ALLOW: CI"
    );
    let ci_io = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        CI | IO,
        DELETE_CHILD,
        acct(1001),
    )]);
    assert_eq!(
        delete(DecisionEffect::Allow, &ci_io, 0, ObjectOwner::Other),
        (DELETE_DENIED, None),
        "DENY: the folder's own inherit-only ACE"
    );
    assert_eq!(
        delete(DecisionEffect::Allow, &ci_io, 1, ObjectOwner::Other),
        (Composed::Allowed, None),
        "ALLOW: inherited, the inherit-only flag cleared"
    );
}

/// A container-inheritable, no-propagate grant of `FILE_DELETE_CHILD` applies to the folder (level 0) and its direct
/// subfolder (level 1): ALLOW a DELETE at depths 0 and 1; DENY at depth 2 (it stops past level 1).
#[test]
fn s47_folder_delete_no_propagate_stops_at_level_2() {
    let np = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        CI | NP,
        DELETE_CHILD,
        acct(1001),
    )]);
    for depth in [0, 1] {
        assert_eq!(
            delete(DecisionEffect::Allow, &np, depth, ObjectOwner::Other),
            (Composed::Allowed, None),
            "ALLOW at depth {depth}"
        );
    }
    assert_eq!(
        delete(DecisionEffect::Allow, &np, 2, ObjectOwner::Other),
        (DELETE_DENIED, None),
        "DENY at depth 2"
    );
}

/// DENY: a product deny stands first, whatever either side grants, and the layer is not evaluated (no refusal reason).
/// ALLOW: the same folder under a product allow.
#[test]
fn s47_folder_delete_a_product_deny_stands() {
    let open = canonical(vec![
        masked(ace_type::ACCESS_ALLOWED, OI, DELETE, acct(1001)),
        masked(ace_type::ACCESS_ALLOWED, CI, DELETE_CHILD, acct(1001)),
    ]);
    assert_eq!(
        delete(
            DecisionEffect::Deny(DenyReason::ActionNotPermitted),
            &open,
            1,
            ObjectOwner::Caller
        ),
        (
            Composed::ProductDenied(DenyReason::ActionNotPermitted),
            None
        )
    );
    // even an unparseable descriptor is not read under a product deny
    assert_eq!(
        delete(
            DecisionEffect::Deny(DenyReason::ActionNotPermitted),
            b"junk",
            0,
            ObjectOwner::Caller
        ),
        (
            Composed::ProductDenied(DenyReason::ActionNotPermitted),
            None
        )
    );
    assert_eq!(
        delete(DecisionEffect::Allow, &open, 1, ObjectOwner::Caller),
        (Composed::Allowed, None)
    );
}

/// Each side's refusal is that side's alone: the group rule (a deny naming another account) or an unresolvable inherited
/// deny on one side leaves the other side free to grant (ALLOW); both refused or ungranted deny (DENY), with the
/// refusal's reason reported. A descriptor that does not parse or a caller with no token refuses both sides.
#[test]
fn s47_folder_delete_each_sides_refusal_counts_for_that_side_only() {
    // the group rule on the object side; the parent grants
    let foreign_object = canonical(vec![
        masked(ace_type::ACCESS_DENIED, OI, DELETE, acct(2002)),
        masked(ace_type::ACCESS_ALLOWED, CI, DELETE_CHILD, acct(1001)),
    ]);
    assert_eq!(
        delete(
            DecisionEffect::Allow,
            &foreign_object,
            1,
            ObjectOwner::Other
        ),
        (Composed::Allowed, None)
    );
    // the group rule on the parent side; the object grants
    let foreign_parent = canonical(vec![
        masked(ace_type::ACCESS_DENIED, CI, DELETE_CHILD, acct(2002)),
        masked(ace_type::ACCESS_ALLOWED, OI, DELETE, acct(1001)),
    ]);
    assert_eq!(
        delete(
            DecisionEffect::Allow,
            &foreign_parent,
            1,
            ObjectOwner::Other
        ),
        (Composed::Allowed, None)
    );
    // the group rule applies to both: refused on the parent, ungranted on the object
    let foreign_only = canonical(vec![masked(
        ace_type::ACCESS_DENIED,
        CI,
        DELETE_CHILD,
        acct(2002),
    )]);
    assert_eq!(
        delete(DecisionEffect::Allow, &foreign_only, 1, ObjectOwner::Other),
        (DELETE_DENIED, Some(WindowsRefused::ForeignAccountDeny))
    );
    // an unresolvable object-side deny (owner unknown); the parent grants
    let unresolved = canonical(vec![
        masked(
            ace_type::ACCESS_DENIED,
            OI | IO,
            DELETE,
            well_known::CREATOR_OWNER,
        ),
        masked(ace_type::ACCESS_ALLOWED, CI, DELETE_CHILD, acct(1001)),
    ]);
    assert_eq!(
        delete(DecisionEffect::Allow, &unresolved, 0, ObjectOwner::Unknown),
        (Composed::Allowed, None)
    );
    // with the parent not granting, the object side's refusal is the reason
    let unresolved_only = canonical(vec![masked(
        ace_type::ACCESS_DENIED,
        OI,
        DELETE,
        well_known::CREATOR_OWNER,
    )]);
    assert_eq!(
        delete(
            DecisionEffect::Allow,
            &unresolved_only,
            0,
            ObjectOwner::Unknown
        ),
        (
            DELETE_DENIED,
            Some(WindowsRefused::Inherit(InheritFault::UnresolvedDeny))
        )
    );
    // both sides refused: no token
    let open = canonical(vec![
        masked(ace_type::ACCESS_ALLOWED, OI, DELETE, acct(1001)),
        masked(ace_type::ACCESS_ALLOWED, CI, DELETE_CHILD, acct(1001)),
    ]);
    let (c, why) = super::windows_decide(
        DecisionEffect::Allow,
        at(&open, 1),
        None,
        ObjectOwner::Other,
        T,
        super::WindowsRequest::Delete,
    );
    assert_eq!(c, DELETE_DENIED);
    assert!(matches!(why, Some(WindowsRefused::Token(_))), "{why:?}");
    let (c, why) = delete(DecisionEffect::Allow, b"junk", 0, ObjectOwner::Caller);
    assert_eq!(c, DELETE_DENIED);
    assert!(
        matches!(why, Some(WindowsRefused::Descriptor(_))),
        "{why:?}"
    );
}

// --- S4.7 folder ACL slice B: PutObject, the CopyObject destination and CreateMultipartUpload (SEAM-14 §3.10 L1501
// [PROPOSED] "new key: FILE_ADD_FILE on the parent; existing key: FILE_WRITE_DATA on the object") ---------------------

const ADD_FILE: u32 = super::FILE_ADD_FILE;
const WRITE: u32 = super::PUT_OVERWRITE_RIGHTS;
const ADD_DENIED: Composed = Composed::WindowsDenied {
    ungranted: ADD_FILE,
};
const WRITE_DENIED: Composed = Composed::WindowsDenied { ungranted: WRITE };

/// The composed PUT of a new key `depth` implicit folders below folder `c`, by the user RID 1001.
fn add_file(product: DecisionEffect, c: &[u8], depth: u32) -> (Composed, Option<WindowsRefused>) {
    let user = bytes(&acct(1001));
    super::windows_decide(
        product,
        at(c, depth),
        Some(&mapped(&user)),
        // a new key has no object, so no owner: the request never reads it
        ObjectOwner::Other,
        T,
        super::WindowsRequest::AddFile,
    )
}

/// The composed overwrite of an existing object `depth` implicit folders below folder `c`, by the user RID 1001,
/// whose current version's owner is `owner`.
fn overwrite(
    product: DecisionEffect,
    c: &[u8],
    depth: u32,
    owner: ObjectOwner,
) -> (Composed, Option<WindowsRefused>) {
    let user = bytes(&acct(1001));
    super::windows_decide(
        product,
        at(c, depth),
        Some(&mapped(&user)),
        owner,
        T,
        super::WindowsRequest::Object(WRITE),
    )
}

/// The rights are the MS-DTYP values: `FILE_ADD_FILE` is the bit of `FILE_WRITE_DATA` (0x2), and neither is
/// `FILE_READ_DATA`.
#[test]
fn s47_folder_put_the_rights_are_the_ms_dtyp_bits() {
    assert_eq!(ADD_FILE, 0x0000_0002);
    assert_eq!(WRITE, 0x0000_0002);
    assert_ne!(ADD_FILE, READ);
    assert_eq!(super::WindowsRequest::AddFile.rights(), ADD_FILE);
}

/// A new key under a folder: ALLOW with `FILE_ADD_FILE` granted container-inheritably (on the folder itself at depth
/// 0 and on an implicit parent at depths 1 and 2), and with it granted on the folder alone (not inheritable) at depth
/// 0. DENY: with nothing granted on the parent; with `FILE_ADD_FILE` granted object-inheritably only (it never reaches
/// a container); with the folder's own grant at depth 1 (a non-inheritable ACE stops at the folder); and with a
/// read-only folder. A product deny stands first, the layer not evaluated.
#[test]
fn s47_folder_put_a_new_key_needs_file_add_file_on_its_parent() {
    let ci = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        CI,
        ADD_FILE,
        acct(1001),
    )]);
    for depth in [0, 1, 2] {
        assert_eq!(
            add_file(DecisionEffect::Allow, &ci, depth),
            (Composed::Allowed, None),
            "ALLOW a CI grant at depth {depth}"
        );
    }
    let own = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        0,
        ADD_FILE,
        acct(1001),
    )]);
    assert_eq!(
        add_file(DecisionEffect::Allow, &own, 0),
        (Composed::Allowed, None),
        "ALLOW the folder's own grant for a direct child"
    );
    assert_eq!(
        add_file(DecisionEffect::Allow, &own, 1),
        (ADD_DENIED, None),
        "DENY: a non-inheritable grant stops at the folder"
    );
    let oi = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        OI | IO,
        ADD_FILE,
        acct(1001),
    )]);
    for depth in [0, 1] {
        assert_eq!(
            add_file(DecisionEffect::Allow, &oi, depth),
            (ADD_DENIED, None),
            "DENY an OI-only grant at depth {depth}"
        );
    }
    let read = canonical(vec![ace(ace_type::ACCESS_ALLOWED, OI | CI, acct(1001))]);
    assert_eq!(
        add_file(DecisionEffect::Allow, &read, 1),
        (ADD_DENIED, None),
        "DENY a read-only folder"
    );
    assert_eq!(
        add_file(DecisionEffect::Deny(DenyReason::ActionNotPermitted), &ci, 1),
        (
            Composed::ProductDenied(DenyReason::ActionNotPermitted),
            None
        ),
        "DENY: the product deny first"
    );
}

/// `CONTAINER_INHERIT | NO_PROPAGATE_INHERIT` grants `FILE_ADD_FILE` on the folder and its direct subfolder only: ALLOW
/// at depths 0 and 1, DENY at depth 2. A container-inheritable deny of `FILE_ADD_FILE` for the caller denies even
/// beside a grant, and a container's `CREATOR OWNER` grant names nobody (a container has no known owner), so it never
/// grants a new key.
#[test]
fn s47_folder_put_a_new_key_by_level_no_propagate_deny_and_creator_owner() {
    let np = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        CI | NP,
        ADD_FILE,
        acct(1001),
    )]);
    for depth in [0, 1] {
        assert_eq!(
            add_file(DecisionEffect::Allow, &np, depth),
            (Composed::Allowed, None),
            "ALLOW at depth {depth}"
        );
    }
    assert_eq!(
        add_file(DecisionEffect::Allow, &np, 2),
        (ADD_DENIED, None),
        "DENY at depth 2"
    );
    let denied = canonical(vec![
        masked(ace_type::ACCESS_DENIED, CI, ADD_FILE, acct(1001)),
        masked(ace_type::ACCESS_ALLOWED, CI, ADD_FILE, acct(1001)),
    ]);
    assert_eq!(
        add_file(DecisionEffect::Allow, &denied, 1),
        (ADD_DENIED, None),
        "DENY: the deny ACE"
    );
    let co = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        CI,
        ADD_FILE,
        well_known::CREATOR_OWNER,
    )]);
    assert_eq!(
        add_file(DecisionEffect::Allow, &co, 1),
        (ADD_DENIED, None),
        "DENY: a container's CREATOR OWNER grants nobody"
    );
}

/// An overwrite is decided on the object's own descriptor with the replaced version's owner:
/// - a `CREATOR OWNER: FILE_WRITE_DATA` object-inheritable grant ALLOWS the caller's own object (`Caller`) and DENIES
///   another's (`Other`) and an unknown owner's;
/// - a `FILE_ADD_FILE` grant on the parent alone never lets a caller overwrite (DENY), and a `FILE_WRITE_DATA` grant on
///   the object alone ALLOWS an overwrite while it never creates a new key (DENY `add_file`): the two requests ask
///   different descriptors.
#[test]
fn s47_folder_put_an_overwrite_needs_file_write_data_with_creator_owner() {
    let co = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        OI,
        WRITE,
        well_known::CREATOR_OWNER,
    )]);
    assert_eq!(
        overwrite(DecisionEffect::Allow, &co, 1, ObjectOwner::Caller),
        (Composed::Allowed, None),
        "ALLOW the caller's own object"
    );
    assert_eq!(
        overwrite(DecisionEffect::Allow, &co, 1, ObjectOwner::Other),
        (WRITE_DENIED, None),
        "DENY another owner's object"
    );
    assert_eq!(
        overwrite(DecisionEffect::Allow, &co, 1, ObjectOwner::Unknown),
        (WRITE_DENIED, None),
        "DENY an unknown owner"
    );
    let parent_only = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        CI | IO,
        ADD_FILE,
        acct(1001),
    )]);
    assert_eq!(
        overwrite(DecisionEffect::Allow, &parent_only, 1, ObjectOwner::Caller),
        (WRITE_DENIED, None),
        "DENY: the parent's FILE_ADD_FILE is no overwrite right"
    );
    assert_eq!(
        add_file(DecisionEffect::Allow, &parent_only, 1),
        (Composed::Allowed, None),
        "paired positive: it creates a new key"
    );
    let object_only = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        OI | IO,
        WRITE,
        acct(1001),
    )]);
    assert_eq!(
        overwrite(DecisionEffect::Allow, &object_only, 1, ObjectOwner::Other),
        (Composed::Allowed, None),
        "ALLOW an overwrite granted on the object"
    );
    assert_eq!(
        add_file(DecisionEffect::Allow, &object_only, 1),
        (ADD_DENIED, None),
        "DENY: an object grant creates nothing in the parent"
    );
}

/// Every refusal denies: no mapping for the caller (no token) denies a new key and an overwrite alike, and a deny ACE
/// naming another account SID (the group rule) denies a new key whatever is granted.
#[test]
fn s47_folder_put_refusals_deny() {
    let open = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        OI | CI,
        ADD_FILE,
        acct(1001),
    )]);
    for req in [
        super::WindowsRequest::AddFile,
        super::WindowsRequest::Object(WRITE),
    ] {
        let (composed, refused) = super::windows_decide(
            DecisionEffect::Allow,
            at(&open, 1),
            None,
            ObjectOwner::Caller,
            T,
            req,
        );
        assert_eq!(
            composed,
            Composed::WindowsDenied {
                ungranted: req.rights()
            },
            "{req:?}"
        );
        assert!(refused.is_some(), "{req:?}: the refusal's reason beside it");
    }
    let foreign = canonical(vec![
        masked(ace_type::ACCESS_DENIED, CI, ADD_FILE, acct(1002)),
        masked(ace_type::ACCESS_ALLOWED, CI, ADD_FILE, acct(1001)),
    ]);
    let (composed, refused) = add_file(DecisionEffect::Allow, &foreign, 1);
    assert_eq!(composed, ADD_DENIED);
    assert_eq!(refused, Some(WindowsRefused::ForeignAccountDeny));
}

// --- S4.7 folder ACL slice C: a delimiter listing (SEAM-14 §3.10 L1500 [PROPOSED]) ----------------------------------

const LIST: u32 = super::FILE_LIST_DIRECTORY;
const LIST_DENIED: Composed = Composed::WindowsDenied { ungranted: LIST };

/// The composed delimiter listing of the container `depth` levels below folder `c` (0: the folder is the listed
/// prefix's own), by the user RID 1001 (`mapped`: whether the user has a mapping).
fn list(
    product: DecisionEffect,
    c: &[u8],
    depth: u32,
    mapped_user: bool,
) -> (Composed, Option<WindowsRefused>) {
    let user = bytes(&acct(1001));
    let caller = mapped(&user);
    super::windows_decide(
        product,
        at(c, depth),
        mapped_user.then_some(&caller),
        // a container's owner is unknown; the request never reads it
        ObjectOwner::Unknown,
        T,
        super::WindowsRequest::List,
    )
}

/// The right is the MS-DTYP value: `FILE_LIST_DIRECTORY` is the bit of `FILE_READ_DATA` (0x1).
#[test]
fn s47_folder_list_the_right_is_file_list_directory() {
    assert_eq!(LIST, 0x0000_0001);
    assert_eq!(LIST, READ);
    assert_eq!(super::WindowsRequest::List.rights(), LIST);
}

/// DENY: a folder whose descriptor denies `FILE_LIST_DIRECTORY` to the caller (beside a grant), one that grants nothing
/// that reaches a container (an object-inheritable-only grant), the folder's own non-inheritable grant one level below
/// it, a `NO_PROPAGATE` grant two levels below, a container's `CREATOR OWNER` grant (a container has no known owner),
/// and a caller with no mapping (refused, its reason beside it). ALLOW: the folder's own grant at level 0 (the listed
/// prefix is the folder), a container-inheritable grant at levels 0-2, and `NO_PROPAGATE` at level 1. A product deny
/// stands first, the layer not evaluated.
#[test]
fn s47_folder_list_a_descriptor_denying_file_list_directory_denies_and_a_grant_allows() {
    let own = canonical(vec![masked(ace_type::ACCESS_ALLOWED, 0, LIST, acct(1001))]);
    assert_eq!(
        list(DecisionEffect::Allow, &own, 0, true),
        (Composed::Allowed, None),
        "ALLOW: the listed prefix's own folder grants it"
    );
    assert_eq!(
        list(DecisionEffect::Allow, &own, 1, true),
        (LIST_DENIED, None),
        "DENY: a non-inheritable grant stops at the folder"
    );
    let ci = canonical(vec![masked(ace_type::ACCESS_ALLOWED, CI, LIST, acct(1001))]);
    for depth in [0, 1, 2] {
        assert_eq!(
            list(DecisionEffect::Allow, &ci, depth, true),
            (Composed::Allowed, None),
            "ALLOW a CI grant at level {depth}"
        );
    }
    let denied = canonical(vec![
        masked(ace_type::ACCESS_DENIED, CI, LIST, acct(1001)),
        masked(ace_type::ACCESS_ALLOWED, CI, LIST, acct(1001)),
    ]);
    for depth in [0, 1] {
        assert_eq!(
            list(DecisionEffect::Allow, &denied, depth, true),
            (LIST_DENIED, None),
            "DENY: the deny ACE at level {depth}"
        );
    }
    let oi = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        OI | IO,
        LIST,
        acct(1001),
    )]);
    assert_eq!(
        list(DecisionEffect::Allow, &oi, 0, true),
        (LIST_DENIED, None),
        "DENY: an OI-only grant never reaches a container"
    );
    let np = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        CI | NP,
        LIST,
        acct(1001),
    )]);
    assert_eq!(
        list(DecisionEffect::Allow, &np, 1, true),
        (Composed::Allowed, None),
        "ALLOW NO_PROPAGATE at level 1"
    );
    assert_eq!(
        list(DecisionEffect::Allow, &np, 2, true),
        (LIST_DENIED, None),
        "DENY NO_PROPAGATE at level 2"
    );
    let co = canonical(vec![masked(
        ace_type::ACCESS_ALLOWED,
        CI,
        LIST,
        well_known::CREATOR_OWNER,
    )]);
    assert_eq!(
        list(DecisionEffect::Allow, &co, 0, true),
        (LIST_DENIED, None),
        "DENY: a container's CREATOR OWNER grants nobody"
    );
    let (composed, refused) = list(DecisionEffect::Allow, &ci, 0, false);
    assert_eq!(composed, LIST_DENIED, "DENY: no mapping, no token");
    assert!(refused.is_some(), "the refusal's reason beside it");
    assert_eq!(
        list(
            DecisionEffect::Deny(DenyReason::ActionNotPermitted),
            &ci,
            0,
            true
        ),
        (
            Composed::ProductDenied(DenyReason::ActionNotPermitted),
            None
        ),
        "DENY: the product deny first"
    );
}
