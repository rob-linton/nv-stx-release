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
