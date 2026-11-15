//! The GET/HEAD Windows layer (SEAM-14 §3.10 L3 composed with L2, S4.7): each DENY has its ALLOW on the same folder
//! descriptor, mapping and clock.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_auth::decision::{DecisionEffect, DenyReason};
use nv_stx_auth::windows::{
    Ace, Acl, SecurityDescriptor, Sid, ace_flags, ace_type, control, rights, well_known,
};

use super::{GET_RIGHTS, NearestFolder, TrustedWindow, WindowsRefused};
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
    windows_get_owned(product, folder, caller, None, t)
}

/// The layer with the object's owner unknown (every test before S4.7 task 3).
fn windows_layer(
    folder: NearestFolder<'_>,
    caller: Option<&MappedSid<'_>>,
    t: TrustedWindow,
) -> Result<WindowsLayer, WindowsRefused> {
    super::windows_layer(folder, caller, None, t)
}

/// The composed answer for an object whose owner's mapping is `owner`; a refusal's reason is present exactly when the
/// layer refused (checked on every call).
fn windows_get_owned(
    product: DecisionEffect,
    folder: Option<NearestFolder<'_>>,
    caller: Option<&MappedSid<'_>>,
    owner: Option<&MappedSid<'_>>,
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

/// DENY:
/// - a `CREATOR OWNER` deny with the object's owner unknown is refused (an `InheritFault`), though Everyone may read:
///   no owner mapping, and owner mappings that confer nothing (a Retired or absent SID row, one naming another
///   subject, one ending inside the trusted window, a non-account SID) all leave the owner unknown;
/// - a caller who is not the owner gets no `CREATOR OWNER` allow (denied when nothing else allows), and neither does
///   any caller while the owner is unknown, the owner's own SID included.
#[test]
fn s47_creator_owner_deny_with_the_owner_unknown_is_refused_and_a_non_owner_gets_no_allow() {
    let user = bytes(&acct(1001));
    let other = bytes(&acct(2002));
    let deny = canonical(vec![
        ace(ace_type::ACCESS_DENIED, OI, well_known::CREATOR_OWNER),
        ace(ace_type::ACCESS_ALLOWED, OI, well_known::EVERYONE),
    ]);
    let unknown_owners = [
        None,
        Some(MappedSid {
            sid_row: SidRow::Retired,
            ..mapped(&other)
        }),
        Some(MappedSid {
            sid_row: SidRow::Absent,
            ..mapped(&other)
        }),
        Some(MappedSid {
            sid_row: SidRow::OtherSubject,
            ..mapped(&other)
        }),
        Some(MappedSid {
            valid_until_ms: T.lower_ms + 1,
            ..mapped(&other)
        }),
    ];
    let everyone = bytes(&well_known::EVERYONE);
    let not_account = Some(mapped(&everyone));
    for owner in unknown_owners.iter().chain([&not_account]) {
        assert_eq!(
            super::windows_layer(
                at(&deny, 0).unwrap(),
                Some(&mapped(&user)),
                owner.as_ref(),
                T
            ),
            Err(WindowsRefused::Inherit(InheritFault::UnresolvedDeny)),
            "{owner:?}"
        );
        assert_eq!(
            windows_get_owned(
                DecisionEffect::Allow,
                at(&deny, 0),
                Some(&mapped(&user)),
                owner.as_ref(),
                T
            ),
            DENIED
        );
    }
    // a caller who is not the owner: the CREATOR OWNER allow names the owner's SID, never the caller's
    let allow = creator_owner_reads();
    assert_eq!(
        windows_get_owned(
            DecisionEffect::Allow,
            at(&allow, 0),
            Some(&mapped(&user)),
            Some(&mapped(&other)),
            T
        ),
        Composed::WindowsDenied { ungranted: READ }
    );
    // the owner unknown: the allow is dropped for everyone, the owner's own SID too (the Retired row names the user)
    for owner in [
        None,
        Some(MappedSid {
            sid_row: SidRow::Retired,
            ..mapped(&user)
        }),
        Some(MappedSid {
            valid_from_ms: T.upper_ms,
            ..mapped(&user)
        }),
    ] {
        assert_eq!(
            super::windows_layer(
                at(&allow, 0).unwrap(),
                Some(&mapped(&user)),
                owner.as_ref(),
                T
            ),
            Ok(WindowsLayer::Checked(AccessOutcome::Denied {
                ungranted: READ
            })),
            "{owner:?}"
        );
    }
    // a known owner's CREATOR OWNER deny names the owner: the owner is denied by the check, another caller by the
    // foreign-account rule (the deny may name a group the caller is in)
    assert_eq!(
        windows_get_owned(
            DecisionEffect::Allow,
            at(&deny, 0),
            Some(&mapped(&user)),
            Some(&mapped(&user)),
            T
        ),
        Composed::WindowsDenied { ungranted: READ }
    );
    assert_eq!(
        super::windows_layer(
            at(&deny, 0).unwrap(),
            Some(&mapped(&user)),
            Some(&mapped(&other)),
            T
        ),
        Err(WindowsRefused::ForeignAccountDeny)
    );
}

/// ALLOW: the owner (its mapping valid throughout the window, its SID the caller's) gets the `CREATOR OWNER` allow,
/// whether SEAM-03 answered the owner of the current version or of the version a `versionId` names (CP-019 selects
/// the version; here both answers are the caller's own mapping, with its own bounded validity for the named one), as
/// a direct child and through implicit folders. PRESERVE: a product deny still stands first.
#[test]
fn s47_creator_owner_the_owner_gets_the_creator_owner_allow() {
    let user = bytes(&acct(1001));
    let allow = creator_owner_reads();
    let current_versions_owner = mapped(&user);
    let named_versions_owner = MappedSid {
        valid_until_ms: T.upper_ms + 1,
        ..mapped(&user)
    };
    for owner in [&current_versions_owner, &named_versions_owner] {
        for depth in [0, 3] {
            assert_eq!(
                windows_get_owned(
                    DecisionEffect::Allow,
                    at(&allow, depth),
                    Some(&mapped(&user)),
                    Some(owner),
                    T
                ),
                Composed::Allowed,
                "{owner:?} at depth {depth}"
            );
        }
    }
    let reason = DenyReason::ActionNotPermitted;
    assert_eq!(
        windows_get_owned(
            DecisionEffect::Deny(reason),
            at(&allow, 0),
            Some(&mapped(&user)),
            Some(&current_versions_owner),
            T
        ),
        Composed::ProductDenied(reason)
    );
    // and the owner never stands in for the caller: an owner mapping with no caller mapping builds no token
    assert_eq!(
        super::windows_layer(
            at(&allow, 0).unwrap(),
            None,
            Some(&current_versions_owner),
            T
        ),
        Err(WindowsRefused::Token(SidTokenRefused::Unmapped))
    );
}
