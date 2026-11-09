#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// A provider double: the AWS table, optionally declaring an attachment.
#[derive(Debug)]
pub(crate) struct Aws {
    pub(crate) attachment: bool,
}

impl VersionPolicy for Aws {
    fn on_publish(&self, state: Versioning) -> PublishDisposition {
        match state {
            Versioning::Enabled => PublishDisposition {
                version: PublicVersion::Versioned,
                supersede: Supersede::Nothing,
            },
            Versioning::Suspended => PublishDisposition {
                version: PublicVersion::Null,
                supersede: Supersede::NullOnly,
            },
            _ => UNVERSIONED_PUBLISH,
        }
    }
    fn on_delete(&self, state: Versioning) -> DeleteDisposition {
        match state {
            Versioning::Enabled => DeleteDisposition::Marker(PublicVersion::Versioned),
            Versioning::Suspended => DeleteDisposition::Marker(PublicVersion::Null),
            _ => DeleteDisposition::RemoveCurrent,
        }
    }
    fn writes_attachment(&self) -> bool {
        self.attachment
    }
    fn available(&self) -> bool {
        true
    }
}

/// S4.6 Object Lock slice 1: a provider double keeping lock state as the reference provider does (schema 1, one byte
/// `0x01` = hold ON; OFF leaves none; a hold only in an Enabled bucket), over the AWS table.
#[derive(Debug)]
pub(crate) struct Locking;

/// The double's lock owner.
pub(crate) fn lock_owner() -> LockOwner {
    LockOwner {
        provider: ProviderRef {
            package: nv_stx_types::id::PackageId::from_bytes([0x4C; 16]).unwrap(),
            release: nv_stx_types::id::ReleaseId::from_bytes([0x4D; 16]).unwrap(),
            release_digest: nv_stx_types::ArtifactDigest::from_cbe([0x4E; 32]),
        },
        schema: 1,
    }
}

/// Field 64 of a held version, as [`Locking`] writes it.
pub(crate) fn held_field64() -> Vec<u8> {
    let o = lock_owner();
    ProviderAttachment::new(o.provider, o.schema, vec![0x01])
        .unwrap()
        .to_cbe_vec()
}

impl VersionPolicy for Locking {
    fn on_publish(&self, state: Versioning) -> PublishDisposition {
        Aws { attachment: false }.on_publish(state)
    }
    fn on_delete(&self, state: Versioning) -> DeleteDisposition {
        Aws { attachment: false }.on_delete(state)
    }
    fn writes_attachment(&self) -> bool {
        false
    }
    fn available(&self) -> bool {
        true
    }
    fn lock_owner(&self) -> Option<LockOwner> {
        Some(lock_owner())
    }
    fn admit_legal_hold(&self, state: Versioning) -> Result<(), NvStxError> {
        match state {
            Versioning::Enabled => Ok(()),
            _ => Err(NvStxError::builder(nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED).build()),
        }
    }
    fn legal_hold(&self, lock: Option<&[u8]>) -> Result<LegalHold, NvStxError> {
        match lock {
            None => Ok(LegalHold::Off),
            Some([0x01]) => Ok(LegalHold::On),
            Some(_) => Err(refuse(err::ERR_INTERNAL)),
        }
    }
    fn set_legal_hold(
        &self,
        lock: Option<&[u8]>,
        hold: LegalHold,
    ) -> Result<Option<Vec<u8>>, NvStxError> {
        self.legal_hold(lock)?;
        Ok((hold == LegalHold::On).then(|| vec![0x01]))
    }
    fn admit_removal(&self, lock: Option<&[u8]>) -> Result<(), NvStxError> {
        match self.legal_hold(lock)? {
            LegalHold::Off => Ok(()),
            LegalHold::On => {
                Err(NvStxError::builder(nv_stx_errors::lk::LK_LEGAL_HOLD_ACTIVE).build())
            }
        }
    }
}

/// ALLOW: no lock state is always removable, with or without a provider; the owner's held state refuses removal and
/// its OFF state (none) admits it. DENY: lock state with no provider keeping it, or another provider's or schema's
/// (routed by owner alone, never read), and malformed field-64 bytes.
#[test]
fn the_removal_gate_routes_field_64_by_its_owner() {
    assert!(removal_gate(None, &[]).is_ok());
    assert!(removal_gate(Some(&Locking), &[]).is_ok());
    let held = held_field64();
    assert_eq!(
        removal_gate(Some(&Locking), &held).unwrap_err().code(),
        nv_stx_errors::lk::LK_LEGAL_HOLD_ACTIVE
    );
    assert_eq!(legal_hold_of(Some(&Locking), &held).unwrap(), LegalHold::On);
    for p in [None, Some(&Aws { attachment: false } as &dyn VersionPolicy)] {
        assert_eq!(
            removal_gate(p, &held).unwrap_err().code(),
            err::ERR_FEATURE_NOT_INSTALLED
        );
    }
    assert_eq!(
        removal_gate(Some(&Down), &held).unwrap_err().code(),
        err::ERR_PROVIDER_UNAVAILABLE
    );
    let o = lock_owner();
    let foreign = ProviderAttachment::new(
        ProviderRef {
            package: nv_stx_types::id::PackageId::from_bytes([0x11; 16]).unwrap(),
            ..o.provider
        },
        o.schema,
        vec![0x01],
    )
    .unwrap()
    .to_cbe_vec();
    let other_schema = ProviderAttachment::new(o.provider, 2, vec![0x01])
        .unwrap()
        .to_cbe_vec();
    for f in [foreign, other_schema] {
        assert_eq!(
            removal_gate(Some(&Locking), &f).unwrap_err().code(),
            err::ERR_FEATURE_NOT_INSTALLED
        );
    }
    assert_eq!(
        removal_gate(Some(&Locking), &[0xA5; 4]).unwrap_err().code(),
        err::ERR_INTERNAL
    );
    // a write: ON gives exactly the held attachment, OFF removes it; only an Enabled bucket admits one
    assert_eq!(
        with_legal_hold(Some(&Locking), E, &[], LegalHold::On).unwrap(),
        held
    );
    assert!(
        with_legal_hold(Some(&Locking), E, &held, LegalHold::Off)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        with_legal_hold(Some(&Locking), U, &[], LegalHold::On)
            .unwrap_err()
            .code(),
        nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED
    );
}

/// A bound provider that cannot decide now.
#[derive(Debug)]
pub(crate) struct Down;

impl VersionPolicy for Down {
    fn on_publish(&self, _: Versioning) -> PublishDisposition {
        UNVERSIONED_PUBLISH
    }
    fn on_delete(&self, _: Versioning) -> DeleteDisposition {
        DeleteDisposition::RemoveCurrent
    }
    fn writes_attachment(&self) -> bool {
        false
    }
    fn available(&self) -> bool {
        false
    }
}

const U: i32 = Versioning::Unversioned as i32;
const E: i32 = Versioning::Enabled as i32;
const S: i32 = Versioning::Suspended as i32;

/// DENY: a bound provider that cannot decide refuses every state, Unversioned included, with 503, never its own
/// default answer (another node's provider may be changing the bucket's state).
#[test]
fn an_unavailable_provider_refuses_every_publication_and_delete() {
    for s in [U, E, S] {
        assert_eq!(
            publish_disposition(Some(&Down), s).unwrap_err().code(),
            err::ERR_PROVIDER_UNAVAILABLE
        );
        assert_eq!(
            delete_disposition(Some(&Down), s).unwrap_err().code(),
            err::ERR_PROVIDER_UNAVAILABLE
        );
    }
}

/// Fail closed (XO): with no provider, a non-Unversioned record answers 501, never a default; Unversioned keeps
/// today's row. A state no record may hold is internal.
#[test]
fn with_no_provider_only_an_unversioned_bucket_is_served() {
    assert_eq!(publish_disposition(None, U).unwrap(), UNVERSIONED_PUBLISH);
    assert_eq!(
        delete_disposition(None, U).unwrap(),
        DeleteDisposition::RemoveCurrent
    );
    for s in [E, S] {
        assert_eq!(
            publish_disposition(None, s).unwrap_err().code(),
            err::ERR_FEATURE_NOT_INSTALLED
        );
        assert_eq!(
            delete_disposition(None, s).unwrap_err().code(),
            err::ERR_FEATURE_NOT_INSTALLED
        );
    }
    for bad in [0, 4, -1] {
        assert_eq!(
            publish_disposition(None, bad).unwrap_err().code(),
            err::ERR_INTERNAL
        );
        let p = Aws { attachment: false };
        assert_eq!(
            delete_disposition(Some(&p), bad).unwrap_err().code(),
            err::ERR_INTERNAL
        );
    }
}

/// A bound provider decides every state, Unversioned included.
#[test]
fn a_bound_provider_decides() {
    let p = Aws { attachment: false };
    assert_eq!(
        publish_disposition(Some(&p), E).unwrap().version,
        PublicVersion::Versioned
    );
    assert_eq!(
        publish_disposition(Some(&p), S).unwrap().supersede,
        Supersede::NullOnly
    );
    assert_eq!(
        delete_disposition(Some(&p), E).unwrap(),
        DeleteDisposition::Marker(PublicVersion::Versioned)
    );
    assert_eq!(
        delete_disposition(Some(&p), U).unwrap(),
        DeleteDisposition::RemoveCurrent
    );
}

/// nv-stx5's field-64 ruling, both directions. DENY: a provider that declares an attachment is refused (no kernel
/// path writes one: never "declared, none written"), and so is an attachment written with no declaration. ALLOW: a
/// versioning-only provider with field 64 absent, and a declaring one with it present.
#[test]
fn field_64_is_present_exactly_when_declared() {
    let declaring = Aws { attachment: true };
    assert_eq!(
        publish_disposition(Some(&declaring), E).unwrap_err().code(),
        err::ERR_INTERNAL
    );
    assert_eq!(
        delete_disposition(Some(&declaring), E).unwrap_err().code(),
        err::ERR_INTERNAL
    );
    assert_eq!(
        check_attachment(true, &[]).unwrap_err().code(),
        err::ERR_INTERNAL
    );
    assert_eq!(
        check_attachment(false, &[1]).unwrap_err().code(),
        err::ERR_INTERNAL
    );
    assert!(check_attachment(false, &[]).is_ok());
    assert!(check_attachment(true, &[1]).is_ok());
}
