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
