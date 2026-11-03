//! `version-protection.v1`: the per-version Object Lock state SEAM-03 ObjectVersion `protection` (field 64) stores
//! verbatim (SEAM-06 §3.14.1 "Encoding", 0.5; SEAM-03 R5).
//!
//! DM-CBE/1 (SEAM-02 §3.16), struct code `0x0601`, schema version 1, then: `retention`, `legal_hold`,
//! `protection_generation`, `published_under`, `bucket_lock_config_generation`. A version with no Object Lock, and a
//! delete marker, both carry [`VersionProtection::no_lock`]. Construction and decoding apply the same rules
//! (INV-LK-52), so a value that decodes is a value that could have been built, and no field is ever defaulted.

use nv_stx_types::DomainError;
use nv_stx_types::canon::{Cbe, Reader, StructCode, Writer};
use nv_stx_types::generation::{
    BucketLockConfigGeneration, FencingCounter, NamespaceEpoch, ProtectionGeneration,
    WriterFenceRef,
};
use nv_stx_types::id::LockSessionId;

use crate::time::UnixMillis;

/// The `version-protection.v1` struct code (SEAM-06 block `0x06xx`; SEAM-02 §3.16a registry).
pub const VERSION_PROTECTION_CODE: u16 = 0x0601;
/// Its schema version.
pub const VERSION_PROTECTION_VERSION: u16 = 1;
/// SEAM-03 R5: the stored bytes are at most 1,024.
pub const VERSION_PROTECTION_MAX_BYTES: usize = 1024;

/// S3 Object Lock retention mode (`u8` on the wire).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RetentionMode {
    /// 1.
    Governance,
    /// 2.
    Compliance,
}

/// Where a version's retention came from (`u8` tag on the wire).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RetentionSource {
    /// 1, then the bucket's lock-configuration generation the default came from.
    BucketDefault(BucketLockConfigGeneration),
    /// 2: set explicitly on the request.
    Explicit,
}

/// Retention of one version: absolute, so restore never restarts a timer (MVP §7 L540, L556).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Retention {
    /// The mode.
    pub mode: RetentionMode,
    /// The absolute retain-until instant.
    pub retain_until: UnixMillis,
    /// The source.
    pub source: RetentionSource,
}

/// The last legal-hold change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LegalHoldChange {
    /// When it changed.
    pub changed_at: UnixMillis,
    /// The SEAM-18 `AuditRef` of the change, carried opaquely.
    pub change_audit_ref: [u8; 16],
}

/// Legal hold: no expiry (MVP §7 L546).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LegalHold {
    /// `true` is `On` (2), `false` is `Off` (1).
    pub on: bool,
    /// The last change; required while `on`.
    pub last_change: Option<LegalHoldChange>,
}

/// The `version-protection.v1` value. Built only through [`VersionProtection::new`] or a decode, both of which
/// apply every rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VersionProtection {
    retention: Option<Retention>,
    legal_hold: LegalHold,
    protection_generation: ProtectionGeneration,
    published_under: Option<WriterFenceRef>,
    bucket_lock_config_generation: Option<BucketLockConfigGeneration>,
}

impl VersionProtection {
    /// A value from its parts.
    ///
    /// # Errors
    /// `MalformedEncoding` when legal hold is on without its last change, or when a bucket-default retention's
    /// configuration generation is not the value's `bucket_lock_config_generation`.
    // SEAM-06 INV-LK-52: one rule set for construction and decode; nothing is defaulted
    pub fn new(
        retention: Option<Retention>,
        legal_hold: LegalHold,
        protection_generation: ProtectionGeneration,
        published_under: Option<WriterFenceRef>,
        bucket_lock_config_generation: Option<BucketLockConfigGeneration>,
    ) -> Result<Self, DomainError> {
        if legal_hold.on && legal_hold.last_change.is_none() {
            return Err(DomainError::MalformedEncoding);
        }
        if let Some(Retention {
            source: RetentionSource::BucketDefault(g),
            ..
        }) = retention
            && bucket_lock_config_generation != Some(g)
        {
            return Err(DomainError::MalformedEncoding);
        }
        Ok(Self {
            retention,
            legal_hold,
            protection_generation,
            published_under,
            bucket_lock_config_generation,
        })
    }

    /// The value of a version published without Object Lock, and of a delete marker (SEAM-03 R5's two named cases):
    /// no retention, legal hold off and never changed, protection generation 1, and the writer fence the
    /// publication held, if any.
    pub fn no_lock(published_under: Option<WriterFenceRef>) -> Self {
        Self {
            retention: None,
            legal_hold: LegalHold {
                on: false,
                last_change: None,
            },
            protection_generation: ProtectionGeneration::FIRST,
            published_under,
            bucket_lock_config_generation: None,
        }
    }

    /// The retention.
    pub fn retention(&self) -> Option<&Retention> {
        self.retention.as_ref()
    }
    /// The legal hold.
    pub fn legal_hold(&self) -> &LegalHold {
        &self.legal_hold
    }
    /// The protection generation.
    pub fn protection_generation(&self) -> ProtectionGeneration {
        self.protection_generation
    }
    /// The writer fence of the publication.
    pub fn published_under(&self) -> Option<&WriterFenceRef> {
        self.published_under.as_ref()
    }
    /// The bucket lock-configuration generation applied at publication.
    pub fn bucket_lock_config_generation(&self) -> Option<BucketLockConfigGeneration> {
        self.bucket_lock_config_generation
    }
}

fn code() -> StructCode {
    // 0x0601 is a valid SEAM-06 struct code (high byte spells seam 6, low byte non-zero); the fallback is unreachable
    StructCode::new(VERSION_PROTECTION_CODE).unwrap_or_else(|_| unreachable_code())
}

#[allow(
    clippy::panic,
    reason = "const-validated code: StructCode::new(0x0601) cannot fail"
)]
fn unreachable_code() -> StructCode {
    panic!("VERSION_PROTECTION_CODE is a valid struct code")
}

fn write_fence(w: &mut Writer, f: &WriterFenceRef) {
    w.raw(&f.identity_digest);
    f.fencing_counter.encode(w);
    f.session.encode(w);
    f.namespace_epoch.encode(w);
}

fn read_fence(r: &mut Reader<'_>) -> Result<WriterFenceRef, DomainError> {
    Ok(WriterFenceRef {
        identity_digest: r.array::<32>()?,
        fencing_counter: FencingCounter::decode(r)?,
        session: LockSessionId::decode(r)?,
        namespace_epoch: NamespaceEpoch::decode(r)?,
    })
}

fn tag(r: &mut Reader<'_>) -> Result<bool, DomainError> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(DomainError::MalformedEncoding),
    }
}

impl Cbe for VersionProtection {
    fn encode(&self, w: &mut Writer) {
        w.struct_header(code(), VERSION_PROTECTION_VERSION);
        match &self.retention {
            None => w.u8(0),
            Some(ret) => {
                w.u8(1);
                w.u8(match ret.mode {
                    RetentionMode::Governance => 1,
                    RetentionMode::Compliance => 2,
                });
                ret.retain_until.encode(w);
                match ret.source {
                    RetentionSource::BucketDefault(g) => {
                        w.u8(1);
                        g.encode(w);
                    }
                    RetentionSource::Explicit => w.u8(2),
                }
            }
        }
        w.u8(if self.legal_hold.on { 2 } else { 1 });
        match &self.legal_hold.last_change {
            None => w.u8(0),
            Some(c) => {
                w.u8(1);
                c.changed_at.encode(w);
                w.raw(&c.change_audit_ref);
            }
        }
        self.protection_generation.encode(w);
        match &self.published_under {
            None => w.u8(0),
            Some(f) => {
                w.u8(1);
                write_fence(w, f);
            }
        }
        w.option(self.bucket_lock_config_generation.as_ref());
    }

    // SEAM-06 INV-LK-52: an unknown code, a zero generation or ID, a broken rule or a wrong struct header is refused,
    // never defaulted or skipped
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        if r.struct_header(code())? != VERSION_PROTECTION_VERSION {
            return Err(DomainError::UnsupportedSchema);
        }
        let retention = if tag(r)? {
            let mode = match r.u8()? {
                1 => RetentionMode::Governance,
                2 => RetentionMode::Compliance,
                _ => return Err(DomainError::MalformedEncoding),
            };
            let retain_until = UnixMillis::decode(r)?;
            let source = match r.u8()? {
                1 => RetentionSource::BucketDefault(BucketLockConfigGeneration::decode(r)?),
                2 => RetentionSource::Explicit,
                _ => return Err(DomainError::MalformedEncoding),
            };
            Some(Retention {
                mode,
                retain_until,
                source,
            })
        } else {
            None
        };
        let on = match r.u8()? {
            1 => false,
            2 => true,
            _ => return Err(DomainError::MalformedEncoding),
        };
        let last_change = if tag(r)? {
            Some(LegalHoldChange {
                changed_at: UnixMillis::decode(r)?,
                change_audit_ref: r.array::<16>()?,
            })
        } else {
            None
        };
        let protection_generation = ProtectionGeneration::decode(r)?;
        let published_under = if tag(r)? { Some(read_fence(r)?) } else { None };
        let bucket_lock_config_generation = r.option::<BucketLockConfigGeneration>()?;
        Self::new(
            retention,
            LegalHold { on, last_change },
            protection_generation,
            published_under,
            bucket_lock_config_generation,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEAM-03 R5's two named cases are the 17 bytes `0601 0001 00 01 00 0000000000000001 00 00`.
    #[test]
    fn no_lock_is_the_r5_golden_value() {
        let b = VersionProtection::no_lock(None).to_cbe_vec();
        assert_eq!(
            b,
            [
                0x06, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 1, 0x00, 0x00
            ]
        );
        assert!(b.len() <= VERSION_PROTECTION_MAX_BYTES);
    }
}
