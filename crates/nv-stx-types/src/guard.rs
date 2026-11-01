//! Policy guard keys (SEAM-02 §3.13b, 0.7): `PolicyGuardKey` and `PolicyGuardSet`, declared here with their DM-CBE
//! form so that `nv-stx-metadata` names them without an edge to `nv-stx-auth` (SEAM-03 OD-MD-25 (a)). SEAM-14 §3.12
//! owns the guard kinds, their semantics, the stripe function and the digest; `nv-stx-auth::guard` re-exports these
//! types and computes the digest over [`PolicyGuardSet`]'s DM-CBE bytes.

use core::num::NonZeroU64;

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;
use crate::id::{BucketId, CredentialId, PrincipalId, TenantId};
use crate::name::FolderPrefix;

/// The most pairs a `PolicyGuardSet` holds (SEAM-02 §3.13b). A decision lists the namespace stripe, the bucket, each
/// explicit ancestor folder, the credential and the mirrors, far below this bound.
pub const MAX_POLICY_GUARDS: usize = 1024;

/// One guard of SEAM-14's §3.12 table, without the namespace: a set belongs to one namespace-scoped decision or one
/// administrative-domain transaction, whose scope is the namespace or domain (SEAM-03 INV-MD-04). DM-CBE: the 2-byte
/// variant code of SEAM-02 §3.13b, then the payload. `Ord` is the order of the encoded bytes.
// SEAM-03 OD-MD-25: declared in nv-stx-types with its DM-CBE form; SEAM-14 owns what each kind means
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PolicyGuardKey {
    /// `0x0001`: one namespace policy stripe (SEAM-14 checks `stripe < K`).
    NsPolicy {
        /// The stripe index.
        stripe: u16,
    },
    /// `0x0002`: a bucket's policy generation.
    BucketPolicy {
        /// The bucket.
        bucket: BucketId,
    },
    /// `0x0003`: one explicit folder security record.
    Folder {
        /// The bucket.
        bucket: BucketId,
        /// The folder's exact prefix.
        prefix: FolderPrefix,
    },
    /// `0x0004`: an S3 credential record.
    Credential {
        /// The credential.
        credential: CredentialId,
    },
    /// `0x0005`: the namespace mirror of a principal's state generation.
    PrincipalMirror {
        /// The principal.
        principal: PrincipalId,
    },
    /// `0x0006`: the namespace mirror of the tenant policy generation.
    TenantMirror,
    /// `0x0007`: the namespace mirror of the system policy generation (reserved: no v1 emitter).
    SystemMirror,
    /// `0x0008`: an administrative principal record.
    Principal {
        /// The principal.
        principal: PrincipalId,
    },
    /// `0x0009`: an administrative tenant policy generation.
    Tenant {
        /// The tenant.
        tenant: TenantId,
    },
    /// `0x000A`: the administrative system policy generation.
    System,
}

impl PolicyGuardKey {
    /// The SEAM-02 §3.13b variant code.
    pub const fn code(&self) -> u16 {
        match self {
            Self::NsPolicy { .. } => 0x0001,
            Self::BucketPolicy { .. } => 0x0002,
            Self::Folder { .. } => 0x0003,
            Self::Credential { .. } => 0x0004,
            Self::PrincipalMirror { .. } => 0x0005,
            Self::TenantMirror => 0x0006,
            Self::SystemMirror => 0x0007,
            Self::Principal { .. } => 0x0008,
            Self::Tenant { .. } => 0x0009,
            Self::System => 0x000A,
        }
    }
}

impl PartialOrd for PolicyGuardKey {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for PolicyGuardKey {
    /// The order of the DM-CBE bytes, the order of a set (SEAM-02 §3.16).
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.to_cbe_vec().cmp(&other.to_cbe_vec())
    }
}

impl Cbe for PolicyGuardKey {
    fn encode(&self, w: &mut Writer) {
        w.u16(self.code());
        match self {
            Self::NsPolicy { stripe } => w.u16(*stripe),
            Self::BucketPolicy { bucket } => bucket.encode(w),
            Self::Folder { bucket, prefix } => {
                bucket.encode(w);
                prefix.encode(w);
            }
            Self::Credential { credential } => credential.encode(w),
            Self::PrincipalMirror { principal } | Self::Principal { principal } => {
                principal.encode(w)
            }
            Self::Tenant { tenant } => tenant.encode(w),
            Self::TenantMirror | Self::SystemMirror | Self::System => {}
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(match r.u16()? {
            0x0001 => Self::NsPolicy { stripe: r.u16()? },
            0x0002 => Self::BucketPolicy {
                bucket: BucketId::decode(r)?,
            },
            0x0003 => Self::Folder {
                bucket: BucketId::decode(r)?,
                prefix: FolderPrefix::decode(r)?,
            },
            0x0004 => Self::Credential {
                credential: CredentialId::decode(r)?,
            },
            0x0005 => Self::PrincipalMirror {
                principal: PrincipalId::decode(r)?,
            },
            0x0006 => Self::TenantMirror,
            0x0007 => Self::SystemMirror,
            0x0008 => Self::Principal {
                principal: PrincipalId::decode(r)?,
            },
            0x0009 => Self::Tenant {
                tenant: TenantId::decode(r)?,
            },
            0x000A => Self::System,
            // An unknown variant (§3.13b) is rejected, never mapped to a neighbour or a default guard
            _ => return Err(DomainError::MalformedEncoding),
        })
    }
}

/// One `(key, generation)` pair of a [`PolicyGuardSet`]: the key then the generation u64 (SEAM-02 §3.13b).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Pair(PolicyGuardKey, NonZeroU64);

impl Cbe for Pair {
    fn encode(&self, w: &mut Writer) {
        self.0.encode(w);
        w.u64(self.1.get());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        let key = PolicyGuardKey::decode(r)?;
        let generation = NonZeroU64::new(r.u64()?).ok_or(DomainError::MalformedEncoding)?;
        Ok(Self(key, generation))
    }
}

/// The policy records a decision read, as `(key, generation)` pairs: sorted by their DM-CBE bytes, one generation per
/// key, non-zero generations, at most [`MAX_POLICY_GUARDS`] pairs (SEAM-02 §3.13b; semantics SEAM-14 §3.12).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PolicyGuardSet(Vec<Pair>);

impl PolicyGuardSet {
    /// A set from pairs in any order.
    ///
    /// # Errors
    /// `MalformedEncoding` when a key appears twice (even with different generations) or there are more than
    /// [`MAX_POLICY_GUARDS`] pairs.
    pub fn new(pairs: Vec<(PolicyGuardKey, NonZeroU64)>) -> Result<Self, DomainError> {
        // SEAM-02 INV-DM-21: the size is bounded and checked, never truncated
        if pairs.len() > MAX_POLICY_GUARDS {
            return Err(DomainError::MalformedEncoding);
        }
        let mut v: Vec<(Vec<u8>, Pair)> = pairs
            .into_iter()
            .map(|(k, g)| {
                let p = Pair(k, g);
                (p.to_cbe_vec(), p)
            })
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        let set = Self(v.into_iter().map(|(_, p)| p).collect());
        set.check_one_generation_per_key()?;
        Ok(set)
    }

    /// The pairs in canonical order.
    pub fn pairs(&self) -> impl Iterator<Item = (&PolicyGuardKey, NonZeroU64)> {
        self.0.iter().map(|p| (&p.0, p.1))
    }

    /// The number of pairs.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// A key whose pairs sort next to each other (the key's bytes prefix the pair's) must not repeat.
    fn check_one_generation_per_key(&self) -> Result<(), DomainError> {
        // One guard has one generation in a decision (SEAM-14 §3.12); two would let a set claim both
        if self.0.windows(2).any(|w| match w {
            [a, b] => a.0 == b.0,
            _ => false,
        }) {
            return Err(DomainError::MalformedEncoding);
        }
        Ok(())
    }
}

impl Cbe for PolicyGuardSet {
    /// The SEAM-02 §3.16 set form: a 4-byte count, then the pairs sorted by their own bytes.
    fn encode(&self, w: &mut Writer) {
        // Pairs are unique and at most MAX_POLICY_GUARDS by construction, so `set` cannot fail.
        let _ = w.set(self.0.iter());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        // `Reader::set` refuses unsorted or duplicate pairs and a count the bytes cannot hold
        let pairs: Vec<Pair> = r.set()?;
        if pairs.len() > MAX_POLICY_GUARDS {
            return Err(DomainError::MalformedEncoding);
        }
        let set = Self(pairs);
        set.check_one_generation_per_key()?;
        Ok(set)
    }
}
