//! Request-context parts (SEAM-02 §3.13). This slice (0.10) has `BucketContext` and its `BucketEncryptionSummary`,
//! the bucket view SEAM-03 §3.16 returns in `PolicyStateAnswer.bucket`; 0.16 adds `RequestContext`, 0.22
//! `CapabilityBinding`, and 0.24 `ContextClaim`, the context's DM-CBE wire form (struct code `0x0202`).

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;
use crate::generation::{BucketGeneration, PipelineGeneration};
use crate::id::{BucketEncryptionProfileId, BucketId, SecurityDomainId};
use crate::profile::{CodecSelection, DedupSelection, Selection};
use crate::repr::ReprTag;

/// A bucket payload suite (SEAM-02 §3.13, 0.10): `aes-256-gcm` or third-party 0x0280-0x02FF, never `none` or the
/// backup-segment suite. The field is private, so the only way to hold one is [`PayloadSuite::new`] or a decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PayloadSuite(ReprTag);

impl PayloadSuite {
    /// # Errors
    /// `UnknownRepresentation` unless `suite` is a bucket payload suite (SEAM-02 INV-DM-43).
    pub fn new(suite: ReprTag) -> Result<Self, DomainError> {
        Ok(Self(suite.admitted_by(ReprTag::is_payload_suite)?))
    }
    /// The suite's tag.
    pub fn tag(self) -> ReprTag {
        self.0
    }
}

/// The bucket's encryption mode as nv-stx-lb may see it (SEAM-02 §3.13, 0.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EncryptionSummary {
    /// The bucket's profile is explicit `none`.
    None,
    /// Encrypted with this payload suite.
    Encrypted {
        /// The payload suite; checked, so it is never `none` or the backup-segment suite.
        suite: PayloadSuite,
    },
}

impl EncryptionSummary {
    /// # Errors
    /// `UnknownRepresentation` unless `suite` is a bucket payload suite (SEAM-02 INV-DM-43).
    pub fn encrypted(suite: ReprTag) -> Result<Self, DomainError> {
        Ok(Self::Encrypted {
            suite: PayloadSuite::new(suite)?,
        })
    }
}

impl Cbe for EncryptionSummary {
    /// `0x0001` `None`; `0x0002` `Encrypted` then the suite; no struct header (SEAM-02 §3.16, 0.10).
    fn encode(&self, w: &mut Writer) {
        match self {
            Self::None => w.u16(0x0001),
            Self::Encrypted { suite } => {
                w.u16(0x0002);
                suite.tag().encode(w);
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        // SEAM-02 INV-DM-43: the decoded suite passes the same admission as construction
        match r.u16()? {
            0x0001 => Ok(Self::None),
            0x0002 => Self::encrypted(ReprTag::decode(r)?),
            _ => Err(DomainError::MalformedEncoding),
        }
    }
}

/// The LB-visible projection of a bucket's `BucketEncryptionProfile` (SEAM-02 §3.13, 0.10). It carries no
/// provider, settings, key-authority or envelope field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BucketEncryptionSummary {
    /// The bucket's encryption-profile record.
    pub id: BucketEncryptionProfileId,
    /// `None` or the payload suite.
    pub mode: EncryptionSummary,
    /// The security domain (present for both modes).
    pub security_domain: SecurityDomainId,
}

impl Cbe for BucketEncryptionSummary {
    /// `id` 16, `mode`, `security_domain` 16; no struct header (SEAM-02 §3.16, 0.10).
    fn encode(&self, w: &mut Writer) {
        self.id.encode(w);
        self.mode.encode(w);
        self.security_domain.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            id: BucketEncryptionProfileId::decode(r)?,
            mode: EncryptionSummary::decode(r)?,
            security_domain: SecurityDomainId::decode(r)?,
        })
    }
}

/// What the LB and storage see of a bucket for one request (SEAM-02 §3.13, 0.10).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BucketContext {
    /// The bucket.
    pub bucket: BucketId,
    /// Its generation.
    pub bucket_generation: BucketGeneration,
    /// Its pinned transform pipeline generation.
    pub pipeline_generation: PipelineGeneration,
    /// Deduplication: `None` means CP-014 raw framing, no content lookup.
    pub deduplication: Selection<DedupSelection>,
    /// Compression: `None` means uncompressed records.
    pub compression: Selection<CodecSelection>,
    /// The encryption summary.
    pub encryption: BucketEncryptionSummary,
}

impl Cbe for BucketContext {
    /// The §3.13 field order, embedded with no struct header: 70 to 210 bytes (SEAM-02 §3.16, 0.10).
    fn encode(&self, w: &mut Writer) {
        self.bucket.encode(w);
        self.bucket_generation.encode(w);
        self.pipeline_generation.encode(w);
        self.deduplication.encode(w);
        self.compression.encode(w);
        self.encryption.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            bucket: BucketId::decode(r)?,
            bucket_generation: BucketGeneration::decode(r)?,
            pipeline_generation: PipelineGeneration::decode(r)?,
            deduplication: Selection::decode(r)?,
            compression: Selection::decode(r)?,
            encryption: BucketEncryptionSummary::decode(r)?,
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The trusted RequestContext (SEAM-02 §3.13, 0.16). It has no decoder: what crosses a process is its `ContextClaim`
// (0.24, at the end of this file), which the receiving kernel re-validates and never converts.
// ---------------------------------------------------------------------------------------------------------------

use crate::canon::StructCode;
use crate::generation::{
    AdmissionGeneration, BindingGeneration, EndpointGeneration, FencingCounter, NamespaceEpoch,
    PlacementGeneration, PolicyGeneration, ProviderProfileGeneration, WriterFenceRef,
};
use crate::handle::ByteRange;
use crate::id::{AdmissionId, BindingId, EndpointId, InternalGenerationId, RequestId};
use crate::name::ObjectKey;
use crate::principal::PrincipalContext;
use crate::profile::NamespaceProfileRef;
use crate::scope::NamespaceScope;
use crate::topology::ServiceInstanceRef;
use crate::version::{
    ObjectIdentity, ObjectVersionIdentity, PublicVersionSelector, ResolvedVersion,
};

/// The storage format version the request runs under; values are owned by SEAM-04 (PF).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StorageFormatVersion(pub u16);

/// The operation code; the registry is owned by SEAM-07 (data) and SEAM-17 (management).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OperationCode(pub u16);

/// The access class of the operation (SEAM-02 §3.13). SEAM-02 defines no order between classes, so narrowing keeps the
/// class unchanged: a different class is widening.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccessClass {
    /// Read object data or metadata.
    Read,
    /// Write or publish.
    Write,
    /// Delete.
    Delete,
    /// List.
    List,
    /// Administration.
    Admin,
    /// Lock control.
    LockControl,
}

/// The namespace endpoint a request arrived on (SEAM-12 §3.8). The only type named `EndpointBinding`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EndpointBinding {
    /// The endpoint.
    pub endpoint: EndpointId,
    /// Its generation.
    pub generation: EndpointGeneration,
}

/// The object a request targets: as named by the request, or after the kernel's resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectTarget {
    /// The exact key and the version selector from the request.
    Unresolved {
        /// The exact key.
        key: ObjectKey,
        /// The version selector.
        selector: PublicVersionSelector,
    },
    /// One resolved version, which the whole response binds to, with the request's selector kept (0.33, SEAM-14
    /// OD-AUZ-34 (a)): a DELETE without a `versionId` (`Current`) and a version DELETE that binds the same version are
    /// told apart by it, never by the version.
    Resolved {
        /// The request's version selector, carried over from the unresolved target by `with_resolved`.
        selector: PublicVersionSelector,
        /// The resolved version.
        version: ResolvedVersion,
    },
}

/// The fencing references pinned for the request (SEAM-02 §3.13; meaning SEAM-06, SEAM-11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FencingRef {
    /// The namespace epoch at admission.
    pub namespace_epoch: NamespaceEpoch,
    /// The writer fence, when the operation holds a writer lock.
    pub writer: Option<WriterFenceRef>,
    /// The placement generation, when one is pinned.
    pub placement: Option<PlacementGeneration>,
}

/// The admission the issuing service runs under (SEAM-02 §3.13; SEAM-13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmissionRef {
    /// The admission decision.
    pub admission: AdmissionId,
    /// Its generation.
    pub generation: AdmissionGeneration,
    /// The admitted service instance.
    pub service: ServiceInstanceRef,
}

/// The reserved authenticated extension context (SEAM-02 §3.13; [ARCH] CONF §1.3 L74). Present from the first
/// implementation and empty in this slice: entries, their key rule and the 4,096-byte bound arrive with the context
/// encoding, so nothing can be carried that is not also covered by its MAC/AAD.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ExtensionContext {
    _reserved: (),
}

impl ExtensionContext {
    /// The empty context.
    pub const fn empty() -> Self {
        Self { _reserved: () }
    }

    /// Whether it carries no entry (always, in this slice).
    pub const fn is_empty(&self) -> bool {
        true
    }
}

impl Cbe for OperationCode {
    /// The code as u16 (SEAM-02 §3.16; 0.22). The registry and its validity are SEAM-07's and SEAM-17's.
    fn encode(&self, w: &mut Writer) {
        w.u16(self.0);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self(r.u16()?))
    }
}

impl Cbe for AdmissionRef {
    /// `admission` (16), `generation` (u64), then `service` as `ServiceInstanceRef`; no struct header (§3.16; 0.22).
    fn encode(&self, w: &mut Writer) {
        self.admission.encode(w);
        self.generation.encode(w);
        self.service.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            admission: AdmissionId::decode(r)?,
            generation: AdmissionGeneration::decode(r)?,
            service: ServiceInstanceRef::decode(r)?,
        })
    }
}

impl Cbe for ExtensionContext {
    /// A 4-byte entry count (SEAM-02 §3.16 map rule; 0.22). The type holds no entries in this version, so only a
    /// count of 0 decodes.
    fn encode(&self, w: &mut Writer) {
        w.u32(0);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        // SEAM-02 INV-DM-10: an entry this version cannot carry under a MAC is refused, never skipped
        match r.u32()? {
            0 => Ok(Self::empty()),
            _ => Err(DomainError::MalformedEncoding),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// CapabilityBinding (SEAM-02 §3.13, 0.22; D36 D4a): the DM fields a SEAM-14 scoped capability is bound to.
// ---------------------------------------------------------------------------------------------------------------

/// DM-CBE struct code of `CapabilityBinding v1` (SEAM-02 §3.16a).
pub const CAPABILITY_BINDING_CODE: u16 = 0x0201;
/// Schema version of `CapabilityBinding` (SEAM-02 §3.16).
pub const CAPABILITY_BINDING_VERSION: u16 = 1;

fn capability_binding_code() -> StructCode {
    // 0x0201 is a valid SEAM-02 struct code (high byte spells seam 2, low byte non-zero); the fallback is unreachable
    StructCode::new(CAPABILITY_BINDING_CODE).unwrap_or_else(|_| unreachable_code())
}

#[allow(
    clippy::panic,
    reason = "const-validated code: StructCode::new(0x0201) cannot fail"
)]
fn unreachable_code() -> StructCode {
    panic!("CAPABILITY_BINDING_CODE is a valid struct code")
}

/// The generation a capability binding names (SEAM-02 §3.13, B3). On the wire it is the 16 generation bytes; the
/// all-zero value, which is never an [`InternalGenerationId`], is [`BoundGeneration::UnresolvedCurrent`], and only an
/// `ObjectRead` body may carry it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BoundGeneration {
    /// The object's current version, which the holder resolves once and pins for the whole response.
    UnresolvedCurrent,
    /// That exact version.
    Resolved(InternalGenerationId),
}

impl From<InternalGenerationId> for BoundGeneration {
    fn from(g: InternalGenerationId) -> Self {
        Self::Resolved(g)
    }
}

impl BoundGeneration {
    fn encode(&self, w: &mut Writer) {
        match self {
            Self::UnresolvedCurrent => w.raw(&[0u8; 16]),
            Self::Resolved(g) => g.encode(w),
        }
    }
}

/// The DM fields a scoped capability binds (SEAM-02 §3.13; [ARCH] MVP §9 L613): the exact object version, the byte
/// range, the operation, the worker, the writer fence where relevant, the provider profile, the plugin binding and the
/// policy generation. Built only by nv-stx-kernel (`new` behind `mint-ids`, sealed by `check-layers`; INV-DM-32).
///
/// **Encode only.** Bytes never become a `CapabilityBinding`: they decode to a [`CapabilityBindingClaim`], which a
/// holder compares with the binding its own kernel built ([`CapabilityBinding::is_claimed_by`]) and never converts.
///
/// ```compile_fail
/// // CT-DM-35: CapabilityBinding is not `Cbe`, so it has no decoder
/// fn needs_cbe<T: nv_stx_types::Cbe>() {}
/// needs_cbe::<nv_stx_types::context::CapabilityBinding>();
/// ```
///
/// The paired positive (same paths, so the failures above are the missing impls, not a typo): the claim is `Cbe`.
///
/// ```
/// fn needs_cbe<T: nv_stx_types::Cbe>() {}
/// needs_cbe::<nv_stx_types::context::CapabilityBindingClaim>();
/// needs_cbe::<nv_stx_types::version::ObjectIdentity>();
/// ```
///
/// ```compile_fail
/// // CT-DM-35: no conversion from a decoded claim into a binding
/// fn f(c: nv_stx_types::context::CapabilityBindingClaim) -> nv_stx_types::context::CapabilityBinding {
///     c.into()
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityBinding {
    object: ObjectIdentity,
    generation: BoundGeneration,
    range: ByteRange,
    operation: OperationCode,
    worker: ServiceInstanceRef,
    fence: Option<FencingCounter>,
    provider_profile: ProviderProfileGeneration,
    binding: Option<(BindingId, BindingGeneration)>,
    policy: PolicyGeneration,
}

impl CapabilityBinding {
    /// The kernel's constructor (OD-DM-17). `_seal` is the kernel's [`crate::MintToken`] (0.27).
    // SEAM-02 INV-DM-32: only the kernel builds a capability binding; the token is the seal
    #[cfg(feature = "mint-ids")]
    #[allow(
        clippy::too_many_arguments,
        reason = "the token, then the eight SEAM-02 §3.13 fields in their declared order"
    )]
    pub fn new(
        _seal: &crate::MintToken,
        version: ObjectVersionIdentity,
        range: ByteRange,
        operation: OperationCode,
        worker: ServiceInstanceRef,
        fence: Option<FencingCounter>,
        provider_profile: ProviderProfileGeneration,
        binding: Option<(BindingId, BindingGeneration)>,
        policy: PolicyGeneration,
    ) -> Self {
        Self {
            object: version.object().clone(),
            generation: BoundGeneration::Resolved(version.generation()),
            range,
            operation,
            worker,
            fence,
            provider_profile,
            binding,
            policy,
        }
    }

    /// The kernel's constructor for a read of the object's current version that the lb has not resolved (SEAM-02
    /// §3.13, B3): the generation is [`BoundGeneration::UnresolvedCurrent`] and the holder pins the one it resolves.
    /// The caller (the kernel issuer) restricts it to an `ObjectRead` GET of the current version or (S6.23 D2-3) a
    /// withdraw-only `ObjectDelete` DELETE of it; a holder accepts the unresolved form only in those two bodies
    /// ([`CapabilityBindingClaim::decode_object_read`]).
    // SEAM-02 INV-DM-32: only the kernel builds a capability binding; the token is the seal
    #[cfg(feature = "mint-ids")]
    #[allow(
        clippy::too_many_arguments,
        reason = "the token, then the SEAM-02 §3.13 fields in their declared order, the generation left unresolved"
    )]
    pub fn new_unresolved_read(
        _seal: &crate::MintToken,
        object: ObjectIdentity,
        range: ByteRange,
        operation: OperationCode,
        worker: ServiceInstanceRef,
        fence: Option<FencingCounter>,
        provider_profile: ProviderProfileGeneration,
        binding: Option<(BindingId, BindingGeneration)>,
        policy: PolicyGeneration,
    ) -> Self {
        Self {
            object,
            generation: BoundGeneration::UnresolvedCurrent,
            range,
            operation,
            worker,
            fence,
            provider_profile,
            binding,
            policy,
        }
    }

    /// The exact object.
    pub fn object(&self) -> &ObjectIdentity {
        &self.object
    }

    /// The bound generation: an exact version, or the current one for the holder to resolve.
    pub fn generation(&self) -> BoundGeneration {
        self.generation
    }

    /// The byte range.
    pub fn range(&self) -> ByteRange {
        self.range
    }

    /// The operation.
    pub fn operation(&self) -> OperationCode {
        self.operation
    }

    /// The worker the capability is for.
    pub fn worker(&self) -> ServiceInstanceRef {
        self.worker
    }

    /// The writer fence, for an operation under a SEAM-06 writer lock.
    pub fn fence(&self) -> Option<FencingCounter> {
        self.fence
    }

    /// The provider profile generation.
    pub fn provider_profile(&self) -> ProviderProfileGeneration {
        self.provider_profile
    }

    /// The plugin binding and its generation, when one applies.
    pub fn binding(&self) -> Option<(BindingId, BindingGeneration)> {
        self.binding
    }

    /// The policy generation.
    pub fn policy(&self) -> PolicyGeneration {
        self.policy
    }

    /// Appends the DM-CBE encoding: struct code `0x0201`, version 1, then the fields in declared order (SEAM-02
    /// §3.16). Byte-identical to the encoding of the claim a holder decodes from it.
    pub fn encode_cbe(&self, w: &mut Writer) {
        w.struct_header(capability_binding_code(), CAPABILITY_BINDING_VERSION);
        self.object.encode(w);
        self.generation.encode(w);
        encode_tail(
            w,
            self.range,
            self.operation,
            self.worker,
            self.fence,
            self.provider_profile,
            self.binding,
            self.policy,
        );
    }

    /// The canonical encoding as a new buffer.
    pub fn to_cbe_vec(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode_cbe(&mut w);
        w.into_bytes()
    }

    /// Whether `claim` names exactly this binding, field by field (the holder's check, SEAM-14 §3.15 step 5). A claim
    /// is compared, never converted (INV-DM-32).
    pub fn is_claimed_by(&self, claim: &CapabilityBindingClaim) -> bool {
        self.object == claim.object
            && self.generation == claim.generation
            && self.range == claim.range
            && self.operation == claim.operation
            && self.worker == claim.worker
            && self.fence == claim.fence
            && self.provider_profile == claim.provider_profile
            && self.binding == claim.binding
            && self.policy == claim.policy
    }
}

/// A `CapabilityBinding` as decoded from bytes (SEAM-02 §3.13, 0.22): the same fields as plain values, with the
/// object as an [`ObjectIdentity`] plus an [`InternalGenerationId`]. A claim authorizes nothing by itself: the holder
/// compares it with the binding its own kernel built ([`CapabilityBinding::is_claimed_by`]) and never converts it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityBindingClaim {
    /// The exact object.
    pub object: ObjectIdentity,
    /// The internal generation, or the current one unresolved (only ever decoded by
    /// [`CapabilityBindingClaim::decode_object_read`]).
    pub generation: BoundGeneration,
    /// The byte range.
    pub range: ByteRange,
    /// The operation.
    pub operation: OperationCode,
    /// The worker.
    pub worker: ServiceInstanceRef,
    /// The writer fence, when present.
    pub fence: Option<FencingCounter>,
    /// The provider profile generation.
    pub provider_profile: ProviderProfileGeneration,
    /// The plugin binding and its generation, when present.
    pub binding: Option<(BindingId, BindingGeneration)>,
    /// The policy generation.
    pub policy: PolicyGeneration,
}

#[allow(
    clippy::too_many_arguments,
    reason = "the seven fields after the version, shared by the binding and the claim encoders"
)]
fn encode_tail(
    w: &mut Writer,
    range: ByteRange,
    operation: OperationCode,
    worker: ServiceInstanceRef,
    fence: Option<FencingCounter>,
    provider_profile: ProviderProfileGeneration,
    binding: Option<(BindingId, BindingGeneration)>,
    policy: PolicyGeneration,
) {
    range.encode(w);
    operation.encode(w);
    worker.encode(w);
    w.option(fence.as_ref());
    provider_profile.encode(w);
    match binding {
        None => w.u8(0),
        Some((id, generation)) => {
            w.u8(1);
            id.encode(w);
            generation.encode(w);
        }
    }
    policy.encode(w);
}

impl Cbe for CapabilityBindingClaim {
    /// Struct code `0x0201`, version 1, then the fields in declared order; byte-identical to the binding it names.
    fn encode(&self, w: &mut Writer) {
        w.struct_header(capability_binding_code(), CAPABILITY_BINDING_VERSION);
        self.object.encode(w);
        self.generation.encode(w);
        encode_tail(
            w,
            self.range,
            self.operation,
            self.worker,
            self.fence,
            self.provider_profile,
            self.binding,
            self.policy,
        );
    }
    /// Refuses the all-zero generation (`InvalidId`), as every other context does; only
    /// [`CapabilityBindingClaim::decode_object_read`] accepts it.
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Self::decode_with(r, false)
    }
}

impl CapabilityBindingClaim {
    /// Decodes the claim of an `ObjectRead` capability body (SEAM-14 §3.15, B3): as [`Cbe::decode`], except that the
    /// all-zero generation decodes to [`BoundGeneration::UnresolvedCurrent`] before any [`InternalGenerationId`] is
    /// built. Only the holder's `ObjectRead` body decoder calls it, and (S6.23 D2-3) its `ObjectDelete` body decoder,
    /// whose unresolved form storage admits only to withdraw a key's given-up records, never to remove a head.
    pub fn decode_object_read(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Self::decode_with(r, true)
    }

    fn decode_with(r: &mut Reader<'_>, object_read: bool) -> Result<Self, DomainError> {
        if r.struct_header(capability_binding_code())? != CAPABILITY_BINDING_VERSION {
            return Err(DomainError::UnsupportedSchema);
        }
        let object = ObjectIdentity::decode(r)?;
        let raw: [u8; 16] = r.array()?;
        // SEAM-02 INV-DM-32: the all-zero generation is never an identity; it means "current, unresolved" only inside
        // an ObjectRead binding, and is mapped before from_bytes sees it (from_bytes keeps refusing it)
        let generation = if raw == [0u8; 16] {
            if !object_read {
                return Err(DomainError::InvalidId);
            }
            BoundGeneration::UnresolvedCurrent
        } else {
            BoundGeneration::Resolved(
                InternalGenerationId::from_bytes(raw).map_err(|_| DomainError::InvalidId)?,
            )
        };
        Ok(Self {
            object,
            generation,
            range: ByteRange::decode(r)?,
            operation: OperationCode::decode(r)?,
            worker: ServiceInstanceRef::decode(r)?,
            fence: r.option()?,
            provider_profile: ProviderProfileGeneration::decode(r)?,
            binding: match r.u8()? {
                0 => None,
                1 => Some((BindingId::decode(r)?, BindingGeneration::decode(r)?)),
                _ => return Err(DomainError::MalformedEncoding),
            },
            policy: PolicyGeneration::decode(r)?,
        })
    }
}

/// The trusted request context (SEAM-02 §3.13): immutable for the request's lifetime, derived only from authenticated
/// namespace authority (INV-DM-09), and only ever narrowed. Fields are private; the constructor is behind the
/// `mint-context` feature, which only nv-stx-kernel enables (INV-DM-32). Passed as `Arc<RequestContext>`.
///
/// It never contains SigV4 secrets, KMS credentials, connections, unrestricted URLs, key material, plaintext, ACL
/// grants or raw RDMA descriptors (SEAM-02 §3.13).
#[derive(Clone, Debug)]
pub struct RequestContext {
    request_id: RequestId,
    issuer: ServiceInstanceRef,
    scope: NamespaceScope,
    endpoint: Option<EndpointBinding>,
    profile: NamespaceProfileRef,
    policy_generation: PolicyGeneration,
    storage_format: StorageFormatVersion,
    principal: PrincipalContext,
    operation: OperationCode,
    access: AccessClass,
    bucket: Option<BucketContext>,
    object: Option<ObjectTarget>,
    authorized_range: Option<ByteRange>,
    fencing: FencingRef,
    admission: AdmissionRef,
    deadline: nv_stx_errors::Deadline,
    extensions: ExtensionContext,
}

/// Every field of a [`RequestContext`], for the kernel's constructor. Building one is harmless: only
/// [`RequestContext::mint`] (kernel-only) turns it into a context.
#[derive(Clone, Debug)]
pub struct RequestContextParts {
    /// The request.
    pub request_id: RequestId,
    /// Who minted it (node and role).
    pub issuer: ServiceInstanceRef,
    /// Tenant and namespace.
    pub scope: NamespaceScope,
    /// The endpoint it arrived on (S3: required; management: the target namespace's resolution).
    pub endpoint: Option<EndpointBinding>,
    /// The namespace profile.
    pub profile: NamespaceProfileRef,
    /// The policy generation.
    pub policy_generation: PolicyGeneration,
    /// The storage format version.
    pub storage_format: StorageFormatVersion,
    /// The authenticated principal.
    pub principal: PrincipalContext,
    /// The operation.
    pub operation: OperationCode,
    /// The access class.
    pub access: AccessClass,
    /// The bucket, for bucket-scoped operations.
    pub bucket: Option<BucketContext>,
    /// The object, for object-scoped operations.
    pub object: Option<ObjectTarget>,
    /// The authorized range, when ranged.
    pub authorized_range: Option<ByteRange>,
    /// Fencing references.
    pub fencing: FencingRef,
    /// The issuing service's admission.
    pub admission: AdmissionRef,
    /// The request deadline.
    pub deadline: nv_stx_errors::Deadline,
}

impl RequestContext {
    /// The kernel's constructor (INV-DM-32). Validation of the authority it comes from is the kernel's (INV-DM-09); here
    /// only the parts' own consistency: an object target needs a bucket.
    ///
    /// # Errors
    /// `ScopeMismatch` when an object is named without a bucket.
    // SEAM-02 INV-DM-32: only the kernel mints a context; the token is the seal (0.27)
    #[cfg(feature = "mint-context")]
    pub fn mint(_seal: &crate::MintToken, p: RequestContextParts) -> Result<Self, DomainError> {
        if p.object.is_some() && p.bucket.is_none() {
            return Err(DomainError::ScopeMismatch);
        }
        Ok(Self {
            request_id: p.request_id,
            issuer: p.issuer,
            scope: p.scope,
            endpoint: p.endpoint,
            profile: p.profile,
            policy_generation: p.policy_generation,
            storage_format: p.storage_format,
            principal: p.principal,
            operation: p.operation,
            access: p.access,
            bucket: p.bucket,
            object: p.object,
            authorized_range: p.authorized_range,
            fencing: p.fencing,
            admission: p.admission,
            deadline: p.deadline,
            extensions: ExtensionContext::empty(),
        })
    }

    /// The request.
    pub fn request_id(&self) -> RequestId {
        self.request_id
    }
    /// The minting service instance.
    pub fn issuer(&self) -> ServiceInstanceRef {
        self.issuer
    }
    /// Tenant and namespace.
    pub fn scope(&self) -> &NamespaceScope {
        &self.scope
    }
    /// The endpoint binding.
    pub fn endpoint(&self) -> Option<&EndpointBinding> {
        self.endpoint.as_ref()
    }
    /// The namespace profile.
    pub fn profile(&self) -> &NamespaceProfileRef {
        &self.profile
    }
    /// The policy generation.
    pub fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }
    /// The storage format version.
    pub fn storage_format(&self) -> StorageFormatVersion {
        self.storage_format
    }
    /// The authenticated principal.
    pub fn principal(&self) -> &PrincipalContext {
        &self.principal
    }
    /// The operation.
    pub fn operation(&self) -> OperationCode {
        self.operation
    }
    /// The access class.
    pub fn access(&self) -> AccessClass {
        self.access
    }
    /// The bucket context.
    pub fn bucket(&self) -> Option<&BucketContext> {
        self.bucket.as_ref()
    }
    /// The object target.
    pub fn object(&self) -> Option<&ObjectTarget> {
        self.object.as_ref()
    }
    /// Only after resolution: what capabilities, pins and hints bind to.
    pub fn object_version(&self) -> Option<&ObjectVersionIdentity> {
        match &self.object {
            Some(ObjectTarget::Resolved { version, .. }) => Some(version.identity()),
            _ => None,
        }
    }
    /// The request's version selector (`versionId` absent, `null` or a token), before and after resolution. It is
    /// what the request named, never the resolved version's public id (SEAM-02 0.33).
    pub fn selector(&self) -> Option<PublicVersionSelector> {
        match &self.object {
            Some(
                ObjectTarget::Unresolved { selector, .. } | ObjectTarget::Resolved { selector, .. },
            ) => Some(*selector),
            None => None,
        }
    }
    /// The authorized range.
    pub fn authorized_range(&self) -> Option<&ByteRange> {
        self.authorized_range.as_ref()
    }
    /// Fencing references.
    pub fn fencing(&self) -> &FencingRef {
        &self.fencing
    }
    /// The issuing service's admission.
    pub fn admission(&self) -> &AdmissionRef {
        &self.admission
    }
    /// The request deadline.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
    /// The extension context.
    pub fn extensions(&self) -> &ExtensionContext {
        &self.extensions
    }

    /// A narrower copy: a sub-range of the authorized range, and the same access class. Widening is impossible by
    /// construction (no setter) and refused here.
    ///
    /// # Errors
    /// `ContextWidening` for a range outside the current one, or a different access class (SEAM-02 defines no order of
    /// classes, so any change could widen).
    // SEAM-02 INV-DM-09: a context can only be narrowed
    pub fn narrowed(
        &self,
        range: Option<ByteRange>,
        access: Option<AccessClass>,
    ) -> Result<Self, DomainError> {
        let mut n = self.clone();
        if let Some(r) = range {
            if self
                .authorized_range
                .as_ref()
                .is_some_and(|cur| !r.is_within(cur))
            {
                return Err(DomainError::ContextWidening);
            }
            n.authorized_range = Some(r);
        }
        if access.is_some_and(|a| a != self.access) {
            return Err(DomainError::ContextWidening);
        }
        Ok(n)
    }

    /// The context bound to one resolved version: same scope, bucket and key, and a version the request's selector
    /// names, else refused. The selector is carried over unchanged (0.33).
    ///
    /// This is the one funnel that binds a version to a context while it has no production caller (SEAM-02 §3.13):
    /// a second one is a seam change.
    ///
    /// # Errors
    /// `ScopeMismatch` (concealed, INV-DM-18) when the version belongs to another namespace, bucket or key, when the
    /// selector does not name it (`Id(t)` needs `Versioned(t)`, `Null` needs `Null`; `Current` takes the kernel's
    /// current resolution), or when the context names no unresolved object; `ContextWidening` when the context is
    /// already resolved (checked first).
    // SEAM-02 INV-DM-18: a resolved version is checked against the context's own scope, bucket and exact key
    // SEAM-02 INV-DM-32: kernel-only; the token is the seal (0.27)
    #[cfg(feature = "mint-context")]
    pub fn with_resolved(
        mut self,
        _seal: &crate::MintToken,
        r: ResolvedVersion,
    ) -> Result<Self, DomainError> {
        // every check runs before `self.object` is replaced, so a refusal binds nothing
        let (key, selector) = match &self.object {
            Some(ObjectTarget::Unresolved { key, selector }) => (key, *selector),
            Some(ObjectTarget::Resolved { .. }) => return Err(DomainError::ContextWidening),
            None => return Err(DomainError::ScopeMismatch),
        };
        let o = r.identity().object();
        let same_bucket = self
            .bucket
            .as_ref()
            .is_some_and(|b| b.bucket == o.bucket.bucket);
        if o.bucket.ns != self.scope || !same_bucket || &o.key != key {
            return Err(DomainError::ScopeMismatch);
        }
        // SEAM-02 INV-DM-18: the selector must name the version it binds (concealed; no detail names the version)
        let names_it = match selector {
            PublicVersionSelector::Current => true,
            PublicVersionSelector::Null => *r.public() == crate::version::PublicVersionId::Null,
            PublicVersionSelector::Id(t) => {
                *r.public() == crate::version::PublicVersionId::Versioned(t)
            }
        };
        if !names_it {
            return Err(DomainError::ScopeMismatch);
        }
        self.object = Some(ObjectTarget::Resolved {
            selector,
            version: r,
        });
        Ok(self)
    }

    /// The context's wire form (SEAM-02 §3.13, 0.24): every field as a plain value except `deadline`, which is
    /// process-local and never crosses the wire (the receiver uses the SEAM-08 envelope budget). Total.
    pub fn to_claim(&self) -> ContextClaim {
        ContextClaim {
            request_id: self.request_id,
            issuer: self.issuer,
            scope: self.scope,
            endpoint: self.endpoint,
            profile: self.profile,
            policy_generation: self.policy_generation,
            storage_format: self.storage_format,
            principal: self.principal,
            operation: self.operation,
            access: self.access,
            bucket: self.bucket.clone(),
            object: self.object.as_ref().map(ObjectTargetClaim::of),
            authorized_range: self.authorized_range,
            fencing: self.fencing,
            admission: self.admission,
            extensions: self.extensions.clone(),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// ContextClaim (SEAM-02 §3.13, 0.24; D36 X6): the RequestContext as bytes, re-validated by the receiving kernel.
// ---------------------------------------------------------------------------------------------------------------

/// DM-CBE struct code of `ContextClaim v1` (SEAM-02 §3.16a).
pub const CONTEXT_CLAIM_CODE: u16 = 0x0202;
/// `claim_version`: the schema version in the struct header (SEAM-02 §3.13). Any other version is `UnsupportedSchema`.
pub const CONTEXT_CLAIM_VERSION: u16 = 1;

fn context_claim_code() -> StructCode {
    // 0x0202 is a valid SEAM-02 struct code (high byte spells seam 2, low byte non-zero); the fallback is unreachable
    StructCode::new(CONTEXT_CLAIM_CODE).unwrap_or_else(|_| unreachable_claim_code())
}

#[allow(
    clippy::panic,
    reason = "const-validated code: StructCode::new(0x0202) cannot fail"
)]
fn unreachable_claim_code() -> StructCode {
    panic!("CONTEXT_CLAIM_CODE is a valid struct code")
}

impl Cbe for EndpointBinding {
    /// `endpoint` (16) then `generation` u64; no struct header (§3.16, 0.24).
    fn encode(&self, w: &mut Writer) {
        self.endpoint.encode(w);
        self.generation.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            endpoint: EndpointId::decode(r)?,
            generation: EndpointGeneration::decode(r)?,
        })
    }
}

// SEAM-02 INV-DM-42: one code per class, `0x0000` and unlisted codes refused (§3.16, 0.24)
impl Cbe for AccessClass {
    fn encode(&self, w: &mut Writer) {
        w.u16(match self {
            Self::Read => 0x0001,
            Self::Write => 0x0002,
            Self::Delete => 0x0003,
            Self::List => 0x0004,
            Self::Admin => 0x0005,
            Self::LockControl => 0x0006,
        });
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        match r.u16()? {
            0x0001 => Ok(Self::Read),
            0x0002 => Ok(Self::Write),
            0x0003 => Ok(Self::Delete),
            0x0004 => Ok(Self::List),
            0x0005 => Ok(Self::Admin),
            0x0006 => Ok(Self::LockControl),
            _ => Err(DomainError::MalformedEncoding),
        }
    }
}

impl Cbe for FencingRef {
    /// `namespace_epoch` u64, `writer` as `Option<WriterFenceRef>`, `placement` as `Option<PlacementGeneration>`; no
    /// struct header (§3.16, 0.24).
    fn encode(&self, w: &mut Writer) {
        self.namespace_epoch.encode(w);
        w.option(self.writer.as_ref());
        w.option(self.placement.as_ref());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            namespace_epoch: NamespaceEpoch::decode(r)?,
            writer: r.option()?,
            placement: r.option()?,
        })
    }
}

/// A [`ResolvedVersion`] as decoded from bytes (SEAM-02 §3.13, 0.24): the same values, plain. It names a version; it
/// is not one. The receiving kernel resolves again and never converts this into a `ResolvedVersion` (INV-DM-32).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedVersionClaim {
    /// The exact object.
    pub object: ObjectIdentity,
    /// The internal generation.
    pub generation: InternalGenerationId,
    /// The version sequence.
    pub seq: crate::version::VersionSeq,
    /// The public version ID.
    pub public: crate::version::PublicVersionId,
    /// Object or delete marker.
    pub kind: crate::version::VersionKind,
    /// The manifest (an object version only).
    pub manifest: Option<crate::id::ManifestId>,
    /// The logical length (an object version only).
    pub logical_length: Option<crate::handle::LogicalLength>,
}

impl ResolvedVersionClaim {
    /// The plain values of a resolved version.
    pub fn of(r: &ResolvedVersion) -> Self {
        Self {
            object: r.identity().object().clone(),
            generation: r.identity().generation(),
            seq: r.seq(),
            public: *r.public(),
            kind: r.kind(),
            manifest: r.manifest(),
            logical_length: r.logical_length(),
        }
    }
}

impl Cbe for ResolvedVersionClaim {
    /// `object`, `generation` (16), `seq`, `public`, `kind`, `manifest` and `logical_length` as options; no struct
    /// header (§3.16, 0.24).
    fn encode(&self, w: &mut Writer) {
        self.object.encode(w);
        self.generation.encode(w);
        self.seq.encode(w);
        self.public.encode(w);
        self.kind.encode(w);
        w.option(self.manifest.as_ref());
        w.option(self.logical_length.as_ref());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        let c = Self {
            object: ObjectIdentity::decode(r)?,
            generation: InternalGenerationId::decode(r)?,
            seq: crate::version::VersionSeq::decode(r)?,
            public: crate::version::PublicVersionId::decode(r)?,
            kind: crate::version::VersionKind::decode(r)?,
            manifest: r.option()?,
            logical_length: r.option()?,
        };
        // SEAM-02 INV-DM-42: the rule ResolvedVersion::new enforces holds for its bytes too (a delete marker has
        // neither manifest nor length, an object version both)
        let consistent = match c.kind {
            crate::version::VersionKind::DeleteMarker => {
                c.manifest.is_none() && c.logical_length.is_none()
            }
            crate::version::VersionKind::Object => {
                c.manifest.is_some() && c.logical_length.is_some()
            }
        };
        if consistent {
            Ok(c)
        } else {
            Err(DomainError::MalformedEncoding)
        }
    }
}

/// An [`ObjectTarget`] as decoded from bytes (SEAM-02 §3.13, 0.24).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectTargetClaim {
    /// The exact key and the version selector from the request (variant code `0x0001`).
    Unresolved {
        /// The exact key.
        key: ObjectKey,
        /// The version selector.
        selector: PublicVersionSelector,
    },
    /// One resolved version with the request's selector, as plain values (variant code `0x0003`, 0.33; the 0.24 code
    /// `0x0002` without the selector is retired: never encoded, refused on decode, never reused).
    Resolved {
        /// The request's version selector.
        selector: PublicVersionSelector,
        /// The resolved version.
        resolved: ResolvedVersionClaim,
    },
}

impl ObjectTargetClaim {
    /// The plain values of a context's object target.
    pub fn of(t: &ObjectTarget) -> Self {
        match t {
            ObjectTarget::Unresolved { key, selector } => Self::Unresolved {
                key: key.clone(),
                selector: *selector,
            },
            ObjectTarget::Resolved { selector, version } => Self::Resolved {
                selector: *selector,
                resolved: ResolvedVersionClaim::of(version),
            },
        }
    }
}

// SEAM-02 INV-DM-42: one encoding per value; unlisted and retired variant codes are refused (§3.16, 0.24; 0.33 retires
// 0x0002). The decoder checks structure only: whether the selector names the version is `with_resolved`'s rule, and a
// receiving kernel refuses every resolved claim anyway
impl Cbe for ObjectTargetClaim {
    fn encode(&self, w: &mut Writer) {
        match self {
            Self::Unresolved { key, selector } => {
                w.u16(0x0001);
                key.encode(w);
                selector.encode(w);
            }
            Self::Resolved { selector, resolved } => {
                w.u16(0x0003);
                selector.encode(w);
                resolved.encode(w);
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        match r.u16()? {
            0x0001 => Ok(Self::Unresolved {
                key: ObjectKey::decode(r)?,
                selector: PublicVersionSelector::decode(r)?,
            }),
            0x0003 => Ok(Self::Resolved {
                selector: PublicVersionSelector::decode(r)?,
                resolved: ResolvedVersionClaim::decode(r)?,
            }),
            // 0x0002 (retired, 0.33) and every unlisted code
            _ => Err(DomainError::MalformedEncoding),
        }
    }
}

/// The wire form of a [`RequestContext`] (SEAM-02 §3.13, 0.24): its fields as public plain values, without `deadline`.
/// A claim authorizes nothing by itself. The receiving kernel re-validates it (`revalidate`: the peer is the issuer
/// and admitted, every generation and the epoch are current) and only then mints a fresh local context; nothing
/// converts a claim into a context (INV-DM-32). It holds no secret, key material, plaintext, ACL grant or RDMA
/// descriptor (INV-DM-37).
///
/// It is a DM-CBE value: decoded only as a claim, and re-encoded byte for byte (CT-DM-13):
/// ```
/// use nv_stx_types::Cbe;
/// use nv_stx_types::context::ContextClaim;
/// fn round_trip(bytes: &[u8]) -> Option<Vec<u8>> {
///     ContextClaim::from_cbe_slice(bytes).ok().map(|c| c.to_cbe_vec())
/// }
/// assert!(round_trip(&[]).is_none()); // empty bytes are no claim
/// ```
///
/// No conversion exists (CT-DM-13, INV-DM-32):
/// ```compile_fail
/// use nv_stx_types::context::{ContextClaim, RequestContext};
/// fn convert(c: ContextClaim) -> RequestContext { RequestContext::try_from(c).unwrap() }
/// ```
/// ```compile_fail
/// use nv_stx_types::context::{ContextClaim, RequestContext};
/// fn convert(c: ContextClaim) -> RequestContext { c.into() }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextClaim {
    /// The request.
    pub request_id: RequestId,
    /// Who minted the context (node and role); `revalidate` checks it equals the authenticated peer.
    pub issuer: ServiceInstanceRef,
    /// Tenant and namespace.
    pub scope: NamespaceScope,
    /// The endpoint the request arrived on.
    pub endpoint: Option<EndpointBinding>,
    /// The namespace profile.
    pub profile: NamespaceProfileRef,
    /// The policy generation.
    pub policy_generation: PolicyGeneration,
    /// The storage format version (SEAM-04's value, carried unchanged).
    pub storage_format: StorageFormatVersion,
    /// The authenticated principal.
    pub principal: PrincipalContext,
    /// The operation.
    pub operation: OperationCode,
    /// The access class.
    pub access: AccessClass,
    /// The bucket, for bucket-scoped operations.
    pub bucket: Option<BucketContext>,
    /// The object, for object-scoped operations.
    pub object: Option<ObjectTargetClaim>,
    /// The authorized range, when ranged.
    pub authorized_range: Option<ByteRange>,
    /// Fencing references.
    pub fencing: FencingRef,
    /// The issuing service's admission.
    pub admission: AdmissionRef,
    /// The extension context (no entries in this version).
    pub extensions: ExtensionContext,
}

impl Cbe for ContextClaim {
    /// Struct code `0x0202`, version 1 (`claim_version`), then the 16 fields in `RequestContext` order (§3.16, 0.24).
    /// Decode exactly one claim with [`Cbe::from_cbe_slice`], which refuses a trailing byte. Refusals:
    /// `UnsupportedSchema` for a `claim_version` other than 1, `ScopeMismatch` for an object without a bucket, and
    /// otherwise each field decoder's own (an unlisted code, an extension entry or truncation is `MalformedEncoding`).
    fn encode(&self, w: &mut Writer) {
        w.struct_header(context_claim_code(), CONTEXT_CLAIM_VERSION);
        self.request_id.encode(w);
        self.issuer.encode(w);
        self.scope.encode(w);
        w.option(self.endpoint.as_ref());
        self.profile.encode(w);
        self.policy_generation.encode(w);
        w.u16(self.storage_format.0);
        self.principal.encode(w);
        self.operation.encode(w);
        self.access.encode(w);
        w.option(self.bucket.as_ref());
        w.option(self.object.as_ref());
        w.option(self.authorized_range.as_ref());
        self.fencing.encode(w);
        self.admission.encode(w);
        self.extensions.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        if r.struct_header(context_claim_code())? != CONTEXT_CLAIM_VERSION {
            return Err(DomainError::UnsupportedSchema);
        }
        let c = Self {
            request_id: RequestId::decode(r)?,
            issuer: ServiceInstanceRef::decode(r)?,
            scope: NamespaceScope::decode(r)?,
            endpoint: r.option()?,
            profile: NamespaceProfileRef::decode(r)?,
            policy_generation: PolicyGeneration::decode(r)?,
            storage_format: StorageFormatVersion(r.u16()?),
            principal: PrincipalContext::decode(r)?,
            operation: OperationCode::decode(r)?,
            access: AccessClass::decode(r)?,
            bucket: r.option()?,
            object: r.option()?,
            authorized_range: r.option()?,
            fencing: FencingRef::decode(r)?,
            admission: AdmissionRef::decode(r)?,
            extensions: ExtensionContext::decode(r)?,
        };
        // SEAM-02 INV-DM-18: the rule RequestContext::mint applies, an object needs a bucket
        if c.object.is_some() && c.bucket.is_none() {
            return Err(DomainError::ScopeMismatch);
        }
        Ok(c)
    }
}

/// (S6.25 (F); SEAM-14 ruling of 9 November 2026, D1) A storage instance's read-only authority over one namespace's
/// outbox, for delivering events of an idle namespace after a restart, when no commit hands the feed a context. It is
/// NOT a [`RequestContext`] and names no principal: an event carries its own recorded namespace and data, and the actor
/// in logs is [`OutboxScanGrant::minted_by`], the storage instance. The fields are private and the one constructor
/// takes the kernel's [`crate::MintToken`] behind `mint-context` (only nv-stx-kernel enables it), exactly as
/// [`RequestContext::mint`]; the kernel mints it from its live view only (`nv_stx_kernel::authority::
/// mint_outbox_scan_grant`, kernel feature `outbox-scan-mint`) and re-checks that view before every page.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and its `Debug` prints the namespace and the
/// epoch only.
///
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{OutboxScanGrant, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(g: &OutboxScanGrant) { wants_ctx(g) }
/// ```
/// Not constructible outside the kernel (private fields):
/// ```compile_fail
/// use nv_stx_types::context::OutboxScanGrant;
/// fn forge(t: nv_stx_types::id::TenantId) -> OutboxScanGrant {
///     OutboxScanGrant { tenant: t, ..unreachable!() }
/// }
/// ```
/// ```compile_fail
/// use nv_stx_types::context::OutboxScanGrant;
/// let _ = OutboxScanGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::OutboxScanGrant>();
/// ```
/// Not serialisable (no DM-CBE form):
/// ```compile_fail
/// fn needs_cbe<T: nv_stx_types::Cbe>() {}
/// needs_cbe::<nv_stx_types::context::OutboxScanGrant>();
/// ```
/// The paired positive (same paths, so each failure above is the missing impl or field, not a typo):
/// ```
/// use nv_stx_types::context::{OutboxScanGrant, OutboxScanPass, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn needs_debug<T: core::fmt::Debug>() {}
/// fn needs_clone<T: Clone>() {}
/// fn needs_cbe<T: nv_stx_types::Cbe>() {}
/// needs_debug::<OutboxScanGrant>();
/// needs_debug::<OutboxScanPass<'static>>();
/// needs_clone::<RequestContext>();
/// needs_cbe::<nv_stx_types::context::ContextClaim>();
/// fn tenant(g: &OutboxScanGrant) -> nv_stx_types::id::TenantId { g.tenant() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct OutboxScanGrant {
    tenant: crate::id::TenantId,
    namespace: crate::id::NamespaceId,
    namespace_epoch: NamespaceEpoch,
    policy_generation: PolicyGeneration,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

/// The values of an [`OutboxScanGrant`], for the kernel's constructor. Building one is harmless: only
/// [`OutboxScanGrant::mint`] (kernel-only) turns it into a grant.
#[derive(Clone, Copy, Debug)]
pub struct OutboxScanGrantParts {
    /// The namespace's tenant and ID.
    pub scope: NamespaceScope,
    /// The live namespace epoch the grant was minted at.
    pub namespace_epoch: NamespaceEpoch,
    /// The live policy generation the grant was minted at.
    pub policy_generation: PolicyGeneration,
    /// The storage instance that minted it (the actor in logs and audit).
    pub minted_by: ServiceInstanceRef,
    /// Past this the grant is refused at its next revalidation.
    pub deadline: nv_stx_errors::Deadline,
}

impl OutboxScanGrant {
    /// The kernel's constructor (S6.25 (F) D1). The values are the kernel's live view's (its caller checks them).
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(_seal: &crate::MintToken, p: OutboxScanGrantParts) -> Self {
        Self {
            tenant: p.scope.tenant,
            namespace: p.scope.namespace,
            namespace_epoch: p.namespace_epoch,
            policy_generation: p.policy_generation,
            minted_by: p.minted_by,
            deadline: p.deadline,
        }
    }

    /// The grant's tenant.
    pub fn tenant(&self) -> crate::id::TenantId {
        self.tenant
    }
    /// The grant's namespace.
    pub fn namespace(&self) -> crate::id::NamespaceId {
        self.namespace
    }
    /// The grant's tenant and namespace.
    pub fn scope(&self) -> NamespaceScope {
        NamespaceScope {
            tenant: self.tenant,
            namespace: self.namespace,
        }
    }
    /// The namespace epoch the grant was minted at.
    pub fn namespace_epoch(&self) -> NamespaceEpoch {
        self.namespace_epoch
    }
    /// The policy generation the grant was minted at.
    pub fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }
    /// The storage instance that minted it: the actor of everything done under it (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for OutboxScanGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // S6.25 (F) ruling 1 (SEAM-14): the namespace and the epoch only
        f.debug_struct("OutboxScanGrant")
            .field("namespace", &self.namespace)
            .field("namespace_epoch", &self.namespace_epoch)
            .finish_non_exhaustive()
    }
}

/// (S6.25 (F); SEAM-14 ruling condition 1) Proof that the kernel re-checked an [`OutboxScanGrant`] against its live
/// view for ONE page: the only input of `MetadataScope::for_feed_delivery`. Built only by the kernel
/// (`revalidate_outbox_scan`) with its token; not `Clone` or `Copy`, and consumed by the scope it builds, so a delivery
/// scope is built afresh for each page after that page's own revalidation.
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::OutboxScanPass<'static>>();
/// ```
pub struct OutboxScanPass<'g> {
    grant: &'g OutboxScanGrant,
}

impl<'g> OutboxScanPass<'g> {
    /// The kernel's constructor, after its revalidation of `grant` passed.
    // SEAM-02 INV-DM-32: only the kernel attests a revalidation; the token is the seal
    #[cfg(feature = "mint-context")]
    pub fn new(_seal: &crate::MintToken, grant: &'g OutboxScanGrant) -> Self {
        Self { grant }
    }
    /// The grant the pass is for.
    pub fn grant(&self) -> &'g OutboxScanGrant {
        self.grant
    }
}

impl core::fmt::Debug for OutboxScanPass<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("OutboxScanPass").field(self.grant).finish()
    }
}

/// (P9 9b-2) A storage instance's authority for the cluster's first-tenant bootstrap: the system-scope administrative
/// steps that claim and read the ClusterBootstrap latch (SEAM-03 administrative `0x2B`). It is NOT a
/// [`RequestContext`] and names no principal: the actor is [`ClusterBootstrapGrant::minted_by`], the storage instance,
/// acting for the verified statement whose payload digest it carries. The fields are private and the one constructor
/// takes the kernel's [`crate::MintToken`] behind `mint-context`; the kernel mints it only for an admitted storage
/// instance (`nv_stx_kernel::bootstrap::mint_cluster_bootstrap_grant`, kernel feature `bootstrap-mint`).
///
/// Neither `Clone` nor `Copy`, with no serde, DM-CBE or prost form.
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::ClusterBootstrapGrant>();
/// ```
/// ```compile_fail
/// use nv_stx_types::context::ClusterBootstrapGrant;
/// let _ = ClusterBootstrapGrant::default();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::ClusterBootstrapGrant>();
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct ClusterBootstrapGrant {
    statement_digest: [u8; 32],
    commit: crate::id::CommitId,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
    tenant: Option<crate::id::TenantId>,
}

impl ClusterBootstrapGrant {
    /// The kernel's constructor (P9 9b-2); its caller checked that `minted_by` is an admitted storage instance.
    /// `tenant` is `None` for the latch steps and the latched first tenant for T1's tenant rows (P9 9b-3; nv-stx5's
    /// SEAM-03 ruling of 13 November 2026: the tenant comes from the scope, never from a row).
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        statement_digest: [u8; 32],
        commit: crate::id::CommitId,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
        tenant: Option<crate::id::TenantId>,
    ) -> Self {
        Self {
            statement_digest,
            commit,
            minted_by,
            deadline,
            tenant,
        }
    }
    /// (P9 9b-3) The latched first tenant T1's tenant rows are written for; `None` for the latch steps.
    pub fn tenant(&self) -> Option<crate::id::TenantId> {
        self.tenant
    }
    /// The verified statement's payload digest (nv-stx-identity `payload_digest`) the steps act for.
    pub fn statement_digest(&self) -> [u8; 32] {
        self.statement_digest
    }
    /// The CommitId the latch records (the scope's reconcile identity).
    pub fn commit(&self) -> crate::id::CommitId {
        self.commit
    }
    /// The storage instance that minted it (the actor in logs and audit).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for ClusterBootstrapGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClusterBootstrapGrant")
            .field("minted_by", &self.minted_by)
            .finish_non_exhaustive()
    }
}

/// (KMS slice 2e (ii-a1); SEAM-03 owner nv-stx5's ruling of 13 November 2026) A storage instance's authority to write
/// one namespace's next NamespaceSecurityProfile `0xC0` version for a `metadata.namespace_security_profile.update`
/// dispatch that CP-023 forwarded over the supervisor channel. It is NOT a [`RequestContext`] and names no principal:
/// the origin of a dispatch attests who caused it and grants nothing, so no principal's authority is made from it. The
/// actor is [`NamespaceProfileGrant::minted_by`], the storage instance. The fields are private and the one constructor
/// takes the kernel's [`crate::MintToken`] behind `mint-context`; the kernel mints it from its live view only
/// (`nv_stx_kernel::authority::mint_namespace_profile_grant`, kernel feature `namespace-profile-mint`), after storage's
/// supervisor endpoint checked the peer, the origin and the operation.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it
/// (`MetadataScope::for_namespace_profile`). Its `Debug` prints the namespace only.
///
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{NamespaceProfileGrant, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(g: &NamespaceProfileGrant) { wants_ctx(g) }
/// ```
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::NamespaceProfileGrant;
/// let _ = NamespaceProfileGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::NamespaceProfileGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::NamespaceProfileGrant>();
/// fn ns(g: &nv_stx_types::context::NamespaceProfileGrant) -> nv_stx_types::NamespaceScope { g.scope() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct NamespaceProfileGrant {
    tenant: crate::id::TenantId,
    namespace: crate::id::NamespaceId,
    namespace_epoch: NamespaceEpoch,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
    op: NamespaceAdminOp,
}

/// (S4.7 slice 5; nv-stx5's SEAM-03 condition of 14 November 2026) The one forwarded operation a
/// [`NamespaceProfileGrant`] was minted for, from the dispatch's allowlisted operation. Each metadata scope built from a
/// grant takes only its own operation's, so a grant for one never authorises the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamespaceAdminOp {
    /// `metadata.namespace_security_profile.update` (`0xC0`).
    SecurityProfileUpdate,
    /// `metadata.namespace_role_binding.create` or `.revoke` (`0x43`).
    RoleBindingWrite,
    /// (S3.9 slice 5) `metadata.namespace_job.create`: a job request's idempotency record, T1 audit row and one
    /// `job.requested` outbox event (ScopePurpose 43).
    JobRequest,
    /// (S4.19 T3) `metadata.bucket_ownership.transfer` (`0x03` and `0x02` owner, the bucket's policy stripes).
    BucketOwnershipTransfer,
    /// (S4.3 slices (a)+(b); the SEAM-02 owner's condition) `metadata.namespace_key.rewrap`, one key-rewrap step. Its
    /// `KeyRewrapAdmin` metadata scope writes only its actor's Idempotency `0x0B` record (inserted in progress, then
    /// finished by compare-and-set) and outbox partition 0 (`0x70`/`0x71`, the step's T1 audit row); it reads the
    /// owner check's rows and the namespace's `0x43` bindings. The step's SupersedingEnvelope `0x26` rows are written
    /// under per-version kernel-minted `KEY_REWRAP` contexts, never under this grant.
    KeyRewrap,
    /// (q143 PR 3) `metadata.bucket_integrity.get` or `.update`: one bucket's BucketRecord `0x03` field 12
    /// `require_whole_sha256` and, for an update, its `bucket_policy_generation` and bucket PolicyStripes.
    BucketIntegrity,
    /// (S4.10b2-1; nv-stx's SEAM-02/SEAM-03 rulings of 22 November 2026) `metadata.security_domain_registration.record`:
    /// one SecurityDomainRegistration `0xC3` insert-if-absent and its T1 audit row, after storage verified the relayed
    /// KMS registration (op `0x0201`). Its `SecurityDomainRegistrationAdmin` metadata scope is built only from a grant of
    /// this operation, and no other operation's grant builds it.
    SecurityDomainRegister,
}

impl NamespaceProfileGrant {
    /// The kernel's constructor. `scope` and `namespace_epoch` are the kernel's live view's (its caller checks them);
    /// `op` is the dispatch's allowlisted operation.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        scope: NamespaceScope,
        namespace_epoch: NamespaceEpoch,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
        op: NamespaceAdminOp,
    ) -> Self {
        Self {
            tenant: scope.tenant,
            namespace: scope.namespace,
            namespace_epoch,
            minted_by,
            deadline,
            op,
        }
    }

    /// The operation the grant was minted for.
    pub fn op(&self) -> NamespaceAdminOp {
        self.op
    }

    /// The grant's tenant and namespace.
    pub fn scope(&self) -> NamespaceScope {
        NamespaceScope {
            tenant: self.tenant,
            namespace: self.namespace,
        }
    }
    /// The namespace epoch the grant was minted at.
    pub fn namespace_epoch(&self) -> NamespaceEpoch {
        self.namespace_epoch
    }
    /// The storage instance that minted it: the actor of the write (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for NamespaceProfileGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NamespaceProfileGrant")
            .field("namespace", &self.namespace)
            .field("op", &self.op)
            .finish_non_exhaustive()
    }
}

/// (S4.18 B4; SEAM-03 owner nv-stx5, the shared shape agreed with nv-stx6 on 14 November 2026: one grant per purpose)
/// A storage instance's authority to write one namespace's first BackupPolicy `0xB0` kind `0x01` row and the
/// Destination `0x0E` row it names, for a `metadata.backup_policy.create` dispatch the agent relayed from the cp-005
/// provider. Like [`NamespaceProfileGrant`] it is NOT a [`RequestContext`] and names no principal: the dispatch's
/// origin attests who caused it and grants nothing; the actor of the write is [`BackupPolicyGrant::minted_by`]. The
/// one constructor takes the kernel's [`crate::MintToken`] behind `mint-context`; the kernel mints it from its live
/// view only (`nv_stx_kernel::authority::mint_backup_policy_grant`, kernel feature `backup-policy-mint`).
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it
/// (`MetadataScope::for_backup_policy`). Its `Debug` prints the namespace only.
///
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{BackupPolicyGrant, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(g: &BackupPolicyGrant) { wants_ctx(g) }
/// ```
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::BackupPolicyGrant;
/// let _ = BackupPolicyGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::BackupPolicyGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::BackupPolicyGrant>();
/// fn ns(g: &nv_stx_types::context::BackupPolicyGrant) -> nv_stx_types::NamespaceScope { g.scope() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct BackupPolicyGrant {
    tenant: crate::id::TenantId,
    namespace: crate::id::NamespaceId,
    namespace_epoch: NamespaceEpoch,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl BackupPolicyGrant {
    /// The kernel's constructor. `scope` and `namespace_epoch` are the kernel's live view's (its caller checks them).
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        scope: NamespaceScope,
        namespace_epoch: NamespaceEpoch,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            tenant: scope.tenant,
            namespace: scope.namespace,
            namespace_epoch,
            minted_by,
            deadline,
        }
    }

    /// The grant's tenant and namespace.
    pub fn scope(&self) -> NamespaceScope {
        NamespaceScope {
            tenant: self.tenant,
            namespace: self.namespace,
        }
    }
    /// The namespace epoch the grant was minted at.
    pub fn namespace_epoch(&self) -> NamespaceEpoch {
        self.namespace_epoch
    }
    /// The storage instance that minted it: the actor of the write (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for BackupPolicyGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BackupPolicyGrant")
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}

/// (S2.7 task 3; SEAM-03 owner nv-stx5's ruling and SEAM-02 owner nv-stx's ruling of 14 November 2026) A storage
/// instance's authority to write one bucket's plugin bindings (PluginBinding `0x80` and its R23 head row) for a
/// `metadata.plugin_bindings.*` dispatch that CP-023 forwarded over the supervisor channel. A separate type from
/// [`NamespaceProfileGrant`], so neither grant opens the other's scope. It is NOT a [`RequestContext`] and names no
/// principal; the dispatch's verified principal is the scope's actor (`MetadataScope::for_binding_admin`). The fields are
/// private and the one constructor takes the kernel's [`crate::MintToken`] behind `mint-context`; the kernel mints it
/// from its live view only (`nv_stx_kernel::authority::mint_bucket_binding_grant`, kernel feature
/// `bucket-binding-mint`).
///
/// The bucket is a claim, not a proof ([`BucketBindingGrant::bucket_named`]): CP-019 resolves it under the grant's
/// namespace inside the write transaction, with the owner check, and a bucket that is not there is the concealed
/// not-found, the same answer as a missing one.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it. Its
/// `Debug` prints the namespace only.
///
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{BucketBindingGrant, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(g: &BucketBindingGrant) { wants_ctx(g) }
/// ```
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::BucketBindingGrant;
/// let _ = BucketBindingGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::BucketBindingGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::BucketBindingGrant>();
/// fn ns(g: &nv_stx_types::context::BucketBindingGrant) -> nv_stx_types::NamespaceScope { g.scope() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct BucketBindingGrant {
    tenant: crate::id::TenantId,
    namespace: crate::id::NamespaceId,
    namespace_epoch: NamespaceEpoch,
    bucket: crate::id::BucketId,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl BucketBindingGrant {
    /// The kernel's constructor. `scope` and `namespace_epoch` are the kernel's live view's (its caller checks them);
    /// `bucket` is the dispatch's claim.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        scope: NamespaceScope,
        namespace_epoch: NamespaceEpoch,
        bucket: crate::id::BucketId,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            tenant: scope.tenant,
            namespace: scope.namespace,
            namespace_epoch,
            bucket,
            minted_by,
            deadline,
        }
    }

    /// The grant's tenant and namespace.
    pub fn scope(&self) -> NamespaceScope {
        NamespaceScope {
            tenant: self.tenant,
            namespace: self.namespace,
        }
    }
    /// The namespace epoch the grant was minted at.
    pub fn namespace_epoch(&self) -> NamespaceEpoch {
        self.namespace_epoch
    }
    /// The bucket the dispatch names: a claim the kernel did not prove. CP-019 resolves it under [`Self::scope`]'s
    /// namespace in the write transaction, with the owner check; a mismatch is the concealed not-found.
    pub fn bucket_named(&self) -> crate::id::BucketId {
        self.bucket
    }
    /// The storage instance that minted it.
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for BucketBindingGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BucketBindingGrant")
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}

/// (S2.7 task 3 slice 1; SEAM-03 owner nv-stx5's ruling and SEAM-02 owner nv-stx's ruling of 14 November 2026) A
/// storage instance's authority to create one TenantInstallation `0x07` row of one tenant for a
/// `metadata.tenant_plugin_installations.create` dispatch that CP-023 forwarded over the supervisor channel. A separate
/// type from every other grant, so none opens another's scope. It is NOT a [`RequestContext`] and names no principal;
/// the dispatch's verified principal is the scope's actor (`MetadataScope::for_installation_admin`), and CP-019 checks
/// in the write transaction that it is the tenant's Active root. The tenant is the dispatch's chain, a claim the owner
/// check proves or refuses (concealed). The fields are private and the one constructor takes the kernel's
/// [`crate::MintToken`] behind `mint-context`; the kernel mints it only for an admitted storage instance
/// (`nv_stx_kernel::authority::mint_tenant_installation_grant`, kernel feature `installation-admin-mint`).
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it. Its
/// `Debug` prints the tenant only.
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::TenantInstallationGrant;
/// let _ = TenantInstallationGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::TenantInstallationGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::TenantInstallationGrant>();
/// fn t(g: &nv_stx_types::context::TenantInstallationGrant) -> nv_stx_types::id::TenantId { g.tenant() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct TenantInstallationGrant {
    tenant: crate::id::TenantId,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl TenantInstallationGrant {
    /// The kernel's constructor; `tenant` is the dispatch's claim (CP-019's owner check proves it).
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        tenant: crate::id::TenantId,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            tenant,
            minted_by,
            deadline,
        }
    }
    /// The grant's tenant.
    pub fn tenant(&self) -> crate::id::TenantId {
        self.tenant
    }
    /// The storage instance that minted it.
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for TenantInstallationGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TenantInstallationGrant")
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

/// (WP-D3-19 task 2, S4.19 slice (b)) A storage instance's authority to read and write one tenant's or one namespace's
/// configured limits document (SEAM-03 LimitsConfig `0x09`, administrative, under the owning tenant) for a
/// `metadata.tenant_limits.*` or `metadata.namespace_limits.*` dispatch that CP-023 forwarded over the supervisor
/// channel. Like [`NamespaceProfileGrant`] it is NOT a [`RequestContext`] and names no principal: who may set the limit
/// is CP-019's owner check, in the write's own transaction (SEAM-21 §3.5, SEAM-14 INV-AUZ-62), and the grant only binds
/// the write to an admitted storage instance, now, and to the target the live view knows. The fields are private and the one constructor takes the kernel's
/// [`crate::MintToken`] behind `mint-context` (`nv_stx_kernel::authority::mint_limits_admin_grant`).
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::LimitsAdminGrant;
/// let _ = LimitsAdminGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::LimitsAdminGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::LimitsAdminGrant>();
/// fn t(g: &nv_stx_types::context::LimitsAdminGrant) -> nv_stx_types::id::TenantId { g.tenant() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct LimitsAdminGrant {
    tenant: crate::id::TenantId,
    /// `Some`: a namespace's document, the namespace live and of `tenant`; `None`: the tenant's own.
    namespace: Option<crate::id::NamespaceId>,
    /// (S4.19 T3 user grant) `Some(u)`: the TenantUser target (no namespace: the T2 writer of user `u`'s limits) or a
    /// namespace's install of user `u`'s PrincipalNamespaceGrant; `None`: a tenant or namespace target as before.
    user: Option<crate::id::PrincipalId>,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl LimitsAdminGrant {
    /// The kernel's constructor; its caller checked the target against the live view.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        tenant: crate::id::TenantId,
        namespace: Option<crate::id::NamespaceId>,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            tenant,
            namespace,
            user: None,
            minted_by,
            deadline,
        }
    }

    /// (S4.19 T3 user grant) The kernel's constructor of a user target: `namespace` `None` for the TenantUser writer,
    /// `Some` for a namespace's install of `user`'s grant. Its caller checked the namespace against the live view; the
    /// user's tenancy is CP-019's exact Principal `0x04` read, never this grant's.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint_for_user(
        _seal: &crate::MintToken,
        tenant: crate::id::TenantId,
        namespace: Option<crate::id::NamespaceId>,
        user: crate::id::PrincipalId,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            tenant,
            namespace,
            user: Some(user),
            minted_by,
            deadline,
        }
    }

    /// (S4.19 T3 user grant) The user the grant targets, or `None` for a tenant or namespace target.
    pub fn user(&self) -> Option<crate::id::PrincipalId> {
        self.user
    }

    /// The tenant whose administrative scope holds the document.
    pub fn tenant(&self) -> crate::id::TenantId {
        self.tenant
    }
    /// The namespace whose document it is, or `None` for the tenant's own.
    pub fn namespace(&self) -> Option<crate::id::NamespaceId> {
        self.namespace
    }
    /// The storage instance that minted it: the actor of the write (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for LimitsAdminGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LimitsAdminGrant")
            .field("tenant", &self.tenant)
            .field("namespace", &self.namespace)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// (S4.19, WP-D3-19 task 3) A storage instance's authority to issue or accept ONE namespace's BudgetGrant (SEAM-21
/// §3.8.2 two-step; SEAM-03 BudgetGrant `0x0A`, infrastructure, under the owning tenant) for a dispatch CP-023
/// forwarded over the supervisor channel. Like [`LimitsAdminGrant`] it is NOT a [`RequestContext`] and names no
/// principal: who may change a grant is CP-019's owner check in the write's own transaction, and this grant only binds
/// the write to an admitted storage instance, now, to a namespace the live view knows live and Active under `tenant`,
/// and to one `grant_kind` (0x01 NamespaceGrant in this slice). The fields are private and the one constructor takes the
/// kernel's [`crate::MintToken`] behind `mint-context` (`nv_stx_kernel::authority::mint_budget_grant_admin_grant`).
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::BudgetGrantAdminGrant;
/// let _ = BudgetGrantAdminGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::BudgetGrantAdminGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::BudgetGrantAdminGrant>();
/// fn t(g: &nv_stx_types::context::BudgetGrantAdminGrant) -> nv_stx_types::id::TenantId { g.tenant() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct BudgetGrantAdminGrant {
    tenant: crate::id::TenantId,
    /// The namespace the grant is for, live and Active under `tenant` when minted.
    namespace: crate::id::NamespaceId,
    /// SEAM-21 §3.8.1 `grant_kind`; the kernel admits 0x01 (NamespaceGrant) and (S4.19 T3 user grant) 0x02
    /// (PrincipalNamespaceGrant) only.
    grant_kind: u8,
    /// (S4.19 T3 user grant) The principal of a 0x02 grant; `None` for a 0x01 grant (the kernel pairs them).
    user: Option<crate::id::PrincipalId>,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl BudgetGrantAdminGrant {
    /// The kernel's constructor; its caller checked the target against the live view and paired `grant_kind` with
    /// `user` (0x01 with none, 0x02 with one).
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        tenant: crate::id::TenantId,
        namespace: crate::id::NamespaceId,
        grant_kind: u8,
        user: Option<crate::id::PrincipalId>,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            tenant,
            namespace,
            grant_kind,
            user,
            minted_by,
            deadline,
        }
    }

    /// (S4.19 T3 user grant) The principal of a 0x02 grant; `None` for a 0x01 grant.
    pub fn user(&self) -> Option<crate::id::PrincipalId> {
        self.user
    }

    /// The tenant whose infrastructure grant rows the write touches.
    pub fn tenant(&self) -> crate::id::TenantId {
        self.tenant
    }
    /// The namespace the grant is for.
    pub fn namespace(&self) -> crate::id::NamespaceId {
        self.namespace
    }
    /// The SEAM-21 `grant_kind` the grant may touch.
    pub fn grant_kind(&self) -> u8 {
        self.grant_kind
    }
    /// The storage instance that minted it: the actor of the write (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for BudgetGrantAdminGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BudgetGrantAdminGrant")
            .field("tenant", &self.tenant)
            .field("namespace", &self.namespace)
            .field("grant_kind", &self.grant_kind)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// (S4.19 T1 slice 3; SEAM-03 owner nv-stx5's yes of 18 November 2026, purpose 42, C5) A storage instance's authority
/// to READ one tenant's inventory rows for a `metadata.tenant_users.get` / `.list` dispatch that CP-023 forwarded over
/// the supervisor channel: the tenant's TenantRecord `0x01` and its tenant-homed Principal `0x04` rows, nothing else and
/// no write (`MetadataScope::for_tenant_inventory_read`, purpose `TenantInventoryRead`). Like [`LimitsAdminGrant`] it is
/// NOT a [`RequestContext`] and names no principal: who may read is CP-019's owner check, in the read's own transaction
/// (SEAM-14 INV-AUZ-62). The fields are private and the one constructor takes the kernel's [`crate::MintToken`] behind
/// `mint-context` (`nv_stx_kernel::authority::mint_tenant_inventory_read_grant`).
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::TenantInventoryReadGrant;
/// let _ = TenantInventoryReadGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::TenantInventoryReadGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::TenantInventoryReadGrant>();
/// fn t(g: &nv_stx_types::context::TenantInventoryReadGrant) -> nv_stx_types::id::TenantId { g.tenant() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct TenantInventoryReadGrant {
    tenant: crate::id::TenantId,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl TenantInventoryReadGrant {
    /// The kernel's constructor; its caller checked this storage instance's admission against the live view.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        tenant: crate::id::TenantId,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            tenant,
            minted_by,
            deadline,
        }
    }

    /// The tenant whose administrative rows the read reaches.
    pub fn tenant(&self) -> crate::id::TenantId {
        self.tenant
    }
    /// The storage instance that minted it (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for TenantInventoryReadGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TenantInventoryReadGrant")
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

/// (S4.19 T1 slice 5; SEAM-03 owner nv-stx5, purpose 44) A storage instance's authority to READ the cluster's tenant
/// inventory for one `metadata.system_tenants.get` / `.list` dispatch that CP-023 forwarded over the supervisor channel
/// for a system caller the agent already authorized (storage's System evaluate, SEAM-14 §3.22): the SYSTEM header's
/// TenantNameIndex `0x02` rows by one bounded range read and TenantRecord `0x01` rows by point get, nothing else and no
/// write (`MetadataScope::for_system_inventory_read`, purpose `SystemInventoryRead`). It names no tenant and no
/// principal and is NOT a [`RequestContext`]. The fields are private and the one constructor takes the kernel's
/// [`crate::MintToken`] behind `mint-context` (`nv_stx_kernel::authority::mint_system_inventory_read_grant`).
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::SystemInventoryReadGrant;
/// let _ = SystemInventoryReadGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::SystemInventoryReadGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::SystemInventoryReadGrant>();
/// fn d(g: &nv_stx_types::context::SystemInventoryReadGrant) -> nv_stx_errors::Deadline { g.deadline() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct SystemInventoryReadGrant {
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl SystemInventoryReadGrant {
    /// The kernel's constructor; its caller checked this storage instance's admission against the live view.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            minted_by,
            deadline,
        }
    }

    /// The storage instance that minted it (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for SystemInventoryReadGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SystemInventoryReadGrant")
            .finish_non_exhaustive()
    }
}

/// (S1.18 cluster session verifier, step 3; SEAM-03 owner nv-stx5's ruling of 13 November 2026, conditions 1-4) A
/// storage instance's authority to read, for ONE `internal.auz.session_resolve` dispatch from the agent, exactly the
/// administrative rows one cluster session check needs: the CredentialHashIndex `0x29` row of an access-token hash,
/// the Session `0x28` row it names, and that session's Principal `0x04` row. It is NOT a [`RequestContext`], names no
/// principal, tenant or namespace and grants no write; its actor is [`ClusterSessionReadGrant::minted_by`], the storage
/// instance. The kernel mints it from its live view only (`nv_stx_kernel::authority::mint_cluster_session_read_grant`,
/// kernel feature `cluster-session-mint`), for a dispatch whose origin storage's supervisor endpoint checked (the agent
/// role, after the HelloAck instance-token match); it lives no longer than the dispatch and is never cached or reused.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it
/// (`MetadataScope::for_cluster_session_read`). Its `Debug` prints nothing but its name.
///
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{ClusterSessionReadGrant, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(g: &ClusterSessionReadGrant) { wants_ctx(g) }
/// ```
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::ClusterSessionReadGrant;
/// let _ = ClusterSessionReadGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::ClusterSessionReadGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::ClusterSessionReadGrant>();
/// fn by(g: &nv_stx_types::context::ClusterSessionReadGrant) -> nv_stx_errors::Deadline { g.deadline() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct ClusterSessionReadGrant {
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl ClusterSessionReadGrant {
    /// The kernel's constructor; `deadline` is the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            minted_by,
            deadline,
        }
    }

    /// The storage instance that minted it: the actor of the read (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for ClusterSessionReadGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClusterSessionReadGrant")
            .finish_non_exhaustive()
    }
}

/// (S1.18 cluster session issuer; SEAM-03 owner nv-stx5's ruling Q2 of 13 November 2026) A storage instance's authority
/// to read, for ONE `internal.auz.account_lookup` dispatch from the agent, exactly the product-realm account rows one
/// password login needs: the ProductRealm `0x03` and PrincipalByLoginName `0x05` rows at System, then the Principal
/// `0x04` and LocalCredential `0x25` rows at the principal's home. Exact gets only; it grants no range read and no
/// write. Like [`ClusterSessionReadGrant`] it is NOT a [`RequestContext`], names no principal, tenant or namespace, its
/// actor is the minting storage instance, and the kernel mints it from its live view only
/// (`nv_stx_kernel::authority::mint_cluster_account_lookup_grant`, kernel feature `cluster-session-mint`), for one
/// dispatch, never cached or reused.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it
/// (`MetadataScope::for_cluster_account_lookup`). Its `Debug` prints nothing but its name.
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::ClusterAccountLookupGrant;
/// let _ = ClusterAccountLookupGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::ClusterAccountLookupGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::ClusterAccountLookupGrant>();
/// fn by(g: &nv_stx_types::context::ClusterAccountLookupGrant) -> nv_stx_errors::Deadline { g.deadline() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct ClusterAccountLookupGrant {
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl ClusterAccountLookupGrant {
    /// The kernel's constructor; `deadline` is the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            minted_by,
            deadline,
        }
    }

    /// The storage instance that minted it: the actor of the read (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for ClusterAccountLookupGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClusterAccountLookupGrant")
            .finish_non_exhaustive()
    }
}

/// (S1.18 cluster session issuer; SEAM-03 owner nv-stx5's ruling Q3 of 13 November 2026) A storage instance's authority
/// to write, for ONE `internal.auz.session_issue` dispatch from the agent, exactly one cluster session: locking reads of
/// the LocalCredential `0x25` and Principal `0x04` rows at the principal's home, then insert-if-absent writes of the
/// Session `0x28` and CredentialHashIndex `0x29` rows at System, in one transaction. Nothing else. It is NOT a
/// [`RequestContext`], names no principal, tenant or namespace, its actor is the minting storage instance, and the
/// kernel mints it from its live view only (`nv_stx_kernel::authority::mint_cluster_session_issue_grant`, kernel feature
/// `cluster-session-mint`), for one dispatch, never cached or reused.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it
/// (`MetadataScope::for_cluster_session_issue`). Its `Debug` prints nothing but its name.
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::ClusterSessionIssueGrant;
/// let _ = ClusterSessionIssueGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::ClusterSessionIssueGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::ClusterSessionIssueGrant>();
/// fn by(g: &nv_stx_types::context::ClusterSessionIssueGrant) -> nv_stx_errors::Deadline { g.deadline() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct ClusterSessionIssueGrant {
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl ClusterSessionIssueGrant {
    /// The kernel's constructor; `deadline` is the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            minted_by,
            deadline,
        }
    }

    /// The storage instance that minted it: the actor of the write (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for ClusterSessionIssueGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClusterSessionIssueGrant")
            .finish_non_exhaustive()
    }
}

/// (S4.21 cluster logout; the SEAM-03 co-owner nv-stx5's conditions of 16 November 2026) A storage instance's authority
/// to revoke, for ONE `internal.auz.session_revoke` dispatch from the agent, exactly one cluster session: point reads of
/// the CredentialHashIndex `0x29` row and, for update, the Session `0x28` row it names, then one compare-and-set of
/// that `0x28` row from Active to Revoked (Logout), at System, in one transaction. Nothing else: no insert, no
/// delete, no `0x29` write, no other family. It is NOT a [`RequestContext`], names no principal, tenant, namespace or
/// session (the session comes from the verified caller in the request, and CP-019 checks the index names it), its actor
/// is the minting storage instance, and the kernel mints it from its live view only
/// (`nv_stx_kernel::authority::mint_cluster_session_revoke_grant`, kernel feature `cluster-session-mint`), for one
/// dispatch, never cached or reused.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it
/// (`MetadataScope::for_cluster_session_revoke`). Its `Debug` prints nothing but its name.
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::ClusterSessionRevokeGrant;
/// let _ = ClusterSessionRevokeGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::ClusterSessionRevokeGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::ClusterSessionRevokeGrant>();
/// fn by(g: &nv_stx_types::context::ClusterSessionRevokeGrant) -> nv_stx_errors::Deadline { g.deadline() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct ClusterSessionRevokeGrant {
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl ClusterSessionRevokeGrant {
    /// The kernel's constructor; `deadline` is the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            minted_by,
            deadline,
        }
    }

    /// The storage instance that minted it: the actor of the write (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for ClusterSessionRevokeGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClusterSessionRevokeGrant")
            .finish_non_exhaustive()
    }
}

/// (S4.21 `internal.auz.evaluate`; SEAM-03 owner nv-stx5's ruling of 14 November 2026, items 1-6) A storage instance's
/// authority to read, for ONE `internal.auz.evaluate` dispatch from the agent, exactly what one namespace
/// authorization decision needs: one namespace's NamespaceRoleBinding `0x43` rows (bounded, read only; only the
/// subject's `Active` ones leave the broker), that namespace's NsPolicy stripe 0 and the subject's Principal `0x04` row,
/// in one snapshot. It is NOT a [`RequestContext`] and grants no write; its actor is
/// [`NamespaceAuthzReadGrant::minted_by`], the storage instance. The namespace and the subject are what the agent's
/// dispatch names (the matched path's target chain and the verified session's principal); the grant names them so the
/// scope built from it can reach nothing else, and grants nothing about them: the decision is made on what is read.
/// The kernel mints it from its live view only (`nv_stx_kernel::authority::mint_namespace_authz_read_grant`, kernel
/// feature `cluster-session-mint`, storage's alone); it lives no longer than the dispatch and is never cached or reused.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it
/// (`MetadataScope::for_namespace_authz_read`). Its `Debug` prints nothing but its name.
///
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{NamespaceAuthzReadGrant, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(g: &NamespaceAuthzReadGrant) { wants_ctx(g) }
/// ```
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::NamespaceAuthzReadGrant;
/// let _ = NamespaceAuthzReadGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::NamespaceAuthzReadGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::NamespaceAuthzReadGrant>();
/// fn by(g: &nv_stx_types::context::NamespaceAuthzReadGrant) -> nv_stx_errors::Deadline { g.deadline() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct NamespaceAuthzReadGrant {
    scope: NamespaceScope,
    subject: crate::id::PrincipalId,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl NamespaceAuthzReadGrant {
    /// The kernel's constructor; `deadline` is the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        scope: NamespaceScope,
        subject: crate::id::PrincipalId,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            scope,
            subject,
            minted_by,
            deadline,
        }
    }

    /// The one namespace the read reaches.
    pub fn scope(&self) -> NamespaceScope {
        self.scope
    }
    /// The one principal whose bindings and `0x04` row the read reaches.
    pub fn subject(&self) -> crate::id::PrincipalId {
        self.subject
    }
    /// The storage instance that minted it: the actor of the read (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for NamespaceAuthzReadGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NamespaceAuthzReadGrant")
            .finish_non_exhaustive()
    }
}

/// (S4.3 PR-C slice C1; SEAM-03 owner nv-stx5's ruling R-S43C1 of 16 November 2026) A storage instance's authority to
/// read, for one key-retirement census pass, one namespace's RecordDirectory `0x22` rows (plain and object-grouped),
/// StagingLease `0x24` rows and SupersedingEnvelope `0x26` rows, read only, through read snapshots. It is NOT a
/// [`RequestContext`] and grants no write; its actor is [`RetireCensusGrant::minted_by`], the storage instance. The
/// kernel mints it from its live view only (`nv_stx_kernel::authority::mint_retire_census_grant`, kernel feature
/// `retire-census-mint`, storage's alone), for an `Active` namespace, at that namespace's live epoch and policy
/// generation; its deadline is capped by the kernel.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it
/// (`MetadataScope::for_retire_census`). Its `Debug` prints nothing but its name.
///
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{RetireCensusGrant, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(g: &RetireCensusGrant) { wants_ctx(g) }
/// ```
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::RetireCensusGrant;
/// let _ = RetireCensusGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::RetireCensusGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::RetireCensusGrant>();
/// fn by(g: &nv_stx_types::context::RetireCensusGrant) -> nv_stx_errors::Deadline { g.deadline() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct RetireCensusGrant {
    scope: NamespaceScope,
    namespace_epoch: NamespaceEpoch,
    policy_generation: PolicyGeneration,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl RetireCensusGrant {
    /// The kernel's constructor. The values are the kernel's live view's (its caller checks them); `deadline` is the
    /// kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        scope: NamespaceScope,
        namespace_epoch: NamespaceEpoch,
        policy_generation: PolicyGeneration,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            scope,
            namespace_epoch,
            policy_generation,
            minted_by,
            deadline,
        }
    }

    /// The one namespace the census reads.
    pub fn scope(&self) -> NamespaceScope {
        self.scope
    }
    /// The namespace epoch the grant was minted at.
    pub fn namespace_epoch(&self) -> NamespaceEpoch {
        self.namespace_epoch
    }
    /// The policy generation the grant was minted at.
    pub fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }
    /// The storage instance that minted it: the actor of the read (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for RetireCensusGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RetireCensusGrant").finish_non_exhaustive()
    }
}

/// (S4.32 S6r, the lost-rows census; SEAM-03 owner nv-stx-6e's yes of 22 November 2026, purpose 57, P3) A storage
/// instance's authority to read, for one protection-census pass, one namespace's RecordDirectory `0x22` rows (plain
/// and object-grouped), read only, through read snapshots. It is a separate authority from [`RetireCensusGrant`]
/// (P4): neither builds the other's scope. It is NOT a [`RequestContext`] and grants no write; its actor is
/// [`ProtectionCensusGrant::minted_by`], the storage instance. The kernel mints it from its live view only
/// (`nv_stx_kernel::authority::mint_protection_census_grant`, kernel feature `protection-census-mint`, storage's
/// alone), for an `Active` namespace, at that namespace's live epoch and policy generation; its deadline is capped by
/// the kernel.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it
/// (`MetadataScope::for_protection_census`). Its `Debug` prints nothing but its name.
///
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{ProtectionCensusGrant, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(g: &ProtectionCensusGrant) { wants_ctx(g) }
/// ```
/// Not a retirement census grant:
/// ```compile_fail
/// use nv_stx_types::context::{ProtectionCensusGrant, RetireCensusGrant};
/// fn wants(_: RetireCensusGrant) {}
/// fn give(g: ProtectionCensusGrant) { wants(g) }
/// ```
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::ProtectionCensusGrant;
/// let _ = ProtectionCensusGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::ProtectionCensusGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::ProtectionCensusGrant>();
/// fn by(g: &nv_stx_types::context::ProtectionCensusGrant) -> nv_stx_errors::Deadline { g.deadline() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct ProtectionCensusGrant {
    scope: NamespaceScope,
    namespace_epoch: NamespaceEpoch,
    policy_generation: PolicyGeneration,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl ProtectionCensusGrant {
    /// The kernel's constructor. The values are the kernel's live view's (its caller checks them); `deadline` is the
    /// kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        scope: NamespaceScope,
        namespace_epoch: NamespaceEpoch,
        policy_generation: PolicyGeneration,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            scope,
            namespace_epoch,
            policy_generation,
            minted_by,
            deadline,
        }
    }

    /// The one namespace the census reads.
    pub fn scope(&self) -> NamespaceScope {
        self.scope
    }
    /// The namespace epoch the grant was minted at.
    pub fn namespace_epoch(&self) -> NamespaceEpoch {
        self.namespace_epoch
    }
    /// The policy generation the grant was minted at.
    pub fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }
    /// The storage instance that minted it: the actor of the read (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for ProtectionCensusGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProtectionCensusGrant")
            .finish_non_exhaustive()
    }
}

/// (S4.32 S6r PR C, the lost-rows census's per-transition audit record; XO ruling option 1, 22 November 2026) A storage
/// instance's authority to write, in ONE transaction of its own, ONE `top.protection.rows_lost` audit event into one
/// namespace's outbox partition 0 (`MetadataScope::for_protection_audit`, purpose `ProtectionAudit`), and nothing else:
/// no read of any record, no other family, partition or namespace. It is a separate authority from
/// [`ProtectionCensusGrant`], which reads and never writes: neither builds the other's scope. It is NOT a
/// [`RequestContext`] and names no principal; its actor is [`ProtectionAuditGrant::minted_by`], the storage instance
/// (the event's actor is the system service `storage`). The kernel mints it from its live view only
/// (`nv_stx_kernel::authority::mint_protection_audit_grant`, kernel feature `protection-audit-mint`, storage's alone),
/// for an `Active` namespace, at that namespace's live epoch and policy generation; its deadline is capped by the
/// kernel.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it. Its
/// `Debug` prints nothing but its name.
///
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{ProtectionAuditGrant, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(g: &ProtectionAuditGrant) { wants_ctx(g) }
/// ```
/// Not a protection census grant (the census reads, this writes):
/// ```compile_fail
/// use nv_stx_types::context::{ProtectionAuditGrant, ProtectionCensusGrant};
/// fn wants(_: ProtectionCensusGrant) {}
/// fn give(g: ProtectionAuditGrant) { wants(g) }
/// ```
/// Nor the other way round:
/// ```compile_fail
/// use nv_stx_types::context::{ProtectionAuditGrant, ProtectionCensusGrant};
/// fn wants(_: ProtectionAuditGrant) {}
/// fn give(g: ProtectionCensusGrant) { wants(g) }
/// ```
/// Not a retirement census grant:
/// ```compile_fail
/// use nv_stx_types::context::{ProtectionAuditGrant, RetireCensusGrant};
/// fn wants(_: RetireCensusGrant) {}
/// fn give(g: ProtectionAuditGrant) { wants(g) }
/// ```
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::ProtectionAuditGrant;
/// let _ = ProtectionAuditGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::ProtectionAuditGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::ProtectionAuditGrant>();
/// fn by(g: &nv_stx_types::context::ProtectionAuditGrant) -> nv_stx_errors::Deadline { g.deadline() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct ProtectionAuditGrant {
    scope: NamespaceScope,
    namespace_epoch: NamespaceEpoch,
    policy_generation: PolicyGeneration,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl ProtectionAuditGrant {
    /// The kernel's constructor. The values are the kernel's live view's (its caller checks them); `deadline` is the
    /// kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        scope: NamespaceScope,
        namespace_epoch: NamespaceEpoch,
        policy_generation: PolicyGeneration,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            scope,
            namespace_epoch,
            policy_generation,
            minted_by,
            deadline,
        }
    }

    /// The one namespace whose outbox the record is written into.
    pub fn scope(&self) -> NamespaceScope {
        self.scope
    }
    /// The namespace epoch the grant was minted at.
    pub fn namespace_epoch(&self) -> NamespaceEpoch {
        self.namespace_epoch
    }
    /// The policy generation the grant was minted at.
    pub fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }
    /// The storage instance that minted it: the writer of the record (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for ProtectionAuditGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProtectionAuditGrant")
            .finish_non_exhaustive()
    }
}

/// (S5.8 slice 1, `GET S/ingress-groups/{ig}` and `.../frontend-config`; SEAM-03 owner nv-stx5's ruling of 15 November
/// 2026, item 3) CP-023's authority to read, for ONE management dispatch, infrastructure IngressGroup `0x0B` rows by
/// exact point get, and nothing else: no range read, no write, no other family or domain. It is NOT a
/// [`RequestContext`], names no principal, tenant or namespace; its actor is [`IngressGroupReadGrant::minted_by`]. The
/// kernel mints it (part C of the slice); it lives no longer than the dispatch and is never cached or reused.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it
/// (`MetadataScope::for_ingress_groups`). Its `Debug` prints nothing but its name.
///
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{IngressGroupReadGrant, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(g: &IngressGroupReadGrant) { wants_ctx(g) }
/// ```
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::IngressGroupReadGrant;
/// let _ = IngressGroupReadGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::IngressGroupReadGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::IngressGroupReadGrant>();
/// fn by(g: &nv_stx_types::context::IngressGroupReadGrant) -> nv_stx_errors::Deadline { g.deadline() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct IngressGroupReadGrant {
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl IngressGroupReadGrant {
    /// The kernel's constructor; `deadline` is the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            minted_by,
            deadline,
        }
    }

    /// The instance that minted it: the actor of the read (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for IngressGroupReadGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IngressGroupReadGrant")
            .finish_non_exhaustive()
    }
}

/// (S4.20 P1b-1; SEAM-03 owner nv-stx5's ruling B1 of 18 November 2026, purpose 47) The authority of ONE forwarded
/// provider dispatch to write the provider-owned rows of ONE namespace (its own administrative families, by
/// insert-if-absent or compare-and-set only) and to move its own outbox consumer's cursor forward, in one transaction.
/// Which families and which consumer are the provider's is the minting storage's static table, applied when the
/// scope is built (`MetadataScope::for_provider_owned_records`). It is NOT a [`RequestContext`] and names no principal;
/// its actor is [`ProviderOwnedRecordsGrant::minted_by`] on behalf of [`ProviderOwnedRecordsGrant::provider`]. The
/// kernel mints it for the dispatch's origin provider only; it lives no longer than the dispatch (at most 5 s) and is
/// never cached or reused.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it. Its
/// `Debug` prints nothing but its name.
///
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{ProviderOwnedRecordsGrant, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(g: &ProviderOwnedRecordsGrant) { wants_ctx(g) }
/// ```
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::ProviderOwnedRecordsGrant;
/// let _ = ProviderOwnedRecordsGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::ProviderOwnedRecordsGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::ProviderOwnedRecordsGrant>();
/// fn by(g: &nv_stx_types::context::ProviderOwnedRecordsGrant) -> &str { g.provider() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct ProviderOwnedRecordsGrant {
    scope: NamespaceScope,
    namespace_epoch: NamespaceEpoch,
    policy_generation: PolicyGeneration,
    provider: String,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

/// The values of a [`ProviderOwnedRecordsGrant`], for the kernel's constructor. Building one is harmless: only
/// [`ProviderOwnedRecordsGrant::mint`] (kernel-only) turns it into a grant.
#[derive(Clone, Debug)]
pub struct ProviderOwnedRecordsGrantParts {
    /// The one namespace the dispatch writes.
    pub scope: NamespaceScope,
    /// The live namespace epoch the grant was minted at.
    pub namespace_epoch: NamespaceEpoch,
    /// The live policy generation the grant was minted at.
    pub policy_generation: PolicyGeneration,
    /// The dispatch's origin provider (`cp-NNN`), the only one the grant acts for.
    pub provider: String,
    /// The storage instance that minted it.
    pub minted_by: ServiceInstanceRef,
    /// The kernel's deadline, already capped.
    pub deadline: nv_stx_errors::Deadline,
}

impl ProviderOwnedRecordsGrant {
    /// The kernel's constructor. The values are the kernel's live view's and the verified dispatch's (its caller
    /// checks them).
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(_seal: &crate::MintToken, p: ProviderOwnedRecordsGrantParts) -> Self {
        Self {
            scope: p.scope,
            namespace_epoch: p.namespace_epoch,
            policy_generation: p.policy_generation,
            provider: p.provider,
            minted_by: p.minted_by,
            deadline: p.deadline,
        }
    }

    /// The one namespace the dispatch writes.
    pub fn scope(&self) -> NamespaceScope {
        self.scope
    }
    /// The namespace epoch the grant was minted at.
    pub fn namespace_epoch(&self) -> NamespaceEpoch {
        self.namespace_epoch
    }
    /// The policy generation the grant was minted at.
    pub fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }
    /// The provider the grant acts for: the verified dispatch's origin.
    pub fn provider(&self) -> &str {
        &self.provider
    }
    /// The storage instance that minted it: the actor of the write (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for ProviderOwnedRecordsGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProviderOwnedRecordsGrant")
            .finish_non_exhaustive()
    }
}

/// (S4.20 P1b-3a; SEAM-03 owner nv-stx5's YES of 19 November 2026, purpose 50) The authority of ONE forwarded provider
/// dispatch to READ the provider-owned rows of ONE namespace: point gets and one bounded range read of the families the
/// minting storage's static table gives the dispatch's (provider, origin), applied when the scope is built
/// (`MetadataScope::for_provider_owned_read`); no write of any kind. It is NOT a [`RequestContext`] and names no
/// principal; its actor is [`ProviderOwnedReadGrant::minted_by`] on behalf of [`ProviderOwnedReadGrant::provider`]. The
/// kernel mints it for the dispatch's origin provider only; it lives no longer than the dispatch (at most 5 s) and is
/// never cached or reused.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it. Its
/// `Debug` prints nothing but its name.
///
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{ProviderOwnedReadGrant, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(g: &ProviderOwnedReadGrant) { wants_ctx(g) }
/// ```
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::ProviderOwnedReadGrant;
/// let _ = ProviderOwnedReadGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::ProviderOwnedReadGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::ProviderOwnedReadGrant>();
/// fn by(g: &nv_stx_types::context::ProviderOwnedReadGrant) -> &str { g.provider() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct ProviderOwnedReadGrant {
    scope: NamespaceScope,
    namespace_epoch: NamespaceEpoch,
    policy_generation: PolicyGeneration,
    provider: String,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

/// The values of a [`ProviderOwnedReadGrant`], for the kernel's constructor. Building one is harmless: only
/// [`ProviderOwnedReadGrant::mint`] (kernel-only) turns it into a grant.
#[derive(Clone, Debug)]
pub struct ProviderOwnedReadGrantParts {
    /// The one namespace the dispatch reads.
    pub scope: NamespaceScope,
    /// The live namespace epoch the grant was minted at.
    pub namespace_epoch: NamespaceEpoch,
    /// The live policy generation the grant was minted at.
    pub policy_generation: PolicyGeneration,
    /// The dispatch's origin provider (`cp-NNN`), the only one the grant acts for.
    pub provider: String,
    /// The storage instance that minted it.
    pub minted_by: ServiceInstanceRef,
    /// The kernel's deadline, already capped.
    pub deadline: nv_stx_errors::Deadline,
}

impl ProviderOwnedReadGrant {
    /// The kernel's constructor. The values are the kernel's live view's and the verified dispatch's (its caller
    /// checks them).
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(_seal: &crate::MintToken, p: ProviderOwnedReadGrantParts) -> Self {
        Self {
            scope: p.scope,
            namespace_epoch: p.namespace_epoch,
            policy_generation: p.policy_generation,
            provider: p.provider,
            minted_by: p.minted_by,
            deadline: p.deadline,
        }
    }

    /// The one namespace the dispatch reads.
    pub fn scope(&self) -> NamespaceScope {
        self.scope
    }
    /// The namespace epoch the grant was minted at.
    pub fn namespace_epoch(&self) -> NamespaceEpoch {
        self.namespace_epoch
    }
    /// The policy generation the grant was minted at.
    pub fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }
    /// The provider the grant acts for: the verified dispatch's origin.
    pub fn provider(&self) -> &str {
        &self.provider
    }
    /// The storage instance that minted it: the actor of the read (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for ProviderOwnedReadGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProviderOwnedReadGrant")
            .finish_non_exhaustive()
    }
}

/// (S4.20 P1b-2a; SEAM-03 owner nv-stx5's R1 of 19 November 2026, purpose 49) The authority of ONE storage start to
/// register ONE statically pinned outbox consumer in ONE namespace of the node's signed catalog assignment: insert its
/// OutboxConsumer `0x72` rows where absent, never overwrite one (a stored cursor is kept), and nothing else
/// (`MetadataScope::for_outbox_consumer_register`). Which consumer is pinned is the minting storage's static table,
/// checked before the mint. It is NOT a [`RequestContext`] and names no principal; its actor is
/// [`OutboxConsumerRegisterGrant::minted_by`]. The kernel mints it per namespace and per call; it lives no longer than
/// the start's deadline (at most 5 s) and is never cached or reused.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it. Its
/// `Debug` prints nothing but its name.
///
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{OutboxConsumerRegisterGrant, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(g: &OutboxConsumerRegisterGrant) { wants_ctx(g) }
/// ```
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::OutboxConsumerRegisterGrant;
/// let _ = OutboxConsumerRegisterGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::OutboxConsumerRegisterGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::OutboxConsumerRegisterGrant>();
/// fn of(g: &nv_stx_types::context::OutboxConsumerRegisterGrant) -> &str { g.consumer() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct OutboxConsumerRegisterGrant {
    scope: NamespaceScope,
    namespace_epoch: NamespaceEpoch,
    policy_generation: PolicyGeneration,
    consumer: String,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

/// The values of an [`OutboxConsumerRegisterGrant`], for the kernel's constructor. Building one is harmless: only
/// [`OutboxConsumerRegisterGrant::mint`] (kernel-only) turns it into a grant.
#[derive(Clone, Debug)]
pub struct OutboxConsumerRegisterGrantParts {
    /// The one namespace the registration writes, one of the node's assigned namespaces.
    pub scope: NamespaceScope,
    /// The live namespace epoch the grant was minted at.
    pub namespace_epoch: NamespaceEpoch,
    /// The live policy generation the grant was minted at.
    pub policy_generation: PolicyGeneration,
    /// The pinned consumer, the only one whose rows the grant inserts.
    pub consumer: String,
    /// The storage instance that minted it.
    pub minted_by: ServiceInstanceRef,
    /// The kernel's deadline, already capped.
    pub deadline: nv_stx_errors::Deadline,
}

impl OutboxConsumerRegisterGrant {
    /// The kernel's constructor. The values are the kernel's live view's and the minting storage's static table's
    /// (its caller checks them).
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(_seal: &crate::MintToken, p: OutboxConsumerRegisterGrantParts) -> Self {
        Self {
            scope: p.scope,
            namespace_epoch: p.namespace_epoch,
            policy_generation: p.policy_generation,
            consumer: p.consumer,
            minted_by: p.minted_by,
            deadline: p.deadline,
        }
    }

    /// The one namespace the registration writes.
    pub fn scope(&self) -> NamespaceScope {
        self.scope
    }
    /// The namespace epoch the grant was minted at.
    pub fn namespace_epoch(&self) -> NamespaceEpoch {
        self.namespace_epoch
    }
    /// The policy generation the grant was minted at.
    pub fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }
    /// The pinned consumer whose rows the grant inserts.
    pub fn consumer(&self) -> &str {
        &self.consumer
    }
    /// The storage instance that minted it: the actor of the write (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for OutboxConsumerRegisterGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OutboxConsumerRegisterGrant")
            .finish_non_exhaustive()
    }
}

/// (S5.8 slice 2, `PUT S/ingress-groups/{ig}`; SEAM-14 owner nv-stx7's write-mint ruling, condition 1) The evaluator's
/// sealed `ALLOW` of one System write: `principal` may perform `action` on `[System(cluster)]`, decided on the System
/// RoleBinding `0x06` row `binding` (its record revision `binding_revision`) and the principal's system-home `0x04` at
/// `principal_state_generation` (`internal.auz.evaluate` field 14). It is never a bool: the kernel's write mint consumes
/// it by value and checks every field against what the write asks for.
///
/// Only the kernel builds one (`mint` takes the kernel's [`crate::MintToken`]), at the request of the System evaluator
/// (nv-stx-storage's `internal.auz.evaluate` path, the one kernel build the feature reaches). It is neither `Clone` nor
/// `Copy`, has no serde, DM-CBE or prost form and no `From`/`Into`; its `Debug` prints nothing but its name.
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::SystemWriteAllow;
/// let _ = SystemWriteAllow::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::SystemWriteAllow>();
/// ```
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{RequestContext, SystemWriteAllow};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(a: &SystemWriteAllow) { wants_ctx(a) }
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::SystemWriteAllow>();
/// fn by(a: &nv_stx_types::context::SystemWriteAllow) -> nv_stx_types::id::PrincipalId { a.principal() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14 INV-AUZ-22: only an explicit allow grants
pub struct SystemWriteAllow {
    action: crate::action::ActionId,
    cluster: crate::id::ClusterId,
    principal: crate::id::PrincipalId,
    principal_state_generation: u64,
    binding: crate::id::RoleBindingId,
    binding_revision: u64,
}

/// The facts a [`SystemWriteAllow`] is minted over, all from one System evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemWriteAllowFacts {
    /// The action the evaluation allowed.
    pub action: crate::action::ActionId,
    /// The `[System]` target's cluster.
    pub cluster: crate::id::ClusterId,
    /// The principal it allowed.
    pub principal: crate::id::PrincipalId,
    /// The principal's state generation the evaluation was decided at (never 0).
    pub principal_state_generation: u64,
    /// The System RoleBinding `0x06` that granted.
    pub binding: crate::id::RoleBindingId,
    /// That binding row's record revision as the evaluation read it (never 0).
    pub binding_revision: u64,
}

impl SystemWriteAllow {
    /// The kernel's constructor.
    // SEAM-02 INV-DM-32: only the kernel mints an allow; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(_seal: &crate::MintToken, facts: SystemWriteAllowFacts) -> Self {
        Self {
            action: facts.action,
            cluster: facts.cluster,
            principal: facts.principal,
            principal_state_generation: facts.principal_state_generation,
            binding: facts.binding,
            binding_revision: facts.binding_revision,
        }
    }

    /// The action allowed.
    pub fn action(&self) -> &crate::action::ActionId {
        &self.action
    }
    /// The `[System]` target's cluster.
    pub fn cluster(&self) -> crate::id::ClusterId {
        self.cluster
    }
    /// The principal allowed.
    pub fn principal(&self) -> crate::id::PrincipalId {
        self.principal
    }
    /// The principal state generation the allow was decided at.
    pub fn principal_state_generation(&self) -> u64 {
        self.principal_state_generation
    }
    /// The System binding that granted.
    pub fn binding(&self) -> crate::id::RoleBindingId {
        self.binding
    }
    /// The granting binding row's record revision as read.
    pub fn binding_revision(&self) -> u64 {
        self.binding_revision
    }
}

impl core::fmt::Debug for SystemWriteAllow {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SystemWriteAllow").finish_non_exhaustive()
    }
}

/// (S5.8 slice 2, `PUT S/ingress-groups/{ig}`; SEAM-03 owner nv-stx5's rulings (A), (C), (D) and the 0x04 guard;
/// SEAM-14 owner nv-stx7's write-mint ruling, conditions 2 and 3) CP-023's authority to write ONE infrastructure
/// IngressGroup `0x0B` row by compare-and-put, for ONE management dispatch, under the System write it was minted from:
/// the principal, its state generation and the System RoleBinding `0x06` row (and its record revision) that the
/// evaluation decided on travel with it, so the write's transaction can lock and re-check exactly those two rows. Its
/// actor is [`IngressGroupWriteGrant::minted_by`]; it lives no longer than the dispatch and at most 30 s.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form and no `From`/`Into`; the scope built from it
/// consumes it (`MetadataScope::for_ingress_groups_write`, purpose `IngressGroupsWrite`). Its `Debug` prints nothing but
/// its name.
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::IngressGroupWriteGrant;
/// let _ = IngressGroupWriteGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::IngressGroupWriteGrant>();
/// ```
/// Not the read grant:
/// ```compile_fail
/// use nv_stx_types::context::{IngressGroupReadGrant, IngressGroupWriteGrant};
/// fn wants_read(_: IngressGroupReadGrant) {}
/// fn give(g: IngressGroupWriteGrant) { wants_read(g) }
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::IngressGroupWriteGrant>();
/// fn by(g: &nv_stx_types::context::IngressGroupWriteGrant) -> u64 { g.principal_state_generation() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority by itself
pub struct IngressGroupWriteGrant {
    principal: crate::id::PrincipalId,
    principal_state_generation: u64,
    binding: crate::id::RoleBindingId,
    binding_revision: u64,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl IngressGroupWriteGrant {
    /// The kernel's constructor; it consumes the evaluator's `allow`, and `deadline` is the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        allow: SystemWriteAllow,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            principal: allow.principal,
            principal_state_generation: allow.principal_state_generation,
            binding: allow.binding,
            binding_revision: allow.binding_revision,
            minted_by,
            deadline,
        }
    }

    /// The principal the write is for.
    pub fn principal(&self) -> crate::id::PrincipalId {
        self.principal
    }
    /// The principal's state generation the evaluation was decided at; the write re-checks it.
    pub fn principal_state_generation(&self) -> u64 {
        self.principal_state_generation
    }
    /// The System binding the evaluation decided on; the write re-checks it.
    pub fn binding(&self) -> crate::id::RoleBindingId {
        self.binding
    }
    /// That binding row's record revision as the evaluation read it.
    pub fn binding_revision(&self) -> u64 {
        self.binding_revision
    }
    /// The instance that minted it: the actor of the write.
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own and at most 30 s.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for IngressGroupWriteGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IngressGroupWriteGrant")
            .finish_non_exhaustive()
    }
}

/// (SEAM-06 §3.15.5 `PATCH S/time-policy`; SEAM-03 owner nv-stx5's ruling of 20 November 2026, condition 4) CP-023's
/// authority to replace the cluster's ONE infrastructure TimePolicy `0x0F` row, for ONE management dispatch, under the
/// System write it was minted from (the evaluator's sealed allow of `mgmt:system.time_policy.update`): the principal,
/// its state generation and the granting System binding (with its record revision) travel with it as the change's
/// actor, so CP-019's change transaction can lock and re-check exactly those two rows, as the ingress-group write does
/// (XO ruling M1, 20 November 2026). Its minter is [`TimePolicyWriteGrant::minted_by`]; it lives no longer than the
/// dispatch and at most 30 s.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form and no `From`/`Into`; the scope built from it
/// consumes it (`MetadataScope::for_time_policy_write`, purpose `TimePolicyWrite`). Its `Debug` prints nothing but its
/// name.
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::TimePolicyWriteGrant;
/// let _ = TimePolicyWriteGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::TimePolicyWriteGrant>();
/// ```
/// Not the ingress-group write grant:
/// ```compile_fail
/// use nv_stx_types::context::{IngressGroupWriteGrant, TimePolicyWriteGrant};
/// fn wants_ingress(_: IngressGroupWriteGrant) {}
/// fn give(g: TimePolicyWriteGrant) { wants_ingress(g) }
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::TimePolicyWriteGrant>();
/// fn by(g: &nv_stx_types::context::TimePolicyWriteGrant) -> nv_stx_types::id::PrincipalId { g.principal() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority by itself
pub struct TimePolicyWriteGrant {
    principal: crate::id::PrincipalId,
    principal_state_generation: u64,
    binding: crate::id::RoleBindingId,
    binding_revision: u64,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl TimePolicyWriteGrant {
    /// The kernel's constructor; it consumes the evaluator's `allow`, and `deadline` is the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        allow: SystemWriteAllow,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            principal: allow.principal,
            principal_state_generation: allow.principal_state_generation,
            binding: allow.binding,
            binding_revision: allow.binding_revision,
            minted_by,
            deadline,
        }
    }

    /// The principal the change is for: the change's actor.
    pub fn principal(&self) -> crate::id::PrincipalId {
        self.principal
    }
    /// The principal's state generation the evaluation was decided at; the change re-checks it.
    pub fn principal_state_generation(&self) -> u64 {
        self.principal_state_generation
    }
    /// The System binding the evaluation decided on; the change re-checks it.
    pub fn binding(&self) -> crate::id::RoleBindingId {
        self.binding
    }
    /// That binding row's record revision as the evaluation read it.
    pub fn binding_revision(&self) -> u64 {
        self.binding_revision
    }
    /// The instance that minted it.
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own and at most 30 s.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for TimePolicyWriteGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TimePolicyWriteGrant")
            .finish_non_exhaustive()
    }
}

/// (SEAM-03 owner nv-stx5's ruling of 15 November 2026, item 4; purpose 25) The authority to read, for ONE dispatch,
/// the System administrative RoleBinding `0x06` rows (exact point gets and one bounded, paged range read of the System
/// scope's rows; never a tenant's) and the exact Principal `0x04` row of [`RoleBindingReadGrant::subject`] at the system
/// home, and nothing else. It grants no write and decides nothing: which bindings are `Active` and grant is the
/// reader's question. It is NOT a [`RequestContext`]; its actor is [`RoleBindingReadGrant::minted_by`]. The kernel mints
/// it (part C of S5.8 slice 1); it lives no longer than the dispatch and is never cached or reused.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form, and the scope built from it consumes it
/// (`MetadataScope::for_role_binding_read`). Its `Debug` prints nothing but its name.
///
/// Not passable where a request context is taken:
/// ```compile_fail
/// use nv_stx_types::context::{RoleBindingReadGrant, RequestContext};
/// fn wants_ctx(_: &RequestContext) {}
/// fn give(g: &RoleBindingReadGrant) { wants_ctx(g) }
/// ```
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::RoleBindingReadGrant;
/// let _ = RoleBindingReadGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::RoleBindingReadGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::RoleBindingReadGrant>();
/// fn by(g: &nv_stx_types::context::RoleBindingReadGrant) -> nv_stx_types::id::PrincipalId { g.subject() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct RoleBindingReadGrant {
    subject: crate::id::PrincipalId,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl RoleBindingReadGrant {
    /// The kernel's constructor; `deadline` is the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        subject: crate::id::PrincipalId,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            subject,
            minted_by,
            deadline,
        }
    }

    /// The one principal whose system-home `0x04` row the read reaches.
    pub fn subject(&self) -> crate::id::PrincipalId {
        self.subject
    }
    /// The instance that minted it: the actor of the read (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for RoleBindingReadGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RoleBindingReadGrant")
            .finish_non_exhaustive()
    }
}

/// (S4.2-C; nv-stx7's SEAM-14 owner ruling of 18 November 2026) A storage instance's authority to write, for ONE
/// `metadata.system_role_binding.create` dispatch that CP-023 forwarded, exactly one System-scope RoleBinding `0x06` of
/// [`SystemRoleBindingGrant::subject`], with its single-use first-grant marker, its AdminIdempotency record and its T2
/// audit event. Like [`LimitsAdminGrant`] it is NOT a [`RequestContext`] and grants nothing about the actor: who may grant
/// is decided inside the write's own CP-019 transaction on the System rows it locks. It binds the write to an admitted
/// storage instance, now, and to one subject. The fields are private and the one constructor takes the kernel's
/// [`crate::MintToken`] behind `mint-context` (`nv_stx_kernel::authority::mint_system_role_binding_grant`).
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::SystemRoleBindingGrant;
/// let _ = SystemRoleBindingGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::SystemRoleBindingGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::SystemRoleBindingGrant>();
/// fn by(g: &nv_stx_types::context::SystemRoleBindingGrant) -> nv_stx_types::id::PrincipalId { g.subject() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct SystemRoleBindingGrant {
    subject: crate::id::PrincipalId,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl SystemRoleBindingGrant {
    /// The kernel's constructor; `deadline` is the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        subject: crate::id::PrincipalId,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            subject,
            minted_by,
            deadline,
        }
    }

    /// The one principal the write may bind (its system-home `0x04` the only subject row it reaches).
    pub fn subject(&self) -> crate::id::PrincipalId {
        self.subject
    }
    /// The storage instance that minted it: the actor of the write (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for SystemRoleBindingGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SystemRoleBindingGrant")
            .finish_non_exhaustive()
    }
}

/// (S3.6 slice 1a, EN-D2-07; nv-stx's SEAM-02 rulings Q1 and Q2 and nv-stx7's SEAM-14 ruling of 19 November 2026) A
/// storage instance's authority to write, for ONE `metadata.tenant.create` dispatch that CP-023 forwarded, exactly one
/// new tenant: its TenantRecord `0x01`, its TenantNameIndex `0x02` and its root's Principal `0x04`, with its
/// AdminIdempotency record and its T2 audit event. The new [`TenantCreateGrant::tenant`] and its root
/// [`TenantCreateGrant::root`] are drawn by the kernel inside the mint (its `tenant-create-mint` funnel), never by a
/// caller or a request. Like [`SystemRoleBindingGrant`] it grants nothing about the actor: who may create a tenant is
/// decided inside the write's own CP-019 transaction on the System rows it locks. The fields are private and the one
/// constructor takes the kernel's [`crate::MintToken`] behind `mint-context`
/// (`nv_stx_kernel::tenant_create::mint_tenant_create_grant`).
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::TenantCreateGrant;
/// let _ = TenantCreateGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::TenantCreateGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::TenantCreateGrant>();
/// fn by(g: &nv_stx_types::context::TenantCreateGrant) -> (nv_stx_types::id::TenantId, nv_stx_types::id::PrincipalId) {
///     (g.tenant(), g.root())
/// }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct TenantCreateGrant {
    tenant: crate::id::TenantId,
    root: crate::id::PrincipalId,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl TenantCreateGrant {
    /// The kernel's constructor; the IDs are the kernel's draw, `deadline` the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        tenant: crate::id::TenantId,
        root: crate::id::PrincipalId,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            tenant,
            root,
            minted_by,
            deadline,
        }
    }

    /// The new tenant (0x0001), drawn by the kernel: the one tenant whose rows the write may insert.
    pub fn tenant(&self) -> crate::id::TenantId {
        self.tenant
    }
    /// The new tenant's root (0x000F), drawn with it: the one Principal `0x04` the write may insert, homed in it.
    pub fn root(&self) -> crate::id::PrincipalId {
        self.root
    }
    /// The storage instance that minted it: the actor of the write (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for TenantCreateGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TenantCreateGrant").finish_non_exhaustive()
    }
}

/// (S4.10 P2 (b); the XO's grant of purpose 62 and nv-stx7's condition M2, 24 November 2026) A storage instance's
/// authority to ISSUE, for ONE `metadata.tenant_user.credential_reset.create` dispatch that CP-023 forwarded, one
/// CredentialReset `0x27` for [`CredentialResetIssueGrant::target`] in [`CredentialResetIssueGrant::tenant`] (both the
/// route's path, never a body field), with its AdminIdempotency record and its T2 audit event
/// (`MetadataScope::for_credential_reset_issue`, purpose `CredentialResetIssue`). Like [`TenantCreateGrant`] it grants
/// nothing about the actor: the super-admin decision is CP-019's, on the System rows it locks in the issue's own
/// transaction. A redeem never runs under it, and an issue never runs under a redeem scope. Kernel-minted only
/// (`nv_stx_kernel::authority::mint_credential_reset_issue_grant`).
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::CredentialResetIssueGrant;
/// let _ = CredentialResetIssueGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::CredentialResetIssueGrant>();
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct CredentialResetIssueGrant {
    tenant: crate::id::TenantId,
    target: crate::id::PrincipalId,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl CredentialResetIssueGrant {
    /// The kernel's constructor; `deadline` the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        tenant: crate::id::TenantId,
        target: crate::id::PrincipalId,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            tenant,
            target,
            minted_by,
            deadline,
        }
    }

    /// The path's tenant: the target's home.
    pub fn tenant(&self) -> crate::id::TenantId {
        self.tenant
    }
    /// The path's user: the one principal a reset is issued for.
    pub fn target(&self) -> crate::id::PrincipalId {
        self.target
    }
    /// The storage instance that minted it.
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for CredentialResetIssueGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CredentialResetIssueGrant")
            .finish_non_exhaustive()
    }
}

/// (S4.10 P2 (c); nv-stx7's condition M2) A storage instance's authority to REDEEM, for ONE
/// `internal.auz.credential_reset_redeem` dispatch from the agent (the pre-auth `POST /v1/auth/credential-resets/redeem`),
/// one CredentialReset `0x27` of [`CredentialResetRedeemGrant::target`] in [`CredentialResetRedeemGrant::tenant`] (both
/// the presented token's locator; the token's hash is the proof CP-019 checks), with its System T2 audit event
/// (`MetadataScope::for_credential_reset`, purpose `CredentialReset`). It grants nothing: a token that does not match the
/// row redeems nothing. An issue never runs under it. Kernel-minted only
/// (`nv_stx_kernel::authority::mint_credential_reset_redeem_grant`).
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::CredentialResetRedeemGrant;
/// let _ = CredentialResetRedeemGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::CredentialResetRedeemGrant>();
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct CredentialResetRedeemGrant {
    tenant: crate::id::TenantId,
    target: crate::id::PrincipalId,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl CredentialResetRedeemGrant {
    /// The kernel's constructor; `deadline` the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        tenant: crate::id::TenantId,
        target: crate::id::PrincipalId,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            tenant,
            target,
            minted_by,
            deadline,
        }
    }

    /// The token locator's tenant: the target's home.
    pub fn tenant(&self) -> crate::id::TenantId {
        self.tenant
    }
    /// The token locator's principal: the one principal whose reset is redeemed.
    pub fn target(&self) -> crate::id::PrincipalId {
        self.target
    }
    /// The storage instance that minted it.
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for CredentialResetRedeemGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CredentialResetRedeemGrant")
            .finish_non_exhaustive()
    }
}

/// (S3.6 slice 1b, EN-D2-07; nv-stx's SEAM-02 ruling Q1 and the XO's ruling of 19 November 2026) A storage instance's
/// authority to write, for ONE `metadata.tenant.namespace.create` dispatch that CP-023 forwarded, exactly one new
/// namespace in [`NamespaceCreateGrant::tenant`]: its NamespaceOwnership `0x02`, its NamespaceNameIndex `0x2E` row, its
/// fence, security profile and policy stripes, with its AdminIdempotency record and its T2 audit event. The new
/// [`NamespaceCreateGrant::namespace`] is drawn by the kernel inside the mint (its `tenant-create-mint` funnel), never by
/// a caller or a request; the tenant is the dispatch's chain (the route's path), never a body field. Like
/// [`TenantCreateGrant`] it grants nothing about the actor: who may create the namespace is decided inside the write's own
/// CP-019 transaction on the System rows it locks, and the tenant's TenantRecord is read there too. The fields are
/// private and the one constructor takes the kernel's [`crate::MintToken`] behind `mint-context`
/// (`nv_stx_kernel::tenant_create::mint_namespace_create_grant`).
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::NamespaceCreateGrant;
/// let _ = NamespaceCreateGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::NamespaceCreateGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::NamespaceCreateGrant>();
/// fn by(g: &nv_stx_types::context::NamespaceCreateGrant) -> nv_stx_types::scope::NamespaceScope {
///     g.scope()
/// }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority
pub struct NamespaceCreateGrant {
    tenant: crate::id::TenantId,
    namespace: crate::id::NamespaceId,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

impl NamespaceCreateGrant {
    /// The kernel's constructor; the namespace is the kernel's draw, `deadline` the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        tenant: crate::id::TenantId,
        namespace: crate::id::NamespaceId,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        Self {
            tenant,
            namespace,
            minted_by,
            deadline,
        }
    }

    /// The tenant the namespace is created in: the dispatch's chain, never a body field.
    pub fn tenant(&self) -> crate::id::TenantId {
        self.tenant
    }
    /// The new namespace (0x0002), drawn by the kernel: the one namespace whose rows the write may insert.
    pub fn namespace(&self) -> crate::id::NamespaceId {
        self.namespace
    }
    /// The new namespace's scope, `[tenant, namespace]`.
    pub fn scope(&self) -> crate::scope::NamespaceScope {
        crate::scope::NamespaceScope {
            tenant: self.tenant,
            namespace: self.namespace,
        }
    }
    /// The storage instance that minted it: the actor of the write (never a principal).
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for NamespaceCreateGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NamespaceCreateGrant")
            .finish_non_exhaustive()
    }
}

/// (S3.6 slice 2, EN-D2-07; SEAM-03 owner nv-stx's rulings Q1 (b), Q3 and Q4 of 20 November 2026; SEAM-14 owner
/// nv-stx7's rulings Q5 and Q6) A storage instance's authority to create, for ONE `metadata.tenant_user.create`
/// dispatch that CP-023 forwarded, exactly one principal and its first S3 credential in namespace
/// [`TenantUserCreateGrant::namespace`] of tenant [`TenantUserCreateGrant::tenant`]. It is minted only from the System
/// evaluator's sealed allow of `mgmt:tenants.users.create` ([`SystemWriteAllow`], consumed), so no allow, no grant; it
/// carries the allowed principal (the write's actor) with the state generation, System binding and binding record
/// revision the allow was decided on (the write's transaction re-checks all three, as the ingress-group write does),
/// the tenant of the path and the namespace of the body (neither is
/// authority by itself: CP-019 point-reads the namespace's own record in the write's transaction and refuses one that is
/// not the tenant's), the dispatch's CommitId and a deadline no later than the dispatch's. One grant, one scope
/// (`MetadataScope::for_tenant_user_create`, purpose `PrincipalAdmin`). (S3.6 slice 3) It also carries its
/// [`TenantUserGrantOp`]: the same grant type authorises `metadata.tenant_user.s3_credential.create` (one more S3
/// credential of an existing user, `MetadataScope::for_tenant_user_s3_credential_create`), and each scope constructor
/// refuses a grant of the other op. (S3.6 slice 4) A third op, `metadata.tenant_user.s3_credential.revoke`
/// (`MetadataScope::for_tenant_user_s3_credential_revoke`), is refused by the other two constructors, and its own
/// refuses theirs.
///
/// It is neither `Clone` nor `Copy`, has no serde, DM-CBE or prost form and no `From`/`Into`. Its `Debug` prints nothing
/// but its name.
///
/// Not constructible outside the kernel:
/// ```compile_fail
/// use nv_stx_types::context::TenantUserCreateGrant;
/// let _ = TenantUserCreateGrant::default();
/// ```
/// Not `Clone`:
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nv_stx_types::context::TenantUserCreateGrant>();
/// ```
/// The paired positive:
/// ```
/// fn needs_debug<T: core::fmt::Debug>() {}
/// needs_debug::<nv_stx_types::context::TenantUserCreateGrant>();
/// fn by(g: &nv_stx_types::context::TenantUserCreateGrant) -> nv_stx_types::id::PrincipalId { g.actor() }
/// ```
// SEAM-02 INV-DM-32: kernel-minted only (the token is the seal); SEAM-14: never a principal's authority by itself
pub struct TenantUserCreateGrant {
    tenant: crate::id::TenantId,
    namespace: crate::id::NamespaceId,
    actor: crate::id::PrincipalId,
    actor_state_generation: u64,
    binding: crate::id::RoleBindingId,
    binding_revision: u64,
    commit: crate::id::CommitId,
    op: TenantUserGrantOp,
    minted_by: ServiceInstanceRef,
    deadline: nv_stx_errors::Deadline,
}

/// (S3.6 slice 3; SEAM-03 owner nv-stx's ruling Q1 of 20 November 2026) Which one write a [`TenantUserCreateGrant`] was
/// minted for. The kernel sets it from the allow's own action ([`TenantUserCreateGrant::mint`] for
/// `mgmt:tenants.users.create`, [`TenantUserCreateGrant::mint_s3_credential`] for
/// `mgmt:tenants.users.s3_credentials.create`), and the scope that consumes the grant checks it: a create-user grant is
/// never consumed as an add-credential one, nor the reverse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantUserGrantOp {
    /// `POST /v1/tenants/{tenant_id}/users`: a new principal and its first S3 credential.
    CreateUser,
    /// `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials`: one more S3 credential of the EXISTING principal
    /// `user` (the route's path), nothing else of it.
    AddS3Credential {
        /// The principal the credential is added to.
        user: crate::id::PrincipalId,
    },
    /// (S3.6 slice 4; SEAM-03 owner nv-stx's ruling 14a Q1 of 20 November 2026)
    /// `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials/{credential_id}/revoke`: the revoke of the ONE S3
    /// credential `credential` of the EXISTING principal `user` (both the route's path), nothing else of it.
    RevokeS3Credential {
        /// The principal the credential belongs to.
        user: crate::id::PrincipalId,
        /// The credential revoked.
        credential: crate::id::CredentialId,
    },
}

/// What a [`TenantUserCreateGrant`] names besides the allow it consumes: the path's tenant, the body's namespace and
/// the dispatch's CommitId.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TenantUserTarget {
    /// The tenant of the route's path.
    pub tenant: crate::id::TenantId,
    /// The namespace of the request's body.
    pub namespace: crate::id::NamespaceId,
    /// The storage-minted CommitId of the write.
    pub commit: crate::id::CommitId,
}

impl TenantUserCreateGrant {
    /// The kernel's constructor; it consumes the evaluator's `allow`, and `deadline` is the kernel's, already capped.
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint(
        _seal: &crate::MintToken,
        allow: SystemWriteAllow,
        target: TenantUserTarget,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        // SEAM-14 INV-AUZ-30: the values the decision was made on, taken from the allow alone (never from the request), so
        // the write's transaction re-checks exactly them
        Self {
            tenant: target.tenant,
            namespace: target.namespace,
            actor: allow.principal,
            actor_state_generation: allow.principal_state_generation,
            binding: allow.binding,
            binding_revision: allow.binding_revision,
            commit: target.commit,
            op: TenantUserGrantOp::CreateUser,
            minted_by,
            deadline,
        }
    }

    /// (S3.6 slice 3) The kernel's constructor of an add-credential grant: as [`TenantUserCreateGrant::mint`], for one
    /// more S3 credential of the existing principal `user` (the route's path; CP-019 checks its membership in the
    /// write's transaction). Its op is [`TenantUserGrantOp::AddS3Credential`].
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint_s3_credential(
        _seal: &crate::MintToken,
        allow: SystemWriteAllow,
        target: TenantUserTarget,
        user: crate::id::PrincipalId,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        // SEAM-14 INV-AUZ-30: the decision's values from the allow alone, as `mint`; the op names the path's user
        Self {
            tenant: target.tenant,
            namespace: target.namespace,
            actor: allow.principal,
            actor_state_generation: allow.principal_state_generation,
            binding: allow.binding,
            binding_revision: allow.binding_revision,
            commit: target.commit,
            op: TenantUserGrantOp::AddS3Credential { user },
            minted_by,
            deadline,
        }
    }

    /// (S3.6 slice 4) The kernel's constructor of a revoke-credential grant: as [`TenantUserCreateGrant::mint`], for the
    /// revoke of the S3 credential `credential` of the existing principal `user` (both the route's path; CP-019 checks
    /// the credential is that user's in the grant's namespace, in the write's transaction). Its op is
    /// [`TenantUserGrantOp::RevokeS3Credential`].
    // SEAM-02 INV-DM-32: only the kernel mints a grant; the token is the seal, as for RequestContext::mint
    #[cfg(feature = "mint-context")]
    pub fn mint_s3_credential_revoke(
        _seal: &crate::MintToken,
        allow: SystemWriteAllow,
        target: TenantUserTarget,
        user: crate::id::PrincipalId,
        credential: crate::id::CredentialId,
        minted_by: ServiceInstanceRef,
        deadline: nv_stx_errors::Deadline,
    ) -> Self {
        // SEAM-14 INV-AUZ-30: the decision's values from the allow alone, as `mint`; the op names the path's user and
        // credential
        Self {
            tenant: target.tenant,
            namespace: target.namespace,
            actor: allow.principal,
            actor_state_generation: allow.principal_state_generation,
            binding: allow.binding,
            binding_revision: allow.binding_revision,
            commit: target.commit,
            op: TenantUserGrantOp::RevokeS3Credential { user, credential },
            minted_by,
            deadline,
        }
    }

    /// (S3.6 slice 3) The one write the grant was minted for; its consumer checks it (SEAM-03 owner's ruling Q1).
    pub fn op(&self) -> TenantUserGrantOp {
        self.op
    }

    /// The tenant the principal is created in (the route's path).
    pub fn tenant(&self) -> crate::id::TenantId {
        self.tenant
    }
    /// The namespace it joins (the request's body); CP-019 checks it is the tenant's.
    pub fn namespace(&self) -> crate::id::NamespaceId {
        self.namespace
    }
    /// The principal the System evaluation allowed: the write's actor.
    pub fn actor(&self) -> crate::id::PrincipalId {
        self.actor
    }
    /// The actor's state generation the evaluation was decided at; the write re-checks it.
    pub fn actor_state_generation(&self) -> u64 {
        self.actor_state_generation
    }
    /// The System binding the evaluation decided on; the write re-checks it.
    pub fn binding(&self) -> crate::id::RoleBindingId {
        self.binding
    }
    /// That binding row's record revision as the evaluation read it; the write re-checks it.
    pub fn binding_revision(&self) -> u64 {
        self.binding_revision
    }
    /// The write's CommitId.
    pub fn commit(&self) -> crate::id::CommitId {
        self.commit
    }
    /// The storage instance that minted it.
    pub fn minted_by(&self) -> ServiceInstanceRef {
        self.minted_by
    }
    /// The grant's deadline, no later than the dispatch's own.
    pub fn deadline(&self) -> nv_stx_errors::Deadline {
        self.deadline
    }
}

impl core::fmt::Debug for TenantUserCreateGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TenantUserCreateGrant")
            .finish_non_exhaustive()
    }
}
