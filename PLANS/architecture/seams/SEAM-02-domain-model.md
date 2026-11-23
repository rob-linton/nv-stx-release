# SEAM-02 Domain identities and core data model

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-02 / domain-model / DM |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-domain-model/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-lb** (derives the trusted RequestContext at ingress, keys its placement cache by DM identities); **nv-stx-storage** (re-validates context claims, resolves public versions to internal generations, stamps ownership and representation tags on every record); **nv-stx-kms** (consumes namespace, security-domain, bucket-encryption-profile and key-profile identities; rejects unknown or weaker profiles); **nv-stx-agent** with its built-in management host (serves DM identities over `/v1/...`, node scope `authority_scope=node` plus `node_id`, allocates tenant/namespace/bucket IDs through CP-023 and the metadata authority); **nv-stx-console** (stores node identity, binding and credential generations; never customer identities); **nv-stx-verifier** (issues admission results keyed by node identity, service role and admission generation); **extension host and plugin workers** (receive broker-derived invocation context built from DM types; cannot mint or widen it); **nv-stxctl** (parses and prints DM text encodings, sends object keys only in request bodies); **nv-stx-plugin** and the **PDK MCP adapter** (SDK re-exports DM types, golden fixtures, templates). Third parties: TiKV/PD store DM identities inside MD-encoded keys without interpreting them; HAProxy never sees them; NVIDIA DOCA/NIXL/cuObject see only opaque handles; identity providers supply issuer/subject inputs; external HSM/KMS and backup/telemetry destinations receive scoped references |
| Owning crates | `crates/nv-stx-types/` (the DM types and DM-CBE; `seams-owned = ["SEAM-02"]`); `crates/nv-stx-dcbor/` (the §3.16b profile `nvstx-dcbor-v1` and its COSE_Sign1 subset only, L1; `seams-owned = ["SEAM-02"]`; 0.13); `crates/nv-stx-mint-seal/` (the `MintToken` of §3.13's mint seal only, L0, no dependencies, confined to `nv-stx-types` and `nv-stx-kernel`; specified here but declared `seams-owned = []`, so it carries no `SEAM_VERSION`; 0.27) |
| Consuming crates/services | Every workspace crate except `crates/nv-stx-errors/`, which `nv-stx-types` itself depends on (SEAM-01 §3.3 L0 row; SEAM-20 OD-ERR-01 (a)): `crates/nv-stx-kernel/` (the only crate allowed to mint a RequestContext or a `ResolvedVersion`, and the minter of every authority-issued ID kind; OD-DM-17), `crates/nv-stx-metadata/`, `crates/nv-stx-format/`, `crates/nv-stx-encoded-store/`, `crates/nv-stx-object-io/`, `crates/nv-stx-locks/`, `crates/nv-stx-s3/`, `crates/nv-stx-rpc/`, `crates/nv-stx-transport/`, `crates/nv-stx-topology/`, `crates/nv-stx-net/`, `crates/nv-stx-identity/`, `crates/nv-stx-auth/`, `crates/nv-stx-kms-client/`, `crates/nv-stx-kms-proto/`, `crates/nv-stx-kms-core/`, `crates/nv-stx-console-proto/`, `crates/nv-stx-extension/`, `crates/nv-stx-plugin-sdk/`, `crates/nv-stx-mgmt-api/`, `crates/nv-stx-telemetry/`, `crates/nv-stx-config/`, `crates/nv-stx-admission/`, `crates/nv-stx-testkit/`; services `services/nv-stx-agent/`, `services/nv-stx-lb/`, `services/nv-stx-storage/`, `services/nv-stx-kms/`, `services/nv-stx-console/`, `services/nv-stx-verifier/`; providers `providers/cp-0xx-*`; plugins `plugins/*`; tools `tools/nv-stxctl/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/` |
| Machine-readable schemas | `schemas/records/dm/id-kinds.v1.json`, `schemas/records/dm/representation-codes.v1.json`, `schemas/records/dm/struct-codes.v1.json`, golden fixtures under `schemas/records/dm/fixtures/`, `schemas/errors/dm.v1.toml` (the §6 codes, domain 0x02, SEAM-20 fragment format; 0.4) |
| Planned schemas (created with the code that first needs them) | `schemas/records/dm/names.v1.json`, `schemas/records/dm/generations.v1.json`, `schemas/records/dm/namespace-security-profile.v1.json`, `schemas/records/dm/bucket-encryption-profile.v1.json`, `schemas/records/dm/bucket-transform-config.v1.json`, `schemas/records/dm/profile-registry.v1.json`, `schemas/records/dm/request-context-claim.v1.json`, `schemas/records/dm/scoped-token.v1.json`, `schemas/records/dm/lifecycle.v1.json`, `schemas/records/dm/capabilities.v1.json`, `schemas/openapi/components/dm.v1.json`, As of 0.11, `id-kinds.v1.json`, `struct-codes.v1.json`, `representation-codes.v1.json` and `schemas/errors/dm.v1.toml` exist, the other files listed are still to be created |
| Architecture sources | MVP §1 (L18, L24, L34, L40, L47), §3 (L177, L218, L256, L258-L283), §4 (L322-L349), §5 (L357-L375), §6 (L385-L501), §7 (L528-L572), §8 (L576-L584), §9 (L590-L613), §10 (L619-L653, L671-L674, L726-L738), §11 (L758-L808), §12 (L822, L840, L866, L882, L954, L971, L973), §13 (L977-L985), §14 (L1001), §15 (L1047), §16 (L1089, L1111, L1129, L1137), §17 (L1203), §18 (L1250-L1337), §20 (L1428-L1511), §21 (L1554-L1585), §23 (L1688, L1764); ADMIN §1.1 L34, §1.3 L64, §2 L89, §3 L98-L102, §3.1 L116, §4 L141-L154, §5 L176-L180, §6 L206-L210, §9.1 L271, §9.4 L316; MKT §1, §3, §4, §6, §7, §9; CPD §1, §2, §4, §7; PDE §2, §3, §7; DIST §4 L115; PCFG §2 L28-L50, §3 L54, §4 L97; COV §1-§9; CONF preamble L5, §1 L15-L19, §1.2-§1.4, §5.2, §8 L330, §13.2 L499, §14 C1 L533-L539, §14 C6 L589, §15; FPC §2 L30, §3, §5; FUTURE-FEATURES §Shared requirements L208; FUTURE-AI-DATA-CENTER-PLAN §3 L42, L51; CHECK L11, L145, L154; later additions in this draft: MVP §6 L420, §7 L540, §18 L1303, L1364; cross-seam audit additions: MVP §3 L262, §7 L550-L552, L566, §15 L1017, ADMIN §1.1 L38, MKT §4 L151, §6 L226 |

## 1 Purpose and boundary

This seam fixes the vocabulary every other nv-stx seam speaks: how a tenant, namespace, bucket, object, version,
upload, manifest, record, principal and node is identified; how those identities are validated, encoded and
compared; which generation and fencing counters exist; what the `NamespaceSecurityProfile`, the
`BucketEncryptionProfile` and the bucket transform configuration (with explicit `none`) contain; what the
trusted `RequestContext` of MVP §4 carries; and which lifecycle states a namespace may be in. The owning
crate, `crates/nv-stx-types/`, is a pure L0 library: no I/O, no async runtime, no cryptography, and its
workspace dependencies are `nv-stx-errors` (the L0 edge `nv-stx-types` → `nv-stx-errors`, SEAM-01 §3.3; SEAM-20
OD-ERR-01 (a)) and, since 0.27, the dependency-free L0 `nv-stx-mint-seal`, whose `MintToken` type it re-exports
(§3.13 "The mint seal"; SEAM-01 INV-WS-57) [PROPOSED].

What crosses the seam:

- Typed identifiers (Rust newtypes, a 16-byte canonical binary form, a canonical text form) for every entity
  in the hierarchy `tenant -> namespace -> bucket -> object key -> version` [ARCH] (MVP §1 L40).
- Name types and validation rules for tenant/namespace names, bucket names, object keys and folder
  prefixes, rack/site/server labels.
- Object version identities: internal generation, publication sequence, public S3 `versionId` alias.
- Generation counters and fencing-token base types (semantics owned by the seam named in each row of §3.8).
- Profile records: `NamespaceSecurityProfile`, `BucketEncryptionProfile`, `BucketTransformConfig`.
- The representation-code registry (compression, encryption, chunking and payload-class tags, with
  explicit `none`), and the profile-identifier registry with its admission/rejection rule.
- The trusted `RequestContext`, its serializable `ContextClaim` form, the ownership stamp and its
  verification rule.
- The namespace-bound scoped-token envelope (continuation tokens, object references, lock tokens, restore
  handles, management cursors) and the tenant/namespace/bucket lifecycle state machines.
- A canonical binary encoding of DM values used as MAC/AAD/digest input and for golden fixtures, with the
  workspace-wide struct-code registry that its struct header uses (§3.16a).
- The encoding of the SEAM-26 platform reference types `ResourceOwnerRef` and `ClockQualityObservation`, hosted
  in `nv-stx-types` under the SEAM-01 OD-WS-20 default (b) (§3.7a).
- The declaration and encodings of SEAM-19's artifact identity `ArtifactDigest`, hosted in `nv-stx-types` so that L1 crates can carry it (§3.7b).

Explicit non-goals (owned by neighbours):

| Not in this seam | Owner |
|---|---|
| Order-preserving TiKV key bytes, record value schemas, catalog record layout, cursors' resume semantics | SEAM-03 MD |
| On-disk record/segment/manifest framing, where representation tags sit in bytes, envelope layout | SEAM-04 PF |
| Write/read/publication protocol, crash states, multipart assembly | SEAM-05 IO |
| Lock, retention and fencing semantics; clock rules; epoch advancement procedures | SEAM-06 LK |
| S3 wire syntax, normalized operation codes, S3 error codes | SEAM-07 S3 |
| RPC envelope encoding that carries a `ContextClaim` | SEAM-08 RPC |
| Typed buffer implementation and registered-memory lifetimes | SEAM-09 TR |
| Inventory semantics, membership, placement-hint content | SEAM-11 TOP |
| Endpoint registry, DNS/SNI binding of names to IDs | SEAM-12 NET |
| Service identity, admission results, token-sealing key custody | SEAM-13 ID |
| Principal authentication, authorization decisions, scoped capability issuance | SEAM-14 AUZ |
| Key purposes, leases and envelopes | SEAM-15 KEY / SEAM-22 KMS |
| Plugin package/installation/binding/receipt records | SEAM-16 EXT |
| Management routes, OpenAPI documents, resource projection | SEAM-17 MGT |
| Artifact container, manifest, verification and what `artifact_digest` digests (DM only declares and encodes `ArtifactDigest`, §3.7b) | SEAM-19 DEP |
| Error code numbering and S3/HTTP mapping | SEAM-20 ERR |
| Limit encoding (disabled / unlimited-within-parent / zero), quotas | SEAM-21 ADM |
| Restore staging, backup manifest schema | SEAM-24 BAK |

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-lb` (`services/nv-stx-lb/`) | Producer of the RequestContext at ingress (through `nv-stx-kernel` and CP-021); consumer of name validation and `ObjectVersionIdentity`; (0.28) issuer, through the kernel minter, of a PUT's `InternalGenerationId` when it authorizes the PUT (SEAM-14 §3.15) [PROPOSED] | Derive namespace context from the authenticated endpoint/credential contract and validate SNI and HTTP authority on every (including multiplexed) request [ARCH] (MVP §12 L866); key the placement cache by `(tenant, namespace, bucket, exact key, internal generation, range/page)` [ARCH] (MVP §12 L882) | Take a namespace from an unsigned header, routing hint or connection-local default [ARCH] (MVP §4 L333, §12 L866); key any cache by public `versionId` alone or conflate successive `null` versions [ARCH] (MVP §12 L882) |
| `nv-stx-storage` (`services/nv-stx-storage/`) | Re-validator of context claims; resolver of public versions; stamper of ownership and representation tags | Re-validate claims at its trust boundary [ARCH] (MVP §4 L333); resolve public version aliases before creating internal capabilities [ARCH] (MVP §9 L613); ensure a fresh internal generation per publication [ARCH] (MVP §6 L494): adopt a PUT's lb-minted, token-bound one and refuse a duplicate; mint one for every other publication [PROPOSED] (0.28); persist explicit `none` tags [ARCH] (MVP §4 L339) | Treat a missing or unknown representation tag as `none` [ARCH] (MVP §4 L339); accept an unknown required profile or capability [ARCH] (MVP §4 L333) |
| `nv-stx-kms` (`services/nv-stx-kms/`) | Consumer of `NamespaceScope`, `SecurityDomainId`, `BucketEncryptionProfileId`, key-custody/transport profile IDs | Check namespace and purpose of every key reference against the context [ARCH] (MVP §10 L732); reject unknown or weaker profiles before issuing keys [ARCH] (MVP §18 L1325) | Trust a caller-supplied key ID without the namespace check [ARCH] (MVP §10 L732); receive any payload key, lease or envelope request for a bucket whose encryption profile is `none`: raw storage makes no payload KMS call [ARCH] (CPD §1 L55; ADMIN §9.4 L316). Non-payload uses selected by their own profile (metadata, backup or audit encryption) are separate (MVP §10 L649) |
| `nv-stx-agent` + built-in management host (`services/nv-stx-agent/`) | Producer of node-scoped identities (minted by the agent itself under `mint-ids`, OD-DM-17, only for the kinds its `[mint.kinds]` grants, each one whose §3.2 "Issued by" cell names it: `NodeId` 0x0010 at activation, SEAM-13 §3.5, 0.19, and since 0.30 `PrincipalId` 0x000F, `CredentialId` 0x0018, `EnrollmentClaimId` 0x001B and `RealmId` 0x00D0 for the node activation claim and the first node administrator, SEAM-14 §3.19, and since 0.31 `AuditEventId` 0x00A3 for its J1 host-journal audit writer, SEAM-18 §3.7) and of management JSON encodings; host of CP-023 which allocates tenant/namespace/bucket IDs through the metadata authority | Bind node responses, sessions and cursors to `authority_scope=node` and immutable `node_id` [ARCH] (ADMIN §1.1 L34); give every resource an immutable ID, parent IDs and revision [ARCH] (ADMIN §3 L98); keep stable node identity across development disable [ARCH] (MVP §3 L256) | Accept client-chosen IDs on create [ARCH] (immutable IDs come from authority, MKT §9 L281), or mass-assign server-owned fields [ARCH] (ADMIN §3 L98); reinterpret a failed cluster request as node-local [ARCH] (MKT §9 L283) |
| `nv-stx-console` (`services/nv-stx-console/`) | Consumer of `NodeId`, binding generation, credential generation, desired/effective configuration generations; producer of `ConsoleId` (0x00C0) and of console-scoped tokens (`AuthorityScope::Console`, §3.6, §3.14); mints itself under `mint-ids` (OD-DM-17) only the kinds it issues: the CON kinds 0x00C0-0x00CF, `RequestId` (0x0016) for its console-authority `/v1` and PDK `/dev/v1` requests and for each `ChannelRequest` it originates, `OperationId` (0x0017) for console-side operations, `DevSessionId` (0x001D, PDK role) and `EnrollmentGrantId` (0x00E8, console-issued grants, SEAM-13 §3.6 rule 7) | Record immutable device identity, binding generation and per-card desired/effective state [ARCH] (ADMIN §1.3 L64); advertise its own authority scope [ARCH] (ADMIN §1.3 L68; DIST §6 L147) | Store customer namespace identities, object keys or bucket names [PROPOSED; consistent with DIST and CON scope] |
| `nv-stx-verifier` (`services/nv-stx-verifier/`) | Producer of admission results referenced by `AdmissionRef` in the RequestContext; mints only `AdmissionId` (0x0019) and the ID kinds 0x00E0-0x00E7 itself under `mint-ids` (OD-DM-17; 0x00E8 `EnrollmentGrantId` is issued and minted by `nv-stx-console`) | Bind each admission result to `NodeId`, `ServiceRole` and an `AdmissionGeneration` [PROPOSED]; never approve its own requester [ARCH] (MVP §3 L169, L274) | Issue a result that names a namespace/role binding without marking it administrator-authorized rather than hardware-measured [ARCH] (MVP §3 L274) |
| Extension host and plugin workers (`crates/nv-stx-extension/`, `plugins/`, `providers/`) | Consumers of the broker-derived invocation context (FPC §3 L50; MKT §9 L392) built from DM types | Carry immutable tenant, namespace, bucket, binding/generation, invocation/job, source version and pipeline revision IDs [ARCH] (MKT §9 L392) | Select or widen the namespace context [ARCH] (MKT §3 L84); mint authority or pick another tenant/namespace from a parameter [ARCH] (MKT §4 L155) |
| Trusted product providers (CP-009..CP-011, CP-013, CP-014, CP-018, CP-019, CP-021) | In-process consumers of `&RequestContext` | CP-021 submits normalized operations with verified identity [ARCH] (CPD §4 L161); CP-019 derives namespace context from authenticated authority on every key/index range [ARCH] (CPD §4 L159); CP-014 writes explicit representation tags [ARCH] (CPD §4 L154) | Construct a RequestContext (only `nv-stx-kernel` may) [PROPOSED] |
| Process-mode providers (CP-023, CP-020, CP-005, CP-006; `nv-stx-provider@<cp>`, SEAM-19 §3.2) | Receive a serialized projection of the context in the `nvpv/1` family body (SEAM-16 §3.19.5; management dispatch per SEAM-17 `dispatch.proto`), never a `&RequestContext`: CP-023 runs across the host process boundary through bounded typed dispatch [ARCH] (CPD §1 L45) | Treat the projection as a claim bound to the admitted provider session and act only inside the scope it names; reach other services only with their own admitted service identity (SEAM-16 §3.19.5) [PROPOSED] | Construct, widen or forward a RequestContext, or reuse a projection for another request [PROPOSED] |
| `nv-stxctl` (`tools/nv-stxctl/`) | Client of DM text encodings | Send object keys only in JSON bodies (via `POST N/objects/resolve`) with lossless encoding [ARCH] (ADMIN §9.1 L271) | Normalize, trim, percent-decode or case-fold object keys [ARCH] (MVP §7 L528; MVP §12 L874 "do not normalize object keys") or bucket names [PROPOSED] |
| `nv-stx-plugin` + PDK MCP adapter (`tools/nv-stx-plugin/`, `tools/pdk-mcp/`) | Re-export DM types in the SDK; generate fixtures | Expose read-only DM types to authors, either re-exported or generated from `schemas/records/dm/` (SEAM-01 OD-WS-06 decides which; see OD-DM-17) [PROPOSED]; label offline fixtures as fixtures [ARCH] (MVP §4 L306) | Offer authors a constructor for a trusted context or for authority-issued IDs [PROPOSED] |
| TiKV/PD (third party) | Stores DM identities inside MD-encoded keys and values | Nothing beyond MD's contract | Act as an authorization or ownership boundary: native keyspaces or prefixes provide partitioning, not a presumed authorization boundary [ARCH] (MVP §6 L387) |
| HAProxy (third party) | TCP round robin only | - | See or select DM identities; it terminates no TLS [ARCH] (MVP §3 L161) |
| NVIDIA DOCA/NIXL/cuObject (third party) | Operate on opaque native handles | - | Receive namespace authority; ownership is tracked on the Rust side (SEAM-09/10) [PROPOSED; basis: device-registration/DMA details stay in transport/accelerator adapters, MVP §4 L337]. Any vendor handle or limit detail is "qualify in M0" (DOCA 3.5.0098 on the fsp01 BF3 since 1 November 2026, operator decision D26) |
| Identity providers, external HSM/KMS, backup/telemetry destinations (third party) | Supply issuer/subject evidence; receive scoped references and manifests | - | Assign roles or namespace grants through an authentication result [ARCH] (ADMIN §3.1 L116; CPD §2 L83) |

[PROPOSED] The service names `nv-stx-console` and `nv-stx-verifier` (and their `services/` paths) were named by
the product owner on 31 October 2026; the architecture describes "the headless console" and "device verifier
and admission workers in shared management services" (MVP §3 L169; MVP §21 L1566) without naming them.

## 3 Contract

### 3.1 Identity hierarchy and scope types

[ARCH] The identity hierarchy is `tenant -> namespace -> bucket -> object key -> version` (MVP §1 L40). The
resource containment hierarchy is `system shared capacity -> tenant -> namespace -> bucket`; users and service
accounts are principals and accounting dimensions, not containment parents (MVP §6 L456; ADMIN §6 L206).
[ARCH] A namespace is an independent data and security domain even inside one tenant (MVP §1 L40), an
enforced authority and data domain rather than a key prefix (MVP §6 L411).

[PROPOSED] Scope types compose strictly downward; every scope carries all of its ancestors so that an
ownership check never needs a second lookup:

```rust
// crates/nv-stx-types/src/scope.rs
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TenantScope { pub tenant: TenantId }

/// Also used as the ownership stamp on every customer record (INV-DM-18).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NamespaceScope { pub tenant: TenantId, pub namespace: NamespaceId }

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BucketScope { pub ns: NamespaceScope, pub bucket: BucketId }

/// Exact object identity. Also the writer-lock identity (tenant, namespace, bucket-id, exact-key),
/// which may name a key that does not exist yet (MVP §7 L562).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectIdentity { pub bucket: BucketScope, pub key: ObjectKey }

/// The binding tuple for pinned reads, placement hints and capabilities (MVP §6 L494).
/// Constructible only behind `mint-ids` and only by nv-stx-kernel (the other `mint-ids` holders may call only
/// `TypedId::generate` for their own kinds, OD-DM-17): when the kernel mints a
/// `ResolvedVersion` from SEAM-03's unminted `VersionRecordView` after the ownership check (3.4), or when
/// it creates a write candidate with a fresh `InternalGenerationId`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectVersionIdentity { object: ObjectIdentity, generation: InternalGenerationId }

impl NamespaceScope {
    /// SEAM-02 INV-DM-18: missing or inconsistent ownership is rejected.
    pub fn verify_owner(&self, found: Option<&NamespaceScope>) -> Result<(), DomainError> {
        match found {
            None => Err(DomainError::OwnershipMissing),
            Some(o) if o != self => Err(DomainError::OwnershipMismatch),
            Some(_) => Ok(()),
        }
    }
    /// SEAM-02 INV-DM-33: a two-scope operation must stay inside one namespace.
    pub fn require_same(&self, other: &NamespaceScope) -> Result<(), DomainError> { /* ... */ }
}
```

[ARCH] Every manifest, chunk, lock, cache entry, identity mapping, upload, index, event, key handle and
recovery record carries verified tenant and namespace ownership; missing, inconsistent or stale ownership
causes rejection (MVP §6 L413). Random IDs and optional database filtering alone are insufficient (MVP §6
L413): the random IDs of §3.2 never replace the ownership check. [PROPOSED] Each such record schema (owned by MD, PF, LK, KEY, BAK, EXT, TEL)
embeds a `NamespaceScope` field named `owner`; "stale" is checked by the owning seam against the relevant
generation (for example `AllocationGeneration` for PF, `NamespaceEpoch` for LK).

### 3.2 Entity identifiers

[ARCH] Namespace IDs are immutable and never reused after deletion (MVP §6 L411, L413); bucket IDs are
immutable and names are scoped aliases (MVP §6 L411); every management resource has an immutable ID and
names are aliases, not reusable authority (ADMIN §3 L98); immutable IDs come from authority (MKT §9 L281).
[ARCH] Chunk identifiers must never be unkeyed plaintext content hashes (CONF §5.2 L202).

[PROPOSED] All entity identifiers share one representation:

| Property | Value |
|---|---|
| Width | 128 bits (`[u8; 16]`) |
| Generation | 16 bytes from the OS CSPRNG (`getrandom`) by the issuing authority; never derived from names, content, time or counters. The kernel-issued kinds (an "Issued by" cell naming the kernel) are minted by `nv-stx-kernel::ids::mint::<Issuer, Kind>` from an `IdEntropy` the caller supplies (0.20; split in 0.29 with SEAM-01 0.53): the issuer markers `Lb`, `Agent` and `Kms` are always compiled and admit only the kinds whose cell names that service or says "kernel-linked services"; the all-kinds marker `Storage` exists only under the kernel feature `object`. In production the entropy is the OS CSPRNG (`aws_lc_rs::rand::SystemRandom`), implemented in each drawing service; a deterministic source only in tests. (0.31, planned for WP-D0-05 S4c-2: one shared implementation, `nv_stx_identity::entropy::OsEntropy`, replaces the per-service ones; every drawing service, nv-stx-lb's `IdEntropy` and nv-stx-agent included, already depends on nv-stx-identity. Until S4c-2 lands, the per-service rule above stands.) The nv-stx-lb kernel draws, when it authorizes, a PUT's `InternalGenerationId` (0x0004, since 0.28) and the `ScopedCapabilityId` (0x00D6) as `ids::mint::<Lb, InternalGenerationKind>` and `ids::mint::<Lb, ScopedCapabilityKind>`, with its own `IdEntropy` (0.29, with SEAM-01 0.53) |
| Reserved value | All-zero is invalid and never issued; decoding it fails with `DomainError::InvalidId` |
| Non-recycling | The issuing transaction inserts the ID into the kind's catalog with "must not exist, live or tombstoned" (MD enforces); tombstones are retained for the cluster lifetime. Uniqueness is therefore guaranteed by the authority, not by probability. **Exception (0.29, nv-stx7's M1 on #619):** a PUT's `InternalGenerationId` (0x0004), which the nv-stx-lb kernel mints when it authorizes the PUT (0.28), has no catalog insert at mint: its uniqueness rests on the ≥ 128-bit CSPRNG draw and the PUT token's binding and expiry, and storage refuses only a generation that already names a committed version (SEAM-05 INV-IO-54, `IO_GENERATION_EXISTS`). Storage-side detection of an abandoned attempt's reuse is SEAM-03 OD-MD-34 |
| Canonical binary form | The 16 bytes, unchanged; byte-wise comparison |
| Canonical text form | `<prefix>_<26 Crockford base32 characters>`, lowercase, no padding; the first base32 character is `0`-`7` (the top 2 of 130 bits are zero). Decoding accepts only the canonical form, so one ID has exactly one spelling |
| Typing | `TypedId<K: IdKind>`; a value of one kind never converts implicitly to another |
| Client input | Never accepted on create (IDs come from authority [ARCH] MKT §9 L281); clients reference existing IDs only, and those must resolve under the same authorized parent chain [ARCH] (ADMIN §4 L154) |
| Management metadata | Every management resource additionally carries parent IDs, a revision/ETag, a lifecycle state and timestamps; mutations use expected revisions and scoped durable idempotency [ARCH] (ADMIN §3 L98, L100; MVP §15 L1047). Those fields are MGT's (SEAM-17); DM supplies only the ID types |
| Not a substitute for ownership | A random ID is never accepted as proof of ownership or authorization [ARCH] (MVP §6 L413) |

Random IDs (rather than a time-ordered or counter-based form) also suit the development card: the
fsp01 BF3 has no time sync and boots more than a year behind (brief §6), so a time-derived ID would collide
across reboots or leak ordering.

```rust
// crates/nv-stx-types/src/id.rs
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id128([u8; 16]);

pub trait IdKind: Copy + 'static {
    const PREFIX: &'static str;  // text prefix, unique in the registry
    const KIND_CODE: u16;        // stable code used in scoped tokens and fixtures
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypedId<K: IdKind>(Id128, core::marker::PhantomData<K>);

impl<K: IdKind> TypedId<K> {
    /// Authority-side allocation, behind the `mint-ids` feature. Per-kind allowlist (OD-DM-17, enforced by
    /// SEAM-01 `layers.toml` `[mint]`/`[mint.kinds]`, INV-WS-40, CT-WS-23): nv-stx-kernel for every kind;
    /// services/nv-stx-verifier only for 0x0019 and 0x00E0-0x00E7; services/nv-stx-console only for
    /// 0x0016, 0x0017, 0x001D, 0x00C0-0x00CF and 0x00E8; services/nv-stx-agent only for 0x000F, 0x0010, 0x0018, 0x001B,
    /// 0x00A3 and 0x00D0 (0.19; 0.30; 0.31);
    /// nv-stx-metadata, CP-019 and every provider never. Other authorities obtain fresh IDs
    /// through the kernel (directly or through a kernel allocation capability).
    #[cfg(feature = "mint-ids")]
    /// The caller supplies the OS CSPRNG (getrandom or aws-lc-rs) through `IdEntropy`; an all-zero draw is retried
    /// at most 4 times, then `InvalidId` (a broken source), never an endless loop.
    pub fn generate(entropy: &mut impl IdEntropy) -> Result<Self, DomainError>;
    pub fn from_bytes(b: [u8; 16]) -> Result<Self, DomainError>;   // rejects all-zero
    pub fn as_bytes(&self) -> &[u8; 16];
    pub fn parse_text(s: &str) -> Result<Self, DomainError>;       // canonical form only
    pub fn to_text(&self) -> String;
}

/// Entropy for `TypedId::generate`, implemented by the caller over the OS CSPRNG. A crate trait rather than
/// `rand_core`: `rand_core` 0.6 contains `unsafe` and is not `[pure]`, which the SEAM-01 §3.3 L0 row requires.
pub trait IdEntropy { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError>; }

/// Declares the kind marker and `pub type $name = TypedId<$kind>;` (one representation for every kind; the
/// `pub struct NodeId(TypedId<..>)` lines of §3.7 are this alias).
macro_rules! define_id { ($name:ident, $kind:ident, $prefix:literal, $code:literal) => { /* ... */ } }
define_id!(TenantId,                 TenantKind,    "tn",  0x0001);
define_id!(NamespaceId,              NamespaceKind, "ns",  0x0002);
define_id!(BucketId,                 BucketKind,    "bk",  0x0003);
// ... remaining rows of the registry below
```

[PROPOSED] (#1099, B3; owner addition (a)) The all-zero `InternalGenerationId` stays invalid as an identity
everywhere, including in a record, on the wire and in logs. Its only meaning is one token-binding sentinel, the
unresolved `Current` read of §3.13: the capability decoder maps it to `BoundGeneration::UnresolvedCurrent` before any
`InternalGenerationId` is built, so `from_bytes` never sees it and keeps refusing all-zero.

ID kind registry (`schemas/records/dm/id-kinds.v1.json`). Codes and prefixes are append-only. "Semantics"
names the seam that defines what the entity is; DM owns only the type and encoding.

| Code | Prefix | Rust type | Entity | Issued by | Semantics |
|---|---|---|---|---|---|
| 0x0001 | `tn` | `TenantId` | Tenant | CP-023 via infrastructure catalog (MD) | DM |
| 0x0002 | `ns` | `NamespaceId` | Namespace | CP-023 via infrastructure catalog (MD) | DM |
| 0x0003 | `bk` | `BucketId` | Bucket | Kernel in namespace domain (MD) | DM |
| 0x0004 | `gn` | `InternalGenerationId` | One object publication candidate | Kernel: the nv-stx-lb kernel when it authorizes a PUT (SEAM-14 §3.15); the storage kernel at candidate creation for every other publication | DM / IO |
| 0x0005 | `up` | `UploadId` | Multipart upload | Kernel: the nv-stx-lb kernel when it authorizes a CreateMultipartUpload (pilot multipart, XO ruling of 6 November 2026); the storage kernel otherwise | DM / IO |
| 0x0006 | `cm` | `CommitId` | Publication attempt identity for idempotent reconciliation | Storage kernel | IO |
| 0x0007 | `mf` | `ManifestId` | Immutable manifest (root and pages) | Storage kernel | PF / MD |
| 0x0008 | `rc` | `RecordId` | Immutable record/chunk | CP-014 via kernel allocation | PF |
| 0x0009 | `sg` | `SegmentId` | Segment file | CP-014, drawn through the storage kernel (CP-014 holds no `mint-ids` grant; its SEAM-04 `SegmentIdSource` is wired by nv-stx-storage over `nv-stx-kernel::ids`, 0.20) | PF |
| 0x000A | `al` | `AllocationId` | Namespace-owned allocation | Kernel / CP-013 | PF |
| 0x000B | `ec` | `EcGroupId` | EC group/stripe set | CP-012 | PF / IO |
| 0x000C | `sd` | `SecurityDomainId` | Encryption/dedup security domain | Kernel at namespace or bucket creation | DM |
| 0x000D | `np` | `NamespaceProfileId` | A namespace's security-profile instance | Kernel at namespace creation | DM |
| 0x000E | `be` | `BucketEncryptionProfileId` | A bucket's creation-time encryption profile | Kernel at bucket creation | DM |
| 0x000F | `pr` | `PrincipalId` | Product principal (account) | CP-023 / built-in host; nv-stx-storage (`Storage` issuer marker, CreateTenantPrincipal only, S1.14 task 3 pilot allocation, XO ruling 7 Nov 2026) | AUZ |
| 0x0010 | `nd` | `NodeId` | One BlueField card running nv-stx | nv-stx-agent at first enabled core startup (activation, MVP §15 L1017; SEAM-11 §3.3, SEAM-13 §3.5) | TOP / ID |
| 0x0011 | `cl` | `ClusterId` | Cluster | Bootstrap | TOP |
| 0x0012 | `pl` | `PoolId` | Storage pool | Inventory | PF / TOP |
| 0x0013 | `md` | `MediaId` | Physical medium (new ID on replacement) | Inventory | TOP |
| 0x0014 | `rk` | `RackId` | Stable rack identity (see OD-DM-04) | Inventory | TOP |
| 0x0015 | `ep` | `EndpointId` | Namespace endpoint alias set | NET registry | NET |
| 0x0016 | `rq` | `RequestId` | One external request | Receiving service (kernel-linked services through `nv-stx-kernel`; `nv-stx-console` itself for each console-authority `/v1` or PDK `/dev/v1` request it receives and each SEAM-23 `ChannelRequest` it originates) | TEL / ERR |
| 0x0017 | `op` | `OperationId` | Long-running management operation | Management host; `nv-stx-console` for console-side operations (SEAM-23 §3.22, §3.24) | MGT |
| 0x0018 | `cr` | `CredentialId` | Credential or session | nv-stx-agent management host (node realm) / AUZ / ID; nv-stx-storage (`Storage` issuer marker, CreateTenantPrincipal only, S1.14 task 3 pilot allocation, XO ruling 7 Nov 2026) | AUZ |
| 0x0019 | `ad` | `AdmissionId` | Admission result | nv-stx-verifier | ID |
| 0x001A | `cb` | `ConsoleBindingId` | One card-side console binding | nv-stx-agent management host | MGT / CON |
| 0x001B | `nc` | `EnrollmentClaimId` | One enrollment claim (`ec` is `EcGroupId`) | nv-stx-agent management host | MGT / ID |
| 0x001C | `ug` | `UpgradeId` (retired; not generated) | Retired, never issued: a core upgrade is identified by the `OperationId` (0x0017, `op_`) of the SEAM-19 §3.18 `CoreUpgrade` record, so `/v1/system/upgrades/{upgrade_id}` (ADMIN §1.1 L38) carries an `op_` ID (SEAM-17 §3.15, OD-MGT-18); code, prefix and type name are never reused | - | MGT |
| 0x001D | `ds` | `DevSessionId` | One PDK development session | `nv-stx-console` in its PDK role at `POST /dev/v1/sessions` (PDE §4 L78, L82; SEAM-17 §3.18.5; SEAM-23 §3.20.1) | MGT / DEP |
| 0x001E | `db` | `DebugGrantId` (retired; not generated) | Retired by operator ruling q78 (9 November 2026); never reused: code, prefix and type name are never issued again (`schemas/records/dm/id-kinds.v1.json` already carries `state: retired`). Was one development debug grant | - | MGT |
| 0x001F | - | - | Reserved for MGT | - | - |
| 0x0020 | `sl` | `StagingLeaseId` | One staging lease (SEAM-03 family `0x24`) | Storage kernel | MD / IO |
| 0x0021 | `mv` | `MvccLeaseId` | One MVCC protected-timestamp or snapshot lease (SEAM-03 deployment families `0x05`-`0x07`; not SEAM-15's KMS `LeaseId`) | Kernel, inserted by CP-019 | MD |
| 0x0022 | `oe` | `OutboxEventId` | One mutation-outbox event (SEAM-03 `0x70` `event_id`) | Kernel, inserted by CP-019 in the publication transaction | MD |
| 0x0023 | `ls` | `LockSessionId` | One writer-lock owner session (issued at acquire, reconcile and transfer) | nv-stx-storage kernel (LK) | LK |
| 0x0024 | `pt` | `ProtectionReceiptId` | One protection receipt (SEAM-05 `ProtectionReceipt.receipt_id`; distinct from the EXT plugin `ReceiptId` 0x0046) | Storage kernel | IO |
| 0x0025 | `pn` | `PinId` | One read/repair pin | Storage kernel | IO |
| 0x0026 | `pp` | `ProposalId` | One maintenance proposal | Storage kernel | IO |
| 0x0027 | `sv` | `ServerId` | Stable server identity under the `ServerName` label (all cards in one server share it) | Inventory (SEAM-11) | TOP |
| 0x0028 | `st` | `SiteId` | Stable site identity under the `SiteName` label (SEAM-11 §3.3) | Inventory (SEAM-11) | TOP |
| 0x0029 | `pw` | `PowerDomainId` | Stable power-domain identity under the `PowerDomain` label (SEAM-11 §3.3) | Inventory (SEAM-11) | TOP |
| 0x002A | `dp` | `DependencyId` | One correlated shared dependency (SEAM-11 `RackPool.correlated`, §3.16) | Inventory (SEAM-11) | TOP |
| 0x002B | `is` | `InstanceId` | One service-role instance: one per `(NodeId, ServiceRole)` assignment, minted once when the role is first assigned, never derived from the node or role and never reused after removal (SEAM-11 §3.3, OD-TOP-24 (c); OD-DM-05); fenced form `InstanceRef` (§3.7) | Management authority (SEAM-11) | TOP |
| 0x002C | `mx` | `MetadataDeploymentId` | One TiKV/PD metadata deployment (SEAM-03 `md_deployment_id`; SEAM-24 `SourceContext.deployment_id`); M1 runs exactly one per cluster, and binding namespaces to several deployments waits for SEAM-03 OD-MD-11 | Kernel at metadata-deployment bootstrap | MD |
| 0x002D-0x003F | - | - | Reserved for DM | - | - |
| 0x0040-0x005F | `pk`, `rl`, `in`, `bd`, `iv`, `jb`, `rp`, `da`, `sh`, `xg`, `wk`, `ps`, `co`, `rv`, `pu` | EXT-owned (SEAM-16 §3.3): 0x0040 `PackageId`, 0x0041 `ReleaseId`, 0x0042 `InstallationId`, 0x0043 `BindingId`, 0x0044 `InvocationId`, 0x0045 `JobId`, 0x0046 `ReceiptId`, 0x0047 `DerivedArtifactId`, 0x0048 `ScheduleId`, 0x0049 `EgressGrantId` (`xg`; was `dg` `DestinationGrantId`, see the rule below), 0x004A `WorkerInstanceId`, 0x004B `ProviderSelectionId`, 0x004C `CorrelationId`, 0x004D `RepresentationId`, 0x004E `PackageUploadId` (every artifact upload session, including `artifact_kind=core`) | Plugin entities | Extension host; 0x0045 `JobId` is issued by nv-stx-storage's job coordinator (kernel pilot list `STORAGE_PILOT_ISSUED`, #1632) [PROPOSED] | EXT (0x0049: NET / EXT) |
| 0x0060-0x006F | `ky`, `kl`, `ka`, `kq`, `kh` | KEY-owned (SEAM-15 §3.3): 0x0060 `KeyId`, 0x0061 `LeaseId`, 0x0062 `KeyAuthorityId`, 0x0063 `KeyRequestId`, 0x0064 `KeyHierarchyId` | Key references, leases | nv-stx-kms (0x0063: client) | KEY |
| 0x0070-0x007F | `km`, `kv`, `ko`, `kb`, `kx`, `kc`, `kz` | KMS-owned (SEAM-22 §3.4): 0x0070 `KmsMemberId`, 0x0071 `CustodyProviderId`, 0x0072 `OfficerId`, 0x0073 `KmsBackupId`, 0x0074 `KmsApprovalId`, 0x0075 `CeremonyId`, 0x0076 `RewrapCampaignId` | KMS authority entities | nv-stx-kms | KMS |
| 0x0080-0x008F | `bp`, `br`, `ck`, `rd`, `xp`, `im`, `bt`, `fe` | BAK-owned (SEAM-24 §3.3): 0x0080 `BackupPolicyId`, 0x0081 `RepositoryId`, 0x0082 `CheckpointId`, 0x0083 `RestoreId`, 0x0084 `ExportId`, 0x0085 `ImportId`, 0x0086 `BackupAttemptId`, 0x0087 `FenceEvidenceId` | Backup, restore, export, import | Management host / kernel | BAK |
| 0x0090-0x009F | `ba`, `bn`, `rt`, `vr`, `pa`, `ix`, `aj`, `cd`, `py`, `bx`, `rn`, `bg`, `uc`, `et`, `bc` | BIL-owned (SEAM-25 §3.4): 0x0090 `BillingAccountId` … 0x009E `BillingContactId` (0x009A `ReconciliationId`) | Billing and metering | Kernel allocation on behalf of CP-023, inserted through CP-019 | BIL |
| 0x00A0-0x00AF | `tp`, `pb`, `hd`, `au`, `ts`, `xs`, `ar`, `sb`, `cp` | TEL-owned (requested by SEAM-18 §13): 0x00A0 `ProducerId`, 0x00A1 `PublisherId`, 0x00A2 `ShardId` (`hd`; was `sh`), 0x00A3 `AuditEventId`, 0x00A4 `TelemetrySessionTicketId`, 0x00A5 `ExportSinkId`, 0x00A6 `AlertRuleId`, 0x00A7 `SupportBundleId`, 0x00A8 `CaptureId` | Telemetry/audit entities | Telemetry services; (0.31) 0x00A3 `AuditEventId` is also issued by nv-stx-agent's J1 host-journal audit writer (SEAM-18 0.10 §3.7, OD-TEL-23 (a); SEAM-01 0.63 `[mint.kinds]`); (0.36) and by the storage kernel's audit admission: its own row below | TEL |
| 0x00A3 | `au` | `AuditEventId` | One audit event (SEAM-18 §3.5). Allocated and specified by SEAM-18 inside its block; listed here for its kernel issuer (0.36) | Kernel: the nv-stx-storage kernel's audit admission draws each event's ID when it admits it (SEAM-18 §3.7: T1 `attach` and S1 `admit`). The management host's J1 writer is the block row's other issuer (OD-TEL-23 (a)). `services/nv-stx-console` draws the IDs of its own C1 records, one per record, through `TypedId::generate` over the OS CSPRNG in the batch of the change (#1254; SEAM-01 `[mint.kinds]`) | TEL |
| 0x00B0-0x00BF | `qr`, `qg`, `qc` | ADM-owned (SEAM-21 OD-ADM-11 asked for 0x00A0-0x00AF, which is TEL's): 0x00B0 `ReservationId`, 0x00B1 `GrantId`, 0x00B2 `QuotaReconciliationId` (renamed from `ReconciliationId`, which BIL 0x009A already uses) | Quota reservations, grants, reconciliations | Admission | ADM |
| 0x00C0 | `cs` | `ConsoleId` | One logical console authority (shared by its HA replicas); the `Console` variant of `AuthorityScope` (§3.6) | nv-stx-console at first initialization | CON |
| 0x00C1-0x00CF | `dz`, `dj`, `gp`, `po`, `cn`, `ta` | CON-owned (SEAM-23 §3.3, OD-CON-19): 0x00C1 `DeviceAuthorizationId`, 0x00C2 `DeploymentJobId`, 0x00C3 `DeviceGroupId`, 0x00C4 `PackageSourceId` (`po`; was `ps`), 0x00C5 `ChannelSessionId`, 0x00C6 `TransferAuthorizationId` | Console registry entities | nv-stx-console | CON |
| 0x00D0-0x00DF | `rm`, `pi`, `gr`, `ro`, `rb`, `lt`, `sk`, `sx`, `gt`, `am` | AUZ-owned (SEAM-14 §3.2, OD-AUZ-25): 0x00D0 `RealmId`, 0x00D1 `ProviderInstanceId`, 0x00D2 `GroupId`, 0x00D3 `RoleId`, 0x00D4 `RoleBindingId`, 0x00D5 `LoginTransactionId`, 0x00D6 `ScopedCapabilityId` (`sk`; was `cp`; issuer: its own row below, 0.23), 0x00D7 `DescriptorId`, 0x00D8 `DestinationGrantId` (`gt`), 0x00D9 `AccountMappingId` | Authorization entities | Management host / kernel; 0x00D8 `DestinationGrantId` is drawn by nv-stx-storage for a CreateDestinationGrant, never taken from the request (kernel pilot list `STORAGE_PILOT_ISSUED`, #1682) [PROPOSED] | AUZ |
| 0x00D6 | `sk` | `ScopedCapabilityId` | One scoped-capability token (SEAM-14 §3.15). Allocated and specified by SEAM-14 inside its block; listed here for its issuer (0.23) | Kernel: the nv-stx-lb kernel when it authorizes before a `Dispatch` (SEAM-14 §3.15, 0.12; SEAM-08 INV-RPC-29), and a storage kernel for a PEER hop | AUZ |
| 0x00E0-0x00EF | `ac`, `ev`, `rs`, `ap`, `sc`, `vm`, `rx`, `tb`, `eg` | ID-owned (SEAM-13 §3.3, OD-ID-12; moved off 0x00A0-0x00AF, which is TEL's): 0x00E0 `ChallengeId`, 0x00E1 `EvidenceId`, 0x00E2 `ReferenceSetId`, 0x00E3 `AdmissionPolicyId`, 0x00E4 `IssuedCertId`, 0x00E5 `VerifierMemberId`, 0x00E6 `RevocationId` (`rx`; was `rv`), 0x00E7 `TrustBundleId`, 0x00E8 `EnrollmentGrantId` | Attestation/admission entities | nv-stx-verifier (0x00E0-0x00E7); nv-stx-console (0x00E8 `EnrollmentGrantId`: console-issued grant, SEAM-13 §3.6 rule 7, SEAM-23 §3.4.5) | ID |
| 0x00F0-0x00FF | `ig`, `mb` (retired), `fr` | NET-owned (SEAM-12 OD-NET-16): 0x00F0 `IngressGroupId`, 0x00F1 `IngressMemberId` (`mb`; **Retired**, never issued, because SEAM-12 and SEAM-11 key ingress members by SEAM-11 `InstanceRef` (OD-NET-16; SEAM-11 §3.16 `IngressMember.instance`); code, prefix and type name never reused), 0x00F2 `FrontendId` (`fr`; `fe` is BAK's `FenceEvidenceId`); NET's `EgressGrantId` is EXT 0x0049 (`xg`; `eg` is ID's `EnrollmentGrantId`) | Ingress and frontend entities | Management host (NET registry) | NET |
| 0x0100-0xFFFF | - | Unallocated; a seam requests a range or kind through this document | - | - | - |

Registry rules [PROPOSED] (OD-DM-20):

- A seam that needs a new ID kind adds a row here, in the same change as its own document, instead of inventing
  a parallel scheme.
- "Issued by" names the authority that decides to create the entity. The bytes are drawn only by a holder of
  `mint-ids` inside its OD-DM-17 allowlist: `nv-stx-kernel` for every kind (directly, or through a kernel
  allocation capability lent to the named provider or service), `services/nv-stx-verifier` for 0x0019 and 0x00E0-0x00E7, `services/nv-stx-console` for 0x0016, 0x0017, 0x001D, 0x00A3 (its C1 records, #1254), 0x00C0-0x00CF and 0x00E8, `services/nv-stx-agent` for 0x0010 `NodeId` (0.19; its activation runs before any kernel allocation exists) and, since 0.30, 0x000F `PrincipalId`, 0x0018 `CredentialId` (node realm), 0x001B `EnrollmentClaimId` and 0x00D0 `RealmId` (the node activation claim and the first node administrator), and since 0.31 0x00A3 `AuditEventId` (its J1 host-journal audit writer, SEAM-18 §3.7; none of these is kernel-issued, so `nv-stx-kernel::ids::mint`, which draws only kernel-issued kinds, cannot draw them for it) (exactly the kinds whose "Issued by" cell names that service, which links no kernel or, for the agent, mints before its kernel runs; a kind with several issuers, such as 0x0016, is drawn by the kernel for kernel-linked services and by the console for its own). Since 0.29 (SEAM-01 0.53), a kernel-linked service draws only the kernel-issued kinds whose cell names it or says "kernel-linked services", through `nv-stx-kernel::ids::mint::<its marker, Kind>`, enforced by the issuer type and by SEAM-01 `[mint.kernel-kinds]`: today nv-stx-lb 0x0004 (a PUT's, since 0.28), 0x0016 and 0x00D6, nv-stx-agent and nv-stx-kms 0x0016, and nv-stx-storage every kernel-issued kind. A kind whose cell names a service but no kernel (0x0017 `OperationId`'s management host, the nv-stx-kms KEY and KMS ranges) is not kernel-issued, so no kernel-linked service draws it until its cell names the kernel. `nv-stx-metadata`, CP-019 and other providers
  insert or carry IDs and never draw them (SEAM-03 INV-MD-59).
- A retired row keeps its code, prefix and Rust type name reserved forever; codegen emits no type for it.
- A two-letter prefix is unique across the whole registry, and so is each Rust type name: each type has exactly
  one kind. Each code lies in its requesting seam's range, or in the DM range `0x001A-0x003F` when DM allocates a
  shared kind on a seam's behalf (MGT, MD, IO, LK and TOP kinds above). `cargo xtask codegen --check` (SEAM-01)
  fails on a duplicate prefix, a duplicate Rust type name or an out-of-range code (CT-DM-26).
- `DestinationGrantId` is AUZ 0x00D8 `gt`: the bounded grant to write into another bucket of the same namespace
  (MKT §4 L151; SEAM-14 `DestinationGrant`). An outbound network or HTTPS destination grant (SEAM-12 `EgressGrant`,
  SEAM-16 broker egress grant) is `EgressGrantId`, EXT 0x0049 `xg`, one kind shared by NET and EXT.
- Reassignments made at this freeze (all were neighbour requests not yet recorded here, so no recorded code is
  renumbered): SEAM-13 `RevocationId`
  `rv`→`rx` and its range 0x00A0-0x00A8→0x00E0-0x00E8; SEAM-14 `ScopedCapabilityId` `cp`→`sk`; SEAM-16 0x0049
  `dg` `DestinationGrantId`→`xg` `EgressGrantId`; SEAM-18 `ShardId` `sh`→`hd`; SEAM-23 `PackageSourceId`
  `ps`→`po`; SEAM-12 requests `im`→`mb`, `fe`→`fr` and `eg`→EXT 0x0049; SEAM-05 `ReceiptId`→`ProtectionReceiptId`;
  SEAM-21 `ReconciliationId`→`QuotaReconciliationId`; SEAM-17 `ul` dropped (uploads use EXT `PackageUploadId`
  0x004E, ADMIN §1.1 L38) and `dg`→`db`. Retired at the cross-seam reconciliation (codes kept, never reused):
  SEAM-17 `ug` 0x001C `UpgradeId` (OD-MGT-18: core upgrades are keyed by `OperationId`, SEAM-19 §3.18) and
  SEAM-12 `mb` 0x00F1 `IngressMemberId` (OD-NET-16: members are keyed by SEAM-11 `InstanceRef`). Added at the same
  reconciliation: TOP 0x0028-0x002B (`st`, `pw`, `dp`, `is`; SEAM-11 OD-TOP-24) and MD 0x002C `mx`
  (SEAM-03 OD-MD-11). Each owning document changes in the same commit series (§13).
- [PROPOSED] (P9 9b-2a, SEAM-02 owner ruling Q3 of 10 November 2026 (a), conditions 1 and 2; on main through #1848 at
  3c1ff9d3c) `TenantId` 0x0001 and `NamespaceId` 0x0002 have one more issuer than the table's cell: the first pair at
  cluster bootstrap is drawn by nv-stx-storage's first-tenant driver through the storage bootstrap funnel, the
  feature `bootstrap-mint` (storage only, SEAM-01 `[kernel-features]`), `ids::STORAGE_BOOTSTRAP_ISSUED` and the single
  draw site `nv_stx_kernel::bootstrap::draw_first_tenant_ids`, called only from nv-stx-storage's
  `src/first_tenant.rs`. Every other tenant and namespace stays CP-023's. Operator-chosen IDs are refused (Q3 (b)).
  This note sits outside the table on purpose: the kernel minter's oracle (`nv-stx-kernel` `ids.rs`) reads every
  single-kind cell that names the kernel as part of `KERNEL_ISSUED`, which these two kinds are not. Conditions 3 and 4
  (drawn once and latched in `0x2B`, reused on resume, §3.20's never-reused check in T2) are written when 9b-2b lands.

[PROPOSED] (#1103, lane nv-stx3) **SEAM-02 §3.2, ConsoleBindingId 0x001A.** In the "Issued by" column, add nv-stx-agent (card-side register). Since B5 it is in `[mint.kinds] "nv-stx-agent"`. The agent already drew 0x001B EnrollmentClaimId, so that is unchanged.

### 3.3 Names and validation rules

[ARCH] Names are aliases; authority comes from immutable IDs (ADMIN §3 L98; MKT §9 L281). Bucket-name
uniqueness is local to a namespace (MVP §6 L446). Object keys are preserved exactly, including case, Unicode
encodings, repeated and trailing slashes, and are never interpreted as filesystem paths (MVP §7 L528); the
key limit is 1,024 bytes and logical folder prefixes count toward it (MVP §8 L580). `a`, `a/` and `a/b` are
distinct and the folder descriptor is a separate namespace entity (MVP §13 L985).

| Type | Rule | Tag | Notes |
|---|---|---|---|
| `TenantName`, `NamespaceName` | 1-63 bytes, `[a-z0-9]` at both ends, `[a-z0-9-]` inside, no `--` at positions 3-4 (rejects `xn--` punycode), not all digits | [PROPOSED] | They appear as DNS labels in namespace endpoints such as `prod.acme.s3.example.com` (MVP §6 L446); endpoint composition is NET's. Lowercase only so one name has one spelling |
| `BucketName` | 3-63 bytes of `[a-z0-9.-]`, alphanumeric at both ends, no `..`, no `.-` or `-.`, not formatted as an IPv4 address | [PROPOSED] | General S3 bucket-name compatibility; SEAM-07 may narrow it in the compatibility manifest. Dotted names are allowed and use path style where wildcard TLS cannot cover them [ARCH] (MVP §6 L448) |
| `ObjectKey` | 1-1,024 bytes; valid UTF-8 (OD-DM-07); stored and compared as raw bytes; no normalization, trimming, case folding, percent-decoding or slash collapsing. Refusals (0.16): an empty key is `InvalidName { kind: NameKind::ObjectKey }` (`DM_INVALID_NAME`), more than 1,024 bytes is `KeyTooLong` (`DM_KEY_TOO_LONG`), and invalid UTF-8 is `InvalidUtf8` (`DM_INVALID_UTF8`); never truncated | 1,024 [ARCH] (MVP §8 L580); rest [PROPOSED] | Ordering is unsigned byte order of the UTF-8 encoding, the order MD uses for LIST [ARCH] (MVP §6 L492) |
| `FolderPrefix` | 0-1,024 bytes, same byte rules as `ObjectKey`; the empty prefix is the bucket root | [PROPOSED] | Distinct type from `ObjectKey`; `a` and `a/` are different values [ARCH] (MVP §13 L985) |
| `SiteName`, `RackName`, `ServerName`, `PowerDomain` | 1-63 bytes, `[a-z0-9]` at both ends, `[a-z0-9-]` inside | [PROPOSED] | Matches the MVP examples `melbourne-dc1`, `rack-07`, `storage-server-012`, `feed-a-b` (MVP §11 L783-L788). `ServerName` is the operator's `server` label (renamed from `ServerId`); the stable 16-byte server identity is the `ServerId` kind (0x0027, §3.2, SEAM-11 OD-TOP-03/OD-TOP-24) |
| `NodeLabel` (the `instance_id` of MVP §11) | Same as `SiteName`; immutable once registered; never reused within the inventory | Immutable [ARCH] (MVP §11 L776); syntax [PROPOSED] | Example `bf-instance-017` (MVP §11 L783); see OD-DM-05 |
| Display form of a namespace | `<namespace-name>/<tenant-name>` | [PROPOSED] (OD-DM-12), following the form of the MVP examples `prod/acme`, `test/acme`, `prod/other-tenant` (MVP §6 L446) | Display only; never parsed back into authority |

```rust
// crates/nv-stx-types/src/name.rs
/// Exact S3 object key. Invariant: 1..=1024 bytes, valid UTF-8, never normalized.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectKey(std::sync::Arc<[u8]>);

impl ObjectKey {
    pub const MAX_BYTES: usize = 1024; // SEAM-02 INV-DM-05: object keys are 1-1,024 bytes
    pub fn from_wire_bytes(b: &[u8]) -> Result<Self, DomainError>;
    pub fn as_bytes(&self) -> &[u8];
    pub fn as_str(&self) -> &str;     // infallible: validated at construction
    /// Explicit, auditable exposure for namespace-private logs (SEAM-18 decides when).
    pub fn expose_for_namespace_log(&self) -> &str;
}
// Deliberately absent: Display, From<&str>, From<String>, AsRef<Path>, Into<PathBuf>.
// Debug prints `ObjectKey(<redacted len=N>)` so keys never leak through `{:?}` (MVP §16 L1089).
```

[PROPOSED] Validation is a pure function with no locale or Unicode-table dependency except UTF-8
well-formedness, so `nv-stx-lb`, `nv-stx-storage`, `nv-stxctl` and the SDK return identical verdicts.

### 3.4 Object versions: internal generation, publication sequence, public versionId

[ARCH] Every object publication, including overwrites in unversioned or versioning-suspended buckets, gets
a fresh immutable internal generation/manifest identity; public S3 `versionId` (which may be `null`) is an
alias resolved with the exact key and is not a cache or read-pin identity (MVP §6 L494). Public aliases are
resolved before internal capabilities are created (MVP §9 L613). In-flight reads never switch generation
halfway (MVP §6 L494).

| Type | Representation | Assigned | Purpose |
|---|---|---|---|
| `InternalGenerationId` | `Id128`, kind `gn` | (0.28) For a PUT, when the nv-stx-lb kernel authorizes it (SEAM-14 §3.15), carried in SEAM-08 `PutTarget.generation` and adopted by the storage kernel at W1 (SEAM-05 §3.5); for every other publication, when the storage kernel creates the write candidate (COPY destination, multipart completion candidate, metadata replacement, restore/import publication); one candidate publishes at most once; an abandoned candidate's ID is never reused [PROPOSED] | Binding tuple for pins, hints, capabilities, manifests |
| `VersionSeq` | `u64` (`NonZeroU64`), strictly increasing per `(bucket, key)` | Inside the publication transaction as `head.last_seq + 1` [PROPOSED] | Newest-first ordering of versions and delete markers; distinguishes successive `null` versions |
| `PublicVersionId` | `Null` or `Versioned(token)`; text `null` or `1` followed by the 26-character base32 of the generation ID (27 characters) [PROPOSED, OD-DM-02] | At publication: `Versioned` when the bucket's versioning state is `Enabled`, `Null` when `Unversioned` or `Suspended` | S3 API alias only |
| `PublicVersionSelector` | `Current`, `Null`, `Id(VersionToken)` (0.9: `Id` carries the token, so `Null` has one spelling only) | From the request | Input to resolution |
| `VersionKind` | `Object` or `DeleteMarker` | At publication | S3 semantics (SEAM-07) |

```rust
// crates/nv-stx-types/src/version.rs
pub enum PublicVersionId { Null, Versioned(VersionToken) }
pub enum PublicVersionSelector { Current, Null, Id(VersionToken) }   // 0.9: was Id(PublicVersionId), which let Id(Null) duplicate Null

/// Output of the kernel after SEAM-03 resolution: SEAM-03 returns an unminted `VersionRecordView`, and
/// nv-stx-kernel (the only crate allowed to call this constructor, OD-DM-17) builds this after the ownership check.
pub struct ResolvedVersion {
    identity: ObjectVersionIdentity,   // (tenant, namespace, bucket, exact key, generation)
    seq: VersionSeq,
    public: PublicVersionId,
    kind: VersionKind,
    manifest: Option<ManifestId>,      // None for delete markers
    logical_length: Option<LogicalLength>,
}
```

[PROPOSED] The text `1<base32>` encodes the generation's bytes so the resolver can decode it and do one point
lookup without a separate alias index. Because the token is checked against the version record found under
the request's own `(namespace, bucket, exact key)`, a token copied from another key, bucket or namespace
resolves to `NoSuchVersion` and discloses nothing. Internal code never keys anything by `PublicVersionId`:
the type has no `Hash` impl.

[PROPOSED] (0.9) DM-CBE variant codes. These follow the §3.16 enum rule: a 2-byte variant code then the payload, no
struct header (embedded values), and code `0x0000` or any unlisted code is `MalformedEncoding`. A `VersionToken`
payload is the generation's 16 bytes and decodes through `VersionToken`'s own refusals, so an all-zero generation
is `InvalidId`.

| Type | `0x0001` | `0x0002` | `0x0003` |
|---|---|---|---|
| `VersionKind` | `Object` | `DeleteMarker` | - |
| `PublicVersionId` | `Null` | `Versioned` + token (16 B) | - |
| `PublicVersionSelector` | `Current` | `Null` | `Id` + token (16 B) |

Codes are append-only. Each value has exactly one encoding, and decoding an encoding gives the value back (CT-DM-29).

### 3.5 Uploads, parts, manifests, records and opaque handles

[ARCH] A record contains format and representation versions, logical length, stored length, tenant ID,
namespace ID, security-domain ID, a unique record/chunk ID, an integrity checksum and segment generation
(MVP §5 L375). Namespace-owned allocation descriptors carry immutable tenant/namespace ID, allocation ID and
generation (MVP §5 L357). Use immutable namespace-owned record IDs for location, protection, pins and
generation state; the optional fingerprint index maps to candidate record IDs (MVP §23 L1764, advisory).

| Type | Definition | Tag |
|---|---|---|
| `UploadId` | `Id128` kind `up`; S3 `UploadId` text is its canonical text form; always looked up under `(tenant, namespace, bucket, upload-id)` so replay in another namespace or bucket fails | Namespace binding [ARCH] (MVP §6 L450); encoding [PROPOSED] |
| `PartNumber` | `u16`, 1..=10,000 | [ARCH] (MVP §8 L578) |
| `PartGeneration` | Generation counter per `(upload, part number)`; a replaced part gets a new generation | Part generation exists [ARCH] (MKT §6 L224) |
| `CommitId` | `Id128` kind `cm`; bound into the LB final-validation permit together with namespace, upload/part ID, `ExecutionGeneration`, actual length (`LogicalLength`) and a digest of the received bytes; an uncertain outcome is reconciled with the same `CommitId`, never replayed blindly | Permit binding and reconciliation [ARCH] (MVP §12 L954); permit message, fields and authentication: SEAM-08 §3.14 (`nv_stx_rpc::FinalValidationPermit`, `schemas/rpc/v1/exec.proto`); stream digest and matching rule: SEAM-09 §3.10 (`crates/nv-stx-transport/src/permit.rs`); binding requirements and publication waiting for a matched permit: SEAM-05 §3.9 (SEAM-08 OD-RPC-17, decided) |
| `ManifestId` | `Id128` kind `mf`; manifests are paged; `ManifestPageNo` is `u32` | [PROPOSED] (page key shape in MVP §6 L476 is MD's) |
| `RecordId` | `Id128` kind `rc`; random, never a content hash | [ARCH] (CONF §5.2 L202; MVP §5 L375) |
| `SegmentId`, `AllocationId`, `EcGroupId`, `PoolId`, `MediaId` | `Id128` kinds from §3.2 | [PROPOSED]; PF/TOP own semantics |
| `OpaqueHandle<K>` | `{ owner: NamespaceScope, id: TypedId<K>, generation: Generation<..> }` handed to `EncodedStore`; raw paths never cross. A handle grants only its specified operation, scope and lifetime, narrowed to exact immutable versions/ranges | Opaque namespace/chunk handles [ARCH] (MVP §4 L324, L335); grant narrowing [ARCH] (MKT §5 L184; MKT §14 L673) |
| `ETag`, `ObjectChecksum`, `PartChecksum`, `ChunkDigest` | Four distinct newtypes over bounded byte strings with no conversions between them; `ChunkDigest` (internal, private keyed where used for deduplication) is never returned as an S3 ETag; a multipart ETag is not a content hash | Separation [ARCH] (MVP §7 L528; MKT §7 L263); newtypes [PROPOSED]; algorithms are S3/PF/CP-009's |
| Rich metadata reference | Editable JSON metadata is a separate record family referenced by `ObjectVersionIdentity`, selectively indexed, large values paged or stored as protected blobs | [ARCH] (MVP §7 L526); record schema is MD's |
| `LogicalLength`, `StoredLength`, `ByteOffset` | `u64` newtypes with checked arithmetic | [ARCH] (MVP §8 L582) |
| `ByteRange` | `{ start: u64, end_exclusive: u64 }`, `start <= end_exclusive`; constructed only through checked conversions; S3 inclusive `bytes=a-b` is converted by SEAM-07 | [PROPOSED] |

### 3.6 Principals and authority scopes

[ARCH] An authentication result contains verified issuer/subject/realm, authentication time,
assurance/factors, expiry and claim provenance and does not create roles, namespace membership or
capabilities; identity binds to `(authority_scope, tenant_or_realm, provider_instance_id, issuer, subject)`
and explicit account mappings; local and external users are never merged by email or username (ADMIN §3.1
L116; MVP §20 L1428). External identities are mapped to explicit product principals and then authorized
separately (MVP §1 L18); an `AuthenticationProvider` result is verified issuer, stable subject, pinned realm,
assurance/expiry and bounded protocol evidence or a typed continuation/failure, never authoritative roles,
grants, a tenant-selected namespace or a final platform session (CPD §2 L83). A user may be an administrator
in one tenant and an ordinary member of another; one active target context is resolved per operation (ADMIN
§2 L89).

```rust
// crates/nv-stx-types/src/principal.rs
pub enum AuthorityScope {                                          // ADMIN §1.1 L34; MKT §9 L283
    Node(NodeId),                                                  // wire value 1
    Cluster(ClusterId),                                            // wire value 2
    Console(ConsoleId),   // wire value 3; console endpoints advertise their own scope (ADMIN §1.3 L68;
}                         // DIST §6 L147); variant [PROPOSED] (SEAM-17 OD-MGT-12, SEAM-14 OD-AUZ-18, SEAM-23 OD-CON-05)

pub struct ExternalIdentityKey {                                   // ADMIN §3.1 L116
    pub authority_scope: AuthorityScope,
    pub tenant_or_realm: RealmRef,            // TenantId or a system realm ID
    pub provider_instance_id: ProviderInstanceId,
    pub issuer: Issuer,                       // bounded UTF-8, compared byte-exact
    pub subject: Subject,                     // bounded UTF-8, compared byte-exact
}

pub enum PrincipalKind { LocalUser, ServiceAccount, MappedExternal, ServiceIdentity, NodeMaintenance }

pub struct PrincipalContext {
    pub principal: PrincipalId,
    pub kind: PrincipalKind,
    pub home: PrincipalHome,                  // System | Tenant(TenantId); never a namespace (INV-DM-30)
    pub credential: CredentialRef,            // CredentialId + CredentialGeneration
    pub authority: AuthorityScope,
}
```

[PROPOSED] `Issuer` and `Subject` are 1-1,024-byte UTF-8 values compared byte-exact; they are inputs to
explicit mappings and never become a `PrincipalId` by string match. SIDs and group tokens are AUZ types
(CP-018) and bind to the namespace's identity realm [ARCH] (MVP §13 L979).

### 3.7 Node, instance and topology base types

[ARCH] Every storage and LB instance has an immutable instance ID and remotely managed topology tags
`site`, `rack`, `server` and, when known, `power-domain`; rack identity is `(site, rack)` and server identity
is unique within the inventory; all cards in one server share its server ID (MVP §11 L776, L791). Multiple DPU
instances in one physical server are one server failure domain (MVP §11 L758). Topology names are display
aliases; stable rack/node IDs and their generation determine attribution (MVP §16 L1111). Replacement media
get new identities (MVP §17 L1203). Stable node identity and anti-replay/revocation history survive
development disable; clearing a local flag cannot prove a debugged core trustworthy (MVP §3 L256); mode entry
preserves immutable logical node identity, consumed enrollment claims, console ownership and
credential/revocation generations (PDE §3 L58). Moving roles between approved DPUs must not change S3
behavior, immutable object formats, namespace identity or the metadata authority (MVP §3 L218).
[PROPOSED] Consequently no customer identity (tenant, namespace, bucket, version, record) embeds a `NodeId`,
`InstanceId`, `ServiceInstanceRef` or `InstanceRef`; only node-scoped management identities do.

[PROPOSED] Instance identity (OD-DM-05, paired with SEAM-11 OD-TOP-24 (c), same default): one `NodeId` per card
with the operator's MVP `instance_id` as its immutable `NodeLabel`; each `(NodeId, ServiceRole)` assignment gets
an `InstanceId` (kind 0x002B) minted once when the role is first assigned and never derived or reused.
`ServiceInstanceRef { node, role }` is the assignment address; `InstanceRef { id, generation }` is the fenced
instance identity carried on the wire (SEAM-08 `ExecutionRef`, HELLO, `PlacementDecision.chosen`, permit
`issuer`; SEAM-11 `IngressMember.instance`), while SEAM-12 `Exposure::Direct` lists bare `InstanceId`s. Both are declared here, not in
`nv-stx-topology`, so that L1 `nv-stx-rpc` and `nv-stx-identity` can carry them (SEAM-11 §3.3); SEAM-11 owns
their meaning and minting rules.

[ARCH] Approved LB instances form shared rack-local ingress pools; a namespace's logical ingress group
references eligible members of those pools rather than a separate pool, and its identity is kept separate
from the physical tags, with `(site, rack)` as the rack-pool key and the Section 11 inventory as the sole
topology source (MVP §1 L34; §12 L822, L840). [PROPOSED] DM therefore defines no per-namespace LB pool type;
the ingress-group identity is a TOP/NET type keyed by `NamespaceScope`.

[ARCH] Each namespace/bucket protection policy declares its coding scheme, required independent
server/rack/site domains and tolerated failures, and a separately selected node-only policy is labelled as
such (MVP §11 L795, L808). The policy record is TOP/IO's; DM supplies `RackKey`, `SiteName` and the server
identity (stable `ServerId` with its `ServerName` label) as its domain identifiers.

```rust
// crates/nv-stx-types/src/topology.rs
pub struct NodeId(TypedId<NodeKind>);          // one per card, created at activation (OD-DM-05)
pub struct NodeLabel(Slug63);                  // `instance_id: bf-instance-017`, immutable
pub struct RackKey { pub site: SiteName, pub rack: RackName }   // rack identity (site-scoped)
pub struct ServerName(Slug63);                 // operator `server` label, e.g. `storage-server-012`
pub struct ServerId(TypedId<ServerKind>);      // kind 0x0027 `sv`: stable server identity; semantics SEAM-11
pub struct SiteId(TypedId<SiteKind>);          // kind 0x0028 `st`; semantics SEAM-11
pub struct PowerDomainId(TypedId<PowerDomainKind>); // kind 0x0029 `pw`; semantics SEAM-11
pub struct DependencyId(TypedId<DependencyKind>);   // kind 0x002A `dp`; semantics SEAM-11
pub struct InstanceId(TypedId<InstanceKind>);  // kind 0x002B `is`: one per (NodeId, ServiceRole) assignment
pub struct TopologyTags {
    pub site: SiteName, pub rack: RackName, pub server: ServerName,
    pub power_domain: Option<PowerDomain>,     // a label, not proof of independent power (MVP §11 L791)
}
/// DM-CBE and SEAM-13 certificate field 31 carry the code; 0 is invalid; codes are append-only.
/// Text names are SEAM-13's role grammar ("agent", "lb", ..., "metadata-pd", "frontend").
#[repr(u16)]
pub enum ServiceRole {
    Agent = 1, Lb = 2, Storage = 3, Kms = 4, Console = 5, Verifier = 6, PluginWorker = 7,
    MetadataTikv = 8, MetadataPd = 9,
    Frontend = 10,   // HAProxy readiness-probe client; accepted only on SEAM-12 `lb.readiness` (SEAM-13 INV-ID-48)
}
pub struct ServiceInstanceRef { pub node: NodeId, pub role: ServiceRole }   // assignment address
/// Fenced identity of one service-role instance (shape from SEAM-11 §3.3; semantics SEAM-11).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct InstanceRef { pub id: InstanceId, pub generation: InstanceGeneration }
/// D35 (0.12): the host class of a `generic-host` node. Closed and exhaustive (a new class is a SEAM-19 and SEAM-02
/// contract change); the text forms are SEAM-19 §3.28.1's, owned there; SEAM-11 §3.5 carries it in the inventory report.
pub enum HostClass { GenericX86_64Nvme /* "generic-x86_64-nvme" */, GenericAarch64Nvme /* "generic-aarch64-nvme" */ }
/// 0.21: SEAM-11's deployment role (placement, counting, listener enablement). Meaning, codes and text forms are
/// SEAM-11 §3.8's; declared here so that L2 nv-stx-net and nv-stx-topology share one type.
#[non_exhaustive]
#[repr(u8)]
pub enum DeploymentRole {
    Ingress = 1, Storage = 2, MetadataStore = 3, MetadataCoordinator = 4, Kms = 5, RackTelemetryPublisher = 6,
    TelemetryBaseline = 7, Frontend = 8, Verifier = 9, Management = 10, ClusterManagement = 11,
}
```

[PROPOSED] `HostClass` (0.12; SEAM-11 OD-TOP-26, closed (a) refined, owner ruling of 2 November 2026) is declared
here so L2 `nv-stx-topology` and any other consumer share one type with SEAM-19's text forms. It has `FromStr` and
`Display` equal to SEAM-19 §3.28.1's strings, accepts no other spelling (`NonCanonicalText`) and has no binary code;
a `HostClass` is never derived from a product name, DMI string or model string, only from the node's declared
SEAM-19 host class (whose architecture SEAM-19 binds to the node's triple). It is not a `DpuClass` value: a generic
host is not a DPU (SEAM-11 §3.4).

[PROPOSED] (0.21) **`DeploymentRole` is declared here and owned by SEAM-11.**
- SEAM-11 §3.8 owns the meaning, the `u8` codes and the text forms. This seam declares the type and checks that this
  declaration lists every variant with its code.
- It lives in L0 because its first consumer, L2 `nv-stx-net` (SEAM-12 `EnableCondition::RoleAssigned`), cannot depend
  on `nv-stx-topology`: the same-layer edge `nv-stx-topology → nv-stx-net` already exists, and the reverse would close
  a cycle (SEAM-01 §3.3). `nv-stx-topology::roles` re-exports it, as SEAM-11 §3.2 records.
- It is `#[non_exhaustive]` (SEAM-11's enum rule).
- `from_code` refuses 0 and every unlisted code (`UnknownRepresentation`). `FromStr` accepts only the exact SEAM-11
  text form (`NonCanonicalText`). An unknown value is never mapped to a role (SEAM-11 INV-TOP-51).
- It is not `ServiceRole`. SEAM-11 §3.8 maps deployment roles onto process roles, and several deployment roles share
  one process role or have none.

[PROPOSED] `ServiceRole` is the base enum used in `AdmissionRef` and capability bindings; SEAM-13 and
SEAM-11 own what each role may do. `Frontend` is the readiness-probe client role of `nv-stx-frontend` on an
admitted BlueField and of customer-managed HAProxy under a `frontend` anchor (SEAM-13 §3.12, §3.20); it is
accepted only on SEAM-12 `lb.readiness` and authorizes readiness reads only (SEAM-13 INV-ID-48). Hardware/rack roles (compute, storage, networking, mixed) and SKU are TOP
inventory fields (MVP §11 L778), not DM types.

[ARCH] Hardware-measured evidence, administrator-authorized software/configuration and runtime observations are
three claim types kept separate in policy, APIs and audit (MVP §3 L262). [PROPOSED] The base enum lives in
`nv-stx-types` so that the L1 crate `nv-stx-telemetry` (SEAM-18 audit records) can carry it without depending on
the L2 crate `nv-stx-identity` (SEAM-01 §3.3 layering); its name and encoding are [PROPOSED], its semantics
(which claims belong to which class, and that a class is never upgraded) are SEAM-13's:

```rust
// crates/nv-stx-types/src/claims.rs
/// Semantics SEAM-13; declared here so L1 nv-stx-telemetry can carry it. DM-CBE encodes it like every
/// enum (2-byte variant code = discriminant, §3.16); code 0 is invalid.
#[repr(u8)]
pub enum ClaimClass { HardwareMeasured = 1, AdministratorAuthorized = 2, RuntimeObserved = 3 }
```

[PROPOSED] (0.4) Text form of `ClaimClass`: `hardware_measured`, `administrator_authorized`, `runtime_observed`
(`as_str`/`FromStr`; exact spelling only, anything else is `NonCanonicalText`). These are the spellings SEAM-18's
audit field `claim_class`, SEAM-17's CT-MGT-60 and SEAM-10's capability report already use; one shared helper replaces
the per-crate copies (SEAM-10 0.2 S23).

### 3.7a Platform resource-ownership and clock-quality types (home per SEAM-01 OD-WS-20)

[PROPOSED] Under the SEAM-01 OD-WS-20 default (b) (= SEAM-26 OD-NVP-19 option (b)), `ResourceOwnerRef`,
`ClockQualityObservation` and their components live in `nv-stx-types`, so that `nv-stx-net`, `nv-stx-transport`
and `nv-stx-locks` carry them without an edge to `nv-stx-platform`; `nv-stx-platform` and `nv-stx-locks`
re-export them (SEAM-01 §3.4). SEAM-26 owns their meaning (§3.2 and §3.22 there), the `PlatformResourceKind`
codes and the selector grammar; DM owns only the Rust declaration and the DM-CBE encoding. The shapes below are
field-identical to SEAM-26 §3.2 and §3.22 (and the SEAM-06 §3.15.4 reference table). If M0 settles OD-WS-20 on
option (a), this subsection is removed and the types live in `nv-stx-platform`.

```rust
// crates/nv-stx-types/src/platform.rs   (semantics SEAM-26; home SEAM-01 OD-WS-20 (b))
#[repr(u16)]
pub enum PlatformResourceKind { /* codes from the SEAM-26 §3.2 registry, e.g. DeviceLifecycle = 0x0001 */ }
pub struct Selector(BoundedAscii<200>);        // grammar: SEAM-26 `schemas/formats/nvp/resource-id.v1.abnf`
pub struct ResourceId { pub node: NodeId, pub selector: Selector }
pub struct OwnerId(pub u16);                   // 0 and 0xFFFF invalid (SEAM-26 §3.2)
pub struct DelegationId(pub u32);              // per record, never reused
pub struct ResourceOwnerRef {
    pub kind: PlatformResourceKind,
    pub resource: ResourceId,
    pub owner: OwnerId,
    pub generation: u64,                       // SEAM-26 ownership-record generation at the time of the check
    pub delegation: Option<(DelegationId, u32 /* delegation version */)>,
}
#[repr(u16)]
pub enum SyncState { Locked = 1, Holdover = 2, Freerun = 3, Unknown = 4 }
/// Field set from SEAM-26 §3.22 ("adapter, source servo, owner of clock/<domain>"); exact field types are
/// SEAM-26's to fix at M0, and DM-CBE for this struct is frozen only then.
pub struct EvidenceProvenance { /* adapter, source servo, owner: OwnerId */ }
pub struct ClockQualityObservation {
    pub clock_id: String, pub domain: String,
    pub offset_ns: i64, pub uncertainty_ns: u64,
    pub sync_state: SyncState,
    pub discontinuity: bool,
    pub provenance: EvidenceProvenance,
    pub observed_boottime_ns: u64,
}
```

DM-CBE (§3.16) for these types [PROPOSED]: struct codes from the DM block `0x0201`-`0x02FF` (§3.16a);
`PlatformResourceKind` is its 2-byte SEAM-26 registry code (never a variant ordinal; 0 invalid); `ResourceId` is
the 16 `NodeId` bytes followed by a 1-byte length and the selector bytes (≤ 200); `OwnerId` u16, `DelegationId`
u32, `generation` u64; `clock_id` and `domain` are a 2-byte length plus UTF-8 bytes; `offset_ns` is `i64` (§3.16).
The display form of a `ResourceId` is SEAM-26's `<NodeId text>:<selector>`. Golden fixtures for both types sit
under `schemas/records/dm/fixtures/platform/` (CT-DM-22).

### 3.7b Artifact identity type `ArtifactDigest` (home requested by SEAM-19 §3.14)

[PROPOSED] `ArtifactDigest` is declared here because L1 crates carry it and may depend only on L0 (SEAM-01 §3.3).
Those crates are:
- `nv-stx-config`: SEAM-19 `HelperRequest`, `EffectiveConfig`, the §3.11 readiness record and `PlatformBom`.
- `nv-stx-console-proto`: SEAM-23 `ImportRequest`, `DeviceDesiredState`, `DeploymentJobSpec` and `DeviceRollout`.

`nv-stx-package` re-exports it (`pub use nv_stx_types::ArtifactDigest;`). These crates use the same type:
- `nv-stx-extension-api`: SEAM-16's release digest, formerly its own `ReleaseDigest`.
- `nv-stx-backup`: SEAM-24.
- `nv-stx-platform`: SEAM-26 matrix rows.
- `nv-stx-identity`: SEAM-13 role policy.

No crate declares a second 32-byte artifact or release digest type. `nv-stx-errors`, which sits below this crate,
keeps a plain `[u8; 32]`.

SEAM-19 owns the meaning and text form (SEAM-19 §3.14 "Artifact identity": SHA-256 of the RFC 8785 canonical
`manifest.json`, which binds every file digest). DM owns only the Rust declaration and its DM-CBE and JSON
encodings. `nv-stx-types` never computes the digest (no cryptography, §1); `nv-stx-package` computes and checks it
(SEAM-19 §3.15).

[ARCH] basis: a digest identifies bytes, and releases are obtained and validated by exact digest (DIST §2 L37;
DIST §4 L113, L117). Shared domain types and schemas are packaged separately from runtime and adapters (MVP §4
L343).

```rust
// crates/nv-stx-types/src/artifact.rs   (semantics SEAM-19 §3.14; re-exported by nv-stx-package)
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ArtifactDigest(pub [u8; 32]);   // SHA-256 of JCS(manifest.json); computed only by nv-stx-package
// Display: "sha256:" + 64 lowercase hex; FromStr accepts exactly that form (§3.16)
```

Encodings [PROPOSED]:
- DM-CBE: the 32 raw bytes, with no length prefix and no struct header (§3.16).
- Text and JSON: the string `"sha256:"` followed by 64 lowercase hex digits (SEAM-19 §3.14). Parsing rejects
  uppercase hex, any other algorithm prefix and any other length. With the `serde` feature it serialises as that
  string.

Golden fixtures sit under `schemas/records/dm/fixtures/artifact/` (CT-DM-22, CT-DM-28).

### 3.7c Artifact kind `ArtifactKind` (home requested by SEAM-17 §3.15)

[PROPOSED] (0.15, nv-stx owner ruling D-A of 2 November 2026; the pointer is added to SEAM-19 in its 0.19). SEAM-19's `artifact_kind` (OD-DEP-09) is declared
here for the same reason as §3.7b: the L1 crate `nv-stx-mgmt-api` carries it in SEAM-17's `UpgradePlanRequest` and may
depend only on L0 (SEAM-01 §3.3). `nv-stx-package` re-exports it (`pub use nv_stx_types::ArtifactKind;`), and no crate
declares a second artifact-kind type. SEAM-19 keeps the meaning, which kinds exist and OD-DEP-09. DM owns only the
Rust declaration and its text and JSON form.

```rust
// crates/nv-stx-types/src/artifact.rs   (semantics SEAM-19 §3.14, OD-DEP-09; re-exported by nv-stx-package)
pub enum ArtifactKind {
    Core, DataService, KmsService, ManagementService, Provider, Plugin,
    NativeDependency, ThirdPartyRuntime, Profile,
    // `DebugTool` ("debug-tool") retired by operator ruling q78 (9 November 2026); never reused
}
// as_str / FromStr: the nine kebab-case strings below; anything else is refused (a retired text form,
// `RETIRED_ARTIFACT_KINDS` = ["debug-tool"], is refused as unsupported, not as an unknown value)
```

Encodings [PROPOSED]:
- Text and JSON: exactly one of `core`, `data-service`, `kms-service`, `management-service`, `provider`, `plugin`,
  `native-dependency`, `third-party-runtime`, `profile` (nine wire values). `debug-tool` is retired by operator
  ruling q78 (9 November 2026); never reused: `FromStr` and serde refuse it as unsupported (`DomainError::UnsupportedSchema`,
  kind `unsupported_feature`), never as an unknown value, so an older peer's text is not mistaken for a typo. These are the
  other values `nv-stx-package`'s manifest has carried since SEAM-19 0.4, unchanged. Any other string is refused: an unknown value, a different case
  or another separator. There is no catch-all variant. With the `serde` feature it serialises as that string.
- The registry is append-only. A new kind is a SEAM-19 decision first (OD-DEP-09), then a row here in the same change.
- No DM-CBE form is defined until a binary consumer asks for one.

### 3.8 Generation counters and fencing-token types

[PROPOSED] Every generation is a distinct newtype over `NonZeroU64`: `0` is unrepresentable ("never
assigned"), the first value is `1`, `next()` is checked and returns `DomainError::GenerationOverflow` instead
of wrapping, and no comparison across kinds or across scopes compiles. The one exception is
`LockTokenKeyGeneration`, a `NonZeroU32` newtype because it occupies 4 bytes of the SEAM-06 lock-token layout and
the SEAM-13 ring `key_id`; it follows the same rules (starts at 1, checked `next()`, never wraps, never compared
with another kind). In JSON every generation is a decimal string, because u64 values can exceed the JavaScript
safe integer range; following the architecture's exact-number rule (PCFG §2 L50), every such schema field
carries the mandatory `x-nv-stx-exact-number` descriptor with `kind: integer`, minimum `"1"` and maximum
`"18446744073709551615"` (`"4294967295"` for `LockTokenKeyGeneration`), and the value is never a
string-or-number union [PROPOSED].

[ARCH] The future confidential layer anchors writer epochs, policy generations and authenticated commit
checkpoints in a customer-trusted freshness authority (CONF §8 L330). [PROPOSED] Baseline generations are
plain monotonic `u64` values so that a `FreshnessProvider` (SEAM-06) can anchor them later without a DM
format change.

```rust
// crates/nv-stx-types/src/generation.rs
pub trait GenKind: Copy + 'static { const NAME: &'static str; }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation<K: GenKind>(core::num::NonZeroU64, core::marker::PhantomData<K>);
impl<K: GenKind> Generation<K> {
    pub const FIRST: Self = /* 1 */;
    pub fn next(self) -> Result<Self, DomainError>;          // checked_add(1)
    pub fn is_current(self, authority: Self) -> Result<(), DomainError>; // == or Stale
}
pub type PolicyGeneration = Generation<PolicyGen>;
// ... one alias per row below, except:
/// The only non-u64 generation (SEAM-06 lock-token layout and SEAM-13 ring key_id are 4 bytes).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LockTokenKeyGeneration(core::num::NonZeroU32);   // FIRST = 1; next() checked, never wraps
```

In the table, a generation's existence is [ARCH] where the last column cites the architecture; its Rust name,
scope wording and owning seam are [PROPOSED]; rows whose basis says [PROPOSED] are this document's additions.

| Type | Scope | Advanced when | Semantics owner | Architecture basis |
|---|---|---|---|---|
| `ProfileVersion` | One `NamespaceSecurityProfile` | Any committed profile content change | DM | Profile ID/version in context (MVP §4 L333; CONF §1.2 L48) |
| `PolicyGeneration` | Namespace policy root (and bucket/prefix policy beneath it) | ACL, role, policy or binding-relevant change | AUZ | MVP §4 L333; MVP §13 L977; ADMIN §2 L89 |
| `PipelineGeneration` | Bucket transform pipeline | Transform selection change | IO / EXT | Write pins (MVP §9 L592) |
| `ProviderProfileGeneration` | Namespace/service-role provider profile | Provider digest/floor change | EXT | MVP §6 key layout L486 |
| `BindingGeneration` | One plugin binding | Binding change, disable, revoke | EXT | MKT §4 L157; MVP §20 L1511 |
| `BucketGeneration` | Bucket catalog entry | Catalog change, ownership transfer | MD | MVP §6 L472 |
| `NamespaceStateGeneration` | Namespace lifecycle record | Every lifecycle transition (§3.15) | DM | [PROPOSED] |
| `NamespaceEpoch` | Namespace data authority | Suspend, restore promotion, DR promotion | LK | MVP §7 L572; MVP §12 L973 |
| `ClusterEpoch` | Cluster allocation authority | Membership change that alters allocation eligibility | TOP / LK | "one authoritative epoch for new allocations" (MVP §12 L973). SEAM-11 uses this name for its allocation epoch (its draft `AllocationEpoch` is this type, not a second one) |
| `LockGeneration` | - | - | Retired (SEAM-06 OD-LK-03: the lock record uses `record_revision`, the version record `published_under: Option<WriterFenceRef>`) | - |
| `FencingCounter` | One writer-lock identity | Acquire, transfer, break | LK | MVP §7 L562-L570 |
| `LockPolicyGeneration` | Namespace (lock policy at namespace/bucket/prefix roots) | Lock-policy change | LK | "Prefix-policy changes have a committed generation" (MVP §7 L566) |
| `BucketLockConfigGeneration` | Bucket | `PutObjectLockConfiguration` | LK | Defaults applied atomically at publication (MVP §7 L550) |
| `ProtectionGeneration` | Object version | Retention, legal-hold or protective-hold change | LK | Protection state beside the version, checked through one concurrency protocol (MVP §7 L550) |
| `TimePolicyGeneration` | Deployment | `PATCH S/time-policy` | LK | Persisted quorum-backed time policy (MVP §7 L552) |
| `LockTokenKeyGeneration` | Namespace | Lock-token key rotation, and every restore | LK | [PROPOSED] (SEAM-06 OD-LK-05); `NonZeroU32` (see above) |
| `KeyPolicyGeneration` | Namespace × security domain × key purpose | Key-policy change | KEY / KMS | Signed key-policy records carry a policy generation (MVP §10 L728; SEAM-22 §3.9) |
| `BindingSetGeneration` | Bucket | Change of the enabled binding set / hook plan | EXT / IO | Pipeline generation recorded in the release decision (MKT §6 L226); SEAM-03 `ObjectVersion.binding_set_generation`; answers SEAM-05 OD-IO-22 |
| `PlacementGeneration` | Placement state | Placement change | TOP | MVP §9 L592; MVP §12 L973 |
| `TopologyGeneration` | Inventory | Tag correction, physical move | TOP | MVP §12 L840; MVP §18 L1311 |
| `InstanceGeneration` | One service-role instance (`InstanceId`, carried in `InstanceRef`) | Process start, re-admission, role re-authorization | TOP | Fence replaced instances (MVP §12 L973); requested by SEAM-11 §3.10 |
| `NodePlacementEpoch` | One node | Fencing on failure, replacement or quarantine exit | TOP | MVP §17 L1201; requested by SEAM-11 §3.10 |
| `IngressRevision` | Ingress desired state | Any desired-state change | TOP | Versioned desired state (MVP §12 L856); requested by SEAM-11 §3.10 |
| `MembershipRevision` | Cluster membership | Any membership transition | TOP | [PROPOSED]; requested by SEAM-11 §3.10 |
| `EndpointGeneration` | Endpoint alias binding | Alias change, retirement (tombstoned) | NET | MVP §6 L464 |
| `CredentialGeneration` | Credential/session/console-binding credential/service certificate lineage | Renewal, revocation | AUZ / ID / CON | DIST §4 L115; PDE §3 L58 |
| `AdmissionGeneration` | Admission result for a node/role | Re-admission | ID | MVP §3 L258-L283 |
| `KeyEpoch` | One card's management key (`MK`) | MK rotation (development exit, compromise, scheduled) | ID | Exit rotates potentially exposed management/identity credentials (PDE §3 L68); requested by SEAM-13 §3.3 (OD-ID-12) |
| `ConsoleBindingGeneration` | One console binding (distinct from EXT's plugin `BindingGeneration`) | Bind, transfer, unbind | CON (requested by ID) | Console binding generation (ADMIN §1.3 L64); requested by SEAM-13 §3.3 (OD-ID-12) |
| `TrustBundleGeneration` | Cluster trust bundle | Any anchor change | ID | [PROPOSED]; requested by SEAM-13 §3.3 (OD-ID-12) |
| `RevocationFeedGeneration` | Cluster revocation feed | Every feed append | ID | Anti-replay/revocation history survives (MVP §3 L256); requested by SEAM-13 §3.3 (OD-ID-12) |
| `AdmissionPolicyGeneration` | One admission policy (distinct from AUZ's namespace `PolicyGeneration`) | Security-administrator-approved change | ID | [PROPOSED]; requested by SEAM-13 §3.3 (OD-ID-12) |
| `ReferenceSetGeneration` | One approved reference-value set | Approved change | ID | [PROPOSED]; requested by SEAM-13 §3.3 (OD-ID-12) |
| `CollateralGeneration` | Verifier collateral cache (NVIDIA chains, manifests) | Collateral refresh | ID | [PROPOSED]; requested by SEAM-13 §3.3 (OD-ID-12) |
| `ServiceScopeGeneration` | One service's namespace/pool scope | Administrator-authorized assignment change | ID | Namespace/role authorization of services (MVP §3 L262); requested by SEAM-13 §3.3 (OD-ID-12) |
| `ConfigGeneration` | Desired configuration resource | Desired-state change | MGT / DEP | ADMIN §3 L103 |
| `AllocationGeneration`, `SegmentGeneration` | Namespace allocation; segment | Reuse after fence; segment rewrite | PF | MVP §5 L357, L375 |
| `PartGeneration` | Multipart part | Part replaced | IO | MKT §6 L224 |
| `ExecutionGeneration` | One request execution | Re-dispatch | RPC (which also owns the route attempt ID and bounded delegation depth that prevent loops and duplicate dispatch) | MVP §12 L954, L971 |
| `LeaseGeneration` | Job/upload/processing lease | Renewal, takeover | EXT / IO | MKT §6 L224 |
| `OwnershipGeneration` | Buffer, worker slot, device resource | Reassignment after fence and clear | TR / kernel | MVP §6 L428 |
| `DevelopmentEpoch` | Development mode on a node | Mode entry/exit | DEP / MGT | MVP §3 L250; ADMIN §5.2 L200 |
| `LimitsGeneration` | One quota scope's limits document (configured and enforced generations) | Every limits-document change | ADM | [PROPOSED]; requested by SEAM-21 §3.5 (OD-ADM-11); also used by SEAM-03 |
| `GrantGeneration` | One budget grant | Every amount change | ADM | [PROPOSED]; requested by SEAM-21 §3.8 (OD-ADM-11) |
| `ReconciliationGeneration` | One scope's usage reconciliation | Every reconciliation correction | ADM | [PROPOSED]; requested by SEAM-21 §3.9 (OD-ADM-11) |
| `AssignmentGeneration` | One namespace telemetry descriptor | Every assignment change | TEL | [PROPOSED]; requested by SEAM-18 §3.17 (and its §13 list) |
| `PrincipalStateGeneration` | One principal | Every principal state change | AUZ | [PROPOSED]; requested by SEAM-14 §3.3 |
| `RealmGeneration` | One identity realm | Realm configuration change | AUZ | [PROPOSED]; requested by SEAM-14 §3.3 |
| `ProviderGeneration` | One authentication-provider instance (distinct from EXT's `ProviderProfileGeneration`) | Provider configuration change, disable | AUZ | [PROPOSED]; requested by SEAM-14 §3.5 |
| `RoleGeneration` | One role | Role definition change | AUZ | [PROPOSED]; requested by SEAM-14 §3.9 |
| `DescriptorGeneration` | One CP-018 security descriptor | Descriptor change | AUZ | [PROPOSED]; requested by SEAM-14 §3.14 |
| `RecoveryGeneration` | KMS authority recovery configuration | Every officer-set or recovery-root change | KMS | [PROPOSED]; requested by SEAM-22 §3.4 |

Not DM generations [PROPOSED]: SEAM-22's `AuthorityEpoch` and `SekGeneration` (u32), `RevocationSeq` and
`AuditIndex` are KMS-private scalars of `nv-stx-kms-core` (SEAM-22 §3.4) that cross no seam, and SEAM-18's
`BaselineEpoch` is a random incarnation tag, not a monotonic counter. None is registered here; one that later
crosses a seam is added as a row, and a u32 one then needs an explicit exception like `LockTokenKeyGeneration`.

Fencing composites (types here; rules in SEAM-06):

```rust
/// Presented when publishing under a writer lock: active lock state, current namespace epoch,
/// matching owner/session and current fencing counter are all re-checked (MVP §7 L562, L568).
/// The same value is carried by lock tokens, capabilities and the version record's `published_under`
/// (SEAM-06 §3.4, OD-LK-03). The owner principal is checked through the lock record that `session` names.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct WriterFenceRef {
    pub identity_digest: [u8; 32],          // SEAM-06 §3.5 canonical digest of (tenant, namespace, bucket, exact key)
    pub fencing_counter: FencingCounter,
    pub session: LockSessionId,             // kind 0x0023 `ls`
    pub namespace_epoch: NamespaceEpoch,
}

/// The generations pinned at write step 1 (MVP §9 L592), carried to publication.
pub struct GenerationPins {
    pub pipeline: PipelineGeneration,
    pub provider_profile: ProviderProfileGeneration,
    pub policy: PolicyGeneration,
    pub placement: PlacementGeneration,
    pub upload: Option<(UploadId, PartNumber, PartGeneration)>,
    pub writer: Option<WriterFenceRef>,
}
```

[PROPOSED] The LK-specific generation and fencing newtypes of SEAM-06 §3.4 (`FencingCounter`,
`LockPolicyGeneration`, `BucketLockConfigGeneration`, `ProtectionGeneration`, `TimePolicyGeneration`,
`LockTokenKeyGeneration`, `LockSessionId`) and `WriterFenceRef` are declared here in `nv-stx-types`; SEAM-06's
`FenceSet` stays in `nv-stx-locks`. SEAM-06 owns their meaning.

### 3.9 NamespaceSecurityProfile

[ARCH] Baseline: a versioned trusted-infrastructure policy with namespace ownership, admitted hardware,
algorithm/transport capabilities and policy generation; next phase adds required protected runtime, owner
policy, permitted exposure and migration state; immutable profile identity prevents silent downgrade
(MVP §4 L322). Persisted at namespace creation; trust class is `trusted-infrastructure` or
`confidential-namespace`, bound to namespace identity, record/envelope context, service grants and backup
manifests, and immutable for the namespace lifetime (CONF §1.2 L46). Confidential versions may only tighten
(CONF §1.2 L48). It is a proposed greenfield contract (CHECK L145). Namespaces are created by `POST
/v1/tenants/{tenant_id}/namespaces` with an immutable `NamespaceSecurityProfile`; no PATCH changes the trust
class (COV §9 L219).

```rust
// crates/nv-stx-types/src/profile.rs
pub enum TrustClass { TrustedInfrastructure, ConfidentialNamespace }   // "trusted-infrastructure" | "confidential-namespace"

pub struct NamespaceSecurityProfile {
    pub schema: SchemaVersion,                       // record schema, starts 1.0
    pub profile_id: NamespaceProfileId,              // immutable instance identity (OD-DM-03)
    pub profile_version: ProfileVersion,
    pub base_profile: ProfileRef,                    // registry entry, e.g. ("trusted-infrastructure", 1)
    pub owner: NamespaceScope,                       // immutable
    pub trust_class: TrustClass,                     // immutable
    pub policy_generation: PolicyGeneration,         // policy root generation this version was committed with
    pub admitted_hardware: BTreeSet<HardwareClass>,  // values supplied by TOP/NVP qualification
    pub algorithms: AlgorithmCapabilities,
    pub transport: TransportCapabilities,
    pub providers: ProviderAdmissions,               // which optional providers this namespace admits
    pub defaults: NamespaceDefaults,                 // creation-time defaults for new buckets
    pub key_profiles: KeyProfileSelection,           // None, or custody + transport profile refs
    pub required: BTreeSet<CapabilityRequirement>,
    pub extensions: ExtensionContext,                // reserved authenticated extension context
}
```

| Field | Type | Mutable after creation | Rule |
|---|---|---|---|
| `schema` | `SchemaVersion { major: u16, minor: u16 }` | On upgrade only | Unknown major ⇒ reject [PROPOSED] |
| `profile_id` | `NamespaceProfileId` (16 B) | No | [ARCH] immutable identity (MVP §4 L322) |
| `profile_version` | `ProfileVersion` (u64, decimal string in JSON) | Advances on every change | [ARCH] carried in context (MVP §4 L333) |
| `base_profile` | `ProfileRef { id: ProfileIdStr, version: u16 }` | No | Must be an implemented, admitted registry entry (§3.12) |
| `owner` | `NamespaceScope` (32 B) | No | [ARCH] namespace ownership (MVP §4 L322) |
| `trust_class` | enum, 2 values | No | [ARCH] (CONF §1.2 L46); baseline accepts only `trusted-infrastructure` (INV-DM-11) |
| `policy_generation` | `PolicyGeneration` | Advances | [ARCH] (MVP §4 L322) |
| `admitted_hardware` | set of `HardwareClass` (bounded string, e.g. a qualified SKU/BSP class name). Syntax (0.4): a name type of 1-63 bytes matching `[a-z0-9][a-z0-9._-]{0,62}` (lowercase ASCII, first a letter or digit; dots and underscores allowed so qualified class names such as `dev-bf3-b3220-doca-3_5_0098` fit), DM-CBE `name8`, compared byte for byte; anything else is `InvalidName` | Yes, audited | Values come from M0 qualification (SEAM-11/SEAM-26); DM fixes only the syntax; "qualify in M0" [PROPOSED] |
| `algorithms` | `{ encryption_suites: set<ReprTag>, compression_codecs: set<ReprTag>, fingerprint_algs: set<AlgId> }` | Yes | Only registered representation codes (§3.11) |
| `transport` | `{ allowed: set<TransportCapabilityId>, plaintext_rdma_permitted: bool }` | Yes, audited | Capabilities must declare a plaintext RDMA path explicitly [ARCH] (MVP §4 L337); `plaintext_rdma_permitted` therefore has no default [PROPOSED] |
| `providers` | per capability (`dedup`, `compression`, `encryption`): set of admitted `ProviderRef` | Yes | Namespace policy supplies admitted providers without making encryption mandatory [ARCH] (MVP §10 L653) |
| `defaults` | `{ encryption: EncryptionDefault, compression: Selection<CodecSelection>, dedup: Selection<DedupSelection> }` | Yes; affects only buckets created afterwards | [ARCH] defaults resolve at creation; no retroactive change (MVP §10 L653; ADMIN §5 L178) |
| `key_profiles` | `None` or `{ custody: ProfileRef, transport: ProfileRef }` | Yes | `None` is the no-data-KMS configuration [ARCH] (CHECK preamble L11) |
| `required` | set of `{ id: CapabilityId, level: Required or Optional, min_version: u16 }` | Yes | Unknown `Required` ⇒ reject (INV-DM-10) |
| `extensions` | `ExtensionContext` | Yes | Reserved from the first implementation [ARCH] (CONF §1.3 L74) |

[PROPOSED] Change classes for `trusted-infrastructure` profiles: a change that removes a `Required`
capability, adds a transport permission, or widens `admitted_hardware` is a *downgrade-class* change. It needs
an explicit `allow_downgrade_class: true` request field, current `If-Match` revision and a namespace security
administrator grant; it is audited and never applies retroactively to existing records. Silent downgrade is
impossible because every context carries `(profile_id, profile_version)` and every receiver re-checks it.
For `confidential-namespace`, only tightening is valid [ARCH] (CONF §1.2 L48). The architecture says profile
conversion is "a migration, not a configuration toggle" (MVP §4 L347) and that the confidential contract
rejects downgrade or profile substitution (CONF §1.3 L71); whether an explicit, audited downgrade-class
version is permitted at all for `trusted-infrastructure` is therefore not settled by the architecture and is
recorded as OD-DM-13 (option (c) forbids it).

[PROPOSED] Next-phase profile content (required protected runtime, owner policy, permitted exposure and
migration state; MVP §4 L322) is carried as `critical: true` entries of `extensions`, so a baseline node that
does not implement them rejects the profile rather than ignoring them (INV-DM-10).

[ARCH] The destination admission/import boundary for a trust-class transition is defined now: the operator
selects version/metadata scope and there is no automatic conversion of version or ACL history,
historical-provider compatibility or cutover manager (MVP §4 L347; CONF §14 C6 L589). [PROPOSED] DM's part of
that boundary: an import allocates a new `NamespaceId`, `NamespaceProfileId`, `BucketId`s,
`BucketEncryptionProfileId`s, `InternalGenerationId`s and `RecordId`s in the destination; source IDs may be
recorded only as non-authoritative provenance strings and are never resolvable in the destination.

[ARCH] Ordinary namespaces are never required to manufacture confidential evidence for these fields (CONF
§1.2 L48).

### 3.10 BucketEncryptionProfile and bucket transform configuration (explicit `none`)

[ARCH] A `BucketEncryptionProfile` is selected at bucket creation: either explicit `none` with no data-crypto
provider/KMS reference, or an installed approved provider/suite, settings, KMS/key-authority reference and
encryption-domain identity; namespace policy supplies admitted providers/defaults without making encryption
mandatory; installing a provider or changing a default does not retroactively encrypt existing buckets;
different buckets may select independent profiles including `none` (MVP §10 L653; CPD §4 L151; MKT §9 L483).
Changing encryption, including enabling or disabling it, means a new bucket and an ordinary copy (MVP §10
L655; MKT §9 L485); a generic settings PATCH cannot bypass this (PCFG §4 L97; ADMIN §4 L147; COV §6 L185).
`none` is a supported configuration, not an unavailable provider (MVP §10 L619). A missing still-selected
provider fails the affected operation explicitly; it never silently becomes `none` (ADMIN §5 L180). A tenant
may select a super-admin-admitted compression/encryption/deduplication provider for an allowed scope and a
bucket owner selects admitted optional capabilities or `none` under policy (ADMIN §5 L176); tenant and bucket
configuration can never promote arbitrary code to product-provider authority (CPD §1 L53). Approved
per-bucket key-authority/profile references are allowed beneath namespace authority (CPD §4 L162).
Configuration APIs never make encryption, compression or deduplication mandatory (PCFG §1 L17), and absence,
null, empty string, zero and false have separate meanings (PCFG §2 L28); `Selection<T>` below follows that
rule. Backup configuration may select `none`, but that never decrypts an already encrypted source, whose
original decoder/key dependencies remain recorded (MVP §14 L1001). Buckets in one namespace may hold
different approved profiles, and ordinary copy works `none`→encrypted and encrypted→`none` (MVP §18 L1337).

[PROPOSED] Every bucket has exactly one `BucketEncryptionProfile` record, created atomically with the bucket
and never updated. `none` is a record too, so the security domain and provenance are recorded uniformly.

```rust
pub struct BucketEncryptionProfile {
    pub schema: SchemaVersion,
    pub id: BucketEncryptionProfileId,         // immutable
    pub owner: NamespaceScope,
    pub bucket: BucketId,
    pub mode: EncryptionMode,                  // explicit; no default at the persistence layer
    pub security_domain: SecurityDomainId,     // present for both modes
    pub created_with: (ProfileVersion, PolicyGeneration),
}
pub enum EncryptionMode {
    None,                                      // no provider, no suite, no KMS reference, no envelope
    Encrypted {
        provider: ProviderRef,                 // package id + provider id + release digest (`ArtifactDigest`, §3.7b)
        suite: ReprTag,                        // encryption-family code + version, e.g. aes-256-gcm v1
        settings: CanonicalSettings,           // the provider's non-secret settings, immutable (MVP §10 L653)
        settings_digest: [u8; 32],             // sha256 of the DM-CBE bytes of `settings`
        key_authority: KeyAuthorityRef,        // nv-stx-kms deployment or external provider + custody/transport ProfileRefs
    },
}

pub struct BucketTransformConfig {
    pub pipeline_generation: PipelineGeneration,
    pub deduplication: Selection<DedupSelection>,   // None => CP-014 raw framing, no content lookup
    pub compression: Selection<CodecSelection>,     // None => uncompressed records
    pub encryption: BucketEncryptionProfileId,      // immutable link to the record above
}
/// Explicit two-state selection. Deliberately not `Option<T>`: "absent" is a decode error, not `None`.
pub enum Selection<T> { None, Selected(T) }
```

[PROPOSED] (0.10) **The selection parts.** SEAM-16 §1 leaves `ProviderRef` and `Selection<T>` to this seam.

```rust
/// A provider release: the package, the release and its digest (SEAM-16 §3.3: `ReleaseId` is bound 1:1 to the
/// release's `ArtifactDigest`; carrying the digest keeps content binding without a lookup).
pub struct ProviderRef { pub package: PackageId, pub release: ReleaseId, pub release_digest: ArtifactDigest }
/// A selected compression codec: never `none`; "no compression" is `Selection::None`.
pub struct CodecSelection { pub provider: ProviderRef, pub codec: ReprTag }
/// A selected deduplication pipeline: never `raw-framing`; that is what `Selection::None` means.
pub struct DedupSelection { pub provider: ProviderRef, pub chunking: ReprTag }
```

- **No provider ID field.** The comment "package id + provider id + release digest" above described a provider by
  its contract family. A provider release serves an ordered list of contract families (SEAM-16 §3.19.5 `HELLO`),
  and the family a selection uses is implied by the selection's kind (compression, deduplication or encryption).
  So it is not a field, and two selections of different kinds may name the same release.
- **The codes a selection accepts** are checked against §3.11 on construction and on decode (INV-DM-43). Any other
  code, including `0x0000`, is `DomainError::UnknownRepresentation`.
  - `CodecSelection.codec`: `0x0102` `lz4`, or the admitted third-party range `0x0180-0x01FF` (OD-DM-10). Admitting
    a specific third-party provider is EXT's and namespace policy's decision, not this check's.
  - `DedupSelection.chunking`: `0x0302` `fixed-size` only. `0x0303` stays reserved until measured, and there is no
    third-party chunking range.
  - The family's `none` code (`0x0101`, or `0x0301` `raw-framing`) is refused under a selection. `Selection::None`
    is the only spelling of "none".
- **The fingerprint algorithm** (0x06xx, private to CP-009) is not carried. Reuse needs the same pinned pipeline,
  which `pipeline_generation` names (§3.13).

| Configuration | Persisted JSON | Notes |
|---|---|---|
| No encryption | `"encryption": {"mode": "none", "security_domain": "sd_..."}` | No provider/KMS fields allowed; their presence ⇒ reject |
| Encrypted | `"encryption": {"mode": "encrypted", "provider": {...}, "suite": {"code": "0x0202", "version": 1}, "settings": {...}, "settings_digest": "sha256:...", "key_authority": {...}, "security_domain": "sd_..."}` | All fields required |
| No compression | `"compression": {"mode": "none"}` | |
| No deduplication | `"deduplication": {"mode": "none"}` | |
| Field absent in a *persisted* record | - | `DomainError::MissingRepresentation`, never `none` [ARCH] (MVP §4 L339) |
| Field absent in a *create request* | - | Resolve the namespace default at creation, then persist it explicitly [ARCH] (MVP §10 L653) |

[ARCH] All eight combinations of deduplication, compression and encryption being `none` or selected are
valid and qualified in M1 (COV §2 L45; MVP §1 L47). An empty pipeline needs no dummy provider (MVP §1 L24).

[PROPOSED] Security domains: each namespace receives one plaintext `SecurityDomainId` at creation, used by
every `none` bucket unless namespace policy assigns a per-bucket domain; each encrypted profile has its own
domain unless namespace policy deliberately groups buckets whose profiles have identical *content* (`mode`,
`provider`, `suite`, `settings_digest`, `key_authority`) into one domain. See OD-DM-06 and OD-DM-16.

[ARCH] Deduplication and metadata-only COPY reuse are permitted only inside one namespace, the same bucket
encryption-profile/domain (including `none`), a compatible retention domain and matching pinned
stored-representation/decoder requirements (MVP §7 L528; §10 L633; MKT §1 L50); neither stored-record
references nor deduplication cross an encryption-profile boundary (MKT §9 L483; CPD §4 L151; MVP §9 L590).
[PROPOSED] Because DM issues one `BucketEncryptionProfileId` per bucket, "same profile" for reuse means equal
`SecurityDomainId` **and** equal profile content as defined above, never equality of
`BucketEncryptionProfileId`; a domain may only group profiles with equal content, so the two architecture
rules cannot disagree. The DM predicate is `fn reuse_compatible(a: &BucketEncryptionProfile, b:
&BucketEncryptionProfile) -> bool`; retention and representation checks stay with IO/MD.

### 3.11 Representation-code registry

[ARCH] Persist `encryption=none` and `compression=none` when absent; encrypted records carry their actual
suite/key context; never interpret missing or unknown format metadata as `none` (MVP §4 L339). Compression is
`none` or a selected codec/version; encryption is `none` or a selected suite/version (MVP §5 L375). Typed raw,
compressed, encrypted and metadata buffers are distinct (MVP §4 L337). Key/envelope fields are present only
for encryption (MKT §3 L125; CPD §4 L154). Incompressible content is stored without expansion and
explicitly records compression `none` for that record even in a bucket that selected LZ4; reads use only the
codec recorded on each record (MVP §10 L635). The record's tags, not the bucket's current selection, govern
decoding.

[PROPOSED] A representation tag is `ReprTag { code: u16, version: u16 }`. The high byte of `code` is the
family. **Code `0x0000` is invalid in every family**, so a zeroed or truncated field can never decode as
`none`; `none` always has a non-zero code. PF places these values in record headers; this registry
(`schemas/records/dm/representation-codes.v1.json`) is append-only.

| Code | Family | Name | Version meaning | Status |
|---|---|---|---|---|
| 0x0000 | all | INVALID (reserved; decoding it ⇒ `MissingRepresentation`) | - | permanent |
| 0x0101 | compression | `none` | must be 1 | M1 |
| 0x0102 | compression | `lz4` | the form (0.11): **1** LZ4 block (one raw block; decoded length = the record's logical length); **2** LZ4 frame, FLG `0x68` (version 01, independent blocks, content size), BD `0x40` (64 KiB blocks), no checksums, no dictionary; **3** as 2 with block and content checksums, FLG `0x7C`; any other version, or a frame whose FLG/BD differs from its version's, is refused. Which version the DOCA decompression path accepts is SEAM-10 OD-FFI-15 (LZ4 naming quirks recorded on fsp01 under DOCA 3.0; re-checked on the D26 pin, DOCA 3.5.0098) | M1 when selected [ARCH] "begin with LZ4" (MVP §10 L635) |
| 0x0103-0x017F | compression | reserved, first-party codecs | - | - |
| 0x0180-0x01FF | compression | admitted third-party codecs (OD-DM-10) | - | - |
| 0x0201 | encryption | `none` | must be 1 | M1 |
| 0x0202 | encryption | `aes-256-gcm` | suite version; 96-bit nonce, 128-bit tag [ARCH] (MVP §10 L639) | M1 when selected |
| 0x0203 | encryption | `aes-256-gcm-seg-v1` (first-party; SEAM-24 NXBK backup segment suite, §3.10.2 there) | suite version | when backup encryption is selected (non-payload use under its own profile, MVP §10 L649) |
| 0x0204-0x027F / 0x0280-0x02FF | encryption | reserved first-party / third-party | - | - |
| 0x0301 | chunking | `raw-framing` (CP-014 bounded raw records, no content lookup) | framing version | M1 [ARCH] (MVP §10 L631) |
| 0x0302 | chunking | `fixed-size` (CP-009; chunk size in manifest, initially 1 MiB for evaluation) | algorithm version | M1 when selected [ARCH] (MVP §10 L633) |
| 0x0303 | chunking | `content-defined` | - | reserved until measured [ARCH] (MVP §10 L633) |
| 0x0401 | payload-class | `raw` | - | typed buffer class (TR) |
| 0x0402 | payload-class | `compressed` | - | TR |
| 0x0403 | payload-class | `encrypted` | - | TR |
| 0x0404 | payload-class | `metadata` | - | TR |
| 0x05xx, 0x06xx | reserved | protection schemes (PF/IO), fingerprint algorithms (CP-009 private) | - | - |

```rust
pub struct ReprTag { pub code: u16, pub version: u16 }
pub struct RecordRepresentation {           // the DM-level view PF encodes
    pub compression: ReprTag,               // family 0x01, never 0x0000
    pub encryption: ReprTag,                // family 0x02, never 0x0000
    pub chunking: ReprTag,                  // family 0x03
}
impl RecordRepresentation {
    /// SEAM-02 INV-DM-14: missing or unknown codes are errors, never `none`.
    /// SEAM-02 INV-DM-15: code 0x0000 is invalid in every family.
    pub fn decode(c: u16, cv: u16, e: u16, ev: u16, k: u16, kv: u16,
                  known: &ReprRegistry) -> Result<Self, DomainError>;
    pub fn requires_envelope(&self) -> bool { self.encryption.code != 0x0201 }
}
```

### 3.12 Profile-identifier registry and admission

The architecture names many profiles across seams (custody, KMS transport, publication, retention, routing,
security). [PROPOSED] DM owns their canonical identifiers, versions and the single admission/rejection rule;
the consuming seam owns each profile's semantics and enforcement. Identifier syntax: `[a-z0-9-]{1,63}` plus
a `u16` version (`ProfileRef`).

| Profile ID | Family | Architecture source | Baseline status | Semantics |
|---|---|---|---|---|
| `trusted-infrastructure` | trust-class | [ARCH] literal (CONF §1.2 L46) | M1, the only accepted trust class | DM |
| `confidential-namespace` | trust-class | [ARCH] literal (CONF §1.2 L46) | Recognized, **rejected** by every baseline build until its gates pass [ARCH] (MVP §4 L333; §23 L1688) | CONF (future) |
| `kms-custody-dedicated-dpu` | key-custody | "Dedicated DPU software KMS, default" (MVP §10 L671) | M1 when key features selected | KMS |
| `kms-custody-external-hsm` | key-custody | MVP §10 L672 | Optional; advertised only after its own qualification | KMS |
| `kms-custody-tpm-bootstrap` | key-custody | MVP §10 L673 | Optional after qualification | KMS |
| `kms-custody-colocated-dev` | key-custody | MVP §10 L674 | Development only; never a production label | KMS / DEP |
| `kms-custody-colocated-production` | key-custody | "a separate, explicitly weaker trust-boundary profile", not covered by the dedicated enterprise profile (MVP §10 L682) | Reserved: recognized and rejected (`ProfileNotImplemented`) until separately qualified; never reported as the dedicated profile; not offered in M1 (SEAM-22 OD-KMS-17, SEAM-19 OD-DEP-28) | KMS / DEP |
| `kms-custody-dedicated-host` | key-custody | Operator ruling D35.2, 2 November 2026 (generic production in scope, MVP §24 item 2), via SEAM-22 §3.25.1 [PROPOSED] (0.17) | `generic-host` production, after qualification; reported only in a SEAM-15 `KeyTransportReport v2` with `separation = host`, never as card separation (SEAM-15 §3.19 rule 8) | KMS |
| `hybrid-kms` | kms-transport | [ARCH] literal (MVP §10 L726) | M1 | KEY / KMS |
| `pqc-authenticated-kms` | kms-transport | [ARCH] literal (MVP §10 L728) | M2 | KEY / KMS |
| `legacy-classical-only` | kms-transport | "legacy classical-only provider" (MVP §10 L730) | Explicitly selected, audited migration/development only; never a fallback | KEY / KMS |
| `publication-ordinary` | publication | "Ordinary mode" (MVP §9 L597) | M1 default | IO |
| `publication-store-then-quarantine` | publication | MVP §9 L597 | M2 (quarantine/composition, MVP §21 L1572) | IO / EXT |
| `retention-strict` | retention-hardening | "its strict profile" (MVP §7 L554) | M2 hardening | LK |
| `routing-accelerated` | routing | "accelerated routing profile" (MVP §9 L611) | M2 | TR / RPC |
| `transport-production-security` | transport-security | "production security profile": authenticated isolated fabric and qualified RDMA-compatible transport protection (MVP §10 L647) | M1/M2 per TR | TR |
| `transfer-production-accelerated` | transfer | "production accelerated profile": no silent TCP fallback for inter-DPU bulk transfers (MVP §4 L296) | Pending OD-DM-18; M2 with accelerated routing | TR |

MVP §4 L296 separately forbids silent TCP fallback for inter-DPU bulk transfers in the "production accelerated
profile"; whether that profile is `routing-accelerated` (MVP §9 L611), `transport-production-security` or a
third registry entry is OD-DM-18; the `transfer-production-accelerated` row is provisional until it is
decided.

IDs other than the four literal architecture names are [PROPOSED] spellings.

Admission rule. Rejection of unknown, unsupported-stronger and weaker profiles, the no-substitution rule and
separate property reporting are [ARCH] (MVP §4 L333; §18 L1325; §23 L1688; CONF §1.2 L56; MVP §10 L726-L730); the
split into three error outcomes and the two named sets are [PROPOSED]:

1. A build compiles a fixed `ImplementedProfiles` set; a deployment configures an `AdmittedProfiles` subset.
2. Resolving a `ProfileRef` absent from the registry ⇒ `UnknownProfile`; present in the registry but not in
   `ImplementedProfiles` (for example `confidential-namespace` in every baseline build) ⇒ `ProfileNotImplemented`,
   a clear failure naming the profile; implemented but not in `AdmittedProfiles` ⇒ `ProfileNotAdmitted`. All three
   reject the operation before any key is issued or data is served.
3. No retry, failover, proxy or resumption may substitute a weaker profile.
4. Status is advertised explicitly in discovery, CLI and APIs; for the KMS families, algorithm conformance,
   protocol protection, authentication and custody are reported as separate properties.

```rust
pub struct ProfileReport {
    pub profile: ProfileRef,
    pub state: ProfileState,                 // Implemented | Admitted | Qualified | Unsupported
    pub properties: Vec<(PropertyName, PropertyValue)>,  // e.g. ("authentication", "classical")
}
```

[PROPOSED] Capabilities use the same rule: `CapabilityId` is `[a-z0-9.-]{1,96}` (for example
`format.record`, `transport.rdma.plaintext`, `crypto.suite.aes-256-gcm`) with a `u16` minimum version and a
`Required`/`Optional` level. A node advertises its supported capability set at enrollment and startup (SEAM-13,
SEAM-19); a record, profile or peer that requires an unknown capability is rejected.

[PROPOSED] Capability registry (`schemas/records/dm/capabilities.v1.json`). Binary headers that list
capabilities, such as the SEAM-03 value header's `required_caps` and the broker's `supported_caps` (u16 lists),
carry `compact_code`, never the string. `compact_code` is append-only, never reused, and `0` is invalid (a
zeroed field cannot name a capability); an unregistered `compact_code` in a required list is an unknown required
capability (INV-DM-10). JSON, profiles and discovery use the `CapabilityId` string.

| `CapabilityId` | `compact_code` | Minimum version | Semantics owner | Status |
|---|---|---|---|---|
| (invalid) | `0x0000` | - | - | permanent |
| `format.record` | `0x0001` | 1 | PF | initial row [PROPOSED] |
| `transport.rdma.plaintext` | `0x0002` | 1 | TR | initial row [PROPOSED]; plaintext RDMA declared explicitly [ARCH] (MVP §4 L337) |
| `crypto.suite.aes-256-gcm` | `0x0003` | 1 | KEY / PF | initial row [PROPOSED] |
| `md.binding-settings` | `0x0004` | 1 | MD | added with S2.8 C2 [PROPOSED]: SEAM-03 PluginBinding `0x80` field 32 `settings`; the value header requires it exactly when the field is present (owner nv-stx's ruling, 10 November 2026) |
| further rows | next free code | - | requesting seam | added in the same change as the requesting seam's document |

### 3.13 The trusted RequestContext

[ARCH] The request core carries a trusted context containing tenant/namespace, namespace security profile
ID/version, bucket transform configuration and encryption-profile/domain identity (including explicit
`none`), policy generation, principal, operation, object/version, authorized range and fencing/admission
references; it is derived from authenticated namespace authority, not an untrusted header or routing hint;
capabilities are revalidated at each trust boundary (MVP §4 L333). The authenticated control context includes
`profile_id`, `profile_version`, `namespace_id`, `policy_generation` and storage format version (CONF §1.2
L48). A tenant or plugin cannot select or widen it (MKT §3 L84). Namespace/service authority validates
endpoint, credential scope, expiry and the admitted verifier before deriving the trusted context from adapter
evidence (MKT §9 L423). Trusted providers use direct typed calls with immutable namespace context to avoid
per-chunk RPC (MVP §3 L177); a qualified trusted process may serve multiple namespaces using enforced request
contexts (CPD §4 L145); the trusted provider API is distinct from the untrusted worker RPC API but uses the
same authenticated namespace/profile context, cancellation, versioning and telemetry conventions (MKT §9 L418).
Trusted service pools enforce immutable request context and current authority, with no cross-namespace
content or authentication-result reuse (MVP §6 L420).

```rust
// crates/nv-stx-types/src/context.rs
/// Immutable for the request's lifetime. Fields are private; constructors are behind the
/// `mint-context` feature, which only nv-stx-kernel enables, and (0.27) take the kernel's `&MintToken`
/// (INV-DM-32). Passed as `Arc<RequestContext>`.
pub struct RequestContext {
    request_id: RequestId,
    issuer: ServiceInstanceRef,               // who minted it (node + role)
    scope: NamespaceScope,                    // tenant + namespace
    endpoint: Option<EndpointBinding>,        // EndpointId + EndpointGeneration it arrived on; S3: always Some;
                                              // management: None (the target namespace's resolution) (0.24 text; code since 0.16)
    profile: NamespaceProfileRef,             // profile_id, profile_version, trust_class
    policy_generation: PolicyGeneration,
    storage_format: StorageFormatVersion,     // u16; values owned by PF
    principal: PrincipalContext,
    operation: OperationCode,                 // u16 registry owned by S3 (data) and MGT (management)
    access: AccessClass,                      // Read | Write | Delete | List | Admin | LockControl
    bucket: Option<BucketContext>,
    object: Option<ObjectTarget>,
    authorized_range: Option<ByteRange>,
    fencing: FencingRef,
    admission: AdmissionRef,
    deadline: Deadline,                       // nv_stx_errors::Deadline (SEAM-20 OD-ERR-01 (a)); propagation rules in SEAM-20
    extensions: ExtensionContext,
}
pub struct NamespaceProfileRef { pub profile_id: NamespaceProfileId, pub profile_version: ProfileVersion,
                                 pub trust_class: TrustClass }
/// The namespace endpoint a request arrived on (SEAM-12 §3.8). The only type named `EndpointBinding`:
/// SEAM-07's per-alias projection is `EndpointAliasBinding` (SEAM-07 §3.5); SEAM-09's lease peer is `AdmittedPeer`.
pub struct EndpointBinding { pub endpoint: EndpointId, pub generation: EndpointGeneration }
pub struct BucketContext {
    pub bucket: BucketId, pub bucket_generation: BucketGeneration,
    pub pipeline_generation: PipelineGeneration,
    pub deduplication: Selection<DedupSelection>, pub compression: Selection<CodecSelection>,
    pub encryption: BucketEncryptionSummary,
}
/// The LB-visible projection of the bucket's `BucketEncryptionProfile` (§3.10): no provider, settings, key
/// authority or envelope field ever reaches nv-stx-lb (0.10).
pub struct BucketEncryptionSummary {
    pub id: BucketEncryptionProfileId, pub mode: EncryptionSummary, pub security_domain: SecurityDomainId,
}
pub enum EncryptionSummary { None, Encrypted { suite: PayloadSuite } }
/// A checked payload-suite `ReprTag` (private field: built only through its checked constructor or a decode).
pub struct PayloadSuite(ReprTag);
pub enum ObjectTarget {
    Unresolved { key: ObjectKey, selector: PublicVersionSelector },
    /// (0.33) the request's selector is kept beside the version it resolved to
    Resolved { selector: PublicVersionSelector, version: ResolvedVersion },
}
pub struct FencingRef { pub namespace_epoch: NamespaceEpoch, pub writer: Option<WriterFenceRef>,
                        pub placement: Option<PlacementGeneration> }
pub struct AdmissionRef { pub admission: AdmissionId, pub generation: AdmissionGeneration,
                          pub service: ServiceInstanceRef }

impl RequestContext {
    pub fn scope(&self) -> &NamespaceScope;
    pub fn bucket(&self) -> Option<&BucketContext>;
    /// Only after resolution; this is what capabilities, pins and hints bind to.
    pub fn object_version(&self) -> Option<&ObjectVersionIdentity>;
    /// (0.33) The request's selector, before and after resolution; never the resolved version's public id.
    pub fn selector(&self) -> Option<PublicVersionSelector>;
    /// Narrowing only: a sub-range or a weaker access class. Widening is a compile-time
    /// impossibility (no setter) and a runtime error here.
    pub fn narrowed(&self, range: Option<ByteRange>, access: Option<AccessClass>) -> Result<Self, DomainError>;
    #[cfg(feature = "mint-context")]
    pub fn with_resolved(self, seal: &MintToken, r: ResolvedVersion) -> Result<Self, DomainError>; // same scope, bucket, key; selector names r
    pub fn to_claim(&self) -> ContextClaim;
}
```

[PROPOSED] (0.33) **The resolved target keeps the request's selector** (SEAM-14 OD-AUZ-34 (a); the SEAM-02 owner's
rulings of 5 November 2026, Q1 (i) and T3a).
- `ObjectTarget::Resolved { selector, version }`. `with_resolved` keeps its signature and takes no selector: it
  carries the `Unresolved` target's own selector over, so no caller chooses one. `RequestContext::selector()` returns
  the request's selector in both arms, never the resolved version's public id. SEAM-14's issuer reads it to tell a
  DELETE without a `versionId` (`Current`, which may create a delete marker) from a version DELETE that binds the
  same version.
- **The selector must name the version it binds** (INV-DM-18). `with_resolved` refuses with the concealed
  `ScopeMismatch`, which names no version, when `Id(t)` resolves to anything but `Versioned(t)` or `Null` to anything
  but `Null`; `Current` takes the kernel's current resolution. `ContextWidening` (an already resolved context) is
  checked first, and every check runs before the target is replaced, so a refusal binds nothing (the context is
  consumed by value).
- **One funnel.** While it has no production caller, `with_resolved` is the only function that binds a version to a
  context, so this rule holds for every kind (a read as well as a DELETE). A second binding path is a seam change. The
  true reason of a refusal is logged with `tracing::warn!` at the kernel's resolver call site when that resolver lands
  (owed); `nv-stx-types` (L0) has no `tracing` edge.

[PROPOSED] (0.27) **The mint seal** (`crates/nv-stx-mint-seal`; INV-DM-32, CT-DM-12; SEAM-02 owner's decision with
SEAM-01, 3 November 2026).
- **Why a cfg gate is not enough.** The `mint-context` and `mint-ids` gates do not seal the kernel-only constructors.
  The kernel enables both features on `nv-stx-types`, and Cargo feature unification compiles them into every crate
  whose graph holds the kernel (lb, storage, agent, kms). A textual scan of call sites was the seal until 0.24, and
  review kept finding routes around it.
- **The token.** The five kernel-only constructors now take a first parameter `&MintToken`:
  - `RequestContext::mint` and `RequestContext::with_resolved`;
  - `ResolvedVersion::new` and `ObjectVersionIdentity::new`;
  - `CapabilityBinding::new`.

  `MintToken` is a zero-sized type with a private field and no `Clone`, `Copy` or `Default`. Its only constructor is
  `nv_stx_mint_seal::token()`.
- **Why that seals them.** Rust lets a crate name only its direct dependencies. SEAM-01 confines the edge to
  `nv-stx-mint-seal` (`dependency-policy.toml` `[first-party.confined]`) to two crates:
  - `nv-stx-types` re-exports the type and never calls `token()`;
  - `nv-stx-kernel` calls it, and holds its token only as a `pub(crate)` constant.

  So without a manifest edge that check-deps refuses, no other crate can produce a token, and the constructors do not
  type-check.
- **Source rules (SEAM-01 check-layers, CT-WS-62).**
  - Outside the two holders, no source names `MintToken` or `nv_stx_mint_seal`. This closes forging the zero-sized
    token by name with `mem::zeroed` or `transmute` in an unsafe-allowlisted module. A forgery by type inference
    (`RequestContext::mint(unsafe { core::mem::zeroed() }, p)`) names no type, but it still calls a kernel-only
    constructor, which the CT-WS-23 call-site scan refuses outside the kernel; that scan therefore stays.
  - Types' product code re-exports only the type.
  - No public kernel item returns, holds or re-exports a token.
  - The call-site scan stays as a second fence.
- **Out of scope.** `TypedId::generate` is not token-sealed. The verifier's and console's `mint-ids` grants call it
  for their own `[mint.kinds]`, and SEAM-01 `[mint.kinds]` keeps enforcing that per kind.

[PROPOSED] (0.10) **`BucketContext` and `BucketEncryptionSummary`.** `BucketContext` is what the LB and storage see
of a bucket for one request. SEAM-03 §3.16 returns it in `PolicyStateAnswer.bucket`.

- **Encryption.** `BucketEncryptionSummary` projects the bucket's `BucketEncryptionProfile` (§3.10) down to its ID,
  its mode and its security domain. No provider, settings, key-authority or envelope field is carried.
- **Suite codes.** `EncryptionSummary::Encrypted.suite` is a payload suite only: `0x0202` `aes-256-gcm`, or the
  third-party range `0x0280-0x02FF`.
  - `0x0201` (`none`) is refused, because that is `EncryptionSummary::None`.
  - `0x0203` `aes-256-gcm-seg-v1` is refused, because it is SEAM-24's backup-segment suite, used outside the
    payload path under its own profile (MVP §10 L649).
  - Every other code is `UnknownRepresentation` (INV-DM-43).
- **DM-CBE**, every part embedded (no struct header; the enclosing message carries the version, as for
  `ProfileRef`):
  - `BucketContext`: `bucket` 16, `bucket_generation` 8, `pipeline_generation` 8, then `deduplication`,
    `compression`, `encryption`.
  - `Selection<T>`: `0x0001` `None`; `0x0002` `Selected` followed by `T`.
  - `ProviderRef`: `package` 16, `release` 16, `release_digest` 32.
  - `CodecSelection`: the `ProviderRef`, then `codec` (`ReprTag`: `code` u16, `version` u16).
  - `DedupSelection`: the `ProviderRef`, then `chunking` (`ReprTag`).
  - `BucketEncryptionSummary`: `id` 16, `mode` (`0x0001` `None`, `0x0002` `Encrypted` followed by the suite's
    `ReprTag`), `security_domain` 16.
  - All IDs are non-zero, and both generations are non-zero.
  - A `BucketContext` is therefore 70 bytes (nothing selected, no encryption) to 210 bytes (everything selected,
    encrypted).

Field table (sizes are for the canonical binary encoding of §3.16, as the `ContextClaim` carries each field (0.24);
an optional field adds its 1-byte presence flag):

| Field | Type | Bytes | Required | Source of truth |
|---|---|---|---|---|
| `request_id` | `RequestId` | 16 | yes | Receiving service |
| `issuer` | `ServiceInstanceRef` | 16 + 2 | yes | Minting kernel |
| `scope` | `NamespaceScope` | 32 | yes | Endpoint registry + credential binding (NET, AUZ) |
| `endpoint` | `Option<EndpointBinding>` | 1 + (16 + 8) | yes for S3; management uses the target namespace's resolution | NET |
| `profile` | `NamespaceProfileId` + `ProfileVersion` + `TrustClass` | 16 + 8 + 2 | yes | MD (profile record) |
| `policy_generation` | u64 | 8 | yes | MD / AUZ |
| `storage_format` | u16 | 2 | yes | PF |
| `principal` | `PrincipalContext` | 16 + 2 + (2 or 18) + 24 + 18 (enums are 2-byte code + payload, §3.16; `home` is 2 for `System`) | yes | AUZ |
| `operation`, `access` | u16, u16 | 4 | yes | S3 / MGT |
| `bucket` | `Option<BucketContext>` | 1 + (70-210) (0.10) | for bucket-scoped operations | MD |
| `object` | `Option<ObjectTargetClaim>` | 1 + 2 + either `Unresolved`: key (2 + ≤ 1,024) + selector (2 or 18), or `Resolved` (code `0x0003`, 0.33): selector (2 or 18) + 48 + key (2 + ≤ 1,024) + 16 + 8 + public (2 or 18) + 2 + manifest (1 or 17) + length (1 or 9) (0.24; 0.33 adds the selector) | for object-scoped operations | Request, then resolver |
| `authorized_range` | `Option<ByteRange>` | 1 + 16 | when ranged | AUZ decision |
| `fencing` | `FencingRef` | 8 + writer (1 or 65) + placement (1 or 9) | yes | LK / TOP |
| `admission` | `AdmissionRef` | 16 + 8 + 18 | yes | ID (nv-stx-verifier) |
| `deadline` | `nv_stx_errors::Deadline` | none: not in the claim (0.24). It is a process-local monotonic instant, and each hop derives its own from the SEAM-08 envelope's relative budget (SEAM-08 INV-RPC-27) | yes (in the context) | ERR |
| `extensions` | `ExtensionContext` | 4 (count; only 0 in claim v1); ≤ 4,096 total once entries exist [PROPOSED] | yes (may be empty) | Profile / future layer |

[PROPOSED] (0.24) The claim decoder checks structure only: codes, lengths, presence flags, non-zero IDs and generations,
the object-needs-a-bucket rule and the resolved kind/manifest/length rule. Whether the claim's values are true (the
resolved object lies in the claim's scope and bucket, the principal's home tenant is the scope's tenant, the
generations and epoch are current, the issuer is the peer) is `revalidate`'s check against live authority, never the
decoder's.

[PROPOSED] The RequestContext never contains SigV4 secrets, root KMS credentials, raw database connections,
unrestricted object URLs, key material, plaintext, ACL grants or raw RDMA descriptors. This extends to the
RequestContext two exclusions the architecture states for neighbouring structures: the plugin invocation
context derived from it (MKT §9 L392) and LB placement hints (MVP §12 L882).

Derivation and propagation sequence (kernel in `nv-stx-lb`, re-validation in `nv-stx-storage`):

```mermaid
sequenceDiagram
    autonumber
    participant C as S3 client
    participant H as HAProxy (TCP only)
    participant L as nv-stx-lb (CP-021 + nv-stx-kernel)
    participant R as Endpoint registry (NET) and catalog (MD)
    participant A as CP-018 evaluator (AUZ)
    participant S as nv-stx-storage (nv-stx-kernel)
    participant M as MetadataAuthority (CP-019, MD)
    C->>H: TCP (TLS inside)
    H->>L: forward connection, no TLS termination
    L->>L: terminate TLS, validate SNI and HTTP authority per request
    L->>R: resolve host alias -> tenant, namespace, endpoint id, endpoint generation
    L->>L: CP-021 verifies SigV4 over the original host and path
    L->>R: credential binding, credential namespace == endpoint namespace == service identity scope
    L->>M: profile ref, policy generation, bucket context (current, or under a valid lease)
    L->>L: kernel mints RequestContext (object target Unresolved)
    L->>A: authorize(context) -> decision bound to principal, action, namespace/object identity, source-dependency set, policy generation (MVP §13 L977)
    L->>S: RPC (SEAM-08) over mTLS (SEAM-13) with ContextClaim + decision reference
    S->>S: re-validate, mTLS peer == claim issuer, issuer admitted for role, generations current
    S->>M: resolve (bucket, exact key, selector) -> VersionRecordView (unminted)
    S->>S: kernel checks ownership, mints ResolvedVersion, with_resolved(), issues scoped capability bound to ObjectVersionIdentity
```

[PROPOSED] `ContextClaim` is the serializable twin of `RequestContext` (all fields public, plus
`claim_version: u16`). It is never converted directly into a `RequestContext`: the receiving kernel calls
`ContextAuthority::revalidate(claim, peer)` which (a) checks that the authenticated mTLS peer equals
`claim.issuer` and holds a current admission for its role, (b) re-checks `endpoint`, `profile`,
`policy_generation`, `bucket_generation`, `pipeline_generation` and `namespace_epoch` against current
authority or a still-valid lease, (c) rejects any unknown critical extension, and only then mints a fresh local
`RequestContext`. Same-card local IPC uses the identical path; local and remote adapters preserve the same
authorization semantics [ARCH] (MVP §4 L337).

[ARCH] Internal capabilities are scoped to tenant, namespace, bucket, exact key, internal generation, byte
range, operation, worker identity, writer fencing counter where relevant, binding/provider profile and policy
generation (MVP §9 L613). [PROPOSED] DM supplies those fields as `CapabilityBinding { version:
ObjectVersionIdentity, range: ByteRange, operation: OperationCode, worker: ServiceInstanceRef, fence:
Option<FencingCounter>, provider_profile: ProviderProfileGeneration, binding: Option<(BindingId,
BindingGeneration)>, policy: PolicyGeneration }`; issuance, signing and verification belong to SEAM-14 and
`nv-stx-kernel`.

[PROPOSED] (0.22, D36 D4a) `CapabilityBinding` is built only by the kernel: its constructor `new` is behind
`mint-ids` and is a kernel-only constructor that `check-layers` seals like `ObjectVersionIdentity::new` (INV-DM-32,
CT-DM-12). Its DM-CBE is struct code `0x0201`, schema version 1, then the fields in declared order (§3.16 rows).
Bytes never become a `CapabilityBinding` or an `ObjectVersionIdentity`: neither type has a decoder. The decoder of
the same bytes yields `CapabilityBindingClaim`, the same fields as plain values, with the object as `ObjectIdentity`
plus `InternalGenerationId`. A holder compares a claim with the binding its own kernel built for the request and
never converts a claim into a binding or an identity; no `From`/`TryFrom` between them exists (CT-DM-35).

[PROPOSED] (#1099, B3; lane nv-stx7's text, owner-ACKed with additions (a) and (b)) **The unresolved `Current`
read.**
- **Meaning:** the all-zero `InternalGenerationId` bytes, the §3.2 reserved value, mean "unresolved: the current
  version at the holder's resolve". This holds in exactly one place: the `generation` of a `CapabilityBinding`/
  `CapabilityBindingClaim` whose operation is GET_OBJECT, issued as `CapKind::ObjectRead` from an
  `ObjectTarget::Unresolved { selector: Current }` context with no caller generation.
- **Types:** the binding's and the claim's generation is `BoundGeneration { UnresolvedCurrent,
  Resolved(InternalGenerationId) }` (`nv_stx_types::context`). The kernel builds the unresolved binding only through
  `CapabilityBinding::new_unresolved_read`. `InternalGenerationId::from_bytes` keeps refusing all-zero everywhere. Only
  `CapabilityBindingClaim::decode_object_read`, called by the holder's `ObjectRead` body decoder, maps zero to
  `UnresolvedCurrent`; every other decode refuses a zero generation as a malformed token (`InvalidId`).
- **Unchanged:** the byte layout of CapBody `0x1402` and of `0x0201`. Existing golden vectors stay valid. New
  vectors (CT-DM-35): an unresolved ObjectRead, and a zero generation refused in ObjectStage, ObjectDelete and
  MetadataRead.
- **Security (XO conditions):**
  1. A GET naming a versionId still binds its generation. Only a Current read is unbound, and an unbound claim can
     never read a non-current version (the holder resolves `Current` only).
  2. Zero is refused in every other kind and context.
  3. The holder pins the generation it resolves in its step-6 snapshot and serves only that one for the whole response
     (SEAM-05 INV-IO-28). (Addition (b).) The pinned generation is also the one reported in
     `HeadConfirm.internal_generation`, and the lb never caches a decision keyed on the unresolved claim. The
     unresolved claim stays single-use per execution.
  4. An unresolved read binds the range [0, u64::MAX). That is no wider than today's per-key GET permission: an S3
     GetObject authorization is not range-scoped, and the exact served range is reported back in
     `HeadConfirm.served`.
- **Tests:** a deny test for each of 1-4, and an allow test (an unresolved GET of key K reads K's current version).

[PROPOSED] (0.24, D36 X6) **`ContextClaim` v1 bytes.** `ContextClaim` is DM-CBE struct code `0x0202`. The struct
header's schema version is the claim's `claim_version` (1; any other value is `UnsupportedSchema`), not a second
field. The fields follow `RequestContext`'s declared order, each in its §3.16 form:

1. `request_id`;
2. `issuer`;
3. `scope`;
4. `endpoint` (`Option<EndpointBinding>`);
5. `profile` (`NamespaceProfileRef`);
6. `policy_generation`;
7. `storage_format` (u16, SEAM-04's value carried unchanged);
8. `principal` (`PrincipalContext`);
9. `operation`;
10. `access` (`AccessClass`);
11. `bucket` (`Option<BucketContext>`);
12. `object` (`Option<ObjectTargetClaim>`);
13. `authorized_range` (`Option<ByteRange>`);
14. `fencing` (`FencingRef`);
15. `admission`;
16. `extensions`.

The claim **never carries `deadline`**. That is a process-local monotonic instant: the receiver derives its own from
the SEAM-08 envelope's relative budget, and no absolute time crosses the wire (SEAM-08 INV-RPC-27).

Decoding yields only plain values: `ContextClaim`, whose `object` is an `ObjectTargetClaim`, whose `Resolved` arm
(code `0x0003`, 0.33) is the request's `selector` followed by a `ResolvedVersionClaim` (the `ObjectIdentity`, the
`InternalGenerationId`, `seq`, `public`, `kind`, `manifest`, `logical_length`). The decoder checks structure only:
whether the selector names the version is `with_resolved`'s rule (§3.13), and a receiving kernel refuses every
resolved claim anyway. Bytes never become a `RequestContext`, `ResolvedVersion` or `ObjectVersionIdentity`, and no
`From`/`TryFrom` links a claim to a context (INV-DM-32). `RequestContext::to_claim` is total.

The decoder refuses:
- an object without a bucket (`ScopeMismatch`, as `mint` does);
- a `Resolved` target whose kind, manifest and length disagree (`MalformedEncoding`, as `ResolvedVersion::new` does);
- an enum code `0x0000` or any unlisted code (INV-DM-42);
- (0.33) the retired `ObjectTargetClaim` code `0x0002` (0.24's `Resolved` without the selector), `MalformedEncoding`;
  it is never encoded and never reused;
- a trailing byte;
- any extension entry, since this version carries none, so an unknown critical extension is never skipped
  (INV-DM-10).

Check (c) of `revalidate` is therefore a decode refusal. The enum codes this version assigns are in the §3.16 rows:
`TrustClass`, `PrincipalKind`, `PrincipalHome`, `AccessClass` and `ObjectTargetClaim`. CT-DM-13 holds the vectors,
and the oracle is `tools/fixture-ref/dm_context_claim.py`.

`ExtensionContext` (reserved authenticated extension context, [ARCH] CONF §1.3 L74):

```rust
pub struct ExtensionContext { entries: BTreeMap<ExtensionKey, ExtensionEntry> }  // canonical order
pub struct ExtensionEntry { pub critical: bool, pub schema: u16, pub value: Box<[u8]> }
// ExtensionKey: [a-z0-9.-]{1,64}; total encoded size ≤ 4,096 bytes [PROPOSED]
```

Unknown `critical` entry ⇒ reject; unknown non-critical entry ⇒ carried verbatim and included in every
MAC/AAD over the context, never stripped (INV-DM-10).

### 3.13b Policy guard keys (0.7)

[PROPOSED] (SEAM-03 OD-MD-25 (a); SEAM-14 §3.12) SEAM-14's authorization decision lists the policy records it read
as a `PolicyGuardSet`. The evaluator emits it, the kernel hands it to the publication guard (SEAM-05 G2, SEAM-03
`Guard::PolicyGuards`), nv-stx-lb sends it on C2 method 8 (`ReadPolicyState`), and the capability digest covers it
(SEAM-14 §3.15). This seam declares both types in `nv-stx-types` (module `guard`) with their DM-CBE encoding, so
that `nv-stx-metadata` names them without an edge to `nv-stx-auth` (SEAM-01 §3.3). SEAM-14 owns the guard kinds,
their semantics, the stripe function and the digest; `nv-stx-auth::guard` re-exports the types.

`PolicyGuardKey` is an enum (§3.16: 2-byte variant code + payload). It names one guard of SEAM-14's §3.12 table
without the namespace: a set belongs to one namespace-scoped decision or one administrative-domain transaction,
and a SEAM-03 transaction has exactly one scope (INV-MD-04), so the namespace is the transaction's.

| Code | Variant | Payload (DM-CBE) | SEAM-14 §3.12 kind |
|---|---|---|---|
| `0x0001` | `NsPolicy { stripe }` | `stripe` u16 (SEAM-14 checks `stripe < K`, K = 16, SEAM-03 OD-MD-07) | `NsPolicy(ns, stripe)` |
| `0x0002` | `BucketPolicy { bucket }` | `BucketId` | `BucketPolicy(ns, bucket)` |
| `0x0003` | `Folder { bucket, prefix }` | `BucketId`, then `FolderPrefix` (§3.3) | `Folder(ns, bucket, prefix)` |
| `0x0004` | `Credential { credential }` | `CredentialId` | `Credential(c)` |
| `0x0005` | `PrincipalMirror { principal }` | `PrincipalId` | `PrincipalMirror(ns, p)` |
| `0x0006` | `TenantMirror` | none | `TenantMirror(ns)` |
| `0x0007` | `SystemMirror` | none | `SystemMirror(ns)` (reserved: no v1 emitter) |
| `0x0008` | `Principal { principal }` | `PrincipalId` | administrative `Principal(p)` |
| `0x0009` | `Tenant { tenant }` | `TenantId` | administrative `Tenant(t)` |
| `0x000A` | `System` | none | administrative `System` |

Code `0x0000` and every unassigned code are rejected on decode, never mapped to a neighbour. Codes are append-only.
SEAM-14's `ObjectSecurity` kind has no code: it is covered by the head guard (SEAM-03 HeadCondition), not by a
policy guard key; a later SEAM-14 change that needs it takes the next code.

`PolicyGuardSet` is the set of `(PolicyGuardKey, generation)` pairs a decision read: the generation is the non-zero
`u64` value of that kind's generation as read (each kind's generation type is SEAM-14's; the pair carries the
value). DM-CBE is the §3.16 set form, with each pair encoded as the key then the generation u64: a 4-byte count, the
pairs sorted by their own bytes, no struct header (an embedded value). One key appears at most once, even with two
different generations, so a set never claims two generations of one guard; a zero generation, a duplicate key, a
duplicate or unsorted pair and more than 1,024 pairs are rejected. The digest (SEAM-14 §3.12: first 16 bytes of
SHA-256 over these bytes) is SEAM-14's, computed in `nv-stx-auth`; `nv-stx-types` holds no cryptography.

### 3.13c Action IDs (0.9)

[PROPOSED] `ActionId` (module `action`) is the type of a SEAM-14 §3.9 action identifier. SEAM-14 owns its meaning,
its planes and the `actions.v1.json` registry. DM hosts the text type for the same reason as §3.13b: SEAM-03's
`nv-stx-metadata` names it (`CredentialAnswer.restriction`, SEAM-03 §3.16) and has no same-layer edge to
`nv-stx-auth` (SEAM-03 §3.2). `nv-stx-auth::action` re-exports it.

| Rule | Text |
|---|---|
| Grammar | `<plane>:<name>` with exactly one `:`. `plane` is one of `s3`, `nvstx`, `mgmt`, `console` or `dev`. The retired `node` and `recovery` planes are refused (SEAM-14 §3.9) |
| Name | 1..=120 bytes of `[A-Za-z0-9._]`. It neither starts nor ends with `.` and contains no `..`. SEAM-17 operation names keep their underscores (SEAM-14 OD-AUZ-09) |
| Length | The whole text is at most 128 bytes (`ACTION_ID_MAX`) |
| Refusal | Any other text is `DomainError::InvalidName { kind: NameKind::ActionId }`, which maps to `DM_INVALID_NAME`. No normalisation, case folding or trimming: the bytes are the identity |
| Forms | Text: the identifier itself, also in JSON. DM-CBE: 2-byte big-endian length then the bytes; a length above 128, or bytes that break a rule above, are refused on decode |
| Not here | Registry membership. Whether an action exists (`actions.v1.json`), and its plane-specific semantics, are checked by `nv-stx-auth`, not by the text type |

### 3.13d Provider attachments (0.26)

[PROPOSED] (0.26, D37) **Provider attachments.** The operator's directives of 3 November 2026 make S3-visible
versioning, lifecycle and Object Lock a provider's concern; core keeps at most an opaque, provider-owned field (D37
plan §5a). `ProviderAttachment` (module `attachment`) is that field's one shape.

```rust
pub struct ProviderAttachment {
    provider: ProviderRef,     // the provider release that owns `bytes` (§3.10, 0.10)
    schema: NonZeroU16,        // the provider's own schema number for `bytes`; 0 is refused
    bytes: Vec<u8>,            // 1..=1,024 bytes, opaque to core
}
```

| Rule | Text |
|---|---|
| Opaque | Core never interprets `bytes`: it carries, stores, compares and copies them only. The provider named by `provider` owns their meaning, encoding and version (`schema`) |
| Routing | Core routes an attachment to a provider by `provider` alone, never by anything inside `bytes` |
| Bounds | `bytes` is 1..=1,024 bytes (`PROVIDER_ATTACHMENT_BYTES_MAX`). The whole DM-CBE form is at most 1,096 bytes (`PROVIDER_ATTACHMENT_CBE_MAX`) |
| Absence | "No provider" is the absence of the attachment (`Option<ProviderAttachment>` = `None`), never an attachment with empty or filler bytes. The holder of the field (SEAM-03 ObjectVersion R5) states when it may be absent |
| Constructor | `ProviderAttachment::new(provider, schema, bytes)` refuses `schema` 0 and `bytes` outside 1..=1,024 bytes with `MalformedEncoding`. There is no mint gate: any crate may build one, because core grants an attachment no authority |
| Not here | Which providers may attach to which record, and how core checks that the bucket's binding names the attachment's provider: SEAM-16 (the provider class) and SEAM-05 (publication sequencing), D37 step 2b |

[PROPOSED] Bucket versioning state (#1586, S4.6 slice 1; lane nv-stx8, SEAM-02 owner; XO S4.6 ruling D1 (i)): the
bucket-level versioning state is not a `ProviderAttachment`. It uses the existing SEAM-03 BucketRecord `versioning`
(1 Unversioned, 2 Enabled, 3 Suspended), written only through the version-lifecycle provider's `admit_change`
(SEAM-16 family `nv-stx.version-lifecycle.v1`, `nv-stx-extension-api` `version_lifecycle`) inside CP-019
`put_bucket_versioning`. The record bytes are unchanged. Per-version provider state (slice 2, SEAM-05
`destructive_gate`) is open.

### 3.14 Namespace-bound scoped tokens and object references

[ARCH] Continuation tokens, upload IDs, lock tokens and restore handles cannot be replayed in another
namespace (MVP §6 L450). ListObjectsV2 uses authenticated opaque continuation tokens containing a query
fingerprint and resume position (MVP §7 L520). `POST N/objects/resolve` returns an opaque namespace-bound
`object_ref` plus the observed internal generation; a reference conveys identity, not access, and cannot be
replayed across scopes (ADMIN §9.1 L271; MKT §9 L342; COV §1 L27). Management cursors are scope/query-bound
(ADMIN §3 L99).

[PROPOSED] One sealed envelope serves all of them; the issuing seam owns the payload. The binary layout is
below (big-endian). The text form is base64url without padding for every kind; there is no per-kind prefix.

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `envelope_version` = 1 |
| 1 | 1 | `token_kind`: 1 list continuation (MD/S3), 2 object reference (MGT), 3 writer-lock token (LK), 4 restore handle (BAK), 5 management cursor (MGT), 6 search cursor (MD), 7 catalog snapshot cursor (MD `ScopedCatalog`), 8 read plan (MD, the SEAM-03 §3.16 `ReadPlanToken`; 0.8); 0 invalid; 9-255 reserved |
| 2 | 2 | `flags`: bit 0 has-bucket; others zero |
| 4 | 1 | `authority_scope`: 1 node, 2 cluster, 3 console; 0 and 4-255 invalid |
| 5 | 16 | `authority_id` (`NodeId`, `ClusterId` or `ConsoleId`, matching `authority_scope`) |
| 21 | 16 | `tenant_id` |
| 37 | 16 | `namespace_id` |
| 53 | 16 | `bucket_id` (zero when bit 0 clear) |
| 69 | 8 | `scope_generation`: the `EndpointGeneration` (data tokens) or `PolicyGeneration` (management) at issue |
| 77 | 8 | `expires_at_ms` in the authority's time policy (SEAM-06 clock rules); never zero |
| 85 | 4 | `sealing_key_id`: the SEAM-13 §3.19 ring `key_id` (OD-DM-08) |
| 89 | 4 | `payload_len` (≤ 2,048) |
| 93 | n | payload (issuer-defined, for example a resume key and query fingerprint) |
| 93+n | 12 + 16 | AEAD nonce and tag over bytes `0..93+n` (header as associated data, payload encrypted) |

Verification: decrypt/authenticate; `authority_scope`/`authority_id`, `tenant_id`, `namespace_id` and (when
set) `bucket_id` must equal the current `RequestContext`; `token_kind` must match the route; expired or stale
`scope_generation` ⇒ reject. A failure returns the same "invalid token" error whatever the cause, so nothing
about a foreign namespace is disclosed [ARCH] (MVP §18 L1298). Token sealing keys are service secrets, not
data keys: they exist without the optional data-KMS service [PROPOSED; basis: device admission, TLS/service identity
and signed control policy work without the optional data-KMS service, MVP §3 L274; management sessions and
credentials are implemented independently of data-KMS, MVP §15 L1047; ADMIN §3 L97]; they come from SEAM-13 §3.19
service secret rings chosen per token kind (OD-DM-08, which also records SEAM-06's separate lock-token layout;
the custody of console-scoped tokens and of node-scoped tokens before a cluster ring exists is SEAM-13 OD-ID-25). A console-scoped token (`authority_scope` 3) is issued and
verified only by the nv-stx-console authority named in `authority_id`; replayed on a node or cluster endpoint it
fails like any other scope mismatch.
Presigned URLs are not DM scoped tokens: they carry the same namespace binding through SigV4 over the
original host (MVP §6 L448), verified by CP-021 (SEAM-07/SEAM-14). An `object_ref` payload is `bucket_id ‖ u16 key_len ‖ key bytes ‖ generation`; resolving it again
re-checks current authorization [ARCH] (ADMIN §9.1 L271). Upload IDs are plain IDs (§3.5) because every lookup
is already scoped to `(tenant, namespace, bucket)`.

### 3.15 Lifecycle state machines

[ARCH] Create the logical namespace, policy, credentials and scoped service assignments before publishing an
endpoint; suspension denies new access and fences capabilities; deletion additionally drains work, expires
credentials and schedules retention-aware reclamation; locked versions, required recovery records and key
versions block destructive teardown; retired IDs and endpoint generations stay tombstoned (MVP §6 L464).
Restore uses the namespace's own artifacts, retains ownership and retention state, issues a new
access/fencing generation and never reactivates old credentials or writer ownership (MVP §6 L466). A
confidential namespace stays unavailable until its dependencies pass (CONF §15.1 L615). API-B04 provides
create/configure/suspend/reactivate/delete (COV §2 L36).

[PROPOSED] DM owns the state enum, the suspension reason and the allowed transitions; MGT drives the routes, MD stores the record
(with `NamespaceStateGeneration`), NET publishes and retires endpoints, LK advances epochs and fences, AUZ
expires credentials, BAK runs restores, and nv-stx-kms moves the namespace key domain when one exists (SEAM-22
§3.8, `SetKeyDomainState` driven by CP-023).

[PROPOSED] Restore staging runs in a fenced staging domain (SEAM-24, SEAM-03 §3.21) while the namespace stays
`Active` or `Suspended`; the namespace enters `Restoring` only when restore promotion begins, and every customer
operation is rejected from then until promotion completes (SEAM-24 OD-BAK-13 (a); SEAM-03 §3.20-§3.21). A DR target
is registered on the target deployment in `Unavailable` with the source `NamespaceId` and no endpoint, and enters
`Restoring` at DR promotion (SEAM-24 §3.15.3).

[PROPOSED] **Suspension reason.** The namespace lifecycle record carries `suspension_reason: Option<NamespaceSuspensionReason>`. It is `Some` exactly when the state is `Suspended`; every transition into `Suspended` sets it and every transition out of `Suspended` clears it. A record that breaks this rule is rejected on decode and never repaired. `Operator` is set by `suspend` and by `Restoring → Suspended`. `DrFenced` is set only by the DR fence: an old authority whose `NamespaceId` was DR-promoted on another deployment (SEAM-24 §3.15.3) is fenced, and LK records `fence_state = fenced{successor_ref}` (SEAM-06 §3.17). While the reason is `DrFenced`, `reactivate` and restore promotion return `IllegalTransition`, and the namespace leaves `Suspended` only as OD-DM-21 allows (default: only through `delete`). The enum is recorded in `schemas/records/dm/lifecycle.v1.json`. [ARCH] DR promotion fences the old authority, and independent clusters cannot both be active writers without a separately designed global quorum (MVP §7 L572). Restore never reactivates old writer ownership (MVP §6 L466). A returning old node stays quarantined until reconciled (MVP §17 L1208).

```rust
// crates/nv-stx-types/src/lifecycle.rs
/// Why a namespace is `Suspended` (§3.15). DM-CBE encodes it like every enum (2-byte variant code =
/// discriminant, §3.16); code 0 is invalid; codes are append-only and never reused.
#[repr(u8)]
pub enum NamespaceSuspensionReason { Operator = 1, DrFenced = 2 }
```

```mermaid
stateDiagram-v2
    [*] --> Provisioning: POST /v1/tenants/tenant_id/namespaces (ID allocated, never reused)
    [*] --> Unavailable: DR target registered (BAK; source NamespaceId, no endpoint)
    Provisioning --> Unavailable: profile, policy root, credentials, service assignments committed
    Provisioning --> Tombstoned: creation aborted (ID retired)
    Unavailable --> Active: dependencies pass, endpoint published (NET)
    Active --> Suspended: suspend (reason operator; deny new access, NamespaceEpoch advanced)
    Suspended --> Active: reactivate (reason operator only)
    Unavailable --> Suspended: DR fence (reason dr_fenced; LK fenced successor_ref)
    Active --> Suspended: DR fence (reason dr_fenced; LK fenced successor_ref)
    Suspended --> Suspended: DR fence (reason operator to dr_fenced)
    Active --> Restoring: restore promotion begins (BAK; staging ran while Active)
    Suspended --> Restoring: restore promotion begins (BAK; reason operator only)
    Unavailable --> Restoring: DR promotion begins (old-authority fence evidence)
    Restoring --> Active: promotion complete, NamespaceEpoch advanced
    Restoring --> Suspended: promotion complete (reason operator), NamespaceEpoch advanced
    Unavailable --> Deleting: delete
    Active --> Deleting: delete
    Suspended --> Deleting: delete
    Deleting --> Tombstoned: work drained, credentials expired, no retained protection remains
    Tombstoned --> [*]
```

| From | Event | To | Guards | Required effects (owner) |
|---|---|---|---|---|
| (none) | create | `Provisioning` | Tenant `Active`; caller holds tenant grant; profile resolves to an implemented, admitted `trusted-infrastructure` entry | Allocate `NamespaceId` and `NamespaceProfileId`; insert-if-absent against tombstones (MD) |
| (none) | register DR target | `Unavailable` | Authorized DR configuration (BAK); the source `NamespaceId` is not live or tombstoned on the target deployment | MD records the source `NamespaceId` (no new ID); no endpoint published (SEAM-24 §3.15.3) |
| `Provisioning` | records committed | `Unavailable` | Profile, policy root, plaintext security domain, scoped credentials, service assignments durable | None external; no runtime resources started (MVP §6 L464) |
| `Unavailable` | publish | `Active` | All declared dependencies healthy; `EndpointGeneration` allocated | NET publishes endpoint |
| `Active` | suspend | `Suspended` (`operator`) | Grant | `suspension_reason = operator`; LK advances `NamespaceEpoch`; capabilities fenced; new requests denied; when a key domain exists, SEAM-22 `SetKeyDomainState(Suspended)` (new leases denied, active leases revoked) |
| `Unavailable`, `Active`, `Suspended` (`operator`) | DR fence | `Suspended` (`dr_fenced`) | Grant; the request names the DR promotion of this `NamespaceId` on another deployment, which LK records as `successor_ref` (SEAM-24 §3.15.3; SEAM-06 §3.17) | `suspension_reason = dr_fenced`. Same effects as suspend: LK advances `NamespaceEpoch`; capabilities fenced; new requests denied; when a key domain exists, `SetKeyDomainState(Suspended)`. LK also sets `fence_state = fenced{successor_ref}`. Leaving this state: OD-DM-21 |
| `Suspended` (`operator`) | reactivate | `Active` | Grant; tenant `Active`; `suspension_reason` is `operator` (a `dr_fenced` namespace returns `IllegalTransition`, OD-DM-21) | `suspension_reason` cleared; contexts minted afterwards carry the current epoch; when a key domain exists, `SetKeyDomainState(Active)` |
| `Active`, `Suspended` | restore promotion begins | `Restoring` | Authenticated recovery artifacts of this same namespace, staged and verified in a fenced staging domain while the namespace stayed `Active` or `Suspended` (BAK); from `Suspended` only when `suspension_reason` is `operator` (a `dr_fenced` namespace returns `IllegalTransition`, OD-DM-21) | Every customer operation rejected until promotion completes; LK fence state `promoting{restore_id}` (SEAM-06 §3.17); when a key domain exists, it is `Restoring` (no leases) until promotion completes (SEAM-22 §3.8) |
| `Unavailable` | DR promotion begins | `Restoring` | DR target registered as above; old-authority fence evidence recorded (SEAM-06 OD-LK-22; SEAM-24 §3.15.3) | As for restore promotion; the target's key domain is imported in `Restoring` (SEAM-22 §3.8) |
| `Restoring` | promotion complete | `Active` or `Suspended` (`operator`) | BAK reports fenced logical publication complete | LK advances `NamespaceEpoch`; old credentials and writer ownership stay revoked; the key domain leaves `Restoring` to `Active` or `Suspended` to match |
| `Unavailable`, `Active`, `Suspended` | delete | `Deleting` | Grant; not `Restoring` | NET retires endpoint generations (tombstoned); AUZ expires credentials; drain work; when a key domain exists, `SetKeyDomainState(Deleting)` |
| `Deleting` | teardown complete | `Tombstoned` | No locked version, required recovery record or needed key version remains | MD retains the ID tombstone forever |

[PROPOSED] Other lifecycles:

| Entity | States and transitions | Notes |
|---|---|---|
| Tenant | `Active` ⇄ `Suspended`; `Active`/`Suspended` → `Deleting` → `Tombstoned` | Tenant deletion moves every namespace to `Deleting`; the tenant reaches `Tombstoned` only after all its namespaces do (ADMIN §4 L141) |
| Bucket | `Active` → `Deleting` → `Tombstoned` | `Deleting` is entered when S3 emptiness conditions hold (SEAM-07); the name alias is released at that commit and a new bucket with the same name gets a new `BucketId`; tokens and refs bound to the old ID fail |
| Bucket versioning | `Unversioned` → `Enabled` ⇄ `Suspended` | Never back to `Unversioned`; an Object Lock bucket is `Enabled` and cannot be suspended [ARCH] (MVP §7 L548) |
| Object Lock enablement | `false` → `true` only (set at lock-enabled bucket creation, MVP §7 L540) | Irreversible [ARCH] (MVP §7 L548); retention/legal-hold semantics are LK's |

### 3.16 Canonical encodings

[PROPOSED] DM canonical binary encoding v1 ("DM-CBE/1") gives every DM value exactly one byte string. It is used
as MAC and AAD input, digest input for idempotency binding (SEAM-20) and in golden fixtures. It is **not** the
TiKV key encoding (order-preserving, MD) and **not** the RPC wire framing (SEAM-08).

| Type | Encoding |
|---|---|
| `TypedId<K>` | 16 raw bytes (kind implied by position) |
| `Generation<K>`, `u64` | 8 bytes big-endian (`LockTokenKeyGeneration`: 4 bytes big-endian) |
| `u16`, `u32` | 2 / 4 bytes big-endian |
| `i64` | 8 bytes big-endian two's complement (used by §3.7a `offset_ns`) |
| `bool` | 1 byte, `0x00` or `0x01`; anything else ⇒ reject |
| Name types (≤ 63 bytes) | 1-byte length + bytes |
| `ObjectKey`, `FolderPrefix`, `Issuer`, `Subject` | 2-byte big-endian length + bytes |
| `ArtifactDigest` | 32 raw bytes; no length prefix, no struct header (§3.7b) |
| `ProfileRef` | the profile ID as a name type (1-byte length + bytes) then `version` u16; no struct header (an embedded value, like `TypedId`) |
| `TenantScope`, `NamespaceScope` | their IDs in declared order (16 / 32 bytes); no struct header (fixed composites of IDs) |
| `PolicyGuardKey`, `PolicyGuardSet` | the enum and set forms below, with the variant codes and rules of §3.13b; no struct header (0.7) |
| `VersionKind`, `PublicVersionId`, `PublicVersionSelector` | the enum form with the variant codes of §3.4; no struct header (0.9) |
| `ActionId` | 2-byte big-endian length (at most 128) then the bytes, re-validated against §3.13c on decode; no struct header (0.9) |
| `ReprTag` | `code` u16 then `version` u16; `code` 0x0000 is `UnknownRepresentation` (§3.11; 0.10) |
| `Selection<T>` | enum: `0x0001` `None`; `0x0002` `Selected` then `T`; no struct header (§3.10; 0.10) |
| `ProviderRef`, `CodecSelection`, `DedupSelection` | `package` 16, `release` 16, `release_digest` 32; then `codec` or `chunking` as `ReprTag`, checked against §3.10's code sets; no struct header (0.10) |
| `BucketEncryptionSummary`, `BucketContext` | the §3.13 field orders, embedded with no struct header; `EncryptionSummary` variants `0x0001` `None`, `0x0002` `Encrypted` then the suite `ReprTag` (§3.13; 0.10) |
| `ServiceInstanceRef`, `InstanceRef`, `AdmissionRef` | fields in declared order, no struct header: `node` (16) then `role` u16; `id` (16) then `generation` u64; `admission` (16) then `generation` u64 then `service` as `ServiceInstanceRef` (0.22) |
| `OperationCode` | u16 (0.22) |
| `ExtensionContext` | 4-byte entry count. In this version the type holds no entries, so only a count of 0 decodes and any entry is refused (`MalformedEncoding`); entries, their key rule and the 4,096-byte bound arrive with the context encoding, so nothing is ever carried outside a MAC (0.22) |
| `ObjectVersionIdentity` | `BucketScope` (48) then the key as `ObjectKey` then `generation` (16); no struct header. **Encode only:** no decoder exists (INV-DM-32; 0.22) |
| `CapabilityBinding`, `CapabilityBindingClaim` | struct code `0x0201`, version 1, then `version` (the `ObjectVersionIdentity` form), `range` as `ByteRange`, `operation` u16, `worker` as `ServiceInstanceRef`, `fence` as `Option<FencingCounter>`, `provider_profile` u64, `binding` as `Option` of `BindingId` (16) then `BindingGeneration` u64, `policy` u64. `CapabilityBinding` encodes only; the decoder yields `CapabilityBindingClaim`, whose encoding is byte-identical (§3.13; 0.22) |
| `ContextClaim` | struct code `0x0202`, version 1 (= `claim_version`), then the 16 fields of §3.13 (0.24) in order: `request_id` (16), `issuer` as `ServiceInstanceRef`, `scope` as `NamespaceScope`, `endpoint` as `Option<EndpointBinding>`, `profile` as `NamespaceProfileRef`, `policy_generation` u64, `storage_format` u16, `principal` as `PrincipalContext`, `operation` u16, `access` as `AccessClass`, `bucket` as `Option<BucketContext>`, `object` as `Option<ObjectTargetClaim>`, `authorized_range` as `Option<ByteRange>`, `fencing` as `FencingRef`, `admission` as `AdmissionRef`, `extensions` as `ExtensionContext`. No `deadline`. Decoding yields only the claim (§3.13; 0.24) |
| `EndpointBinding` | `endpoint` (16) then `generation` u64; no struct header (0.24) |
| `TrustClass` | u16: `0x0001` `trusted-infrastructure`, `0x0002` `confidential-namespace`; any other value refused (0.24). The code carries the class; whether a build admits it is INV-DM-11's rule, not the decoder's |
| `NamespaceProfileRef` | `profile_id` (16), `profile_version` u64, `trust_class` as `TrustClass`; no struct header (0.24) |
| `PrincipalKind` | u16: `0x0001` `LocalUser`, `0x0002` `ServiceAccount`, `0x0003` `MappedExternal`, `0x0004` `ServiceIdentity`, `0x0005` `NodeMaintenance`; any other value refused (0.24) |
| `PrincipalHome` | u16 variant: `0x0001` `System` (no payload), `0x0002` `Tenant` then `TenantId` (16); any other value refused. A namespace is not encodable (INV-DM-30; 0.24) |
| `AuthorityScope` | u16 §3.6 wire value (`1` `Node`, `2` `Cluster`, `3` `Console`), then that ID (16); any other value refused (0.24) |
| `PrincipalContext` | `principal` (16), `kind` as `PrincipalKind`, `home` as `PrincipalHome`, `credential` as `CredentialRef` (24), `authority` as `AuthorityScope`; no struct header (0.24) |
| `AccessClass` | u16: `0x0001` `Read`, `0x0002` `Write`, `0x0003` `Delete`, `0x0004` `List`, `0x0005` `Admin`, `0x0006` `LockControl`; any other value refused (0.24) |
| `ObjectTargetClaim` | u16 variant: `0x0001` `Unresolved` then `key` as `ObjectKey` and `selector` as `PublicVersionSelector`; `0x0002` `Resolved` then `ResolvedVersionClaim`; any other value refused (0.24) |
| `ResolvedVersionClaim` | `object` as `ObjectIdentity`, `generation` (16), `seq` as `VersionSeq`, `public` as `PublicVersionId`, `kind` as `VersionKind`, `manifest` as `Option<ManifestId>`, `logical_length` as `Option<LogicalLength>`. A delete marker has neither manifest nor length and an object version has both; anything else is refused (0.24) |
| `WriterFenceRef` | `identity_digest` (32), `fencing_counter` u64, `session` (16), `namespace_epoch` u64; no struct header (0.24) |
| `ProviderAttachment` | struct code `0x0203`, version 1, then `provider` as `ProviderRef` (64), `schema` u16 (non-zero), `bytes` as a long byte string (2-byte length, 1..=1,024). At most 1,096 bytes. A struct code other than `0x0203` and a version other than 1 are `UnsupportedSchema`; `schema` 0, an empty or over-1,024-byte `bytes`, truncation and a trailing byte are `MalformedEncoding` (0.26, §3.13d) |
| `FencingRef` | `namespace_epoch` u64, `writer` as `Option<WriterFenceRef>`, `placement` as `Option<PlacementGeneration>`; no struct header (0.24) |
| `Option<T>` | `0x00`, or `0x01` followed by `T`; any other tag ⇒ reject |
| enum | 2-byte variant code + payload |
| set, map | 4-byte count + entries sorted by their own DM-CBE bytes, duplicates ⇒ reject; a count that the remaining bytes cannot hold ⇒ reject before any allocation |
| struct | 2-byte struct code (registry §3.16a) + 2-byte schema version + fields in declared order |

Decoding failures (truncated input, trailing bytes after a complete value, a bool or `Option` tag outside its
values, an unsorted or duplicate set, an untrusted count beyond the input) are `DomainError::MalformedEncoding`; an
unknown struct code is `UnsupportedSchema` (§3.16a) [PROPOSED].

[PROPOSED] Associated-data content and the one DM identity prefix (final envelopes and record framing are
PF's and KEY's; OD-DM-19 closed with (a)). A record binds to its domain, not its bucket, so same-domain reuse
stays possible; the manifest binds the object/version/range mapping separately [ARCH] (MVP §4 L339; MVP §10
L637-L639). The architecture requires format, domain, length and chunk identity in a record's associated data
(MVP §10 L639).

| AAD kind | Layout (bytes) or requirement | Total |
|---|---|---|
| 1 record | Retired (OD-DM-19 (a)). Content requirement: SEAM-04 §3.11 record AAD (`"NVSTX-AAD-v1"`) covers tenant, namespace, security domain, record ID, format version, the three `ReprTag`s and logical length (it also adds stored length, record kind and the IN_AAD TLVs, including `PROFILE_CONTEXT` with the trust class) | - |
| 2 manifest page | Retired (OD-DM-19 (a)). Content requirement: SEAM-04 §3.13 manifest pages are authenticated by the digest chain anchored in authoritative metadata and the optional `auth_tag` | - |
| 3 key envelope | `"NXA1"`(4) ‖ kind u16 ‖ tenant(16) ‖ namespace(16) ‖ bucket_encryption_profile(16) ‖ security_domain(16) ‖ purpose u16 ‖ key_version u64 | 80 |

Kind 3 is unchanged: it is the SEAM-15 `WrapContext v1` prefix, embedded as its first 80 bytes. Kind numbers 1
and 2 are never reused. The trust class, which the architecture binds to record/envelope context (CONF §1.2 L46),
is bound explicitly in every encrypted record's AAD through the SEAM-04 `PROFILE_CONTEXT` TLV (IN_AAD), and
transitively through `namespace_id` in key envelopes (kind 3), because a namespace's trust class is immutable
and its ID is never reused (INV-DM-02, INV-DM-12). [ARCH] The persisted envelope also
records envelope/suite version, KMS/HSM provider, wrap algorithm and relevant PQ parameter/protocol
identifiers, and cached key material is addressed by the complete
namespace/bucket-encryption-profile/key/purpose/version/policy identity (MVP §10 L738); those fields are
SEAM-15/SEAM-04's, and kind 3 is only their DM identity prefix. AAD applies only to encrypted records: a raw
record has a checksum, not an AEAD.

Text and JSON encodings:

| Type | JSON / text | Example |
|---|---|---|
| Any `TypedId` | canonical text string | `"ns_0d6x3k9qv1n4h8t2r7m5w0yb6c"` |
| Any generation | decimal string, no sign, no leading zeros | `"42"` |
| `ObjectKey` in a JSON body | JSON string carrying the exact UTF-8; no percent-decoding of body values | `{"key": "a//b/%2Fc/"}` names the 10-byte key `a//b/%2Fc/` (lossless key encoding [ARCH], ADMIN §9.1 L271) |
| `ObjectKey` in OpenAPI | `type: string`, `minLength: 1`, plus `x-nv-stx-max-utf8-bytes: 1024` (JSON Schema `maxLength` counts code points, not bytes) | - |
| `PublicVersionId` | `"null"` or `"1" + base32(generation)` | `"10d6x3k9qv1n4h8t2r7m5w0yb6c"` (27 characters) |
| `TrustClass` | `"trusted-infrastructure"` / `"confidential-namespace"` | - |
| `ReprTag` | `{"code": "0x0201", "version": 1}` | - |
| `ArtifactDigest` | `"sha256:"` + 64 lowercase hex digits (SEAM-19 §3.14); uppercase, another prefix or another length rejected | `"sha256:<64 lowercase hex>"` |
| `Selection<T>` | `{"mode": "none"}` or `{"mode": "selected", ...}` | - |
| `ProviderRef` | `{"package": "pk_…", "release": "rl_…", "release_digest": "sha256:…"}` (0.10) | - |
| Rack identity | `{"site": "melbourne-dc1", "rack": "rack-07"}` | (MVP §11 L783-L788) |
| `NamespaceSuspensionReason` | `"operator"` / `"dr_fenced"` (DM-CBE variant codes `0x0001` / `0x0002`) | - |

### 3.16b Deterministic CBOR profile `nvstx-dcbor-v1` and its COSE_Sign1 subset

[PROPOSED] (0.13) Signed objects that are exchanged with other parties, or verified by more than one component, use
deterministic CBOR (RFC 8949 §4.2.1) under the profile `nvstx-dcbor-v1`, and are signed as COSE_Sign1 (RFC 9052)
under the subset below. This is the one home of that contract (nv-stx review of #80, R2;
`PLANS/implementation/notes/WP-M0-17-cbor-cose-qualification.md` §4, §7). DM-CBE (§3.16) stays the encoding of DM
values inside nv-stx; this profile is for the payloads other seams define: SEAM-13's signed admission decisions
(§3.10), trust bundle and revocation feed (§3.16), SEAM-19's NVJ1 entries and SEAM-23's `EnrollmentGrant`. Each of
those seams says which of its payloads use the profile and with which cap; this section only fixes the bytes.

**Implementation.** One pure L1 crate, `crates/nv-stx-dcbor/` (SEAM-01 §3.2, 0.17), owns the encoder, the strict
decoder and the COSE_Sign1 subset. It is the only first-party package that names `ciborium`, `ciborium-io`,
`ciborium-ll` or `coset` (SEAM-01 INV-WS-57, R3). It has no I/O, clock or cryptography: the caller signs and
verifies through closures, with aws-lc-rs fixed-length ECDSA. A consumer adds its `[same-layer]` edge to the crate
in SEAM-01 when it adopts the profile (R1). Fallback B (a first-party codec, R5) changes no bytes: the golden vectors
come from an independent hand-encoder (R6), so they also prove a replacement.

**Data model and encoder (E1-E4).**

| Rule | Requirement |
|---|---|
| E1 | Only unsigned integers (major 0), negative integers (major 1), byte strings, text strings, arrays, maps, `false`, `true` and `null`. Floats, tags, `undefined` and every other simple value cannot be expressed |
| E2 | Every integer, length and count is in its shortest head form; every length is definite |
| E3 | Map entries are sorted bytewise (unsigned lexicographic) by the deterministic encoding of their keys, whatever the order they were given in (RFC 8949 §4.2.1, not the length-first order of RFC 7049 §3.9) |
| E4 | A map with two equal keys is refused at encode (`DuplicateKey`); so is a value deeper than the D2 limit, so the encoder never writes what the decoder refuses |

**Strict decoder (D1-D6), in this order.** A decoder that cannot meet every rule refuses the input; nothing is
"repaired" or skipped.

| Rule | Requirement | Class |
|---|---|---|
| D1 | The input length is checked against the caller's cap before any byte is parsed. The cap is 4096 bytes for signed decisions and control objects (`DECISION_CAP`); another payload's seam names its cap, never above 65536 bytes in v1 (`MAX_CAP`; a larger requested cap is treated as 65536) | `TooLarge` |
| D2 | The top-level item is at depth 1 and an item inside an array or map is one deeper; an item deeper than 16 is refused | `TooDeep` |
| D3 | A float, a tag (including the COSE_Sign1 tag 18), a simple value other than 20/21/22, or an indefinite-length string, array or map | `Forbidden` |
| D4 | After the whole item is read, its deterministic re-encoding must equal the input byte for byte (this catches every non-shortest head) | `NotCanonical` |
| D5 | Map keys must be strictly increasing by their encoded bytes, which also refuses duplicates (D4 alone misses them: a duplicate-key map re-encodes equal) | `KeyOrder` |
| D6 | No byte may follow the top-level item | `Trailing` |
| - | Not well-formed: truncated input, a reserved head (minor 28-30), a stray break, text that is not UTF-8, or a length or count the remaining bytes cannot hold (refused before any allocation) | `Malformed` |

**COSE_Sign1 subset.**

- **Untagged.** The object is the four-element array of RFC 9052 §4.2; the tagged form is refused by D3. The whole
  object passes the strict decoder before the COSE structure is parsed.
- **Protected header.** A byte string holding a strict map with `alg` (label 1), required, equal to ES256 (-7) or
  ES384 (-35); optionally `content type` (label 3) as a text string, and `x5chain` (label 33) as one byte string or
  an array of two or more byte strings (RFC 9360 §2: `COSE_X509 = bstr / [2*certs: bstr]`). Any other label, value
  type or algorithm is refused (`ProtectedHeader`, `UnknownAlg`).
- **Unprotected header.** An empty map in v1; nothing outside the signature's protection (`UnprotectedNotEmpty`).
- **Payload.** Embedded, never nil (detached payloads are refused, `DetachedPayload`), and itself a
  `nvstx-dcbor-v1` item.
- **Signature.** ECDSA with the fixed-length `r || s` form of RFC 9053 §2.1: 64 bytes for ES256, 96 for ES384. Any
  other length, a DER signature included, is refused before verification (`SignatureLength`). The signed bytes are
  the Sig_structure `["Signature1", protected, external_aad, payload]` of RFC 9052 §4.4; each payload's seam names
  its `external_aad`.
- **Verification order.** Strict decode of the whole object; the shape; the protected header; the unprotected
  header; the signature length; the signature (`BadSignature`); and only then the strict decode of the payload
  (`Payload`). The caller receives the protected header, to choose the key, before the signature is checked; at that point it is unauthenticated, so a key taken from `x5chain` is validated against the caller's own trust anchors (the payload seam names them, for example a SEAM-13 trust bundle) and never trusted because the object carries it.
- **Encoder.** The builder writes the protected header with E1-E4 and refuses a signature of the wrong length, so it
  never emits an object the verifier refuses.

**Versioning.** The profile name is part of the contract. A change to any rule above is a new profile
(`nvstx-dcbor-v2`) that a payload's seam adopts explicitly; v1 objects keep their bytes.

### 3.16a Struct-code registry

[PROPOSED] Every DM-CBE struct starts with a 2-byte struct code (§3.16). Codes are workspace-wide and recorded in
`schemas/records/dm/struct-codes.v1.json`; this registry is separate from the ID-kind codes of §3.2 and the
representation codes of §3.11, which use their own number spaces. [PROPOSED] Its hex-digit high byte is also distinct from the SEAM-03 §3.5 value-header `schema_id` and the SEAM-20 §3.4 error domain, which carry the seam number in binary: SEAM-26 is `0x26xx` here but `0x1A` there (SEAM-26 `schema_id` `0x1A01`/`0x1A02`).

| Rule | Value |
|---|---|
| High byte | The owning seam's number written as hex digits: SEAM-02 `0x02xx`, SEAM-15 `0x15xx`, SEAM-22 `0x22xx`, SEAM-26 `0x26xx`. A high byte that does not spell a catalogued seam number (`0x00`, `0x0A`-`0x0F`, `0x1A`-`0x1F`, `0x27` and above until a seam is catalogued) is invalid |
| Low byte | Assigned by the owning seam, append-only, never reused; `0x00` is reserved |
| Invalid | `0x0000`, so a zeroed or truncated header never decodes as a struct |
| Unknown code | Decoding rejects it (`UnsupportedSchema`); it is never skipped (INV-DM-10) |
| Registration | The owning seam lists its codes in its own document and adds them to `struct-codes.v1.json` in the same change; `cargo xtask codegen --check` fails on a code outside the owning seam's block or a duplicate (CT-DM-26) |

Recorded assignments:

| Code(s) | Owner | Struct | Status |
|---|---|---|---|
| `0x0201` | SEAM-02 | `CapabilityBinding v1` (and its decoded form `CapabilityBindingClaim`; §3.13, 0.22) | assigned |
| `0x0202` | SEAM-02 | `ContextClaim v1` (§3.13, 0.24) | assigned |
| `0x0203` | SEAM-02 | `ProviderAttachment v1` (§3.13d, 0.26) | assigned |
| `0x0204` | SEAM-02 | `BucketEncryptionProfile v1` (§3.10; S4.10a #3748 23544db335, the SEAM-02 owner's Q2 of 22 November 2026): struct code, version 1, then the §3.10 fields in declared order (`schema` as major u16 and minor u16, only 1.0 accepted; `id`; `owner`; `bucket`; `mode`; `security_domain`; `created_with` as `ProfileVersion` u64 and `PolicyGeneration` u64), one value, a trailing byte refused (`crates/nv-stx-types/src/profile/bucket.rs:224-275`). These bytes, verbatim, are the SEAM-03 BucketEncryptionProfile `0xC1` value body, value-header `schema_id` `0x0201` v1: SEAM-02's number in the SEAM-03 §3.5 high byte (a separate number space from these struct codes) | assigned |
| `0x0205`-`0x02FF` | SEAM-02 | DM structs (the other profile records, lifecycle record, `WriterFenceRef`, and the §3.7a `ResourceOwnerRef`, `ResourceId`, `ClockQualityObservation`, `EvidenceProvenance`); individual codes assigned at the M0 freeze | reserved |
| `0x1401`-`0x14FF` | SEAM-14 | `CapHeader`, `CapBody` of the scoped capability token, MAC input `"NXCAP1" ‖ DM-CBE(header) ‖ DM-CBE(body)` (SEAM-14 §3.15); individual codes assigned in SEAM-14 | reserved |
| `0x1501` | SEAM-15 | `KeyRef v1` (SEAM-15 §3.3; moved from `0x0060`, which is the `KeyId` ID-kind code, not a struct code) | assigned |
| `0x1502` | SEAM-15 | `KeyTransportReport v1` (SEAM-15 §3.19, 0.3; hashed for SEAM-22 `LeaseRecord.transport_digest`) | assigned |
| `0x2201`-`0x2260` | SEAM-22 | KMS state-store records (for example `AuthorityRecord` `0x2201`, `NamespaceKeyDomainRecord` `0x2210`, `KeyLineageRecord` `0x2213`, `KeyVersionRecord` `0x2214`) | conforming as written |

### 3.17 Protocol limits carried as domain constants

[ARCH] These are protocol limits, not quotas (MVP §8 L576-L584). They live in `nv_stx_types::limits` so every
service rejects identically; SEAM-07 owns the S3 error mapping.

| Constant | Value | Source |
|---|---|---|
| `MAX_OBJECT_KEY_BYTES` | 1,024 | MVP §8 L580 |
| `MAX_PARTS` | 10,000 | MVP §8 L578 |
| `MIN_PART_BYTES` (except the final part) | 5 MiB = 5,242,880 | MVP §8 L578 |
| `MAX_PART_BYTES` | 5 GiB = 5,368,709,120 | MVP §8 L578 |
| `MAX_OBJECT_BYTES` | 50,000 GiB = 53,687,091,200,000 (about 48.8 TiB, 53.7 decimal TB) | MVP §8 L578 |
| Object and folder count | no application limit | MVP §8 L576 |
| Arithmetic | checked `u64` or wider for lengths and offsets; overflow ⇒ precise error, never truncation | MVP §8 L582, L584 |
| Worker interfaces | wide byte offsets and paginated streams; no hidden size/count limit | MKT §6 L224 |

### 3.18 Crate layout of `crates/nv-stx-types/`

```toml
# crates/nv-stx-types/Cargo.toml (sketch)
[package]
name = "nv-stx-types"
[package.metadata.nv-stx]
seams-owned = ["SEAM-02"]
seams-consumed = ["SEAM-20"]   # depends on nv-stx-errors; implements From<DomainError> for NvStxError (SEAM-01 §3.3; SEAM-20 OD-ERR-01 (a))
[features]
default = []
mint-ids = []                  # TypedId::generate, ResolvedVersion, ObjectVersionIdentity; allowlist OD-DM-17 / SEAM-01 INV-WS-40:
                               # nv-stx-kernel (all); nv-stx-verifier and nv-stx-console only TypedId::generate for their [mint.kinds]
mint-context = ["mint-ids"]    # RequestContext constructors and with_resolved; nv-stx-kernel only
serde = ["dep:serde"]          # JSON/text forms for nv-stx-mgmt-api, nv-stxctl, SDK
[dependencies]
nv-stx-errors = { path = "../nv-stx-errors" }                                 # workspace dependency (L0)
nv-stx-mint-seal = { path = "../nv-stx-mint-seal" }                           # (0.27) the MintToken type, re-exported; L0, confined (§3.13)
# no rand_core: TypedId::generate takes the crate trait IdEntropy (rand_core 0.6 contains `unsafe`, so it is not
# [pure] and the SEAM-01 §3.3 L0 row excludes it); the caller supplies the OS CSPRNG
serde = { version = "<pinned by SEAM-01>", optional = true, default-features = false, features = ["derive"] }
```

| Module | Contents |
|---|---|
| `lib.rs` | `#![forbid(unsafe_code)]`, `pub const SEAM_VERSION: &str = "0.1";` |
| `id` | `Id128`, `TypedId<K>`, ID kind registry (§3.2) |
| `name` | `TenantName`, `NamespaceName`, `BucketName`, `ObjectKey`, `FolderPrefix`, slugs (§3.3) |
| `scope` | `TenantScope`, `NamespaceScope`, `BucketScope`, `ObjectIdentity`, `ObjectVersionIdentity` (§3.1) |
| `version` | `InternalGenerationId`, `VersionSeq`, `PublicVersionId`, selectors, `ResolvedVersion` (§3.4) |
| `handle` | upload/part/commit/manifest/record/segment/allocation types, `OpaqueHandle`, lengths, ranges (§3.5) |
| `principal` | `AuthorityScope`, `ExternalIdentityKey`, `PrincipalContext` (§3.6) |
| `topology` | `NodeId`, `NodeLabel`, `RackKey`, `ServerName`, `ServerId`, `SiteId`, `PowerDomainId`, `DependencyId`, `InstanceId`, `InstanceRef`, `TopologyTags`, `ServiceRole`, `ServiceInstanceRef`, `HostClass` (0.12), `DeploymentRole` (0.21; SEAM-11 §3.8's codes and text) (§3.7) |
| `claims` | `ClaimClass` (semantics SEAM-13) (§3.7) |
| `platform` | `PlatformResourceKind`, `Selector`, `ResourceId`, `OwnerId`, `DelegationId`, `ResourceOwnerRef`, `SyncState`, `EvidenceProvenance`, `ClockQualityObservation` (semantics SEAM-26; home per SEAM-01 OD-WS-20 (b)) (§3.7a) |
| `artifact` | `ArtifactDigest` (semantics SEAM-19 §3.14; home recorded in SEAM-01 §3.4; re-exported by `nv-stx-package`) (§3.7b); `ArtifactKind` (semantics SEAM-19 OD-DEP-09; re-exported by `nv-stx-package`) (§3.7c, 0.15) |
| `generation` | `Generation<K>` and all aliases, `LockTokenKeyGeneration`, `FencingCounter`, `LockSessionId`, `WriterFenceRef`, `GenerationPins` (§3.8) |
| `guard` | `PolicyGuardKey`, `PolicyGuardSet` (semantics SEAM-14 §3.12; re-exported by `nv-stx-auth::guard`; SEAM-03 OD-MD-25 (a)) (§3.13b) |
| `processing` | `ReleaseState` (semantics SEAM-16 §3.16.3; home per SEAM-16 OD-EXT-02 recommended default (a), still open; no DM-CBE form: SEAM-03 §3.6.7 encodes it in the `0x81` body; 0.8) |
| `action` | `ActionId`, `ACTION_ID_MAX` (semantics SEAM-14 §3.9; re-exported by `nv-stx-auth::action`) (§3.13c, 0.9) |
| `profile` | `NamespaceSecurityProfile`, `BucketEncryptionProfile`, `BucketTransformConfig`, `Selection<T>`, `ProviderRef`, `CodecSelection`, `DedupSelection` (the last four first, 0.10), profile and capability registries (§3.9-§3.12) |
| `repr` | `ReprTag`, `RecordRepresentation`, registry (§3.11) |
| `attachment` | `ProviderAttachment`, `PROVIDER_ATTACHMENT_BYTES_MAX`, `PROVIDER_ATTACHMENT_CBE_MAX` (§3.13d, 0.26) |
| `context` | `RequestContext`, `ContextClaim`, `ExtensionContext`, `CapabilityBinding`, `EndpointBinding`, `BucketContext`, `BucketEncryptionSummary` (the last two first, 0.10) (§3.13) |
| `token` | scoped-token header codec; sealing uses SEAM-13 ring keys, by the kernel or, for kinds 1, 6, 7 and 8, inside CP-019 (§3.14) |
| `lifecycle` | state enums and `fn transition(from, event) -> Result<to, DomainError>` (§3.15) |
| `canon` | DM-CBE/1 encoder/decoder, AAD prefix kind 3 and the struct-code registry (§3.16, §3.16a) |
| `limits` | protocol constants (§3.17) |
| `error` | `DomainError` and `impl From<DomainError> for nv_stx_errors::NvStxError` (§6; SEAM-20 §3.6, OD-ERR-01 (a)) |

[PROPOSED] Exact dependency versions are pinned under SEAM-01; the placeholders above are not requirements.

## 4 Invariants

| ID | Invariant | Tag and source | Test |
|---|---|---|---|
| INV-DM-01 | Every customer-owned identity carries both tenant and namespace; the hierarchy is tenant → namespace → bucket → object key → version | [ARCH] (MVP §1 L40; §6 L413) | CT-DM-01, CT-DM-18 |
| INV-DM-02 | Tenant, namespace and bucket IDs are immutable and never reassigned after deletion; tombstones are retained | [ARCH] (MVP §6 L411, L413, L464) | CT-DM-02, CT-DM-17 |
| INV-DM-03 | Names are aliases; display names, URL and header values never grant scope; authority comes from immutable IDs issued by authority, never chosen by clients | [ARCH] (ADMIN §3 L98; MKT §9 L281) | CT-DM-03 |
| INV-DM-04 | Bucket-name uniqueness is per namespace; identical names in other namespaces never collide or disclose each other | [ARCH] (MVP §6 L411, L446) | CT-DM-18 |
| INV-DM-05 | Object keys are byte-exact, 1-1,024 bytes, never normalized and never interpreted as filesystem paths | [ARCH] (MVP §7 L528; §8 L580) | CT-DM-04 |
| INV-DM-06 | Every publication gets a fresh `InternalGenerationId`; `PublicVersionId` (including `null`) is never used alone as a cache, pin or capability key; successive `null` versions stay distinct | [ARCH] (MVP §6 L494; §12 L882; §18 L1307) | CT-DM-06, CT-DM-21 |
| INV-DM-07 | Pins, placement hints and capabilities bind `(tenant, namespace, bucket, exact key, internal generation)` | [ARCH] (MVP §6 L494; §9 L613) | CT-DM-06 |
| INV-DM-08 | The writer-lock identity is `(tenant, namespace, bucket-id, exact key)` and may name a non-existent key; exactly one owner exists per fully scoped object and identical keys in different namespaces never contend | [ARCH] (MVP §1 L40; §7 L562; §18 L1303) | CT-DM-01 |
| INV-DM-09 | A RequestContext is derived only from authenticated namespace authority, is immutable for the request, and can only be narrowed | [ARCH] (MVP §4 L333; §12 L866; MKT §3 L84) | CT-DM-12, CT-DM-13 |
| INV-DM-10 | Unknown required profiles, capabilities, critical extensions and representation codes are rejected; nothing is stripped or downgraded | [ARCH] (MVP §4 L333; §18 L1325; CONF §1.2 L56; §1.3 L74) | CT-DM-09, CT-DM-10 |
| INV-DM-11 | A baseline build rejects `confidential-namespace` and any other unsupported stronger profile | [ARCH] (MVP §4 L333; §23 L1688) | CT-DM-10 |
| INV-DM-12 | Trust class and `profile_id` are immutable for the namespace lifetime; a trust-class change needs a new namespace and operator-directed export/import | [ARCH] (CONF §1.2 L46; MVP §4 L339, L347) | CT-DM-11 |
| INV-DM-13 | A bucket's encryption profile is fixed at creation (explicit `none` allowed) and never changed by PATCH, default changes or provider installation; changing it means a new bucket and copy | [ARCH] (MVP §10 L653-L655; PCFG §4 L97; ADMIN §5 L178; COV §6 L185) | CT-DM-08 |
| INV-DM-14 | `none` is explicit and persisted; missing or unknown representation metadata is never read as `none` | [ARCH] (MVP §4 L339; §10 L619) | CT-DM-07 |
| INV-DM-15 | Representation code `0x0000` is invalid in every family; `none` has a non-zero code | [PROPOSED] | CT-DM-07 |
| INV-DM-16 | A missing still-selected provider fails the operation explicitly; it never becomes `none` | [ARCH] (ADMIN §5 L180; MVP §10 L619) | CT-DM-08 |
| INV-DM-17 | All eight dedup × compression × encryption combinations of `none`/selected are valid configurations; an empty pipeline needs no dummy provider | [ARCH] (COV §2 L45; MVP §1 L24, L47) | CT-DM-08, CT-DM-22 |
| INV-DM-18 | Missing, inconsistent or stale ownership on any record, handle, cache entry or token causes rejection | [ARCH] (MVP §6 L413) | CT-DM-05 |
| INV-DM-19 | Continuation tokens, upload IDs, lock tokens, restore handles, object references and cursors cannot be replayed in another namespace (or bucket/authority scope where bound) and failures disclose nothing | [ARCH] (MVP §6 L450; ADMIN §9.1 L271; MVP §18 L1298) | CT-DM-14, CT-DM-19 |
| INV-DM-20 | IDs in bodies, filters, cursors and referenced destinations resolve under the same authorized parent chain | [ARCH] (ADMIN §4 L154) | CT-DM-03 |
| INV-DM-21 | Lengths and offsets use checked 64-bit-or-wider arithmetic; beyond a protocol limit ⇒ precise error, never truncation, overflow or partial success | [ARCH] (MVP §8 L582, L584) | CT-DM-15 |
| INV-DM-22 | Generations start at 1, strictly increase within their scope, never wrap, never compare across kinds, and travel in JSON as decimal strings | [PROPOSED] (basis PCFG §2 L50) | CT-DM-16 |
| INV-DM-23 | Rack identity is `(site, rack)`; server ID is unique in the inventory; cards in one server share its server ID | [ARCH] (MVP §11 L776, L791) | CT-DM-20 |
| INV-DM-24 | Record/chunk IDs are unique and random, never unkeyed content hashes | [ARCH] (MVP §5 L375; CONF §5.2 L202) | CT-DM-02 |
| INV-DM-25 | Authentication results bind `(authority_scope, tenant_or_realm, provider_instance_id, issuer, subject)`, carry no roles or grants, and are never merged by email or username | [ARCH] (ADMIN §3.1 L116; MVP §20 L1428) | CT-DM-23 |
| INV-DM-26 | Node-management responses, sessions and cursors carry `authority_scope=node` and the immutable `node_id` | [ARCH] (ADMIN §1.1 L34; PDE §2 L29; COV §3 L79) | CT-DM-14 |
| INV-DM-27 | Retired IDs and endpoint generations stay tombstoned so old tokens cannot reach newly named resources | [ARCH] (MVP §6 L464) | CT-DM-17 |
| INV-DM-28 | Namespace lifecycle follows §3.15 only: no endpoint before the logical namespace exists; suspension fences; protected data blocks teardown | [ARCH] (MVP §6 L464; CONF §15.1 L615) + [PROPOSED] transition table | CT-DM-17 |
| INV-DM-29 | Restore and DR promotion issue a new `NamespaceEpoch` and never reactivate old credentials or writer ownership | [ARCH] (MVP §6 L466; §7 L572) | CT-DM-17 |
| INV-DM-30 | Users and service accounts are principals and accounting dimensions, never a containment parent between namespace and bucket | [ARCH] (MVP §6 L456; ADMIN §6 L206) | CT-DM-23 |
| INV-DM-31 | Authenticated extension context exists in profile, context and record formats from the first implementation | [ARCH] (CONF §1.3 L74; MVP §4 L339) | CT-DM-10 |
| INV-DM-32 | Only `nv-stx-kernel` constructs `RequestContext`, `ResolvedVersion`, `ObjectVersionIdentity` or (0.22) `CapabilityBinding` (feature `mint-context`, and the kernel-only constructors behind `mint-ids`; (0.27) each constructor takes a `&MintToken` that only the kernel can obtain, because SEAM-01 confines the edge to `nv-stx-mint-seal` to `nv-stx-types` and `nv-stx-kernel`, §3.13), and no decoder yields `ObjectVersionIdentity` or `CapabilityBinding` from bytes (decoded bindings are `CapabilityBindingClaim`s), nor (0.24) a `RequestContext` or `ResolvedVersion` (decoded contexts are `ContextClaim`s, decoded resolved versions `ResolvedVersionClaim`s); authority-issued IDs are drawn only inside the OD-DM-17 per-kind allowlist (kernel: every kind; `services/nv-stx-verifier`: 0x0019 and 0x00E0-0x00E7; `services/nv-stx-console`: 0x0016, 0x0017, 0x001D, 0x00C0-0x00CF and 0x00E8; `services/nv-stx-agent`: 0x0010 only (0.19); `nv-stx-metadata`, CP-019 and every provider: none), enforced by SEAM-01 `layers.toml` `[mint]`/`[mint.kinds]`, where `TypedId::generate` is read in every package (SEAM-01 0.53); since 0.29 a kernel-linked service draws through the kernel only the kernel-issued kinds whose §3.2 cell names it or says "kernel-linked services" (`nv-stx-kernel::ids::mint::<Issuer, Kind>`, sealed per issuer; the all-kinds issuer only under kernel `object`), enforced by SEAM-01 `[mint.kernel-kinds]` (CT-WS-65); SEAM-03 returns unminted `VersionRecordView` values that the kernel mints after the ownership check; RPC-received contexts are claims that must be re-validated | [PROPOSED] (enforces MVP §4 L333; MKT §4 L155; IDs come from authority, MKT §9 L281); same OD and default as SEAM-01 INV-WS-40 and CT-WS-23 (OD-DM-17) | CT-DM-12, CT-DM-13 |
| INV-DM-33 | No DM operation combines identities from two namespaces; native cross-namespace copy/clone/reference is unrepresentable | [ARCH] (MVP §6 L450; §18 L1300; CONF §15.3 L633; COV §6 L164) | CT-DM-18 |
| INV-DM-34 | Request IDs, transfer IDs, object keys, chunk IDs and upload IDs are never metric labels; DM types do not implement conversion into TEL's label type | [ARCH] (MVP §16 L1129, L1137) + [PROPOSED] enforcement | CT-DM-24 |
| INV-DM-35 | `a`, `a/` and `a/b` are distinct folder prefixes; folder descriptors are separate namespace entities | [ARCH] (MVP §13 L985) | CT-DM-04 |
| INV-DM-36 | Stable node identity survives development disable; replacement media receive new identities | [ARCH] (MVP §3 L256; PDE §3 L58; MVP §17 L1203) | CT-DM-25 |
| INV-DM-37 | The RequestContext and ContextClaim contain no secrets, key material, plaintext, ACL grants or raw RDMA descriptors | [PROPOSED], extending the architecture's exclusions for the invocation context (MKT §9 L392) and placement hints (MVP §12 L882) | CT-DM-24 |
| INV-DM-38 | Dedup and record-reference reuse require the same namespace, the same `SecurityDomainId` and equal encryption-profile content; nothing is reused across an encryption-profile boundary | [ARCH] (MVP §7 L528; §10 L633; MKT §9 L483; CPD §4 L151) + [PROPOSED] content-equality predicate (§3.10) | CT-DM-08 |
| INV-DM-39 | No DM type models a per-namespace dedicated volume/filesystem, database, service instance, node, device or LB pool | [ARCH] (MVP §5 L361; MKT §3 L84; PCFG §3 L54; MVP §12 L822) | CT-DM-18 |
| INV-DM-40 | Every ID-kind prefix and every ID Rust type name is unique across the §3.2 registry, each type has exactly one kind, and each code lies in its owning range; every DM-CBE struct code is unique, non-zero and inside its owning seam's block (§3.16a) | [PROPOSED] | CT-DM-26 |
| INV-DM-41 | A `Suspended` namespace carries exactly one `suspension_reason`, and no other state carries one. While it is `dr_fenced`, `reactivate` and restore promotion are refused, so a DR-fenced old authority does not resume as writer authority for its `NamespaceId` (it can leave only as OD-DM-21 allows) | [ARCH] DR promotion fences the old authority and there is no second writer authority without a global quorum; restore never revives old writer ownership; a returning old node stays quarantined until reconciled (MVP §7 L572; MVP §6 L466; MVP §17 L1208) + [PROPOSED] reason field and delete-only exit (OD-DM-21) | CT-DM-27 |
| INV-DM-42 | Each `VersionKind`, `PublicVersionId`, `PublicVersionSelector` and `ActionId` value has exactly one DM-CBE encoding, and a decoder refuses every other byte string (an unknown variant code, a zero or truncated token, an `ActionId` breaking §3.13c). A selector never spells `Null` twice. Since 0.24 the same holds for each `TrustClass`, `PrincipalKind`, `PrincipalHome`, `AuthorityScope`, `AccessClass` and `ObjectTargetClaim` value (code `0x0000` and every unlisted code refused), and for a `ResolvedVersionClaim`, whose kind, manifest and length must agree as `ResolvedVersion::new` requires. Since 0.33 the `ObjectTargetClaim` code `0x0002` is retired: never encoded, refused on decode, never reused; `0x0003` carries the resolved target with its selector | [PROPOSED] (0.9; 0.24; 0.33) | CT-DM-29, CT-DM-13 |
| INV-DM-43 | A `CodecSelection`, `DedupSelection` or `EncryptionSummary::Encrypted` carries only a code its §3.10/§3.13 set admits. The family's `none` code (`0x0101`, `0x0301`, `0x0201`) never appears as a selected value, so `Selection::None` and `EncryptionSummary::None` are the only spellings of "none". A code from another family, an unassigned or reserved code, `0x0000`, or the backup-segment suite `0x0203` as a bucket suite is refused on construction and on decode with `UnknownRepresentation`, never read as `none` (MVP §4 L339). Since 0.11 a selected `lz4` codec (`0x0102`) also carries one of the §3.11 versions 1, 2 or 3; any other version is refused the same way | [PROPOSED] (0.10; lz4 versions 0.11) | CT-DM-30, CT-DM-31 |
| INV-DM-44 | Every `nvstx-dcbor-v1` value has exactly one byte string. The encoder writes only that form (E1-E4) and the strict decoder accepts only that form (D1-D6, in order): an accepted input re-encodes to itself, so two different byte strings never decode to the same value | [PROPOSED] (0.13) | CT-DM-32 |
| INV-DM-45 | A profile COSE_Sign1 is accepted only if the whole object is strict, untagged, has a protected header of `alg` ES256/ES384 with only the allowed labels, an empty unprotected header, an embedded payload and a signature of the algorithm's fixed length, and the caller's verifier accepts the Sig_structure; the payload is decoded only after the signature verifies. The builder never emits an object the verifier would refuse | [PROPOSED] (0.13) | CT-DM-33 |
| INV-DM-46 | A `ProviderAttachment` is carried, never interpreted, by core: core code reads only its `provider` (to route) and never the content of `bytes`. A decoded attachment always has `schema` ≠ 0 and 1..=1,024 bytes, and "no provider" is expressed by absence, never by an attachment with empty or filler bytes (§3.13d) | [PROPOSED] (0.26) | CT-DM-36 |

## 5 Versioning and compatibility

- [PROPOSED] `SEAM_VERSION` in `crates/nv-stx-types/src/lib.rs` equals this document's version. A minor bump
  adds optional fields, registry rows or ID kinds; a major bump changes an encoding or removes anything.
- [PROPOSED] Every persisted DM record (`NamespaceSecurityProfile`, `BucketEncryptionProfile`,
  `BucketTransformConfig`, lifecycle record) carries `SchemaVersion { major, minor }`. Readers accept equal
  major and any minor; unknown fields in a newer minor are preserved on read-modify-write and never dropped.
  Unknown major ⇒ `UnsupportedSchema`.
- [ARCH] Unknown required profiles, capabilities and format metadata are rejected, never stripped or replaced by
  a weaker implementation (MVP §4 L333); missing or unknown format metadata is never `none` (MVP §4 L339).
- [PROPOSED] Registries (ID kinds, representation codes, profile IDs, token kinds, extension keys) are
  append-only. Retired entries are marked `retired` and their numbers are never reused.
- [ARCH] Profile conversion is a migration, not a toggle (MVP §4 L347); a changed encryption provider uses a new
  bucket and copy; no historical decryptor retention or automatic conversion (MVP §4 L339; §20 L1458).
- [ARCH] Any later schema extension follows the compatibility protocol rather than creating a second object
  engine; existing deployments keep their declared trust profile until an explicit migration (MVP §21 L1578).
  There is no automatic downgrade and no post-cutover rollback into an ordinary namespace (CONF §14 C6 L589).
- [ARCH] The baseline-to-confidential handoff includes reviewed Section 4 contracts, versioned schemas/format
  readers and namespace/profile propagation (MVP §21 L1578), and the C1 handoff includes package/provider
  identities, binding generations and bucket encryption-profile references (CONF §14 C1 L537). DM's share is
  this document's registries, `schemas/records/dm/` and the golden fixtures; the C0-C8 work itself is CONF's.
- [ARCH] Later changes to the Section 4 contracts update the architecture plan and affected companion contracts
  in the same change (MVP §4 L349). This seam is one of those companion contracts.
- [PROPOSED] Mixed-version clusters: a node advertises the DM-CBE version and profile/capability sets it
  implements; a peer that sends a claim with a higher `claim_version` major is rejected with
  `UnsupportedSchema`, and the sender retries on a compatible peer rather than downgrading the claim.

## 6 Failure semantics

[PROPOSED] `nv-stx-types` returns `DomainError` and implements `From<DomainError> for nv_stx_errors::NvStxError`
(SEAM-20 OD-ERR-01 (a)). SEAM-20 §3.6 fixes each variant's registered code, kind and retry class; the table below
reproduces that assignment and SEAM-20 wins on any difference. DM does not render errors: S3 codes and statuses come
from the kind (and any per-code override) through SEAM-20 §3.20 and SEAM-07's catalogue, management problem
documents through SEAM-20 §3.21. DM requests no per-code override.

[PROPOSED] (0.4) The codes are registered in `schemas/errors/dm.v1.toml` (domain 0x02, prefix `DM`, SEAM-20 §3.4
fragment format), with ordinals in the table's order and the table's kind and retry class. `From<DomainError>` maps
each variant to its code with the variant as the never-rendered `source`; it is an exhaustive match, so a new variant
does not compile until it is mapped here and in the fragment.

```rust
#[non_exhaustive]
pub enum DomainError {
    InvalidId, NonCanonicalText, InvalidName { kind: NameKind }, KeyTooLong, InvalidUtf8,
    MissingRepresentation, UnknownRepresentation { code: u16 }, UnknownProfile, ProfileNotImplemented,
    ProfileNotAdmitted,
    UnknownRequiredCapability, UnknownCriticalExtension, ProfileDowngradeForbidden, TrustClassImmutable,
    EncryptionProfileImmutable, OwnershipMissing, OwnershipMismatch, ScopeMismatch, StaleGeneration,
    GenerationOverflow, LengthOverflow, RangeInvalid, TokenInvalid, IllegalTransition { from: u16, event: u16 },
    Tombstoned, UnsupportedSchema, ContextWidening, MalformedEncoding,
}
```

| `DomainError` variant(s) | Registered code (SEAM-20 §3.6) | Kind | Retry class | DM-side rule |
|---|---|---|---|---|
| `InvalidId`, `NonCanonicalText`, `InvalidUtf8`, `InvalidName{..}` | `DM_INVALID_ID`, `DM_NON_CANONICAL_TEXT`, `DM_INVALID_UTF8`, `DM_INVALID_NAME` | `invalid_argument` | `no` | Covers an invalid `versionId`, `uploadId`, key or bucket name; S3 overrides such as `InvalidBucketName` are SEAM-20 §3.20's |
| `KeyTooLong`, `LengthOverflow` | `DM_KEY_TOO_LONG`, `DM_LENGTH_OVERFLOW` | `limit_exceeded` | `no` | Precise error, never truncation or partial success [ARCH] (MVP §8 L582, L584) |
| `RangeInvalid` | `DM_RANGE_INVALID` | `invalid_argument` (S3 `InvalidRange` 416, SEAM-20 §3.6) | `no` | - |
| `MissingRepresentation`, `UnknownRepresentation` | `DM_REPRESENTATION_UNKNOWN` | `integrity_failure` | `no` | Never served as raw bytes [ARCH] (MVP §9 L605); detail redacted |
| `UnknownProfile`, `ProfileNotImplemented`, `ProfileNotAdmitted`, `UnknownRequiredCapability`, `UnknownCriticalExtension` | `DM_PROFILE_UNSUPPORTED`, `DM_UNKNOWN_REQUIRED_CAPABILITY` | `unsupported_feature` | `no` | Unsupported feature stays a distinct management error [ARCH] (ADMIN §3 L102); raised on an internal claim or stored record it is also audited [PROPOSED] |
| `UnsupportedSchema` | `DM_UNSUPPORTED_SCHEMA` | `unsupported_feature` | `reselect` (compatible peer, §5) | The sender never downgrades the claim (§5) |
| `ProfileDowngradeForbidden`, `TrustClassImmutable`, `EncryptionProfileImmutable`, `IllegalTransition` | `DM_IMMUTABLE`, `DM_ILLEGAL_TRANSITION` | `state_conflict` | `no` | Detail carries the new-bucket or new-namespace guidance (§3.9, §3.10) |
| `OwnershipMissing`, `OwnershipMismatch`, `ScopeMismatch` | `DM_OWNERSHIP` | `permission_denied`, rendered through SEAM-20's concealment table (§3.9 there) | `no` | Must not disclose foreign existence [ARCH] (MVP §18 L1298; ADMIN §3 L102) |
| `TokenInvalid` | `DM_TOKEN_INVALID` | `invalid_argument` | `no` | One uniform error whatever the cause (§3.14) [ARCH] (MVP §18 L1298) |
| `MalformedEncoding` | `DM_MALFORMED_ENCODING` (owner proposal; SEAM-20 §3.6 lists no override) | `payload_invalid` | `no` | DM-CBE input that is truncated, has trailing bytes, an out-of-range bool or `Option` tag, an unsorted or duplicate set, or a count beyond the input (§3.16); (0.33) a `ContextClaim` whose object target carries the retired code `0x0002` [PROPOSED] |
| `StaleGeneration` | `DM_STALE_GENERATION` | `stale_generation` | `refresh` (once, rule below) | After the one refresh fails, SEAM-20 §3.20 renders S3 `ServiceUnavailable` 503 |
| `Tombstoned` | `DM_TOMBSTONED` | `not_found` | `no` | Old IDs and tokens never reach a new resource (INV-DM-27) |
| `GenerationOverflow`, `ContextWidening` | `DM_GENERATION_OVERFLOW`, `DM_CONTEXT_WIDENING` | `internal` | `no` | Widening is a security alarm; overflow is practically unreachable at u64 |

Rules:

- [ARCH] Missing, inconsistent or stale ownership causes rejection (MVP §6 L413); a cached route never grants
  object access (MVP §6 L426); a cached miss never proves `NoSuchKey` (MVP §12 L882).
- [PROPOSED] (0.9) The registered messages of `DM_OWNERSHIP` ("Access denied.") and `DM_TOMBSTONED` ("The resource
  does not exist.") are neutral. They say nothing about another scope, about the resource existing elsewhere, or
  about it having been deleted, so a tombstoned resource reads like one that never existed [ARCH] (MVP §18 L1298;
  ADMIN §3 L102). Rendering still goes through SEAM-20's concealment table; the neutral text keeps
  `NvStxError`'s `Display` and every log line from disclosing what the rendered response conceals.
- [ARCH] A required decoder/provider missing for an existing record causes an explicit error, never
  reinterpretation as raw data (MVP §9 L605).
- [PROPOSED] `StaleGeneration` during claim re-validation: the receiver re-reads current authority once; if
  still stale, it rejects and the sender must re-derive the context from scratch. It never "upgrades" the claim
  in place.
- [PROPOSED] ID allocation crash recovery: an ID drawn but never committed was never an identity and is simply
  discarded; an ID committed in `Provisioning` whose creation then fails moves to `Tombstoned`. Idempotent
  create (SEAM-17/SEAM-20) returns the same ID for a repeated idempotency key rather than drawing a new one.
- [ARCH] During catalog unavailability, only operations under a still-valid signed routing/configuration
  generation and a healthy namespace authority continue (MVP §6 L426); on quorum loss mutations stop (MVP §6
  L500). DM types make the generation explicit so that check is mechanical.
- [ARCH] Failure of confidential services must never make a confidential namespace fall back to the
  baseline trust model (CONF §1 L15); a feature unsupported under a stronger profile fails explicitly rather
  than selecting a weaker path (FUTURE-FEATURES §Shared requirements L208; FUTURE-AI-DATA-CENTER-PLAN §3 L51). In a baseline build
  this reduces to INV-DM-11: `confidential-namespace` is rejected before anything else happens.

## 7 Security and isolation

- [ARCH] Namespace isolation is an invariant administrators cannot disable (MVP §6 L413). DM expresses it in
  types: every customer handle carries an `owner: NamespaceScope` field checked by `verify_owner` (§3.1);
  `NamespaceScope::require_same` guards every
  operation that names two resources (COPY source and destination, upload-part-copy, restore target), and the
  only cross-namespace path, trust-class migration, is an operator-directed export/import creating independent
  records and keys [ARCH] (MVP §4 L347; CONF §15.3 L633).
- [ARCH] Namespace context comes only from authenticated endpoint/credential authority; an unsigned scope
  header, URL rewrite, guessed ID or forwarded-host field cannot change it (MVP §6 L448). DM therefore offers no
  `From<HeaderValue>` or parse-from-host constructor for a `RequestContext`; the scope inside a context comes only from
  the kernel's derivation (§3.13).
- [ARCH] Tenant installation defaults are scope-neutral and cannot carry a namespace-owned secret handle,
  destination or object reference across namespaces (MKT §9 L320). `ScopedToken` and `ObjectRef` embed the
  namespace and fail outside it.
- [ARCH] Having administrative rights in two namespaces creates no data-sharing relationship (MVP §6 L450); a
  user may hold different roles in two tenants without combining grants (ADMIN §2 L89). `PrincipalContext` names
  one active target scope per operation.
- [ARCH] The shared infrastructure catalog contains no object names, user metadata, ACLs, key material or lock
  state (MVP §6 L424). [PROPOSED] Catalog record types accept only `TenantId`, `NamespaceId`, tenant/namespace
  names, `EndpointId`/generation and opaque budget/placement types; `BucketName` and `ObjectKey` are confined to
  namespace-domain record families.
- [ARCH] Logs follow namespace privacy policy for object identifiers (MVP §16 L1089); metrics never carry request
  IDs, transfer IDs, keys, chunk IDs or upload IDs (MVP §16 L1129, L1137). [PROPOSED] `ObjectKey`'s `Debug` is
  redacted and exposure is an explicit call; DM ID types implement no conversion into SEAM-18's metric label type.
- [ARCH] No unkeyed plaintext content hash becomes a public identifier (CONF §5.2 L202); IDs are random.
- [ARCH] A baseline service never accepts a confidential label; raw baseline storage cannot be relabelled
  confidential (CONF §1 L19; MVP §4 L339; FUTURE-FEATURES §Shared requirements L208). The trust class is
  bound to the namespace identity, record/envelope context, service grants and backup manifests (CONF §1.2
  L46). [PROPOSED] It is a field of every RequestContext; it is bound explicitly in every encrypted record's
  AAD through the SEAM-04 `PROFILE_CONTEXT` TLV (IN_AAD), and transitively through the immutable, never-reused
  `namespace_id` in key envelopes (kind 3, §3.16); manifest pages are authenticated by SEAM-04's digest chain
  anchored in metadata. Relabelling encrypted data therefore breaks authentication; a raw record has no AEAD,
  so for raw data relabelling is prevented by the immutable profile record (INV-DM-12) and the per-record
  owner stamp, not by cryptography.
- [ARCH] Retired IDs and endpoint generations stay tombstoned (MVP §6 L464), so a token issued for a deleted
  bucket or namespace can never address a newly created one with the same name.
- [ARCH] Changing a namespace label never transfers live data, mutable worker state or active registration
  authority (MKT §3 L88). [PROPOSED] Renaming a tenant or namespace changes only the alias; the
  `TenantId`/`NamespaceId` and everything bound to them are unchanged.
- [ARCH] Namespaces are logical domains on shared infrastructure: no per-namespace dedicated
  volume/filesystem, database deployment, service instance, node or device mode, even as a fallback (MVP §5
  L361; MKT §3 L84; CPD §1 L61); a namespace provider selection is configuration for a shared provider, never a
  dedicated service instance (PCFG §3 L54); security policy is selected per namespace while execution uses
  shared fleets per qualified security class (CONF preamble L5). Both trust classes keep private logical
  allocation, records, credentials, selected keys, cache entries, live-buffer capabilities, audit and backup
  exports (CONF §1.2 L50). INV-DM-39 keeps such per-namespace infrastructure unrepresentable in DM types.
- [ARCH] Untrusted/native tenant code is confined in isolated workers/sandboxes, and no content or
  authentication result is reused across namespaces (MVP §6 L420). Records, segments, chunks, manifests, EC
  groups, key scopes, references, permissions and customer cache entries each have exactly one namespace
  owner; cross-namespace deduplication, reflinks, shared chunk references and cache reuse are forbidden (MKT §3
  L84; CPD §1 L61); the same holds for future dataset manifests, checkpoints, context-cache entries, indexes and
  derived outputs (FUTURE-AI-DATA-CENTER-PLAN §3 L42; FPC §5 L90).

## 8 Performance and resource budgets

- [ARCH] Trusted providers use direct typed calls with immutable namespace context and no per-chunk RPC (MVP §3
  L177); PQ handshakes and signatures happen at connection/lease/policy boundaries, not per chunk (MVP §10 L740).
  [PROPOSED] Consequently a RequestContext is minted once per external request at `nv-stx-lb`, re-validated once
  per trust-boundary crossing (one per LB→storage hop), and shared by reference (`Arc<RequestContext>`) with
  every in-process provider and chunk operation. No DM operation allocates per chunk.
- [PROPOSED] Size: IDs and generations are `Copy` (16 and 8 bytes); `ObjectKey` is one `Arc<[u8]>` allocation per
  request, cloned by reference count. The canonical encoding of a typical object-scoped context is under 600
  bytes plus the key and extensions; the `ExtensionContext` bound is 4,096 bytes.
- [PROPOSED] Validation cost is linear in input length: key validation is one UTF-8 scan of at most 1,024 bytes;
  ID text parsing is a fixed 26-character decode. No regular expressions or Unicode tables on the hot path.
- [PROPOSED] Re-validation must not add a metadata round trip per request on the warm path: generations are
  checked against values cached under MD leases (SEAM-03) and invalidated by the mutation outbox; the number of
  authoritative lookups per re-validation is a measured M0 budget on the fsp01 BF3 (16 × Cortex-A78AE), not a
  promised figure. All numbers here are proposed engineering acceptance criteria, not achieved benchmarks (MVP §1
  L50).
- [PROPOSED] Scoped-token sealing costs one AEAD operation per issue and per verify; tokens are issued per LIST
  page, cursor or resolve call, never per object byte.

## 9 Stage applicability

The fsp01 card (BlueField-3 B3220, 16 × A78AE, 32 GB, DOCA 3.5.0098, Ubuntu 24.04.4, glibc 2.39, operator decision, 1 November 2026 (D26))
is the only hardware available. Its limits, stated once and applied to every row:

- **One card.** It proves single-card logical behaviour and the same-card local-IPC path only. Multi-card
  RDMA, multi-node quorum, independent failure domains and rack/site claims need actual additional cards,
  fabric and failure domains [ARCH] (MVP §1 L22; §3 L254; PDE §7 L149).
- **No BF4.** Every BF4 deliverable or measurement (M0 BF4 baseline, M1 BF4 single-node and 3-4-node
  profiles, M3) is out of reach until BF4 hardware exists.
- **Host-exported data disk.** `/mnt/kingston1tb` is the fsp01 host's NVMe exported to the card over
  NVMe-oF/RDMA. It does not meet MVP §1 constraint 3 ("A BlueField must actually own or access the disks
  without a host storage service", MVP §1 L48), the M0 stop/go condition (MVP §21 L1582) or the M1 exit
  evidence "no host storage process" (MVP §21 L1571). Every XFS/TiKV result on fsp01 is development evidence
  and must be labelled so; none is qualification evidence.
- **No time sync.** The card boots more than a year behind; set the clock from the host before any run that
  issues expiring tokens or leases (CT-DM-14, CT-DM-17).
- **Resident non-nv-stx software** (kubelet, OVS, DMS, XLIO; about 2.0 GB idle) shares the card, so any
  DM cost measured there is an upper bound for a contended card, not a whole-stack fit figure.

[ARCH] Isolation, device admission, authenticated service authorization, applicable key-profile enforcement,
lock enforcement and core plugin/provider admission are required before an MVP stores customer data (MVP §18
L1364); none of the fsp01 rows below licenses customer data on that card.

In the table, the stage content each row restates is [ARCH] (MVP §21 L1560-L1573; PDE §7 L145-L149, cited per
row); the DM-specific items mapped onto each stage are [PROPOSED].

| Stage | Frozen, built or qualified for SEAM-02 | Provable on the single fsp01 BF3 | Needs more hardware |
|---|---|---|---|
| M0 | Freeze: ID kind registry and text/binary forms, name rules, generation set, `NamespaceSecurityProfile`/`BucketEncryptionProfile`/`BucketTransformConfig` schemas v1, representation-code, profile, capability and struct-code registries, RequestContext field set and `ContextClaim` v1, scoped-token envelope v1, lifecycle tables, DM-CBE/1 and AAD prefix kind 3; golden fixtures in `schemas/records/dm/fixtures/`; resolve OD-DM-01..OD-DM-20 (stage content: "Section 4 extension contracts and initial versioned record/RPC/profile schemas", "reviewed interface/schema ownership", "namespace/profile identity rules"; MVP §21 L1570; §23 L1688) | `nv-stx-types` unit and fixture tests built off card and executed on the card's aarch64 userspace; development measurement of ID/key validation and context encode/decode cost on A78AE (contended card) | The schema freeze itself needs no hardware. M0's exit evidence also requires BF4 and BF3 whole-stack budgets on DPU-owned disks (MVP §21 L1570), which fsp01 cannot supply: BF4 card, and a BF3 that owns its disks |
| DEV-0 | Real core with zero plugins uses `nv-stx-types` for node identity (`NodeId`, `authority_scope=node`); CP-023/CP-019 slices allocate tenant/namespace/bucket IDs; CP-014 persists explicit `none` tags; CP-021 + kernel mint RequestContexts for raw object operations; restart recovery re-reads profiles (stage content: MVP §21 L1560; PDE §7 L145) | Namespace creation and lifecycle up to `Active`; two tenants × two namespaces with identical bucket/key names on one TiKV/XFS (labelled development: host-exported NVMe-oF disk); explicit-`none` persistence and decode; restart recovery of IDs and generations; `NodeId` preserved across development enable (PDE §7 L145) | Cross-node uniqueness of allocation under a multi-member PD/TiKV quorum (member count qualified in M0) |
| DEV-1 | DM text forms in nv-stxctl, PDK console/CLI/MCP and causal traces; lossless key encoding through the object-resolve body; `DevelopmentEpoch` recorded (stage content: MVP §21 L1561; PDE §7 L146) | JSON round trips of every DM type through the real management API; object-ref replay rejection across namespaces where `POST N/objects/resolve` exists (M1 route, COV §5 L132); redaction of keys in traces and logs | - |
| DEV-2 | Plugin SDK invocation context (tenant, namespace, bucket, binding/generation, invocation, source version, pipeline revision) built from DM types for CP-007/CP-008 (MKT §9 L392; stage content: MVP §21 L1562; PDE §7 L147) | SDK cannot construct a trusted context (compile-fail); stale `BindingGeneration` rejected | - |
| DEV-3 | CP-009/CP-010/CP-011 write real representation tags; all eight transform combinations; `aes-256-gcm` and `lz4` codes exercised; `hybrid-kms` profile ID when KMS is selected (colocated development custody only) (COV §2 L45; stage content: MVP §21 L1563; PDE §7 L148) | All eight combinations on one card; unknown-code rejection with real CP-014 records; `kms-custody-colocated-dev` reported as development-only (MVP §10 L674); DOCA LZ4/AES-GCM behaviour is "qualify in M0" on DOCA 3.5.0098 (D26) | Dedicated KMS cards for `kms-custody-dedicated-dpu` |
| DEV-4 | Qualification of DM behaviour across nodes: claim re-validation over remote transport, epoch fencing on failover, topology identity and generation invalidation (stage content: MVP §21 L1564; PDE §7 L149) | Only the local-IPC half of claim re-validation | Second card and fabric for remote re-validation; multiple servers/racks/sites for `RackKey`, rack-name reuse and topology-generation tests; BF4; DPU-owned disks |
| M1 | Exit evidence: same-name namespace isolation where admitted and safe admission rejection otherwise; shared-contract substitution, format compatibility and unknown-security-profile rejection; explicit no-transform and selected-transform storage; baseline implementations of the Section 4 contracts (MVP §21 L1571) | Development rehearsal of the single-card parts (isolation, rejection, fixtures, `none` persistence). Not M1 evidence: the disk is host-exported, so "no host storage process" fails, and M1 also requires BF4 combined single-DPU development (MVP §21 L1580) | BF3 with DPU-owned disks; BF4 single-node; 3-4-node BF4 replicated storage; 1+N ingress behind HAProxy; separate-role operation |
| M2 | `pqc-authenticated-kms`, `publication-store-then-quarantine`, `retention-strict`, `routing-accelerated` admitted as implemented profiles; EC group IDs; folder descriptors under full CP-018 Windows ACL (MVP §21 L1572) | Profile admission/rejection logic (unit level) | Dedicated KMS fleet, multi-rack EC, direct cuObject clients |
| M3 | Scale qualification: ID allocation, tombstone retention and generation behaviour at 8-64 nodes; rack ingress scale-out with topology generations; rolling upgrade with mixed `SEAM_VERSION` minors (MVP §21 L1573) | - | 8-64 BF4 nodes, multiple racks |
| Confidential C0-C8 (next phase) | `confidential-namespace` moves from "recognized, rejected" to implemented through the reserved extension context, without changing DM encodings; C1 entry needs the qualified M0-M3 baseline and its exit rejects profile substitution, cross-namespace handles, wrong-purpose key requests and unsupported required fields (CONF §1.4 L80; §14 C1 L533-L539) | - | Confidential hardware/runtime |

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-DM-01 | Scope types: `ObjectIdentity` equality includes tenant, namespace and bucket; two objects with the same key in different namespaces are unequal; lock identity for a non-existent key is constructible | unit |
| CT-DM-02 | `TypedId`: all-zero rejected; generated IDs non-zero; text round trip; non-canonical (uppercase, wrong prefix, top bits set, padding) rejected; record IDs not derivable from content | unit + property |
| CT-DM-03 | No constructor accepts a namespace from a header/host string; IDs from a request body that resolve under a different parent chain are rejected | unit + golden-fixture |
| CT-DM-04 | Name validation tables: keys with repeated/trailing slashes, `%2F`, mixed Unicode normalization forms (NFC vs NFD stay distinct), 1,024 vs 1,025 bytes; folder prefixes `a`, `a/`, `a/b` distinct; bucket/tenant/namespace/slug edge cases | unit + golden-fixture |
| CT-DM-05 | `verify_owner`: missing ⇒ `OwnershipMissing`; tenant mismatch, namespace mismatch ⇒ `OwnershipMismatch` | unit |
| CT-DM-06 | Version resolution: `1<base32>` token from another key/bucket/namespace ⇒ `NoSuchVersion`; `PublicVersionId` has no `Hash`; capabilities only from `ObjectVersionIdentity` | unit + compile-fail |
| CT-DM-07 | Representation decode: `0x0000` in any family ⇒ `MissingRepresentation`; unregistered code ⇒ `UnknownRepresentation`; `none` codes decode to explicit none; envelope required iff encryption != `0x0201` | unit + golden-fixture |
| CT-DM-08 | Profiles: `BucketEncryptionProfile` has no mutation API; PATCH attempts ⇒ `EncryptionProfileImmutable`; persisted record with absent encryption ⇒ error; create request with absent encryption resolves namespace default; selected-but-missing provider ⇒ explicit failure; all eight transform combinations validate; `reuse_compatible` is false across namespaces, across security domains and across profiles with different content, and true only for equal content in one domain (INV-DM-38) | unit + golden-fixture |
| CT-DM-09 | Unknown `Required` capability and unknown critical extension rejected; unknown non-critical extension preserved byte-exact through claim encode/decode | unit + golden-fixture |
| CT-DM-10 | Profile registry: `confidential-namespace` ⇒ `ProfileNotImplemented` in every baseline build; unknown profile ID ⇒ `UnknownProfile`; implemented-but-not-admitted ⇒ `ProfileNotAdmitted`; no fallback path returns a weaker profile | unit |
| CT-DM-11 | Trust class and `profile_id` immutable; downgrade-class change without `allow_downgrade_class` rejected; confidential profile accepts tightening only (fixture for future layer) | unit |
| CT-DM-12 | `RequestContext`, `ResolvedVersion`, `ObjectVersionIdentity`, `CapabilityBinding` (0.22) and `TypedId::generate` are not constructible without features `mint-context` / `mint-ids` (trybuild compile-fail in `nv-stx-plugin-sdk`, `nv-stx-s3`, `nv-stx-extension`, `nv-stx-metadata`); SEAM-01 lint (CT-WS-23) fails if any crate other than `nv-stx-kernel` enables `mint-context`, if any crate outside the OD-DM-17 allowlist (kernel, `services/nv-stx-verifier`, `services/nv-stx-console`) enables `mint-ids`, or if the verifier or console calls `TypedId::generate` for a kind outside its `[mint.kinds]` entry or calls a `ResolvedVersion`/`ObjectVersionIdentity` constructor. (0.27) The mint seal:<br>- compile-fail doctests in `nv-stx-mint-seal`: a struct literal and `Default`; the positive is `token()`;<br>- each of the five constructors fails to compile without a `&MintToken`; the kernel and the `nv-stx-types` tests pass with the kernel's token;<br>- SEAM-01 check-deps refuses any third crate's manifest edge to `nv-stx-mint-seal`;<br>- CT-WS-62 covers the source rules | unit (compile-fail, static) |
| CT-DM-13 | `ContextClaim` re-validation: peer ≠ issuer, stale policy/bucket/pipeline generation, stale epoch, widened range, and a stale pooled request context reused for another request or namespace (CONF §13.2 L499) ⇒ rejected; `narrowed()` cannot widen. **Encoding half (0.24):**<br>**Vectors.** `crates/nv-stx-types/tests/vectors/context-claim-v1.txt` comes from the independent oracle `tools/fixture-ref/dm_context_claim.py`, written from this document's §3.13 and §3.16 text alone.<br>**PRESERVE:** a minimal claim, a full claim (every option present, a `Resolved` target, a writer fence, a tenant home, console authority) and an `Unresolved` claim with selector `Id` each round-trip byte for byte. A minted context's `to_claim` round-trips. Two contexts that differ only in `deadline` give byte-identical claims.<br>**DENY:** schema version 2; another struct code; truncation at every field boundary; a trailing byte; a zero request ID; `0x0000` and an unlisted code for each enum of 0.24; an extension count of 1; a presence byte 2; an object without a bucket; a `Resolved` delete marker with a manifest. Each is refused.<br>**Falsification:** encoding `access` before `operation` fails the vectors.<br>**0.33:** the `Resolved` arm is code `0x0003` with the request's selector (the full claim's `Id`, the delete marker's `Null`, and a new PRESERVE `ok-resolved-current` with `Current`); a resolved context's claim keeps its selector; the first unlisted object-target code is `0x0004`; the retired `0x0002`, in its 0.24 layout, is a refused negative (`x-retired-object-target-0002`). The kernel's CT-DM-09 module holds the `with_resolved` selector rule (`ct_dm_09_the_selector_must_name_the_resolved_version`: DENY `Id(t)`→`Versioned(u)`, `Id(t)`→`Null`, `Null`→`Versioned(t)`; PRESERVE `Id(t)`→`Versioned(t)`, `Null`→`Null`, `Current`→either, the selector kept; `ContextWidening` first) | unit + real-card (local IPC) + multi-card (remote) |
| CT-DM-14 | Scoped tokens: replay of continuation token, object ref, lock token, restore handle, cursor and catalog snapshot cursor in another namespace, bucket or authority scope (node vs cluster; a console-issued token replayed on a node or cluster endpoint, and a node- or cluster-issued token presented to the console) ⇒ uniform `TokenInvalid` with no disclosure; `authority_scope` 0 or above 3 rejected; expired and stale scope generation rejected; text form with any prefix or padding rejected | unit + real-card |
| CT-DM-15 | Limits: 10,000 vs 10,001 parts; 5 MiB minimum part (not final); 5 GiB maximum part; 50,000 GiB object total; offset + length overflow ⇒ `LengthOverflow` | unit + property |
| CT-DM-16 | Generations: `next()` from `u64::MAX` ⇒ `GenerationOverflow`; cross-kind comparison does not compile; JSON is a decimal string; numeric JSON rejected | unit + compile-fail |
| CT-DM-17 | Lifecycle: every allowed transition succeeds and every other pair returns `IllegalTransition`; deleted namespace ID cannot be re-allocated; old endpoint generation tokens fail after delete; the namespace stays `Active` (or `Suspended`) and serves while a restore is staging and enters `Restoring` only when promotion begins; a DR target registered `Unavailable` enters `Restoring` only with recorded old-authority fence evidence and is rejected without it; restore and DR promotion advance the epoch and old credentials stay revoked; with a key domain, suspend, reactivate, delete and restore promotion issue the matching `SetKeyDomainState` (fixture KMS) | unit + real-card |
| CT-DM-18 | MVP §18 test 1 subset: two tenants × two namespaces with identical bucket/key names, contents and user names receive independent IDs and records on one pooled TiKV/XFS; no cross-namespace COPY/clone representable; namespace creation allocates no dedicated database, volume or service instance (MVP §18 L1297; INV-DM-39) | real-card (fsp01, development-labelled: host-exported disk) |
| CT-DM-19 | MVP §18 test 2 subset: wrong credential/endpoint combinations, modified signed hosts, forged scope headers, replayed presigned URLs, upload IDs, continuation tokens and writer capabilities fail without disclosing foreign names, contents or metadata (MVP §18 L1298) | real-card |
| CT-DM-20 | Topology identity: rack-name reuse in another site is a different `RackKey`; two cards in one server share `ServerId`; missing tags rejected for rack-protected policy | unit + multi-card |
| CT-DM-21 | MVP §18 test 11 subset: race unversioned/`null` overwrites against cached routing and range reads; internal generations remain distinct and in-flight reads never switch generation | real-card + multi-card |
| CT-DM-22 | DM-CBE/1 encodings (including the §3.7a platform types and the §3.7b `ArtifactDigest`) and AAD kind 3 match golden bytes in `schemas/records/dm/fixtures/`; the same fixtures pass on x86_64 build host and aarch64 card (record AAD and manifest-page authentication fixtures are SEAM-04's) | golden-fixture + real-card |
| CT-DM-23 | Principal binding: two identities with same email/username from different providers or realms map to different principals; authentication result carrying roles is rejected by type | unit |
| CT-DM-24 | Redaction: `format!("{:?}", key)` contains no key bytes; DM ID types do not implement SEAM-18's metric-label trait; `ContextClaim` serialization contains no secret-typed field | unit + compile-fail |
| CT-DM-25 | Node identity: `NodeId` unchanged across development enable/disable on the card; replacement media registered with new `MediaId` | real-card |
| CT-DM-26 | Registry consistency (`cargo xtask codegen --check`): duplicate ID prefix, duplicate ID Rust type name, ID code outside its owning range, duplicate or zero struct code, struct code outside the owning seam's block, duplicate or zero capability `compact_code` each fail; a retired ID row (0x001C, 0x00F1) emits no Rust type and its code and prefix stay reserved; the generated registries match `id-kinds.v1.json`, `struct-codes.v1.json` and `capabilities.v1.json` (INV-DM-40). Since 0.9 the row also states the printable-line rule the generator already enforces: each registry `semantics` text and the `x-nv-stx-seam-version` header are one printable line, with no control character and no `*/`, because they are rendered into `///` comments of the generated file (`tools/xtask/src/dm_registry.rs`) | unit (static) |
| CT-DM-27 | Suspension reason. `suspend` and `Restoring → Suspended` set `operator`. The DR fence from `Unavailable`, `Active` and `Suspended` (`operator`) sets `dr_fenced`, advances `NamespaceEpoch`, sets LK `fence_state = fenced{successor_ref}` and issues `SetKeyDomainState(Suspended)` (fixture KMS). On a `dr_fenced` namespace, `reactivate`, restore promotion and a second DR fence return `IllegalTransition`, and `delete` succeeds. Every transition out of `Suspended` clears the reason. A lifecycle record that is `Suspended` with no reason, or carries a reason in any other state, is rejected on decode, and so is a reason code of `0x0000` or an unknown code. DM-CBE golden bytes for both reasons | unit + golden-fixture + real-card |
| CT-DM-28 | `ArtifactDigest` (§3.7b): `"sha256:"` + 64 lowercase hex round-trips through text and JSON. Uppercase hex, a missing or other algorithm prefix, 63 or 65 hex digits and a non-string JSON value are rejected. DM-CBE is exactly the 32 bytes. A unit test in `nv-stx-package` assigns a `nv_stx_package::ArtifactDigest` to a `nv_stx_types::ArtifactDigest` binding, which proves they are the same type | unit + golden-fixture |
| CT-DM-29 | Version-type and `ActionId` encodings (INV-DM-42). **PRESERVE:** each variant of `VersionKind`, `PublicVersionId` and `PublicVersionSelector` encodes to the hand-written §3.4 bytes and decodes back; `s3:GetObject`, `mgmt:system.plugin_installations.create`, `console:devices.approve`, `nvstx:derived.create`, `dev:x` and a 128-byte identifier parse, round-trip as text and DM-CBE, and serialise as the JSON string. **DENY:** code `0x0000` and the first unlisted code of each enum; a truncated token, trailing bytes, an all-zero token under `Versioned`/`Id`; `node:x`, `recovery:x`, `foo:x`, `s3:`, `:x`, `s3`, `s3:a:b`, `s3:a..b`, `s3:.a`, `s3:a.`, `s3:a b`, `s3:a*`, `s3:a-b`, a 129-byte identifier and a DM-CBE length of 129. **Falsification:** removing the plane check makes `node:x` parse | unit + golden-fixture |
| CT-DM-30 | `BucketContext` and its parts (INV-DM-43). **PRESERVE:** a `BucketContext` with nothing selected and no encryption (70 bytes), and one with deduplication, compression and encryption all selected (210 bytes), encode to bytes written by hand from the §3.13 order and decode back; a third-party codec (`0x0180`) and suite (`0x0280`) are accepted. **DENY:** `0x0000`; the family's `none` code under a selection (`0x0101`, `0x0301`, `0x0201`); a wrong-family code (a chunking code as a codec); a reserved first-party code (`0x0103`, `0x0204`, `0x0303`); `0x0203` as a bucket suite; variant codes `0x0000` and `0x0003`; an all-zero ID; a zero generation; truncation; trailing bytes. **Document oracle:** the code sets equal the §3.11 table rows parsed from this document. **Falsification:** dropping the family check accepts a chunking code as a codec; accepting `0x0101` as a codec | unit + golden-fixture |
| CT-DM-31 | The representation registry (§3.11, 0.11). **Registry:** `schemas/records/dm/representation-codes.v1.json` equals the §3.11 table parsed from this document, row for row. **Code:** the `nv-stx-types` admitted sets (INV-DM-43) agree with the JSON's `selectable` flags. **PRESERVE:** `lz4` versions 1, 2, 3 under `CodecSelection`; the LZ4 frame descriptors FLG `0x68`/`0x7C` and BD `0x40` equal the frame-format bit layout written by hand. **DENY:** `lz4` versions 0, 4 and `0xFFFF`. **Falsification:** dropping the version check accepts 0 and 4; editing one JSON row fails the document comparison | unit |
| CT-DM-32 | `nvstx-dcbor-v1` codec (INV-DM-44; `crates/nv-stx-dcbor/tests/ct_dm_dcbor.rs`). **Oracle:** `tools/fixture-ref/dcbor_ref.py`, a hand-encoder written from RFC 8949 §4.2.1 (no CBOR library), emits `tests/vectors/dcbor-v1.txt`. **PRESERVE:** 29 reference values, every head width and major type, a map with keys of every type and depth 16, decode to the described value and encode back to the reference bytes; a map given out of order encodes sorted. **DENY:** one or more vectors per rule (non-shortest integer and length, indefinite array and string, half and double float, tag, simple(16), `undefined`, unsorted and duplicate map, depth 17, trailing byte, truncation, invalid UTF-8, over the cap), each refused with its named class; a duplicate key at encode; depth 17 at encode; a count or length beyond the input before allocation. **Paired positive:** the over-cap vector decodes under a larger cap. **Fuzz:** `fuzz/fuzz_targets/dcbor_decode.rs` (no panic; an accepted input re-encodes to itself). **Falsification:** dropping D5 accepts the unsorted map; dropping D4 accepts the non-shortest integer | unit + golden-fixture + fuzz |
| CT-DM-33 | COSE_Sign1 subset (INV-DM-45). **PRESERVE:** the oracle's ES256 and ES384 objects, with and without `x5chain` (one certificate and two), verify under aws-lc-rs and return the described payload; given the reference signature, the builder reproduces each reference object byte for byte and hands the signer the oracle's Sig_structure; a fresh-key round trip for both algorithms. **DENY (each with its class):** a tampered signature, payload or protected header and a wrong `external_aad` (`BadSignature`); a DER signature (`SignatureLength`); the tagged form (`Encoding`, before COSE parsing); a non-empty unprotected header; an unknown `alg`; a one-element `x5chain` array and a `kid` in the protected header (`ProtectedHeader`); a nil payload; a validly signed non-deterministic payload (`Payload`); every single-bit flip of a valid object; another key; a DER or failing signer at build. **Fuzz:** `fuzz/fuzz_targets/cose_sign1_parse.rs`. **Falsification:** dropping the signature-length check lets the DER vector reach the verifier | unit + golden-fixture + fuzz |
| CT-DM-34 | `ArtifactKind` (§3.7c, 0.15). **PRESERVE:** the nine wire values equal SEAM-19's `artifact_kind` list, transcribed literally in the test (`debug-tool` retired by operator ruling q78 (9 November 2026); never reused: it is refused as unsupported, not as an unknown value). Each value round-trips through `as_str`/`FromStr` and through serde JSON. `nv-stx-package`'s manifest goldens (`ct_dep_11`, `ct_ext_82`) still parse through the re-export. **DENY:** an unknown value, a different case (`Core`) and another separator (`data_service`) are refused by `FromStr` and by serde. **Falsification:** `rename_all = "snake_case"` fails the PRESERVE half and `ct_dep_11` | unit + golden-fixture |
| CT-DM-35 | (0.22) DM-CBE of `CapabilityBinding` and its components (§3.13, §3.16, §3.16a `0x0201`; INV-DM-32, INV-DM-40). Oracle: `crates/nv-stx-types/tests/vectors/capability-binding-v1.txt`, written by the independent `tools/fixture-ref/dm_capability_binding_ref.py` (its own DM-CBE writer from this section; `--check` reproduces it). **PRESERVE:** a kernel-built binding (with and without fence and binding) encodes to the reference bytes; the claim decoded from them re-encodes byte for byte and equals, field by field, the binding it came from; `ServiceInstanceRef`, `InstanceRef`, `AdmissionRef`, `OperationCode`, `ObjectKey` and the empty `ExtensionContext` round-trip. **DENY:** every truncation, a trailing byte, struct code `0x0202` and `0x0000` (`UnsupportedSchema`), schema version 2, an `Option` tag 2, an all-zero ID, a zero generation, an empty or invalid-UTF-8 key, an `ExtensionContext` with one entry; `ObjectVersionIdentity` and `CapabilityBinding` have no decoder and no conversion from a claim (compile-fail doctests), and `CapabilityBinding::new` outside the kernel fails `check-layers` (CT-DM-12). **Falsification:** encoding `fence` before `range` breaks the reference bytes; accepting a non-empty `ExtensionContext` accepts the one-entry case | unit + golden-vector + compile-fail |
| CT-DM-36 | (0.26) DM-CBE of `ProviderAttachment` (§3.13d, §3.16, §3.16a `0x0203`; INV-DM-46, INV-DM-40). Oracle: `crates/nv-stx-types/tests/vectors/provider-attachment-v1.txt`, written by the independent reference `tools/fixture-ref/dm_provider_attachment_ref.py` from this text (`--check` reproduces it). **PRESERVE:** a 1-byte and a 1,024-byte (1,096-byte encoded) attachment decode and re-encode byte for byte, and `new` builds the same bytes. **DENY:** `schema` 0, empty `bytes`, 1,025 bytes, a declared length longer than the input, struct code `0x0202`, version 2, and a trailing byte are each refused; `new` refuses `schema` 0, empty and 1,025-byte `bytes`. **Falsification:** a decoder that accepts `schema` 0, or skips the trailing-byte check, goes red on the oracle's negatives | unit + golden-vector |

## 11 Related seams

| Seam | Relationship | Shared types and rules |
|---|---|---|
| SEAM-01 WS | Places `nv-stx-types` at L0 with its edges `nv-stx-types` → `nv-stx-errors` and (0.27) → `nv-stx-mint-seal` (§3.3 there; crate-edge part of OD-DM-17 closed as SEAM-20 OD-ERR-01 (a)); enforces the OD-DM-17 mint allowlist through `layers.toml` `[mint]`/`[mint.kinds]` (`mint-context`: kernel only; `mint-ids`: kernel, `nv-stx-verifier` for 0x0019 and 0x00E0-0x00E7, `nv-stx-console` for 0x0016, 0x0017, 0x001D, 0x00C0-0x00CF and 0x00E8, `nv-stx-agent` for 0x0010; never `nv-stx-metadata`; INV-WS-40, CT-WS-23) and, since SEAM-01 0.53 (with 0.29 here), the kernel issuers through `[mint.kernel-kinds]`, whose rows follow the §3.2 "Issued by" cells of the kernel-issued kinds (CT-WS-65), resolving call-site names through `id-kinds.v1.json`; owns the enforcement-point comment regex (§3.8 there) and `cargo xtask codegen --check` used by CT-DM-26; may forbid SDK re-export (OD-WS-06, the open SDK part of OD-DM-17); homes `ResourceOwnerRef`/`ClockQualityObservation` in `nv-stx-types` under OD-WS-20 (b) (§3.7a); records the `ArtifactDigest` home in `nv-stx-types` (§3.4 there; §3.7b); places `nv-stx-dcbor` at L1 and confines `ciborium`/`coset` to it (`[first-party] confined`, INV-WS-57; deny.toml wrappers; §3.16b, SEAM-01 0.17); (0.27) places `nv-stx-mint-seal` at L0, confines it to `nv-stx-types` and `nv-stx-kernel` and runs the mint-seal source rules (SEAM-01 0.46, CT-WS-62; §3.13) | Seam tags, lint for the mint features, `#![forbid(unsafe_code)]`, L1/L2 layering (why `ClaimClass`, `InstanceRef`, the §3.7a types and `ArtifactDigest` live here) |
| SEAM-03 MD | Encodes DM identities into order-preserving TiKV keys; stores profile, catalog and lifecycle records; enforces insert-if-absent against tombstones; inserts IDs and never draws them (INV-MD-59); resolves versions into unminted `VersionRecordView` values that the kernel mints; enters `Restoring` at promotion (§3.20-§3.21 there); stores `suspension_reason` in NamespaceOwnership and its NamespaceDescriptor mirror (§3.6.1, §3.6.8, §3.20 there); seals token kinds 1, 6, 7 and 8 inside CP-019 | `NamespaceScope` owner field, `ObjectKey` byte order, `VersionSeq`, generations including `BindingSetGeneration` and `LimitsGeneration`, `StagingLeaseId` 0x0020, `MvccLeaseId` 0x0021, `OutboxEventId` 0x0022, `MetadataDeploymentId` 0x002C for `md_deployment_id` (OD-MD-11), capability `compact_code` in `required_caps`/`supported_caps`, token kind 7 |
| SEAM-04 PF | Places representation tags, owner stamps and IDs in record headers; owns the record AAD (`NVSTX-AAD-v1`, with `PROFILE_CONTEXT` carrying the trust class) and manifest-page authentication, which must meet the §3.16 content requirements (OD-DM-19 closed) | `ReprTag` registry, `RecordId`, `SegmentId`, `AllocationGeneration`, `StorageFormatVersion` values, retired AAD kinds 1-2 as content requirements |
| SEAM-05 IO | Uses `GenerationPins`, `InternalGenerationId`, `CommitId`, `UploadId`, `PartGeneration`; owns crash states and the final-validation permit binding and matching rules (§3.9 there); (0.28) adopts a PUT's lb-minted, token-bound generation at W1 and never mints one (SEAM-05 0.5 INV-IO-54, `IO_GENERATION_EXISTS`) | Fresh generation per publication; COPY decodes source tags and applies destination selections; `BindingSetGeneration` (OD-IO-22), `ProtectionReceiptId` 0x0024, `PinId` 0x0025, `ProposalId` 0x0026 |
| SEAM-06 LK | Owns semantics of `NamespaceEpoch`, `FencingCounter`, `LockPolicyGeneration`, `BucketLockConfigGeneration`, `ProtectionGeneration`, `TimePolicyGeneration`, `LockTokenKeyGeneration`, `LockSessionId` and `WriterFenceRef` (all declared here, §3.8); `LockGeneration` retired (OD-LK-03); clock rules for token expiry; DR fence evidence (OD-LK-22) guards `Unavailable → Restoring`; fence sub-state `promoting{restore_id}` during `Restoring` and `fenced{successor_ref}` under `Suspended` with `suspension_reason = dr_fenced` (§3.17 there; OD-DM-21); re-exports `ClockQualityObservation` from `nv-stx-types` under SEAM-01 OD-WS-20 (b) (§3.7a) | Lock identity = `ObjectIdentity`, digested per SEAM-06 §3.5; `LockSessionId` 0x0023; token kind 3 key = `LockTokenKeyGeneration`; `ClockQualityObservation` |
| SEAM-07 S3 | Maps names, keys, `versionId`, `uploadId`, limits and `DomainError` to S3 wire and errors; owns `OperationCode` registry for data operations | Name rules, `PublicVersionId` text, `limits` |
| SEAM-08 RPC | Carries `ContextClaim` in its envelope; owns the final-validation permit message (`nv_stx_rpc::FinalValidationPermit`, `schemas/rpc/v1/exec.proto`, §3.14 there), whose fields bind `CommitId` (OD-RPC-17, decided); owns `ExecutionGeneration` semantics; carries `InstanceId`/`InstanceRef` (`ExecutionRef.worker`, HELLO `instance`, `PlacementDecision.chosen`, permit `issuer`) | Claim re-validation rule, `CommitId`, `InstanceRef` |
| SEAM-09 TR | Typed buffers use payload-class codes; `OwnershipGeneration`; consumes `nv_stx_rpc::FinalValidationPermit` (message owned by SEAM-08 §3.14, OD-RPC-17) and owns the stream digest and matcher in `crates/nv-stx-transport/src/permit.rs` (§3.10 there) | `0x04xx` codes; namespace-owned buffers |
| SEAM-10 FFI | Native handles never carry namespace authority; ownership tracked in Rust | Opaque handles only |
| SEAM-11 TOP | Defines inventory semantics of `NodeId` (created at activation), `NodeLabel`, `RackKey`, `RackId`, `ServerId` (0x0027), `SiteId` (0x0028), `PowerDomainId` (0x0029), `DependencyId` (0x002A), `InstanceId` (0x002B) with `InstanceRef`, `ServerName`, `TopologyGeneration`, `PlacementGeneration`, `InstanceGeneration`, `NodePlacementEpoch`, `IngressRevision`, `MembershipRevision`; its `AllocationEpoch` is DM's `ClusterEpoch`; per-card `NodeLabel` plus per-role `InstanceId` (OD-DM-05 paired with OD-TOP-24 (c), same default); maps `DeploymentRole` onto `ServiceRole` (including `Frontend`) and owns `DeploymentRole`'s meaning, codes and text forms (§3.8), which DM declares (§3.7; 0.21); carries `HostClass` in a generic-host node and its inventory report (`host_class`, SEAM-11 §3.4-§3.5, OD-TOP-26 closed (a) refined; 0.12) | Topology base types, `InstanceRef`, `HostClass`, `DeploymentRole` |
| SEAM-12 NET | Binds names to `EndpointId`/`EndpointGeneration`; composes host names from DM name rules; NET range 0x00F0-0x00FF (`ig` `IngressGroupId`, `fr` `FrontendId`; `mb` 0x00F1 retired because members are keyed by SEAM-11 `InstanceRef`); uses EXT 0x0049 `EgressGrantId` (`xg`) for egress grants (OD-NET-16); `Exposure::Direct` lists `InstanceId`s; `lb.readiness` accepts only `ServiceRole::Frontend` clients | DNS-label syntax for tenant/namespace names |
| SEAM-13 ID | Owns service identity, admission results (`AdmissionId`, `AdmissionGeneration`), `NodeId` creation at activation (§3.5 there), token-sealing service secret rings (§3.19 there; OD-DM-08) and the semantics of `ClaimClass`; ID range 0x00E0-0x00EF (OD-ID-12), minted under the OD-DM-17 allowlist by `nv-stx-verifier` (0x00E0-0x00E7) and, for the console-issued 0x00E8 `EnrollmentGrantId`, by `nv-stx-console`, and its generations (`KeyEpoch`, `TrustBundleGeneration`, `RevocationFeedGeneration`, `AdmissionPolicyGeneration`, `ReferenceSetGeneration`, `CollateralGeneration`, `ServiceScopeGeneration`); certificate field 31 carries the `ServiceRole` code; role `frontend` (INV-ID-48) | `ServiceRole` (including `Frontend` = 10), `ServiceInstanceRef`, `AdmissionRef`, `ClaimClass`, `RevocationId` `rx` |
| SEAM-14 AUZ | Owns principals' authentication and authorization; issues capabilities from `CapabilityBinding` and destination grants; owns `PolicyGeneration` semantics and the AUZ generations `PrincipalStateGeneration`, `RealmGeneration`, `ProviderGeneration`, `RoleGeneration`, `DescriptorGeneration` (§3.8); AUZ range 0x00D0-0x00DF (OD-AUZ-25), including `ScopedCapabilityId` (`sk`) and `DestinationGrantId` (0x00D8 `gt`); struct-code block `0x1401`-`0x14FF` for `CapHeader`/`CapBody` (§3.16a); audience-bound console authority (OD-AUZ-18); if SEAM-03 OD-MD-25 keeps default (a), declares `PolicyGuardKey` and `PolicyGuardSet` in `nv-stx-types` with their DM-CBE encoding (kinds, stripe function, digest and semantics SEAM-14 §3.12; `nv-stx-auth` re-exports them), so `nv-stx-metadata` names them without an `nv-stx-auth` edge | `PrincipalContext`, `ExternalIdentityKey`, `AuthorityScope` (including `Console`), `PolicyGuardKey`, `PolicyGuardSet` (SEAM-03 OD-MD-25 (a)) |
| SEAM-15 KEY | Key references and envelopes bind namespace, BEP and security domain; only called when encryption ≠ `none`; KEY range 0x0060-0x006F | AAD kind 3, `SecurityDomainId`, KMS profile IDs, `KeyRef v1` struct code `0x1501` (§3.16a), `KeyPolicyGeneration` |
| SEAM-16 EXT | Plugin entity IDs (0x0040-0x005F; 0x0049 becomes `EgressGrantId` `xg`), invocation context built from DM types, `BindingGeneration`, `BindingSetGeneration`, `PipelineGeneration`, provider refs, `PackageUploadId` for every artifact upload session | `Selection<T>`, `ProviderRef`, `ArtifactDigest` (EXT's release digest, §3.7b) |
| SEAM-17 MGT | Routes that create/configure/suspend/delete tenants, namespaces, buckets; JSON encodings; `object_ref`; cursors; node authority scope; MGT kinds 0x001A, 0x001B, 0x001D, with 0x001E `DebugGrantId` retired by operator ruling q78 (9 November 2026); never reused, and 0x001C `ug` retired because `/v1/system/upgrades/{upgrade_id}` carries the `OperationId` of the SEAM-19 `CoreUpgrade` record (OD-MGT-18); the console authority value (OD-MGT-12) | Text forms, lifecycle tables, `ScopedToken` kinds 2 and 5, `AuthorityScope::Console`, `OperationId`, `ArtifactKind` (§3.7c, carried by `UpgradePlanRequest`, 0.15) |
| SEAM-18 TEL | Logs carry tenant/namespace IDs and generations; keys redacted by default; IDs never metric labels; TEL range 0x00A0-0x00AF (`ShardId` `hd`, `CaptureId` `cp`); `AssignmentGeneration` (§3.8; `BaselineEpoch` is not a DM generation); audit records carry `ClaimClass` | Redaction rules, `RequestId`, `ClaimClass` |
| SEAM-19 DEP | Capability advertisement at startup; `DevelopmentEpoch`; config generations; owns the meaning and text form of `ArtifactDigest` (SEAM-19 §3.14), which DM declares and encodes (§3.7b) and `nv-stx-package` re-exports; owns the meaning and set of `ArtifactKind` (OD-DEP-09), which DM declares and encodes (§3.7c, 0.15) and `nv-stx-package` re-exports; owns the D35 host classes and their text forms (SEAM-19 §3.28.1), which DM declares as `HostClass` (§3.7; 0.12) | `CapabilityId` set, `ArtifactDigest`, `HostClass` |
| SEAM-20 ERR | Owns `nv-stx-errors` (L0, no internal dependencies), which `nv-stx-types` depends on; `From<DomainError> for NvStxError` and the use of `nv_stx_errors::Deadline` live in `nv-stx-types` (OD-ERR-01 (a), which carries the crate-edge part of OD-DM-17); assigns the `DM_*` codes, kinds and retry classes (§3.6 there) and renders them for S3 and problem documents (§3.20-§3.21 there); idempotency digests use DM-CBE | `DomainError`, `Deadline` |
| SEAM-21 ADM | Quotas keyed by DM scopes and principals; limit tri-state encoding is ADM's; ADM range 0x00B0-0x00BF (`QuotaReconciliationId` renamed, OD-ADM-11); ADM generations `LimitsGeneration`, `GrantGeneration`, `ReconciliationGeneration` (§3.8, OD-ADM-11) | `NamespaceScope`, `PrincipalId` |
| SEAM-22 KMS | Server side validates namespace/purpose/profile on every key operation; moves the namespace key domain on suspend, reactivate, delete and restore promotion (`SetKeyDomainState`, §3.8 there); KMS range 0x0070-0x007F; struct codes `0x2201`-`0x2260`; `RecoveryGeneration` (§3.8), while `AuthorityEpoch`, `SekGeneration`, `RevocationSeq` and `AuditIndex` stay KMS-private scalars; reserved custody profile `kms-custody-colocated-production` (§3.12, OD-KMS-17) | Custody and transport profile IDs, `KeyPolicyGeneration`, lifecycle effects (§3.15) |
| SEAM-23 CON | Stores `NodeId`, binding and credential generations; issues `ConsoleId` (0x00C0 `cs`), the `Console` authority scope and console-scoped tokens; CON range 0x00C0-0x00CF (OD-CON-19), minted by `nv-stx-console` under the OD-DM-17 allowlist, which also covers the console's `RequestId` 0x0016, `OperationId` 0x0017, `DevSessionId` 0x001D (PDK role) and `EnrollmentGrantId` 0x00E8, `PackageSourceId` `po`; card-side MGT kinds exclude the retired 0x001C `ug` (core upgrades use `OperationId`) | `NodeId`, `ConsoleId`, `CredentialGeneration`, `ConsoleBindingGeneration`, `ArtifactDigest` (§3.7b; carried by `nv-stx-console-proto`) |
| SEAM-24 BAK | Backup manifests carry namespace, profile and security-domain context; restore staging runs while the namespace is `Active` or `Suspended` and promotion drives `Restoring` and the epoch advance; DR targets registered `Unavailable` (OD-BAK-13 (a)); a returning old authority is DR-fenced to `Suspended` with `suspension_reason = dr_fenced` (§3.15.3 there; OD-DM-21); BAK range 0x0080-0x008F; NXBK `encryption_code` uses the §3.11 codes (0x0201 `none`, 0x0203 `aes-256-gcm-seg-v1`); `SourceContext.deployment_id` is a `MetadataDeploymentId` (0x002C) | Lifecycle, `ScopedToken` kind 4, `FenceEvidenceId` |
| SEAM-25 BIL | Meters attribute usage to tenant/namespace/bucket/principal IDs, including ownership-transfer boundaries; BIL range 0x0090-0x009F, drawn by the kernel on CP-023's behalf and inserted through CP-019 (never drawn by CP-019, OD-DM-17) | Scope types, `PrincipalId`, `BucketGeneration` |
| SEAM-26 NVP | Resource-ownership registry keyed by `NodeId`; `admitted_hardware` values come from the platform matrix; owns the semantics of `ResourceOwnerRef`, `ClockQualityObservation` and their components, which `nv-stx-types` hosts and encodes under SEAM-01 OD-WS-20 (b) (= OD-NVP-19 (b)) and `nv-stx-platform` re-exports (§3.7a) | `NodeId`, `HardwareClass`, `PlatformResourceKind`, `ResourceId`, `OwnerId`, `DelegationId`, `ResourceOwnerRef`, `ClockQualityObservation`, `SyncState`, `EvidenceProvenance` |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-DM-01 | Width and structure of entity IDs | (a) 128-bit random; (b) `u64` from a quorum-backed monotonic allocator; (c) time-ordered 128-bit | Interim (M0 freeze, 6 November 2026): (a): guaranteed non-recycling through insert-if-absent, no ordering leak (the catalog must not enable namespace enumeration, MVP §6 L424), no clock dependency (fsp01 clock is unreliable). MD may later map to a compact internal prefix only if M0 key-size measurements require it, through an immutable catalog mapping | M0 freeze, after MD key-size measurement |
| OD-DM-02 | Public `versionId` form | (a) derived from `InternalGenerationId`; (b) independent random token plus an alias index | Interim (M0 freeze, 6 November 2026): (a): one point lookup, no extra index; safe because resolution is scoped to the exact key and internal code never keys by it | M0 (with SEAM-07, SEAM-03) |
| OD-DM-03 | Meaning of `profile_id` in the authenticated control context (CONF §1.2 L48) | (a) per-namespace profile instance ID; (b) registry template name | Interim (M0 freeze, 6 November 2026): Carry both: `profile_id` = instance (`NamespaceProfileId`), `base_profile` = registry ref; the control context uses the instance ID plus `trust_class` | M0 |
| OD-DM-04 | Rack identity: `(site, rack)` names (MVP §11 L791) versus stable rack IDs with names as display aliases (MVP §16 L1111) | (a) names only; (b) stable `RackId` per `RackKey`, names as aliases | Interim (M0 freeze, 6 November 2026): (b): `RackKey` stays the uniqueness/identity key for placement policy; `RackId` is allocated per `RackKey` for attribution; a pure display rename keeps `RackId` and bumps `TopologyGeneration`; a physical move is a new tag set. SEAM-11 decides | M0 (SEAM-11) |
| OD-DM-05 | MVP §11 "instance ID" versus ADMIN `node_id` | (a) one identity; (b) per-card `NodeId` plus per-process instance IDs; (c) per-card `NodeId` and `NodeLabel` plus a per-role `InstanceId` per `(NodeId, ServiceRole)` assignment (SEAM-11 OD-TOP-24 (c)) | **Closed (1 November 2026, WP-M0-07 Gate A): (c)**, together with SEAM-11 OD-TOP-24 (c); `InstanceId` 0x002B and `InstanceRef` already exist (§3.2, §3.7). The recorded default: one `NodeId` per card, generated by nv-stx-agent at first enabled core startup (activation, MVP §15 L1017; SEAM-11 §3.3, SEAM-13 §3.5) and bound to the card's management key, with the operator's `instance_id` as an immutable `NodeLabel`; each `(NodeId, ServiceRole)` assignment gets an `InstanceId` (0x002B), minted once by the management authority when the role is first assigned and never derived or reused; `ServiceInstanceRef { node, role }` is the assignment address and `InstanceRef { id, generation: InstanceGeneration }` the fenced instance identity (§3.7). This is SEAM-11 OD-TOP-24 option (c), the paired decision, with the same default; MVP §11 L776 gives every storage and LB instance an immutable ID, and MVP §12 L973 fences replaced instances | M0 (SEAM-11, SEAM-13, SEAM-08), together with SEAM-11 OD-TOP-24 |
| OD-DM-06 | Security domain for `none` buckets | (a) one plaintext domain per namespace; (b) one per bucket | Interim (M0 freeze, 6 November 2026): (a) by default, with namespace policy able to assign per-bucket domains; dedup reuse also needs a compatible retention domain (IO/MD). CONF §5.2 L202 warns that deduplicating across mutually distrustful principals inside one namespace creates an existence oracle and that finer reduction domains can be necessary; per-bucket domains are the remedy and must stay selectable | M0 |
| OD-DM-07 | Byte validity of object keys | (a) valid UTF-8 required; (b) arbitrary bytes | Interim (M0 freeze, 6 November 2026): (a): S3 keys are UTF-8 on the wire and the lossless JSON key encoding needs it; SEAM-07 may additionally reject characters XML responses cannot carry, with a documented error | M0 (SEAM-07) |
| OD-DM-08 | Custody and algorithm for scoped-token sealing keys | (a) cluster-scoped AEAD key ring distributed over the admitted service-identity channel; (b) per-node keys with token pinned to issuer; (c) data KMS; (d) per-token-kind rings from SEAM-13 §3.19 | **Closed (1 November 2026, WP-M0-07 Gate A, XO ruling): (d).** The custody this row left unsettled (console-scoped tokens, and node-scoped tokens on a node with no cluster ring yet) is split out as SEAM-13 OD-ID-25, owned with SEAM-17 and SEAM-23 and decided at Gate B; the neighbours' rows on the same keys (SEAM-03 OD-MD-18, SEAM-07 OD-S3-09, SEAM-06 OD-LK-05, SEAM-14 OD-AUZ-02) stay theirs to close. The recorded default: (d): sealing keys come from SEAM-13 §3.19 `ServiceSecretRing`s per token kind. Kinds 1, 6 and 7 use a per-namespace key HKDF-derived from ring `cp019-token-root` (SEAM-03 OD-MD-18), sealed and opened only inside CP-019. Kind 3 uses the namespace-scoped ring `lock-token`, whose `key_id` equals the namespace `LockTokenKeyGeneration` (SEAM-06). Kinds 2, 4 and 5 use cluster rings. `sealing_key_id` is the ring `key_id`. Tokens keep working without the optional data KMS. SEAM-06 now carries its writer-lock token as kind 3 in this envelope with keys from the namespace-scoped `lock-token` ring and no `nvstxlk1.` prefix (OD-LK-05 default, OD-LK-23). Moved to SEAM-13 OD-ID-25 (was "still to settle with the neighbours at M0"): SEAM-13 §3.19 delivers no ring to nv-stx-console, so console-scoped tokens (`authority_scope` 3), and node-scoped tokens on a node that has no cluster ring yet, need a key custody defined with SEAM-13, SEAM-17 and SEAM-23 | M0 (SEAM-13, SEAM-03, SEAM-06, SEAM-23) |
| OD-DM-09 | Undelete: restore of a namespace in `Deleting` | (a) not allowed; (b) allowed before credentials expire | (a) in M1; recovering deleted data uses a new namespace through authorized import (MVP §6 L466 requires a separate design) | M1 |
| OD-DM-10 | Third-party codec/suite codes | (a) static registry rows reviewed per provider; (b) dynamic allocation at install | Interim (M0 freeze, 6 November 2026): (a): admission checks that a provider's declared codes are registered; dynamic allocation would make records unreadable across clusters | M0 (SEAM-16) |
| OD-DM-11 | Ownership of profile identifiers | (a) DM registry; (b) each seam names its own | Interim (M0 freeze, 6 November 2026): (a) for identifiers, versions and the admission rule; semantics stay with consuming seams | M0 |
| OD-DM-12 | Canonical display order of namespace names | (a) `<namespace>/<tenant>` as in MVP §6 L446; (b) `<tenant>/<namespace>` | Interim (M0 freeze, 6 November 2026): (a) to match the architecture's examples and host-label order; display only | M0 (SEAM-17, SEAM-12) |
| OD-DM-13 | Which trusted-infrastructure profile changes are downgrade-class, and whether they are allowed at all | (a) list in §3.9, allowed with `allow_downgrade_class`, revision check, security-administrator grant and audit; (b) treat any change as downgrade-class; (c) forbid downgrade-class versions entirely, so weakening needs a new namespace and operator-directed copy, as for a trust-class change. Tension: MVP §4 L322 forbids only *silent* downgrade, while MVP §4 L347 calls profile conversion "a migration, not a configuration toggle" and CONF §1.3 L71 says "reject downgrade" | Interim (M0 freeze, 6 November 2026): (a) for M1 because qualifying new hardware (widening `admitted_hardware`) is routine, but security review at M0 must confirm it does not conflict with MVP §4 L347; if it does, (c) | M0 |
| OD-DM-14 | Bucket name syntax | (a) S3 general-purpose rules (§3.3); (b) stricter (no dots) | Interim (M0 freeze, 6 November 2026): (a), with dotted names served path-style where wildcard TLS cannot cover them | M0 (SEAM-07) |
| OD-DM-15 | How newest-first version listing uses `VersionSeq` | (a) keep the MVP version-record key `(tenant-id, namespace-id, bucket-id, object-key, internal-generation-id)` (MVP §6 L474) and add an MD-owned ordering index `(…, object-key, inverted VersionSeq) -> generation`; (b) re-key version records by `VersionSeq`, which changes the architecture's key table and needs a same-change plan update (MVP §4 L349) | Interim (M0 freeze, 6 November 2026): (a); DM only requires that newest-first listing is one range read and exact-generation lookup is one point read | M0 (SEAM-03) |
| OD-DM-16 | What "same encryption profile" means for reuse when DM issues one `BucketEncryptionProfileId` per bucket | (a) equal `SecurityDomainId` plus equal profile content (mode, provider, suite, settings digest, key authority), §3.10; (b) equal `BucketEncryptionProfileId`, which forbids all cross-bucket reuse; (c) shared profile records referenced by several buckets | Interim (M0 freeze, 6 November 2026): (a): it satisfies both MVP §7 L528 (reuse inside the namespace when the security domain allows) and MKT §9 L483 / CPD §4 L151 (no reuse across a profile boundary). Key envelopes bind the writing bucket's profile ID (AAD kind 3); a reader in another bucket of the same domain accepts it only after `reuse_compatible` holds | M0 (SEAM-04, SEAM-05, SEAM-15) |
| OD-DM-17 | Cross-seam alignment with SEAM-01 (and SEAM-20, SEAM-03) on crate edges, mint features and SDK re-export | Crate edge: (a) `nv-stx-types` → `nv-stx-errors` (SEAM-01 §3.3 L0 row); (b) the reverse. Minting: (a) kernel-only minting (the first default); (b) amend SEAM-01 to let `nv-stx-metadata` mint too (what SEAM-01 §3.5 first adopted); (c) a per-kind allowlist: kernel for every kind plus the two services that are themselves the issuing authority for their own kinds, enforced by SEAM-01 `layers.toml` `[mint]`/`[mint.kinds]`. In every option SEAM-03 returns an unminted `VersionRecordView` that the kernel turns into `ResolvedVersion` after the ownership check. SDK: SEAM-01 OD-WS-06 may forbid the SDK from depending on `nv-stx-types`, which §2 assumes it re-exports | **Closed (1 November 2026, WP-M0-07): crate edge (a) and minting (c).** The minting allowlist is enforced by SEAM-01 `layers.toml` `[mint]`/`[mint.kinds]` and `cargo xtask check-layers` (CT-WS-23, CT-DM-12 static half) since WP-M0-02; the SDK question follows SEAM-01 OD-WS-06, closed (a): the SDK takes generated types, no dependency on `nv-stx-types`. Record of the decision: **Crate edge: closed** as SEAM-20 OD-ERR-01 (a), which carries it from now on: `nv-stx-types` depends on `nv-stx-errors` (`seams-consumed = ["SEAM-20"]`), implements `From<DomainError> for NvStxError` and uses `nv_stx_errors::Deadline` (§1, §3.18, §6). **Minting: reopened** (cross-seam reconciliation, 31 Oct 2026), recommended default (c): `mint-context` by `nv-stx-kernel` only; `mint-ids` by `nv-stx-kernel` (every kind), `services/nv-stx-verifier` (only `TypedId::generate` for 0x0019 and 0x00E0-0x00E7) and `services/nv-stx-console` (only `TypedId::generate` for 0x0016 `RequestId`, 0x0017 `OperationId`, 0x001D `DevSessionId`, 0x00C0-0x00CF and 0x00E8 `EnrollmentGrantId`); `nv-stx-metadata`, CP-019 and every provider: none (they insert or carry IDs; SEAM-03 INV-MD-59). Basis: IDs come from authority (MKT §9 L281), and the verifier and console are the authorities for their own kinds but link no kernel (SEAM-01 §3.6). Each service's list is exactly the kinds whose §3.2 "Issued by" cell names it. For the console these are: enrollment grants it issues (DIST §3 L90; SEAM-13 §3.6 rule 7; SEAM-23 §3.4.5); a request ID on each channel request and console API response (ADMIN §1.3 L65; ADMIN §3 L102); operation IDs for its own long-running work (ADMIN §1.3 L66; ADMIN §3 L101); and PDK sessions on the PDK console API (PDE §4 L78, L82). Amended at the cross-seam adjudication of 31 Oct 2026 (formerly console 0x00C0-0x00CF only, verifier 0x00E0-0x00EF); still default (c). SEAM-01 INV-WS-40/CT-WS-23 and `[mint.kinds]` cite this OD with the same default; applied here in §3.2, §3.18, INV-DM-32 and CT-DM-12. **SDK part: open** with SEAM-01 OD-WS-06. All documents change together under §13 | M0 (SEAM-01, SEAM-03, SEAM-20) |
| OD-DM-18 | Identity of the "production accelerated profile" that forbids silent TCP fallback for inter-DPU bulk transfer (MVP §4 L296) | (a) it is `routing-accelerated` (MVP §9 L611); (b) it is `transport-production-security` (MVP §10 L647); (c) a separate registry entry | Interim (M0 freeze, 6 November 2026): (c) `transfer-production-accelerated`, so each profile's properties are reported separately and none is assumed; merge later only if TR (SEAM-09) shows they are one profile | M0 (SEAM-09) |
| OD-DM-19 | Who owns AAD byte layouts, and whether the trust class is an explicit AAD field | SEAM-04 §3.11 defines the record AAD as `"NVSTX-AAD-v1"` with stored length, record kind and IN_AAD TLVs and authenticates manifests by digest chain (SEAM-04 §3.13), while the first draft of §3.16 defined `"NXA1"` kinds 1-2; SEAM-15 §3.7.2 embeds kind 3 (80 bytes). Options: (a) PF's layouts are normative for records and manifests (PF owns envelope layout, §1 non-goals) and DM kinds 1-2 become a content requirement that PF must cover; kind 3 stays as used by SEAM-15. (b) PF embeds the `"NXA1"` kinds; (c) as (a) plus an explicit `trust_class u16` in all AAD layouts now, changing SEAM-04 and SEAM-15 together | **Closed: (a)** (cross-seam audit, 31 Oct 2026). Kinds 1-2 are retired in §3.16 and replaced by content requirements; kind 3 is unchanged. The explicit trust-class question is answered for records: SEAM-04's `PROFILE_CONTEXT` TLV (IN_AAD) carries `trust_class` in every encrypted record's AAD; key envelopes (kind 3) bind it transitively through `namespace_id`. CT-DM-22 covers DM-CBE and kind 3 only | Closed |
| OD-DM-20 | ID-kind requests from neighbour seams, and prefix/name collisions between them | Requests: SEAM-18 and SEAM-21 (OD-ADM-11) both proposed `0x00A0-0x00AF`; SEAM-13 OD-ID-12 also used `0x00A0-0x00A8`; SEAM-23 OD-CON-19 uses `0x00C0-0x00C6`; SEAM-14 §3.2 (OD-AUZ-25) uses `0x00D0-0x00D9`; SEAM-12 OD-NET-16 asks for `ig`, `im`, `fe`, `eg` (later keying ingress members by SEAM-11 `InstanceRef`, so no member kind); SEAM-17 OD-MGT-18 asks for six kinds (`ul`, `cb`, `nc`, `ug`, `ds`, `dg`; later withdrawing `ug` because core upgrades use `OperationId`); SEAM-03/SEAM-04 OD-PF-01 for `StagingLeaseId`, SEAM-03 for `MvccLeaseId` and `OutboxEventId`; SEAM-05 for `ReceiptId`, `PinId`, `ProposalId`; SEAM-06 for `LockSessionId`; SEAM-11 for a stable `ServerId` and (OD-TOP-24) `SiteId`, `PowerDomainId`, `DependencyId`, `InstanceId` with `InstanceRef`; SEAM-03 (OD-MD-11) and SEAM-24 for a metadata-deployment ID. Generation, struct-code, representation and profile requests: SEAM-21 (OD-ADM-11) `LimitsGeneration`, `GrantGeneration`, `ReconciliationGeneration`; SEAM-18 `AssignmentGeneration` and `BaselineEpoch`; SEAM-14 `PrincipalStateGeneration`, `RealmGeneration`, `ProviderGeneration`, `RoleGeneration`, `DescriptorGeneration` and DM-CBE `CapHeader`/`CapBody`; SEAM-22 `RecoveryGeneration`, `AuthorityEpoch`, `SekGeneration` and the custody profile `kms-custody-colocated-production`; SEAM-24 the backup suite `aes-256-gcm-seg-v1`. Collisions found: nine codes (SEAM-13 vs SEAM-18 in `0x00A0-0x00A8`); `DestinationGrantId` registered twice (SEAM-16 0x0049 `dg`, SEAM-14 0x00D8 `gt`); prefixes `cp` (SEAM-18 `CaptureId`, SEAM-14 `ScopedCapabilityId`), `ps` (SEAM-16 `ProviderSelectionId`, SEAM-23 `PackageSourceId`), `rv` (SEAM-16 `RepresentationId`, SEAM-13 `RevocationId`), `sh` (SEAM-16 `ScheduleId`, SEAM-18 `ShardId`), `dg` (SEAM-16, SEAM-17 debug grants), `im`/`fe` (SEAM-24 vs SEAM-12), `eg` (SEAM-13 vs SEAM-12); duplicate Rust names `ReceiptId` (SEAM-16, SEAM-05), `ReconciliationId` (SEAM-25, SEAM-21) and `UploadId` (DM multipart, SEAM-17 `ul`). Options: (a) the allocation now recorded in §3.2; (b) give every seam its own 16-code range and move MGT/MD/IO/LK/TOP kinds out of the DM range | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**, enforced since 0.3 by `schemas/records/dm/id-kinds.v1.json`, the `dm-registry` generator and CT-DM-26 (both halves). The recorded default: (a), recorded in §3.2 with its registry rules: TEL `0x00A0-0x00AF`; ADM `0x00B0-0x00BF`; CON `0x00C0-0x00CF` (`ConsoleId` 0x00C0 `cs`); AUZ `0x00D0-0x00DF`; ID `0x00E0-0x00EF`; NET `0x00F0-0x00FF` (`ig`, `fr`; `mb` 0x00F1 retired, never issued, OD-NET-16); KEY `0x0060-0x006F`, KMS `0x0070-0x007F`, BAK `0x0080-0x008F`, BIL `0x0090-0x009F`; MGT `cb` 0x001A `ConsoleBindingId`, `nc` 0x001B `EnrollmentClaimId`, `ds` 0x001D `DevSessionId`, `db` 0x001E `DebugGrantId` (retired by operator ruling q78 (9 November 2026); never reused), with `ug` 0x001C `UpgradeId` retired and never issued (core upgrades are keyed by the `OperationId` of the SEAM-19 §3.18 `CoreUpgrade` record, SEAM-17 §3.15, OD-MGT-18; ADMIN §1.1 L38 names only the route parameter); no `ul` kind, because every artifact upload session, including `artifact_kind=core`, uses EXT `PackageUploadId` (`pu`, 0x004E; ADMIN §1.1 L38 reuses the upload machinery); `StagingLeaseId` 0x0020, `MvccLeaseId` 0x0021, `OutboxEventId` 0x0022, `LockSessionId` 0x0023 `ls`, `ProtectionReceiptId` 0x0024, `PinId` 0x0025, `ProposalId` 0x0026, `ServerId` 0x0027 `sv`; TOP `SiteId` 0x0028 `st`, `PowerDomainId` 0x0029 `pw`, `DependencyId` 0x002A `dp`, `InstanceId` 0x002B `is` with `InstanceRef` in `nv-stx-types` (SEAM-11 OD-TOP-24 (c)); MD `MetadataDeploymentId` 0x002C `mx` (SEAM-03 OD-MD-11); `DestinationGrantId` = AUZ 0x00D8 `gt` and EXT 0x0049 = `EgressGrantId` `xg` (shared with NET); reassigned prefixes `rx`, `sk`, `hd`, `po`, `fr` (and `mb`, assigned then retired); `0x0100-0xFFFF` unallocated. Recorded at the same freeze: the struct-code registry (§3.16a; SEAM-22 `0x2201`-`0x2260` conforming, SEAM-15 `KeyRef` `0x0060`→`0x1501`) and the capability `compact_code` column (§3.12) used by SEAM-03 `required_caps`/`supported_caps`. Recorded at the cross-seam reconciliation: the ADM, TEL, AUZ and KMS generations listed above as §3.8 rows (`BaselineEpoch`, `AuthorityEpoch`, `SekGeneration` stay outside the registry, §3.8); struct-code block `0x1401`-`0x14FF` for SEAM-14; representation code 0x0203 `aes-256-gcm-seg-v1` (§3.11); profile `kms-custody-colocated-production`, reserved and rejected (§3.12). Each owning document updates its rows in the same commit series | M0 (SEAM-03, SEAM-04, SEAM-05, SEAM-06, SEAM-08, SEAM-11, SEAM-12, SEAM-13, SEAM-14, SEAM-16, SEAM-17, SEAM-18, SEAM-21, SEAM-22, SEAM-23, SEAM-24) |
| OD-DM-21 | How a namespace that is `Suspended` with `suspension_reason = dr_fenced` (§3.15) leaves that state | (a) only through `delete`: the old copy is torn down subject to its retention, recovery and key obligations, and its `NamespaceId` stays tombstoned on that deployment; (b) a fail-back DR promotion `Suspended` (`dr_fenced`) → `Restoring` on the old deployment, guarded like `Unavailable → Restoring` by recorded fence evidence against the successor authority (the SEAM-06 OD-LK-22 = SEAM-24 OD-BAK-19 kinds) and by authenticated artifacts of the same namespace taken from the successor; (c) an in-place reconciliation that clears the reason and allows `reactivate` | (a) until a fail-back design is accepted: it keeps one writer authority per `NamespaceId` without a global quorum (MVP §7 L572) and never revives old writer ownership (MVP §6 L466). (c) is rejected, because clearing the reason without fencing the successor leaves two active authorities. Under (a), an erroneous DR fence or a fail-back to the same deployment needs (b), and once the old copy is deleted, its tombstoned `NamespaceId` cannot be registered there as a DR target. So (b) is designed with SEAM-24 and SEAM-06 together with DR promotion | M2 (with SEAM-24, SEAM-06) |

## 13 Change protocol

A change to this seam is complete only when all of the following change together in one commit series (see the
router skill `nv-stx-seams` and `.claude/skills/nv-stx-seam-domain-model/SKILL.md`):

1. This document (`PLANS/architecture/seams/SEAM-02-domain-model.md`): version bump, changelog row, updated
   invariants, tests and source trace.
2. `crates/nv-stx-types/` source and its `SEAM_VERSION` constant.
3. Machine-readable schemas under `schemas/records/dm/` and `schemas/openapi/components/dm.v1.json`, and the
   golden fixtures under `schemas/records/dm/fixtures/` (regenerated, reviewed byte diffs).
4. Every enforcement point found by `grep -rn "SEAM-02 INV-DM-"` whose invariant changed.
5. Consumer seams whose shared types changed (§11), in particular SEAM-01 (crate edges and the mint allowlist,
   OD-DM-17; type homes, OD-WS-20), SEAM-20 (the `nv-stx-types` → `nv-stx-errors` edge and `DM_*` codes,
   OD-ERR-01), SEAM-11 and SEAM-08 (`InstanceId`/`InstanceRef`, OD-DM-05/OD-TOP-24), SEAM-13 (`ServiceRole` codes),
   SEAM-26 and SEAM-06 (§3.7a platform types), SEAM-19, SEAM-16, SEAM-23 and SEAM-01 (§3.7b `ArtifactDigest`), SEAM-03 (key encodings), SEAM-04 (record headers; record AAD content requirement, OD-DM-19),
   SEAM-06 (fencing newtypes and `WriterFenceRef`), SEAM-07 (S3 mapping), SEAM-08 (claim transport), SEAM-15
   (AAD kind 3 inside `WrapContext`, `KeyRef` struct code), SEAM-17 (OpenAPI), SEAM-20 (error mapping), SEAM-22 and
   SEAM-24 (lifecycle effects, §3.15), any seam whose ID-kind range, prefix or Rust type name changes (OD-DM-20),
   and any seam that adds a struct code (§3.16a) or capability `compact_code` (§3.12).
6. Where the change touches a Section 4 contract (NamespaceSecurityProfile, profile identity, required-capability
   negotiation, record/envelope extension strategy), the architecture plan and affected companion contracts in
   the same change [ARCH] (MVP §4 L349). Seam agents must not edit `PLANS/architecture/*.md` without that explicit
   instruction; raise the need instead.

Registries are append-only: never renumber ID kinds, representation codes, struct codes, capability compact codes, token kinds, AAD kinds, profile IDs, invariants
(`INV-DM-NN`), tests (`CT-DM-NN`) or decisions (`OD-DM-NN`); mark retired entries "Retired".

## 14 Source trace

| Requirement or statement | Citation |
|---|---|
| Hierarchy tenant → namespace → bucket → object key → version; namespace is an independent domain | MVP §1 L40 |
| Cluster-wide locks use fully namespace-qualified identities | MVP §1 L40 |
| Encryption, compression, dedup optional; empty pipeline valid without dummy plugin | MVP §1 L24, L47; MKT §1 L46; CPD §1 L47 |
| External identities mapped to principals then authorized separately | MVP §1 L18 |
| Shared rack-local LB pools; namespace contexts select scopes | MVP §1 L34; §12 L822 |
| Trusted providers use direct typed calls with immutable namespace context | MVP §3 L177 |
| Moving roles does not change namespace identity or formats | MVP §3 L218 |
| Stable node identity survives development disable | MVP §3 L256; PDE §3 L58 |
| Device admission, service identity and admission workers; no self-approval | MVP §3 L169, L258-L283 |
| NamespaceSecurityProfile baseline and next-phase content | MVP §4 L322 |
| RequestContext fields; derived from authenticated authority; reject unknown required profiles | MVP §4 L333 |
| Plaintext RDMA must be declared explicitly in capabilities | MVP §4 L337 |
| Persist explicit `none`; never read missing/unknown as `none`; encryption change via new bucket; trust-class change via new namespace | MVP §4 L339 |
| Profile conversion is a migration; destination admission/import boundary | MVP §4 L347 |
| Baseline acceptance and same-change update rule | MVP §4 L349 |
| Allocation descriptors carry tenant/namespace ID, allocation ID and generation | MVP §5 L357 |
| No per-namespace dedicated infrastructure | MVP §5 L361; PDE §2 L37 |
| Record header fields | MVP §5 L375 |
| Every logical record keeps an immutable namespace owner | MVP §6 L385 |
| Namespace ID immutable, nonrecycled; bucket IDs immutable; names are aliases | MVP §6 L411 |
| Isolation invariant; ownership on every record; reject missing/stale ownership | MVP §6 L413 |
| Shared catalog contents and access | MVP §6 L424-L426 |
| Endpoint registry binds aliases to IDs; bucket names namespace-local | MVP §6 L446 |
| Namespace-bound credentials; unsigned headers cannot change namespace | MVP §6 L448 |
| Tokens and handles not replayable across namespaces; no native cross-namespace copy | MVP §6 L450 |
| Containment hierarchy; users are accounting dimensions | MVP §6 L456; ADMIN §6 L206 |
| Namespace lifecycle; tombstoned IDs and endpoint generations | MVP §6 L464 |
| Namespace restore semantics | MVP §6 L466 |
| Returning old node quarantined until reconciled (basis of the `dr_fenced` suspension reason, §3.15) | MVP §17 L1208 |
| Catalog record key shape with BucketEncryptionProfile reference | MVP §6 L472 |
| Exact S3 byte-order key encoding; explicit ownership in every record | MVP §6 L492 |
| Fresh internal generation per publication; public versionId is an alias; binding tuple | MVP §6 L494 |
| Rich metadata is a separate version-referenced record family | MVP §7 L526 |
| Exact object names; keys never filesystem paths; dedup digest is not ETag | MVP §7 L528 |
| Object Lock buckets keep versioning enabled | MVP §7 L548 |
| Strict retention profile | MVP §7 L554 |
| Lock identity tuple | MVP §7 L562 |
| DR promotion fences old authority and advances namespace epoch | MVP §7 L572 |
| No object/folder count limit; multipart limits; 1,024-byte keys; checked arithmetic | MVP §8 L576-L584 |
| Resolve transforms and creation-time profile per write; write pins | MVP §9 L590-L592 |
| Publication profiles | MVP §9 L597 |
| Missing decoder is an explicit error | MVP §9 L605 |
| Accelerated routing profile | MVP §9 L611 |
| Internal capability scope; public aliases resolved first | MVP §9 L613 |
| `none` is a supported configuration | MVP §10 L619 |
| Raw framing with all transforms absent | MVP §10 L631 |
| Dedup domain rules; LZ4 start; AES-256-GCM nonce/tag | MVP §10 L633, L635, L639 |
| Production security profile | MVP §10 L647 |
| BucketEncryptionProfile at creation; defaults not retroactive; new bucket and copy | MVP §10 L653-L655 |
| Key-custody profiles | MVP §10 L671-L674 |
| `hybrid-kms`, `pqc-authenticated-kms`, legacy classical-only, separate property reporting | MVP §10 L726-L730 |
| Never trust caller-supplied key IDs without namespace check | MVP §10 L732 |
| Persisted envelope fields | MVP §10 L738 |
| One server failure domain for multiple DPUs | MVP §11 L758 |
| Instance ID and topology tags; rack identity `(site, rack)`; server uniqueness | MVP §11 L776-L791 |
| Hardware/rack roles in inventory | MVP §11 L778 |
| Namespace protection policy declares coding scheme and domains | MVP §11 L795 |
| `(site, rack)` rack-pool key; namespace group identity separate; topology generations | MVP §12 L840 |
| SNI/authority validation; no connection-local default namespace | MVP §12 L866 |
| Placement cache key; never by public versionId | MVP §12 L882 |
| Final-validation permit binding | MVP §12 L954 |
| Route attempt ID, execution generation, delegation depth | MVP §12 L971 |
| One authoritative allocation epoch plus scoped namespace/lock generations | MVP §12 L973 |
| CP-018 decision binding; SID/realm mapping; folder descriptors | MVP §13 L977-L985 |
| Backup `none` does not decrypt an encrypted source | MVP §14 L1001 |
| Immutable resource IDs, ETags, idempotency, operation status | MVP §15 L1047 |
| Log fields; topology names are display aliases; no IDs as metric labels | MVP §16 L1089, L1111, L1129, L1137 |
| Replacement media get new identities | MVP §17 L1203 |
| Isolation and future-contract test axes; tests 1, 2, 4, 7, 8, 11, 15; unknown-profile rejection | MVP §18 L1250, L1259, L1297-L1311, L1325, L1337 |
| Authentication provider result binding | MVP §20 L1428 |
| New-bucket-and-copy; optional CP-009..CP-011; disabling commits a new generation | MVP §20 L1458, L1471, L1483, L1495, L1511 |
| M0 schemas; M1 exit evidence; handoff; trust profile retained | MVP §21 L1570-L1578 |
| Independent `none` modes; multi-tenancy mandatory in M1; creation-time profile | MVP §22 L1596, L1625, L1657 |
| Pin namespace/profile identity rules in M0; reject unsupported stronger profiles | MVP §23 L1688 |
| Immutable namespace-owned record IDs (advisory) | MVP §23 L1764 |
| `authority_scope=node` and `node_id` | ADMIN §1.1 L34; MKT §9 L283; CPD §1 L45; PDE §2 L29; DIST §4 L115; COV §3 L79 |
| Console device records | ADMIN §1.3 L64 |
| One active target context; grants never combined | ADMIN §2 L89 |
| Immutable IDs, parent IDs, revision; names are aliases | ADMIN §3 L98 |
| Authentication result content and identity tuple | ADMIN §3.1 L116 |
| Namespace and bucket routes; same parent chain | ADMIN §4 L145-L154 |
| Provider selection by tenant/bucket owner; defaults; missing provider fails explicitly | ADMIN §5 L176-L180 |
| Limit tri-state encoding (ADM) | ADMIN §6 L210 |
| `objects/resolve`, object references, lossless key encoding | ADMIN §9.1 L271; MKT §9 L342; COV §1 L27; COV §5 L132 |
| Mandatory key-release fields | ADMIN §9.4 L316 |
| Records belong to exactly one namespace; broker-derived context | MKT §3 L84; CPD §1 L61 |
| Namespace label change never transfers data or authority | MKT §3 L88 |
| Reused contracts and new record families | MKT §3 L125 |
| Plugins cannot mint authority or pick namespaces | MKT §4 L155 |
| Binding tuple ownership; desired vs effective state | MKT §4 L157-L159 |
| SDK state keys; stream envelope identities; wide offsets | MKT §6 L222-L224 |
| Invocation context content | MKT §9 L392; FPC §3 L50 |
| Immutable IDs come from authority | MKT §9 L281 |
| Scope-neutral tenant templates | MKT §9 L320 |
| Creation-time encryption profile; new bucket and copy | MKT §9 L483-L485; CPD §4 L151; COV §4 L111 |
| Kernel accepts authz results only with matching scope/generation | CPD §4 L158 |
| CP-019 derives namespace context from authenticated authority | CPD §4 L159 |
| Configuration presence semantics; exact-number string encoding | PCFG §2 L28, L50 |
| Namespace provider selection is configuration, not a service instance | PCFG §3 L54 |
| Generic PATCH cannot change encryption contract | PCFG §4 L97 |
| Profiles are proposed greenfield contracts | CHECK L145, L154 |
| All eight transform combinations in M1 | COV §2 L45 |
| Namespace creation with immutable profile; no trust-class PATCH | COV §9 L219 |
| Trust classes; immutability; control-context fields; capability advertisement | CONF §1.2 L46-L56 |
| Carry profile identity through scheduling, envelopes, telemetry, restore; reserve extension context | CONF §1.3 L71-L74 |
| Baseline raw storage never labelled confidential | CONF §1 L19 |
| Random opaque chunk identifiers | CONF §5.2 L202 |
| Confidential namespace stays unavailable until dependencies pass | CONF §15.1 L615 |
| Trust-class change needs a new namespace; no cross-namespace COPY | CONF §15.3 L633 |
| Baseline must provide immutable profile mechanism and versioned context for C1 | CONF §14 C1 L535 |
| Namespace ownership of future AI records; profile carried through new APIs | FUTURE-AI-DATA-CENTER-PLAN §3 L42, L51 |
| Cache entry identity binds namespace and generation | FPC §5 L90 |
| Random IDs and optional DB filtering are not ownership checks | MVP §6 L413 |
| Runtime isolation: confined tenant code; no cross-namespace content or authentication-result reuse | MVP §6 L420 |
| Lock-enabled bucket creation and Object Lock operations | MVP §7 L540 |
| One writer owner per fully scoped object; unrelated namespaces independent | MVP §18 L1303 |
| Gates required before an MVP stores customer data | MVP §18 L1364 |
| BlueField must own or access disks without a host storage service; M0 stop/go | MVP §1 L48; §21 L1582 |
| Combined single-DPU development on BF3 and BF4 mandatory in M1 | MVP §21 L1580 |
| Production accelerated profile: no silent TCP fallback for inter-DPU bulk transfers | MVP §4 L296 |
| Record AAD covers format, domain, length and chunk identity | MVP §10 L639 |
| Opaque handles grant only their operation, scope and lifetime; narrowed to exact versions/ranges | MKT §5 L184; MKT §14 L673 |
| Multipart ETag is not a content hash | MKT §7 L263 |
| Trusted provider API shares namespace/profile context conventions | MKT §9 L418 |
| Authority validates endpoint, credential scope, expiry and verifier before deriving context | MKT §9 L423 |
| Tenant/bucket configuration cannot promote code to provider authority | CPD §1 L53 |
| AuthenticationProvider result content | CPD §2 L83 |
| A qualified trusted process may serve multiple namespaces via enforced request contexts | CPD §4 L145 |
| Approved per-bucket key-authority/profile references | CPD §4 L162 |
| Configuration APIs never make transforms mandatory | PCFG §1 L17 |
| Management idempotency bound to actor scope, target, operation and body | ADMIN §3 L100 |
| No cross-namespace dataset clone references | COV §6 L164 |
| Per-namespace policy, shared fleets per security class | CONF preamble L5 |
| Confidential failure never falls back to the baseline trust model | CONF §1 L15 |
| Private logical resources for both trust classes | CONF §1.2 L50 |
| Customer-trusted freshness authority anchors epochs and generations | CONF §8 L330 |
| Namespace-separation conformance, stale pooled request context | CONF §13.2 L499 |
| C1 entry, handoff contents and exit tests | CONF §14 C1 L533-L539 |
| No automatic downgrade or post-cutover rollback into an ordinary namespace | CONF §14 C6 L589 |
| Unsupported features under a stronger profile fail explicitly; raw storage never labelled confidential | FUTURE-FEATURES §Shared requirements L208 |
| Three claim types kept separate (hardware-measured, administrator-authorized, runtime observations) | MVP §3 L262 |
| Card identity key created on first enabled core startup (activation), not by a dormant preload | MVP §15 L1017 |
| Retention defaults applied at publication; protection checked through one concurrency protocol | MVP §7 L550 |
| Persisted quorum-backed time policy | MVP §7 L552 |
| Prefix-policy changes have a committed generation | MVP §7 L566 |
| Required-receipt set and pipeline generation recorded in the release decision | MKT §6 L226 |
| Writing to another bucket needs a separate bounded destination grant | MKT §4 L151 |
| Core upgrade plans reuse the bounded artifact-upload machinery (`artifact_kind=core`) | ADMIN §1.1 L38 |
| Node and console endpoints advertise distinct authority scopes | ADMIN §1.3 L68; DIST §6 L147 |
| Signed key-policy records carry a policy generation | MVP §10 L728 |
| Instance generations in ingress desired state; fence identity and placement epoch on failure | MVP §12 L856; §17 L1201 |
| Backup and metadata encryption are separately selected provider/profile capabilities | MVP §10 L649 |
| Colocated production KMS is a separate, explicitly weaker trust-boundary profile | MVP §10 L682 |
| Shared domain types and schemas packaged separately from runtime and adapters (why `ArtifactDigest` lives at L0, §3.7b) | MVP §4 L343 |
| A digest identifies bytes; exact release by digest; final whole-artifact digest validated (§3.7b) | DIST §2 L37; DIST §4 L113, L117 |
| Deterministic CBOR and COSE_Sign1 for signed objects; one strict L1 crate; libraries confined; independent goldens; floats refused; fuzzing (§3.16b, [PROPOSED]) | RFC 8949 §4.2.1; RFC 9052 §4.2, §4.4; RFC 9053 §2.1; RFC 9360 §2; `PLANS/implementation/notes/WP-M0-17-cbor-cose-qualification.md` §4 and §7 (nv-stx review of #80, R1-R7) |
| `ArtifactKind` declared for L1 carriers (§3.7c, [PROPOSED]) | SEAM-19 §3.14 and OD-DEP-09 (the kind set); SEAM-01 §3.3 (L1 may depend only on L0); §3.7b precedent; nv-stx owner ruling D-A, 2 November 2026 (`PLANS/implementation/notes/WP-D1-03-task2-slice3-plan-request.md` §2) |
| `ProviderAttachment`: core keeps at most an opaque, provider-owned field for versioning, lifecycle and Object Lock (§3.13d, [PROPOSED]) | Operator directives of 3 November 2026 ("object versioning and lifecycle are plugins"; Object Lock moves to the plugin with versioning), relayed by the XO; D37 plan §5a (`PLANS/implementation/notes/D37-versioning-lock-ec-plugin-split-plan.md`, #545) |
| A PUT's `InternalGenerationId` is issued by the nv-stx-lb kernel when it authorizes the PUT; storage adopts it and mints for every other publication (§2, §3.2, §3.4, [PROPOSED]); the issuer of a fresh generation is a seam reading, the freshness itself is [ARCH] | XO ruling X7 (a), 4 November 2026; MVP §6 L494 (names no issuer); SEAM-14 0.16 §3.15 |
| `AuditEventId` 0x00A3 is also issued by the storage kernel's audit admission (§3.2 single-kind row, 0.36); the lb gains nothing | SEAM-18 0.15 §3.7; X10 rulings of 5 November 2026 (nv-stx, SEAM-02 owner) |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-02/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft |
| 0.1 | 31 October 2026 | Adversarial verification (still draft 0.1): corrected over-stated [ARCH] claims (KMS `none` path, RequestContext exclusions, separate-property citation, production profile citations), added record AAD logical length and representation tags, writer-fence owner/session, encryption-profile reuse rule (INV-DM-38), no per-namespace infrastructure (INV-DM-39), TEL/ADM ID ranges, honest fsp01 stage limits, OD-DM-16..OD-DM-20 (including cross-seam conflicts with SEAM-01, SEAM-04, SEAM-15, SEAM-18, SEAM-21), and missing architecture coverage |
| 0.1 | 31 October 2026 | Cross-seam audit fixes (still draft 0.1; no ID renumbered): ID-kind registry reconciled with SEAM-03/05/06/11/12/13/14/16/17/18/21/22/23/24/25 (CON, AUZ, ID, NET, KEY, KMS, BAK, BIL ranges; MGT, MD, IO, LK, TOP kinds; unique prefixes and type names; `DestinationGrantId`/`EgressGrantId` split); `AuthorityScope::Console` and token authority 3; token kind 7 and per-kind sealing rings (OD-DM-08); LK, KEY, EXT, TOP and ID generations, `LockGeneration` retired, `WriterFenceRef`; `ServerName`/`ServerId`; `ClaimClass`; kernel-only minting (OD-DM-17 (a)); restore enters `Restoring` at promotion, DR `Unavailable → Restoring`, KMS key-domain effects; AAD kinds 1-2 retired (OD-DM-19 closed); struct-code registry (§3.16a) and capability `compact_code`; CommitId permit owner; INV-DM-40, CT-DM-26 |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: ID kinds 0x001C `UpgradeId` and 0x00F1 `IngressMemberId` retired (codes kept); TOP kinds `SiteId`, `PowerDomainId`, `DependencyId`, `InstanceId` (0x0028-0x002B) with `InstanceRef` and MD `MetadataDeploymentId` (0x002C) added, OD-DM-05 moved to the OD-TOP-24 (c) default; mint allowlist reopened in OD-DM-17 (kernel all kinds, verifier 0x0019/0x00E0-0x00EF, console 0x00C0-0x00CF, never metadata/CP-019) in §3.2, §3.18, INV-DM-32, CT-DM-12, with issuers of 0x0021/0x0022 and BIL rows changed to the kernel; crate edge `nv-stx-types` → `nv-stx-errors` adopted (`seams-consumed = ["SEAM-20"]`, OD-ERR-01 (a)), crate-edge part of OD-DM-17 closed; §6 table now lists SEAM-20 §3.6 registered `DM_*` codes, kinds and retry classes and leaves rendering to SEAM-20; `ServiceRole` given explicit codes and `Frontend` = 10; §3.7a platform types `ResourceOwnerRef`/`ClockQualityObservation` (SEAM-01 OD-WS-20 (b)) and DM-CBE `i64`; ADM, TEL, AUZ and KMS generations added to §3.8; struct-code block 0x14xx for SEAM-14, representation code 0x0203 `aes-256-gcm-seg-v1`, profile `kms-custody-colocated-production`; `FinalValidationPermit` ownership corrected to SEAM-08 (OD-RPC-17); CP-023 moved to a process-mode provider row; LK fence state `promoting{restore_id}`; OD-DM-08 SEAM-06 lock-token note updated; OD-DM-20 records all of the above |
| 0.1 | 31 October 2026 | Cross-seam adjudication: §3.15 adds `suspension_reason: Option<NamespaceSuspensionReason>` (`Operator` = 1, `DrFenced` = 2; DM-CBE 2-byte variant code, 0 invalid) to the namespace lifecycle record. It adds the DR-fence transition (`Unavailable`/`Active`/`Suspended` (`operator`) → `Suspended` (`dr_fenced`)) that SEAM-06 §3.17 and SEAM-24 §3.15.3 rely on, and `reactivate` and restore promotion are refused while the reason is `dr_fenced`. §3.16 text form; new OD-DM-21 (how `dr_fenced` is left; default: only through delete), INV-DM-41 and CT-DM-27; no ID renumbered |
| 0.1 | 31 October 2026 | Cross-seam adjudication (no ID renumbered): §3.16a notes that the struct-code hex-digit high byte differs from the SEAM-03 `schema_id` and SEAM-20 domain byte, which use the seam number in binary (SEAM-26 = `0x1A`); no struct code changed |
| 0.1 | 31 October 2026 | New §3.7b: `ArtifactDigest` declared in `nv-stx-types::artifact` (SEAM-19 semantics and text form `"sha256:"` + 64 lowercase hex; DM-CBE 32 raw bytes), re-exported by `nv-stx-package`, the one artifact/release digest type (SEAM-16, SEAM-24, SEAM-26, SEAM-13 use it); §1, §3.10 `ProviderRef` comment, §3.16, §3.18 module `artifact`, CT-DM-22 extended, CT-DM-28 added (numbered 28 because CT-DM-27 is the suspension-reason test of the same round), §11, §13, §14 |
| 0.1 | 31 October 2026 | Cross-seam adjudication (no ID renumbered): `EndpointBinding { endpoint: EndpointId, generation: EndpointGeneration }` declared in §3.13 and listed in the §3.18 `context` module; it is the only type of that name (SEAM-07's per-alias projection is `EndpointAliasBinding`, SEAM-09's lease peer is `AdmittedPeer`); context encoding unchanged (16 + 8 bytes) |
| 0.1 | 31 October 2026 | Cross-seam adjudication (no ID renumbered): OD-DM-17 (c) allowlist corrected to the issuers. `nv-stx-console` now draws 0x0016, 0x0017, 0x001D, 0x00C0-0x00CF and 0x00E8; `nv-stx-verifier` draws 0x0019 and 0x00E0-0x00E7. Issued-by cells changed for 0x0016, 0x0017, 0x001D and 0x00E0-0x00EF. Edits in §2, §3.2, INV-DM-32, §11 and OD-DM-17 |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: namespace `suspension_reason` and DR fence (`dr_fenced`; OD-DM-21, INV-DM-41, CT-DM-27); `ArtifactDigest` homed in §3.7b (CT-DM-28); `EndpointBinding` declared (§3.13); OD-DM-17 mint allowlist corrected to the §3.2 issuers; SEAM-14 row notes the `PolicyGuardKey`/`PolicyGuardSet` home under SEAM-03 OD-MD-25 (a); §3.16a struct-code vs `schema_id` high-byte note |
| 0.2 | 1 November 2026 | WP-M0-07 slice 1: OD-DM-17 closed, crate edge (a) (SEAM-20 OD-ERR-01 (a), closed the same day) and minting (c), the per-kind allowlist already enforced by SEAM-01 `layers.toml` `[mint]`/`[mint.kinds]` and `check-layers`; SDK part per SEAM-01 OD-WS-06 (a). No type, encoding or ID changed |
| 0.2 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): fsp01 facts in §2, the §3.11 `lz4` row and §9 follow the D26 pin (DOCA 3.5.0098, Ubuntu 24.04.4, glibc 2.39); version unchanged (editorial, no contract change) |
| 0.3 | 1 November 2026 | WP-M0-07 DM slice 2 (types for SEAM-15/-22 CT-KMS-35/-06 and SEAM-11 inventory). §3.2: `TypedId::generate` takes the crate trait `IdEntropy` instead of `rand_core::CryptoRngCore` (`rand_core` 0.6.4 contains `unsafe`, `src/impls.rs` L70/L81, so it is not `[pure]` and the SEAM-01 §3.3 L0 row excludes it) and retries an all-zero draw at most 4 times before `InvalidId`; `define_id!` declares a type alias. §3.16: `ProfileRef`, `TenantScope` and `NamespaceScope` encoding rows; `Option` tag and set-count rules; the decoding-failure rule. §3.18: `rand_core` removed from the crate sketch. §6: `MalformedEncoding` (`DM_MALFORMED_ENCODING`, `payload_invalid`, `no`). Code: `id` (the DM kinds 0x0001, 0x0002, 0x000C, 0x000E, 0x0010, 0x0019, 0x002B, KEY 0x0060-0x0064, KMS 0x0070-0x0076 and ID 0x00E0-0x00E7, each checked against its owning seam's table), `scope`, `topology` (`ServiceRole`, `ServiceInstanceRef`, `InstanceRef`), `generation` (every §3.8 row), `canon` (DM-CBE/1, `StructCode`), `profile`; `schemas/records/dm/struct-codes.v1.json`; golden fixtures. No existing code, kind or encoding changed |
| 0.4 | 1 November 2026 | WP-M0-07 DM slice 3b (lane nv-stx; slice 3a, the generated ID registry, implemented 0.3 as written). Three [PROPOSED] details filled and one registry row: §3.9 `HardwareClass` syntax, a name type `[a-z0-9][a-z0-9._-]{0,62}` that admits qualified SKU/BSP/vendor-pin class names (values stay SEAM-11/SEAM-26 qualification's; SEAM-13 and SEAM-26 owners notified); §3.7 `ClaimClass` text form `hardware_measured`/`administrator_authorized`/`runtime_observed`, the spelling SEAM-18, SEAM-17 and SEAM-10 already use (SEAM-10 0.2 S23); §3.16a records SEAM-15's `0x1502` `KeyTransportReport v1` (assigned by SEAM-15 0.3 under owner-assigns); §6 names `schemas/errors/dm.v1.toml` (domain 0x02) as the registration of its codes and `From<DomainError>` as an exhaustive mapping. No existing code, kind or encoding changed |
| 0.5 | 1 November 2026 | WP-M0-07 Gate A pass (lane nv-stx; M0 stage plan Gate A table, D20): OD-DM-05 (c) closed together with SEAM-11 OD-TOP-24 (c) (SEAM-11 0.2); OD-DM-20 (a) closed, enforced by `id-kinds.v1.json`, `dm-registry` and CT-DM-26. OD-DM-08 stays open: its default leaves the key custody for console-scoped tokens (`authority_scope` 3), and for node-scoped tokens before a cluster ring exists, to settle with SEAM-13, SEAM-17 and SEAM-23, and no neighbour row carries that remainder. Each row keeps its default text as the record. No type, code or encoding changed |
| 0.6 | 1 November 2026 | XO ruling on OD-DM-08 (lane nv-stx; WP-M0-07 Gate A): the custody 0.5 left open (console-scoped tokens, and node-scoped tokens on a node with no cluster ring yet) is split out as SEAM-13 OD-ID-25 (SEAM-13 0.4), owned with SEAM-17 and SEAM-23 and decided at Gate B, and OD-DM-08 closes at (d). §3.14 points to OD-ID-25. With OD-DM-05, -17 and -20, every SEAM-02 Gate A decision is now closed. No type, code or encoding changed |
| 0.7 | 1 November 2026 | Policy guard keys (lane nv-stx, WP-M0-07; the XO's order; SEAM-03 OD-MD-25 closed (a) with nv-stx5, the SEAM-03 owner lane, on #220). New §3.13b [PROPOSED]: `PolicyGuardKey` (variant codes `0x0001`-`0x000A`, one per SEAM-14 §3.12 kind except `ObjectSecurity`, which the head guard covers; the namespace is the transaction's) and `PolicyGuardSet` (sorted `(key, generation)` pairs, one generation per key, non-zero generations, at most 1,024 pairs), declared in `nv-stx-types` module `guard` with their DM-CBE form; §3.16 encoding row; §3.18 `guard` module. SEAM-14 keeps kinds, semantics, stripe function and digest; `nv-stx-auth::guard` re-exports (SEAM-14 0.4); SEAM-03 0.4 records the closure. Also implements §3.3 `FolderPrefix` (0-1,024 bytes of UTF-8, raw bytes, redacted `Debug`, no `Display`), which `Folder` carries. No existing type, code or encoding changed |
| 0.8 | 2 November 2026 | §3.14 allocates `token_kind` 8 "read plan (MD)" for the SEAM-03 §3.16 `ReadPlanToken` (lane nv-stx5, WP-M0-11 task 7; owner ruling of 1 November 2026 by lane nv-stx; SEAM-03 0.5 defines the payload). Sealed and opened inside CP-019 with the `cp019-token-root` ring like kind 1; the envelope always sets has-bucket. Reserved kinds become 9-255. The §3.18 `token` row and the §11 MD row name kind 8. §3.18 gains the `processing` module, which hosts SEAM-16's `ReleaseState` under OD-EXT-02's recommended default (a) without closing it. No existing kind, field or encoding changed |
| 0.9 | 2 November 2026 | Follow-ups from the #180 retro-gate review and the DM slice 4 plan (lane nv-stx, WP-M0-07; XO order of 2 November 2026). 0.8 is #254's (token kind 8). **§6:** the `DM_OWNERSHIP` and `DM_TOMBSTONED` messages become neutral ("Access denied.", "The resource does not exist."), so neither discloses foreign scope, existence elsewhere or deletion; names, ordinals, kinds and `message_id`s are unchanged. **§3.4:** `PublicVersionSelector::Id` carries a `VersionToken` (was `PublicVersionId`, which let `Id(Null)` duplicate `Null`); DM-CBE variant codes for `VersionKind`, `PublicVersionId` and `PublicVersionSelector`. **New §3.13c:** `ActionId`, the SEAM-14 §3.9 action identifier hosted here for SEAM-03's metadata crate (grammar, 128-byte bound, `NameKind::ActionId` → `DM_INVALID_NAME`, DM-CBE length-prefixed form); SEAM-14 0.5 re-exports it. **§3.16** and **§3.18:** rows for both. **CT-DM-26** now states the printable-line rule the generator enforces. **Header L13:** says which listed files exist. **Added:** INV-DM-42, CT-DM-29. The selector change is a source-level change with no stored encoding before 0.9 (the type had no DM-CBE form), so no stored byte changes |
| 0.10 | 2 November 2026 | DM slice 5 (lane nv-stx, WP-M0-07; XO order of 2 November 2026), for SEAM-03 §3.16 `PolicyStateAnswer.bucket` (nv-stx5, #261/#274). §3.13 declared `BucketContext` with parts nothing defined; this version defines them. **§3.10:** `ProviderRef { package, release, release_digest }`, which drops the comment's "provider id" because the selection kind implies the contract family (SEAM-16 §3.19.5); `CodecSelection` and `DedupSelection`, with the code sets each admits from §3.11. **§3.13:** `BucketEncryptionSummary` and `EncryptionSummary`, a projection with no provider, settings or key fields, whose suite is a payload suite only (`0x0203` refused); the DM-CBE order of `BucketContext` and its parts; the size row corrected from "~110" to 70-210 bytes. **§3.16:** encoding rows for `ReprTag`, `Selection<T>` (`0x0001`/`0x0002`), `ProviderRef`, the selections and the context; a JSON row for `ProviderRef`. **§3.18:** module rows. **Added:** INV-DM-43, CT-DM-30. Code: `nv-stx-types` modules `repr` (`ReprTag`), `profile` (the selections) and `context` (`BucketContext`); DM-CBE only. The JSON/serde forms follow the OpenAPI component (`dm.v1.json`) when a route needs them. No existing type, code or encoding changed |
| 0.11 | 2 November 2026 | LZ4 representation versions (lane nv-stx, WP-M0-07; owner ruling to nv-stx6 on #277; XO queue item 3), with SEAM-04 0.8. **§3.11:** the `0x0102` `lz4` row fixes the form per version: 1 block; 2 frame without checksums (FLG `0x68`, BD `0x40`, 64 KiB independent blocks, content size, no dictionary); 3 frame with block and content checksums (FLG `0x7C`). Any other version, or a frame whose descriptor differs from its version's, is refused. SEAM-10 OD-FFI-15 now only picks which version the DOCA path accepts. **New file:** `schemas/records/dm/representation-codes.v1.json`, the registry §3.11 has named since 0.1, with every row (header L13 updated). **INV-DM-43** gains the lz4 version check; **CT-DM-31** added. Code: `nv-stx-types::repr` LZ4 version constants and the version check in `is_selectable_codec`. No record existed with an lz4 version before this: CP-010 is decode-only until these rows merge (#277). No other code, type or encoding changed |
| 0.12 | 2 November 2026 | D35 `HostClass` (lane nv-stx3, WP-M0-14 task 5 generic-host row; owner ruling of 2 November 2026 by lane nv-stx closing SEAM-11 OD-TOP-26 as (a) refined: the class on a separate optional field, never a `DpuClass` member). §3.7 adds `HostClass` [PROPOSED] with the two SEAM-19 §3.28.1 host classes, `FromStr`/`Display` equal to SEAM-19's strings, no binary code; `nv-stx-types` `topology::HostClass` with a test that parses SEAM-19 §3.28.1's list. §3.18 `topology` row and the §11 SEAM-11 and SEAM-19 rows name it. Drafted as 0.10 and renumbered twice, after #289 took 0.10 and #296 (LZ4 registry) took 0.11. No existing type, kind, code or encoding changed |
| 0.13 | 2 November 2026 | Deterministic CBOR adoption (lane nv-stx7, WP-M0-17 follow-up; XO order of 2 November 2026), under nv-stx's review of #80 (option A, conditions R1-R7). Renumbered from 0.11 after #296 (lz4, 0.11) and from 0.12 after #299 (`HostClass`, 0.12) landed first; IDs chosen clear of it (CT-DM-31 is #296's). **New §3.16b** [PROPOSED]: the profile `nvstx-dcbor-v1` (encoder E1-E4; strict decoder D1-D6 in order, with named refusal classes; caps 4096 for decisions and at most 65536; depth 16) and its COSE_Sign1 subset (untagged; protected `alg` ES256/ES384 with optional text `content type` and RFC 9360 `x5chain`; empty unprotected header; embedded strict payload; fixed-length `r \|\| s` signatures, DER refused; verification order with the payload decoded last). It is the one home of the contract (R2); SEAM-13, -19 and -23 cite it when their payloads adopt it. **Owning crates:** `nv-stx-dcbor` (L1, SEAM-01 0.17), the only first-party user of `ciborium`/`coset` (R1, R3). **Added:** INV-DM-44, INV-DM-45, CT-DM-32, CT-DM-33; §11 SEAM-01 row; §14 row. Code: crate `nv-stx-dcbor`; oracle `tools/fixture-ref/dcbor_ref.py` (hand-encoder, R6) and its vectors; fuzz targets `dcbor-decode` and `cose-sign1-parse` (R7). `nv-stx-types` changes only `SEAM_VERSION`. No existing type, code or encoding changed |
| 0.15 | 2 November 2026 | `ArtifactKind` home (lane nv-stx4, WP-D1-03 task 2 slice 3a; nv-stx owner ruling D-A of 2 November 2026). Numbered 0.15 because nv-stx's WP-D0-13 S1 holds 0.14; whichever lands second renumbers. **New §3.7c** [PROPOSED]: SEAM-19's `ArtifactKind` (OD-DEP-09) declared in `nv-stx-types::artifact` for the L1 crate `nv-stx-mgmt-api` (SEAM-17 §3.15 `UpgradePlanRequest`), on the §3.7b precedent. Its ten kebab-case text/JSON values are exactly those `nv-stx-package` has carried since SEAM-19 0.4; unknown values are refused; no DM-CBE form. `nv-stx-package` re-exports it. SEAM-19 keeps the meaning, the set and OD-DEP-09; its pointer line is added in SEAM-19 0.19 (nv-stx's ruling: no SEAM-19 bump here, so the artifact goldens' stamps do not churn). **Added:** CT-DM-34; §3.18 `artifact` row; §11 SEAM-17 and SEAM-19 rows; §14 row. No existing type, code or encoding changed |
| 0.16 | 2 November 2026 | D36 WP-D0-13 S1 (lane nv-stx, owner). Drafted as 0.14 and renumbered 0.16 after nv-stx4's 0.15 (#359) landed first: the first code of §3.3, §3.4, §3.6, §3.8 and §3.13, the commit/IO side nv-stx5's #334 S1 waits on. **§3.3:** the `ObjectKey` row names its refusals: empty is `InvalidName { kind: NameKind::ObjectKey }` (`DM_INVALID_NAME`), the one rule the text lacked; over 1,024 bytes `KeyTooLong`; invalid UTF-8 `InvalidUtf8`. `NameKind` gains `ObjectKey`. **Code** (implementing the text as written): `ObjectKey`; `DomainError` gains the §6 variants `KeyTooLong`, `InvalidUtf8` and `ContextWidening` (codes already registered in `dm.v1.toml`); `ObjectIdentity`, `ObjectVersionIdentity`, `ResolvedVersion`, `LogicalLength`; `PrincipalKind`, `PrincipalHome`, `AuthorityScope`, `PrincipalContext`; `TrustClass`, `NamespaceProfileRef`; `WriterFenceRef`; the §3.13 `RequestContext` and its field types, with constructors behind `mint-context` (kernel only). `ContextClaim` and the DM-CBE context encoding follow in a later slice. No encoding, code value, INV, CT or OD changed |
| 0.17 | 2 November 2026 | D35.2 slice 1 (drafted by lane nv-stx7, SEAM-15/-22 owner; reviewer nv-stx, SEAM-02 owner). §3.12 profile registry gains `kms-custody-dedicated-host` (key-custody; SEAM-22 §3.25.1; reported only in SEAM-15 `KeyTransportReport v2` with `separation = host`). `schemas/records/dm/struct-codes.v1.json`: struct `0x1502` now names "KeyTransportReport v1, v2"; the v2 encoding itself is SEAM-15's (§3.19, 0.13). No ID kind, encoding, INV, CT or OD changed. `SEAM_VERSION` 0.17 in `nv-stx-types` and `nv-stx-dcbor` |
| 0.19 | 3 November 2026 | OD-DM-17 allowlist gains `services/nv-stx-agent` for 0x0010 `NodeId` only (nv-stx ruling, 3 November 2026; drafted by lane nv-stx3 with SEAM-01 0.29, HELD for nv-stx). The §3.2 "Issued by" column already names nv-stx-agent at activation (SEAM-13 §3.5), but no `[mint]` grant let it draw the bytes. Edited: the allowlist sentence under the ID-kind registry, the `TypedId::generate` sketch comment, and the nv-stx-agent row of the services table. Enforced by SEAM-01 `layers.toml` `[mint]`/`[mint.kinds]` and CT-WS-23 (`ct_ws_23_agent_mints_node_id_only`). No ID kind, encoding, INV, CT or OD changed. `SEAM_VERSION` 0.19 in `nv-stx-types` and `nv-stx-dcbor` |
| 0.20 | 3 November 2026 | WP-D0-13 S2b-2 prep B2 (lane nv-stx, SEAM-02 owner and WP-D0-13 owner; drafted as 0.18, renumbered 0.20 after 0.19 (#448) merged first: numbers follow merge order). §3.2: the `Generation` row names the kernel minter. `nv-stx-kernel::ids::mint` (feature `object`) mints exactly the kinds whose "Issued by" cell in the §3.2 table names the kernel (20 kinds today, from `BucketId` 0x0003 to `MetadataDeploymentId` 0x002C, 0x0009 included). A kernel test parses this table and requires the minter's sealed set to equal that list, so a new kernel-issued row and the minter change together, and a kind with another issuer (`NodeId`, `PrincipalId`, `ConsoleId`, …) cannot be minted through it. It uses an `IdEntropy` supplied by the caller (production: the OS CSPRNG, implemented once in nv-stx-storage; deterministic sources in tests only). The 0x0009 `SegmentId` issuer cell now says how CP-014, which holds no `mint-ids` grant (OD-DM-17 (c)), gets its IDs: through its SEAM-04 `SegmentIdSource`, wired by nv-stx-storage over the kernel minter. No ID kind, prefix, encoding, mint grant, INV, CT or OD changed; INV-DM-24 and INV-DM-32 unchanged; consistent with 0.19 (the agent mints 0x0010 `NodeId`, which is not kernel-issued). `SEAM_VERSION` 0.20 in `nv-stx-types` and `nv-stx-dcbor` |
| 0.21 | 3 November 2026 | `DeploymentRole` home (drafted by lane nv-stx8 at the SEAM-11 owner nv-stx3's request; numbered 0.21 after #448 (0.19) and #450 (0.20) merged; XO order of 3 November 2026; D36 WP-D0-16 P4 prerequisite; HELD; reviewers nv-stx (SEAM-02 owner) and nv-stx3 (SEAM-11 owner)). §3.7 declares SEAM-11's `DeploymentRole`: `#[non_exhaustive]`, `#[repr(u8)]`, codes 1-11, with SEAM-11 §3.8 owning the meaning, codes and text forms. It is declared in L0 because L2 `nv-stx-net` needs it and cannot depend on `nv-stx-topology`, which already depends on `nv-stx-net`. §3.18 `topology` module row; §11 SEAM-11 row. No ID kind, encoding, INV, CT or OD changed (SEAM-11 0.5 adds INV-TOP-51 and CT-TOP-56). `SEAM_VERSION` 0.21 in `nv-stx-types` and `nv-stx-dcbor`; the `schemas/records/dm/*` and `schemas/errors/dm.v1.toml` headers at 0.21 |
| 0.22 | 3 November 2026 | D36 D4a, the DM half of the SEAM-14 scoped capability (lane nv-stx7, routed by the XO on 3 November 2026; HELD; reviewer nv-stx, the SEAM-02 owner, whose two asks are in this change; consumer nv-stx8 through D4b). §3.13: `CapabilityBinding` is kernel-built (`new` behind `mint-ids`, a `check-layers` kernel-only constructor) and has no decoder; the decoder yields `CapabilityBindingClaim` (plain values), which a holder compares and never converts. §3.16: DM-CBE rows for `ServiceInstanceRef`, `InstanceRef`, `AdmissionRef`, `OperationCode`, `ExtensionContext` (count 0 only in this version), `ObjectVersionIdentity` (encode only) and `CapabilityBinding`/`CapabilityBindingClaim`. §3.16a: the first individual DM struct code, `0x0201` `CapabilityBinding v1`; the reserved row narrows to `0x0202`-`0x02FF`. INV-DM-32 and CT-DM-12 name `CapabilityBinding`. **Added:** CT-DM-35 (oracle `tools/fixture-ref/dm_capability_binding_ref.py`). No ID kind, existing encoding, OD or [ARCH] statement changed. `SEAM_VERSION` 0.22 in `nv-stx-types` and `nv-stx-dcbor`; DM schema headers at 0.22 |
| 0.23 | 3 November 2026 | The kernel issues 0x00D6 `ScopedCapabilityId` (lane nv-stx7; XO ruling of 3 November 2026: for a `Dispatch` the nv-stx-lb kernel draws the ID through the kernel minter when it authorizes, SEAM-14 0.12 §3.15; HELD; reviewer nv-stx, kernel and SEAM-02 owner). §3.2 gains a single-kind row for 0x00D6 whose "Issued by" names the kernel, so the kernel minter's oracle (`nv-stx-kernel::ids`, which reads single-kind rows only) sees it; SEAM-14 still allocates and specifies the kind, and the AUZ range row keeps naming it (CT-DM-26 requires the mention for another seam's code). `nv-stx-kernel::ids::mint` gains `ScopedCapabilityKind` (21 kernel-issued kinds). No new ID kind, prefix, encoding, mint grant, INV, CT or OD. `SEAM_VERSION` 0.23 in `nv-stx-types` and `nv-stx-dcbor`; DM schema headers at 0.23 |
| 0.24 | 3 November 2026 | D36 X6 (lane nv-stx, owner), stacked on 0.23 (#510), in the SEAM-02 queue order the XO set (#498 at 0.22, #510 at 0.23, this at 0.24). **§3.13:** the `ContextClaim` v1 bytes. Struct code `0x0202` (§3.16a, `struct-codes.v1.json`); the schema version is `claim_version` 1; the 16 fields follow `RequestContext` order; there is no `deadline` (the receiver uses the SEAM-08 envelope budget). Decoding yields only plain values (`ContextClaim`, `ObjectTargetClaim`, `ResolvedVersionClaim`), never a context, `ResolvedVersion` or `ObjectVersionIdentity` (the INV-DM-32 text is extended). An object without a bucket, an inconsistent `Resolved` target, any extension entry and every unlisted enum code are refused. **§3.16:** DM-CBE rows for `EndpointBinding`, `NamespaceProfileRef`, `PrincipalContext`, `WriterFenceRef`, `FencingRef`, `ResolvedVersionClaim`, and the enum codes this version assigns (`TrustClass`, `PrincipalKind`, `PrincipalHome`, `AuthorityScope`, `AccessClass`, `ObjectTargetClaim`). **CT-DM-13** gains its encoding half, with vectors from the independent oracle `tools/fixture-ref/dm_context_claim.py`. **CT-DM-26** (nv-stx7's F3 in the #510 review): the checks for another seam's kind (the `prefix`, the `0x.... `Name`` pair, the retired row) now search only §3.2, so a changelog mention no longer satisfies them. No new INV, CT or OD. Two INV texts are extended to cover the new forms: INV-DM-32 (no decoder yields a context or a `ResolvedVersion`) and INV-DM-42 (one encoding per value for the 0.24 enums and `ResolvedVersionClaim`; nv-stx7's #534 review A1/A2). No existing encoding, code or ID kind changed. `SEAM_VERSION` 0.24 in `nv-stx-types` and `nv-stx-dcbor`; DM schema headers at 0.24 |
| 0.26 | 3 November 2026 | D37 step 2a (lane nv-stx, owner; HELD; drafted as 0.25 and renumbered 0.26 per the XO's ruling, since nv-stx7's MintToken #560 keeps 0.25), from the operator directives of 3 November 2026 (versioning, lifecycle and Object Lock are plugin concerns; core keeps at most an opaque provider-owned field) and the XO's correction of #512. **§3.13d (new):** `ProviderAttachment { provider: ProviderRef, schema: NonZeroU16, bytes: 1..=1,024 }`, module `attachment`: opaque to core, routed on `provider` only, absence means no provider. **§3.16:** its DM-CBE row (struct code `0x0203` v1, at most 1,096 bytes). **§3.16a:** `0x0203` assigned; the reserved range now starts at `0x0204` (`struct-codes.v1.json`). **§3.18:** module `attachment`. New INV-DM-46 and CT-DM-36 (oracle `tools/fixture-ref/dm_provider_attachment_ref.py`, vectors `tests/vectors/provider-attachment-v1.txt`). §14 trace row. First holder: SEAM-03 ObjectVersion field 64 (R5, SEAM-03 0.20). No existing encoding, code or ID kind changed. `SEAM_VERSION` 0.26 in `nv-stx-types` and `nv-stx-dcbor`; DM schema headers at 0.26 |
| 0.27 | 4 November 2026 | The structural mint seal (lane nv-stx7; HELD; reviewer nv-stx, SEAM-02 and SEAM-01 owner, whose decision of 3 November 2026 set its shape; XO routing 06:4x). Drafted as 0.25 on 0.24 (#534). The XO ruled that it keeps 0.25 and #554 (D37 step 2a) takes 0.26, but #554 merged first, so this change takes 0.27 and 0.25 is unused.<br>(1) §3.13: the five kernel-only constructors take `&MintToken`, from the new L0 crate `nv-stx-mint-seal`, whose edge SEAM-01 confines to `nv-stx-types` and `nv-stx-kernel`. Plus the source rules (no other crate names the token; types re-exports only the type; the kernel exposes no token). `TypedId::generate` is stated as not token-sealed.<br>(2) §3.18: the new dependency.<br>(3) INV-DM-32 and CT-DM-12 texts extended.<br>(4) §11 SEAM-01 row.<br>No encoding, code, ID kind or INV/CT/OD ID added or renumbered. `SEAM_VERSION` 0.27 in `nv-stx-types` and `nv-stx-dcbor`; DM schema headers at 0.27. With SEAM-01 0.46 |
| 0.28 | 4 November 2026 | X7, the PUT generation issuer (lane nv-stx, owner; XO ruling X7 (a) with conditions, 4 November 2026; plan `PLANS/implementation/notes/D36-X7-put-generation-contract-plan.md`; one contract PR with SEAM-05 0.5, SEAM-08 0.10 and SEAM-14 0.16; HELD). Rebased onto 0.27 (nv-stx7's `MintToken` seal, #560), which landed first. **Why:** the SEAM-14 PUT token binds a generation, so the generation must exist when the nv-stx-lb kernel mints the token, before the `Dispatch`. **Change:** §3.2 0x0004 "Issued by" becomes "Kernel: the nv-stx-lb kernel when it authorizes a PUT (SEAM-14 §3.15); the storage kernel at candidate creation for every other publication". The cell still names the kernel, so `nv-stx-kernel::ids` keeps `InternalGenerationKind` in `KERNEL_ISSUED`, and its §3.2 oracle stays the check. §3.4 `InternalGenerationId` "Assigned" follows it. §2: the nv-stx-lb row names the PUT mint; the nv-stx-storage row's "assign a fresh internal generation per publication [ARCH] (MVP §6 L494)" becomes "ensure" one: adopt a PUT's lb-minted, token-bound one and refuse a duplicate, and mint one for every other publication [PROPOSED]. MVP §6 L494 names no issuer, so no [ARCH] content changes; only the actor, a seam reading, moves. §3.2 "Generation" points at the later SEAM-01 kernel-feature split that lets nv-stx-lb call the minter (an `ids` feature and an lb `IdEntropy`); this row's "feature `object`" and "implemented once, in nv-stx-storage" change with that split. §11 SEAM-05 row; §14 trace row. No new ID kind, generation, struct code or encoding. `SEAM_VERSION` 0.28 in `nv-stx-types` and `nv-stx-dcbor`; DM schema headers (`dm.v1.toml`, `id-kinds`, `representation-codes`, `struct-codes`) at 0.28, with the generated `dm.rs` line 1 and `id_kinds.rs` lines 1-2 |
| 0.29 | 4 November 2026 | The kernel ID-minting split (lane nv-stx, owner; with SEAM-01 0.53; XO ruling of 4 November 2026). Follows 0.28 (the XO's record: 0.27 #560 (merged), 0.28 X7 (#619), on which this change is stacked and whose reconciliation it carries (XO ruling W14); 0.30 #593 follows this). **§3.2 Generation row:** the kernel minter is `nv-stx-kernel::ids::mint::<Issuer, Kind>`, always compiled; `Lb`, `Agent` and `Kms` admit only the kinds whose cell names that service or says "kernel-linked services", and the all-kinds `Storage` exists only under kernel `object` (it was "feature `object`", and the entropy "implemented once, in nv-stx-storage": now each drawing service supplies its own). **§3.2 issuer notes:** a kernel-linked service draws only those kinds, enforced by the issuer type and SEAM-01 `[mint.kernel-kinds]`; 0x0017's former "drawn by the kernel for kernel-linked services" is corrected, since its cell names no kernel (as for the nv-stx-kms KEY and KMS ranges, it becomes kernel-issued only when its cell names the kernel). **INV-DM-32** names the agent's 0x0010 (stale since 0.19), the kernel issuers and their enforcement. **§11** SEAM-01 row. **With X7 (0.28):** the §3.2 Generation row says the lb draws 0x0004 and 0x00D6 as `ids::mint::<Lb, …>` with its own `IdEntropy` (0.28's "It cannot yet … the later SEAM-01 kernel-feature split" sentence is removed), the `Lb` set and the SEAM-01 lb row gain 0x0004, and the "Non-recycling" row gains its exception for 0x0004 (nv-stx7's M1 on #619): CSPRNG uniqueness, SEAM-05 INV-IO-54, SEAM-03 OD-MD-34. No kind, prefix, encoding, code, CT or OD changed. The 0.29 stamps (`SEAM_VERSION` in `nv-stx-types` and `nv-stx-dcbor`, the catalogue, the DM schema headers and the generated `id_kinds.rs` hash lines) are derived from this fragment by `seam-stamp` (SEAM-01 0.57, INV-WS-63) |
| 0.30 | 4 November 2026 | The OD-DM-17 allowlist gives `services/nv-stx-agent` its §3.2 issuer kinds (lane nv-stx3, WP-D0-05 S4a; XO ruling of 4 November 2026 on nv-stx's 0.19 principle; with SEAM-01 0.52; HELD for nv-stx, the owner; numbered 0.30 by the XO: 0.27 (#560) and 0.28 (nv-stx's X7, #619) merged, while 0.29 (nv-stx's kernel-ids split, #614) is held by another PR, so this row follows the 0.28 row). (1) The agent mints 0x000F `PrincipalId` (§3.2 "CP-023 / built-in host"), 0x0010 `NodeId`, 0x0018 `CredentialId`, 0x001B `EnrollmentClaimId` and 0x00D0 `RealmId` (L79, L198 sketch, L296 allowlist), for the node activation claim and the first node administrator (SEAM-14 §3.19, whose library takes these IDs from its caller). (2) 0x0018's "Issued by" cell names the nv-stx-agent management host for the node realm beside AUZ / ID: option (a) of the XO's ruling, which nv-stx's approval confirms or redirects to (b), a kernel issuer row with a minter the agent can reach. The cell never names the kernel, so the kernel minter's set is unchanged (its oracle reads single-kind cells containing "kernel"); SEAM-14 owns `CredentialId`'s meaning and is unchanged. (3) The kernel premise is recorded: `nv-stx-kernel::ids` (feature `object`, kernel-issued kinds only, 0.20) cannot mint for the agent. The agent's other §3.2 kinds, among them `OperationId` 0x0017, `ConsoleBindingId` 0x001A and `DebugGrantId` 0x001E, stay deferred. No encoding, code, prefix or ID kind changed. (4) Converted to the SEAM-01 0.57 fragment form on main 4715f69d: this row is a changelog fragment, and the stamp PR writes the Version row, `SEAM_VERSION` in `nv-stx-types` and `nv-stx-dcbor` and the DM schema headers; this change leaves them at main's values. (5) Rebased onto 0.29 (#614, merged first): `nv-stx-kernel::ids` is now always compiled and draws only kernel-issued kinds, so (3)'s premise holds as "the kernel minter cannot draw these five for the agent", and the §3.2 allowlist sentence says so |
| 0.31 | 5 November 2026 | WP-D0-05 S4c-1 (lane nv-stx3; HELD for nv-stx, the owner; version XO-assigned 5 November 2026; with SEAM-01 0.63, SEAM-12 0.7, SEAM-18 0.11 and SEAM-20 0.26 in one contract PR). Text only; no type, encoding or registry row changes. (1) **§3.2 0x00A0-0x00AF row, "Issued by":** 0x00A3 `AuditEventId` is also issued by nv-stx-agent's J1 host-journal audit writer (SEAM-18 0.10 §3.7, OD-TEL-23 (a), requested by its §13; nv-stx ruling of 5 November 2026: "SEAM-02 0.31 needs the §3.2 issuer cell to name the agent"). SEAM-01 0.63 adds the kind to the agent's `[mint.kinds]` row in the same PR. The kind was already active in `schemas/records/dm/id-kinds.v1.json`; the kernel minter's oracle (CT-WS-65, `each_issuer_set_is_exactly_its_seam_02_rows`) reads single-kind rows only, so the range-row note leaves its issuer sets unchanged. The OD-DM-17 allowlist text names the kind with the agent's other five: the §2 nv-stx-agent row, the §3.2 `mint-ids` doc comment and the §3.2 allowlist paragraph. (2) **§3.2 `Generation` row (P8, nv-stx ruling of 4 November 2026):** records as planned work for S4c-2 that one shared `nv_stx_identity::entropy::OsEntropy` replaces the per-service OS-CSPRNG implementations; the present rule stands until that code lands |
| 0.33 | 5 November 2026 | The resolved target keeps the request's selector, for SEAM-14 0.20 OD-AUZ-34 (a) (lane nv-stx7 drafting; nv-stx, the SEAM-02 owner, ruled Q1 (i), Q2 (A) and T3a on 5 November 2026 and approves; the number is the XO's; 0.32 is nv-stx's seal PR, which touches neither §3.13's `ObjectTarget` nor §3.16's claim, and whichever merges second rebases). **§3.13:** `ObjectTarget::Resolved { selector, version }`; `with_resolved` keeps its signature and carries the `Unresolved` target's own selector over (no caller chooses one); `RequestContext::selector()` returns the request's selector in both arms, never the resolved version's public id. `with_resolved` now refuses, with the concealed `ScopeMismatch` that names no version, a version its selector does not name (`Id(t)` needs `Versioned(t)`, `Null` needs `Null`, `Current` takes the kernel's current resolution; INV-DM-18), with `ContextWidening` checked first and every check before the target is replaced. While it has no production caller it is the one funnel that binds a version, so a second binding path is a seam change; the true reason is logged at the kernel's resolver call site when that lands (owed; `nv-stx-types` has no `tracing`). **§3.16, §5:** the `ObjectTargetClaim` resolved arm is the new code `0x0003` (selector, then `ResolvedVersionClaim`), and `0x0002` is retired (never encoded, refused on decode with `MalformedEncoding`, never reused; INV-DM-42, §6 row); the `object` size cell gains the selector (2 or 18). Retiring a decodable code is an encoding change, so this is a major change under §5, taken with `claim_version` kept at 1 by the owner's ruling: a claim is transport-only (SEAM-08 `Dispatch.context`, never persisted; its only vectors are CT-DM-13's), and a receiving kernel refuses every resolved claim (`revalidate`, `UnsupportedSchema`), so in mixed versions a 0.32 lb never sends a resolved claim, a 0.33 receiver refuses both codes, no pair accepts a claim the other did not, and only the refusal's name changes. **CT-DM-13:** vectors regenerated through `tools/fixture-ref/dm_context_claim.py` (47 cases: the new `ok-resolved-current`, `x-object-target-0004`, and the retired `x-retired-object-target-0002` in its 0.24 layout); the kernel's `ct_dm_09_the_selector_must_name_the_resolved_version` holds the selector rule's DENY and PRESERVE. No ID kind, struct code or generation is added |
| 0.36 | 5 November 2026 | X10a, the kernel issuer of `AuditEventId` (lane nv-stx6; XO assignment and version of 5 November 2026; nv-stx approves as SEAM-02 owner; plan `PLANS/implementation/notes/X10-seam18-0.15-audit-admission-plan.md` §12 item 8; HELD; [PROPOSED]), with SEAM-18 0.15. §3.2 gains a single-kind row for 0x00A3 `AuditEventId`, whose "Issued by" cell names the kernel: the nv-stx-storage kernel's audit admission draws each event's ID when it admits it (SEAM-18 §3.7: T1 `attach`, S1 `admit`). This follows 0x00D6's precedent, because the kernel minter's oracle reads single-kind rows only. The TEL block row keeps the agent's J1 writer (OD-TEL-23 (a)) and points at the new row. The code is `nv-stx-kernel::ids` `KernelIssued`, which gains `AuditEventKind`. The `[mint.kernel-kinds]` rows are unchanged: storage's `"*"` covers the kind, and the lb, agent and kms rows gain nothing. `the_sealed_set_is_exactly_the_kernel_issued_rows_of_seam_02` and `each_issuer_set_is_exactly_its_seam_02_rows` stay green and now assert 0x00A3 on both sides. No new ID kind, prefix or encoding. |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 14 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | §3.2 "Issued by" cells of 0x000F `PrincipalId` and 0x0018 `CredentialId` also name nv-stx-storage (`Storage` issuer marker, CreateTenantPrincipal only, S1.14 task 3 pilot allocation, XO ruling of 7 November 2026), as #1020 built it (lane nv-stx5; SEAM-02 owner's OK). The cells do not name the kernel, so the kernel-issued set is unchanged; clarified in place at 1.0 |
| 1.0 | 8 November 2026 | #1099 (B3, lane nv-stx7; owner lane nv-stx ACKed with additions (a) and (b)): §3.2 the all-zero `InternalGenerationId` stays invalid as an identity everywhere, and its one meaning is the §3.13 token-binding sentinel, mapped by the decoder before `from_bytes`; §3.13 "The unresolved `Current` read": `BoundGeneration { UnresolvedCurrent, Resolved }`, `CapabilityBinding::new_unresolved_read`, `CapabilityBindingClaim::decode_object_read` (GET_OBJECT `ObjectRead` only; zero refused elsewhere), CapBody `0x1402` and `0x0201` bytes unchanged, CT-DM-35's three new vectors, the XO's four security conditions with addition (b) (the pinned generation is `HeadConfirm.internal_generation`; no lb decision cache keyed on the unresolved claim; single use). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | Lane nv-stx3's pilot rows of merged #1103: §3.2 (ConsoleBindingId 0x001A issued by nv-stx-agent). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Operator ruling q78 (lane nv-stx docs row for merged #1627): debugger support removed completely; ID kind 0x001E `db` `DebugGrantId` is retired (the registry JSON already said so) and §3.7c `ArtifactKind` has nine wire values, `debug-tool` retired and refused as unsupported (`DomainError::UnsupportedSchema`, never an unknown value); CT-DM-34 and OD-DM-20 read nine and retired; each item retired in place and never reused. Clarified in place at 1.0 |
| 1.0 | 9 November 2026 | Merged #1632 (WP-D2-04 task 2 slice 1, lane nv-stx6): the §3.2 EXT range row's "Issued by" cell names nv-stx-storage's job coordinator as the issuer of 0x0045 `JobId` (the kernel pilot list `STORAGE_PILOT_ISSUED`). Range rows are not read by the kernel minter's oracle, so no issuer set changes. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1586 (S4.6 slice 1; row by lane nv-stx8, SEAM-02 owner; XO S4.6 ruling D1 (i)): §3.13d notes that the bucket-level versioning state is not a `ProviderAttachment`: it is SEAM-03 BucketRecord `versioning` (1 Unversioned, 2 Enabled, 3 Suspended), written only through the version-lifecycle provider's `admit_change` inside CP-019 `put_bucket_versioning`; bytes unchanged; per-version provider state (slice 2) stays open. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1254 (WP-D1-01 C1a), on main through #1316 (6685fa674): §3.2 0x00A3 `AuditEventId`'s "Issued by" cell and the OD-DM-17 issuer list name `services/nv-stx-console` for its own C1 records, one ID per record through `TypedId::generate` over the OS CSPRNG in the batch of the change (SEAM-01 `[mint.kinds]` row of the console). The kernel-issued sets are unchanged. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1682 (WP-D2-05 task 2 PR-2): the §3.2 AUZ range row's "Issued by" cell names nv-stx-storage as the issuer of 0x00D8 `DestinationGrantId` for a CreateDestinationGrant, never taken from the request (the kernel pilot list `STORAGE_PILOT_ISSUED`, now 0x000F, 0x0018, 0x0045, 0x00D8). Range rows are not read by the kernel minter's oracle, so no issuer set changes. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Daily docs 20261110 (SEAM-02 owner ruling Q3 (a), conditions 1 and 2; code on main through #1848): §3.2 registry rules gain a note that the first `TenantId` 0x0001 / `NamespaceId` 0x0002 pair at cluster bootstrap is drawn by nv-stx-storage's first-tenant driver through the storage bootstrap funnel (kernel feature `bootstrap-mint`, `ids::STORAGE_BOOTSTRAP_ISSUED`, single draw site `bootstrap::draw_first_tenant_ids`); every other tenant and namespace stays CP-023's; operator-chosen IDs are refused. Placed outside the table so the kernel minter's oracle, which reads every single-kind "Issued by" cell naming the kernel, is unchanged. Conditions 3-4 (latch, resume, never-reused) wait for 9b-2b. Clarified in place at 1.0 [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119: §3.12 gains three `CapabilityId` rows, recorded as built (`crates/nv-stx-metadata/src/records/binding_settings.rs`, each tagged "row pending in the daily docs PR"; semantics owner MD, minimum version 1, all [PROPOSED]). `md.lineage` `0x0005`: added with S3.5 slice 2 (#2277, owner ruling 14 November 2026); the SEAM-03 value header's `required_caps` names it exactly when an ObjectVersion body carries field 24 `lineage_ref` (`check_lineage_caps`). `md.cleared_at` `0x0006`: added with S6.23 R-a (#2968, SEAM-03 owner ruling 18 November 2026); `required_caps` names it exactly when an ObjectHead body carries a non-zero field 10 `cleared_at_tso`, so a reader that predates the stamp refuses the head with `MD_UNKNOWN_REQUIRED_CAPABILITY` (`check_cleared_at_caps`). `md.delete-mark` `0x0007`: added with the S6.23 follow-up (#2977, SEAM-03 owner's yes of 18 November 2026); no record's `required_caps` names it. It is advertised only, in NodeMdCapabilities `0x23`: the binary writes an UnstampedDeleteMark `0x1C` row in the same transaction as every head-clearing write that carries no order stamp, and a joiner under the S6.23 floor is admitted only when it lists the capability. The "further rows" rule is unchanged. |
| 1.0 | 19 November 2026 | Daily docs 20261119: §3.9 NamespaceSecurityProfile gains the field `metadata_value_protection`, recorded as built (#2739, S4.15 MV-b; owner rulings of nv-stx and nv-stx5, 16 November 2026). Type `MetadataValueProtection`, carried as a `u8`: `0x01` none, `0x02` sealed (SEAM-03 §3.22 `value_protection`); `0x00` and every other byte are refused, never read as none. Proto field 16 of `namespace-security-profile.v1.proto`, appended after the full v1's 1-15. Every new profile writes it explicitly; an absent field reads as none only on a profile written before the field existed. Mutable after creation: No. `check_change` refuses any change with `DM_IMMUTABLE` (`crates/nv-stx-types/src/profile/namespace.rs`), and `sealed` under the `confidential-namespace` trust class is refused with `DM_PROFILE_UNSUPPORTED`, because that class protects its metadata by running TiKV/CP-019 inside protected execution (SEAM-03 §3.22). Coupled code: `IMMUTABLE_FIELDS` still lists four fields and ct_dm_11 `immutable_fields_match_the_seam_table` reads §3.9's table and expects 15 rows, so the §3.9 row lands together with those two code changes. [PROPOSED] |
| 1.0 | 23 November 2026 | Daily docs 20261123b. (1) Recorded as built: §3.16a struct code `0x0204` assigned to `BucketEncryptionProfile v1` (§3.10 fields in declared order, schema 1.0 only, trailing byte refused; `crates/nv-stx-types/src/profile/bucket.rs`), by S4.10a #3748 (23544db335; the SEAM-02 owner nv-stx's Q2 of 22 November 2026); the reserved DM range now starts at `0x0205` (`0x0205`-`0x02FF`), matching `schemas/records/dm/struct-codes.v1.json`. (2) The same row records that these bytes are the SEAM-03 `0xC1` value body under value-header `schema_id` `0x0201` v1 (SEAM-02's number in the SEAM-03 §3.5 high byte; the owner's Q1), a number space separate from the struct codes. No new INV, CT or OD. [PROPOSED] |
<!-- nv-stx:seam-changelog end -->
