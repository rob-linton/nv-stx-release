# SEAM-15 KeyProvider and nv-stx-kms client

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-15 / key-provider / KEY |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 31 October 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-key-provider/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-storage** (main client: record DEKs for CP-011, the CP-009 fingerprint secret, manifest/stripe authentication keys, CP-019 metadata-value sealing and CP-005 backup wrapping, each only when selected; hosts the kernel `keys` module that decides which context may receive which key). **nv-stx-lb** (client only for *configured ingress key purposes*, default none; links the same library but can never acquire storage DEKs). **nv-stx-kms** (the server side of the wire: answers every request in §3.13 and enforces policy, leases, revocation and transport profile; internals are SEAM-22). **nv-stx-agent** with its built-in management host (renders the key-authority descriptor and key-consumer set into service configuration, aggregates key readiness and negotiated-profile status for the `keys` API without secrets, withdraws production leases before development-mode entry; on KMS cards supervises `nv-stx-kms` and relays SEAM-22 `KmsAdmin`; never opens `nvkms/1` key sessions (OD-KEY-19), never holds data keys and never depends on the KMS to run). **nv-stx-verifier** (issues the signed scoped admission results that the KMS checks on every grant; never releases keys and never approves its own requester). **nv-stx-console** (distributes signed packages that contain the client and the KMS; registration grants no data keys; never on the key path). **Extension host** (`crates/nv-stx-extension`) and **trusted providers** CP-009, CP-011, CP-019, CP-005, CP-022 (receive typed key handles from the kernel, never a `KeyProvider`). **Isolated plugin workers** (never receive keys, handles or a provider). **nv-stxctl** (`keys` command group through SEAM-17: status, leases, negotiated transport, rotation/revocation actions; never secret bytes). **nv-stx-plugin** and **pdk-mcp** (start a colocated development KMS only when a selected test needs it, run named KMS faults, strip secrets from bundles). Third parties: external HSM/KMS (only behind nv-stx-kms through CP-022), TiKV/PD (stores key references, never key material), NVIDIA DOCA AES-GCM (consumes unwrapped DEKs through SEAM-10; not a custody boundary) |
| Owning crates | `crates/nv-stx-kms-proto` (L1: `nvkms/1` frame codec, message schemas, purpose/wrap/status registries, `KeyRef` and `WrapContext` canonical encodings, sans-I/O session state machine; shared by client and server), `crates/nv-stx-kms-client` (L2: `KeyProvider` trait, `KmsClient` implementation, lease manager, worker key cache, transport policy, readiness reporting) |
| Consuming crates/services | `services/nv-stx-storage`, `services/nv-stx-lb`, `services/nv-stx-kms` (server handlers over `nv-stx-kms-proto`; `nv-stx-kms-core` is SEAM-22), `services/nv-stx-agent` (configuration and status only), `crates/nv-stx-kernel` (`keys` module: key-release mediation, SEAM-01 §3.5), `crates/nv-stx-object-io` (write/read engine calls the kernel), `crates/nv-stx-extension` (passes typed key handles to providers), `crates/nv-stx-metadata` (key reference fields), `crates/nv-stx-format` (envelope TLV bytes), `crates/nv-stx-identity` (mTLS identity and admission result), `crates/nv-stx-telemetry` (audit/metrics), `crates/nv-stx-config` (descriptor schema), `providers/cp-011-crypto-at-rest`, `providers/cp-009-dedup`, `providers/cp-019-tikv-metadata`, `providers/cp-005-backup`, `providers/cp-022-kms-adapters` (server side only), `crates/nv-stx-testkit` |
| Machine-readable schemas | none yet |
| Planned schemas (created with the code that first needs them) | `schemas/rpc/kms/v1/session.proto`, `schemas/rpc/kms/v1/lease.proto`, `schemas/rpc/kms/v1/envelope.proto`, `schemas/rpc/kms/v1/notice.proto`, `schemas/rpc/kms/features.toml` (feature-bit registry), `schemas/rpc/kms/v1/fixtures/` (golden frames, TLS transcripts metadata), `schemas/records/key/purposes.v1.toml`, `schemas/records/key/wrap-algs.v1.toml`, `schemas/records/key/envelope-subtlv.v1.toml`, `schemas/records/key/keyref.v1.md`, `schemas/records/key/signed-key-record.v1.md`, `schemas/errors/key-status.v1.toml` (KeyStatus to SEAM-20 mapping), `schemas/errors/key.v1.toml` (SEAM-20 `KEY` code registry, owned with SEAM-20), `schemas/config/kms-client.v1.schema.json` (shared with DEP) (all to be created), KEY's client audit kinds are `key.*` rows (range `0x0004xxxx`) of SEAM-18's `schemas/telemetry/audit-kinds.v1.toml` and its `nvstx_kms_client_*` series are rows of SEAM-18's `schemas/telemetry/metrics.v1.toml`, both with `owner_seam = SEAM-15` (SEAM-18 §3.6, §3.11: no per-seam fragment files) |
| Architecture sources | MVP header L6; §1 (L10, L26, L40); §3 (L80, L135-L139, L165, L218, L224-L236, L252, L258-L282); §4 (L290, L324-L349); §5 (L375); §6 (L389, L411-L419, L434, L464, L477, L486); §7 (L528, L556); §9 (L590-L609); §10 (L615-L743); §12 (L856, L868, L882, L892, L898, L900, L956, L969); §14 (L1001-L1011); §15 (L1023-L1079); §16 (L1091, L1097); §17 (L1202); §18 (L1256-L1344, L1364); §19 (L1394); §20 (L1418, L1437, L1471, L1477, L1495-L1503, L1530); §21 (L1554-L1584); §22 (L1610, L1626, L1642-L1661); §23 (L1682, L1704, L1764). ADMIN L21, L46, L68, L87, L97, L150, L239, L284, L315-L316, L324, L336, L344. COV L22, L25, L46-L47, L64, L91, L111, L122, L185, L196, L215-L229, L240. CPD L7, L25, L29, L55, L61-L63, L79, L149-L151, L162, L169, L178, L200-L202, L249, L273-L275. CONF §1-§1.4, §3.4 L132, §4 L142, §5.2 L194-L200, §5.4 L221-L225, §5.6 L249-L251, §5.7 L264-L282, §7 L320-L322, §8 L326-L337, §10 L357, §12 L421-L465, §13 L497-L509, §14 L539-L579, §15 L615-L629. MKT L7, L35, L48, L84-L86, L125-L127, L226, L244-L247, L259, L293-L316, L392, L418-L427, L483-L485, L525-L549, L669-L685, L718, L735, L744-L760. PDE L31, L35, L58-L68, L139-L162. DIST L15, L45, L51, L88, L96, L123. PCFG L17, L56, L60, L71, L87-L107, L212. NVI L91, L99, L129-L130, L174, L179. FPC L40, L138. CHECK L9, L11, L100, L139, L208, L243-L244. FUTURE-FEATURES L60, L192-L205. FUTURE-AI-DATA-CENTER-PLAN §8 L117, §12 L195. AI-DATA-FACTORY-FEATURE-GAPS §3.8 L123, §5 L282 |

## 1 Purpose and boundary

This seam is the contract between the services that *use* keys and the key authority that *releases* them. It
has two faces that must agree:

1. The in-process Rust contract `KeyProvider`, implemented by the small shared client library that
   `nv-stx-storage` and `nv-stx-lb` link [ARCH] (MVP §1 L10; §4 L290).
2. The `nvkms/1` wire protocol between that client and `nv-stx-kms`, specified on both sides: what the client
   sends, what the KMS must check before it answers, and what each answer guarantees [PROPOSED wire;
   [ARCH] obligations cited per row].

`KeyProvider` is a proposed greenfield contract with no existing implementation [ARCH] (CHECK L139). It is one of
the Section 4 extension contracts: baseline scoped leases, envelopes and recovery through the shared `nv-stx-kms`
and optional external providers, only for selected features that need keys; the next phase adds protected
recipients and customer-controlled custody without changing object-engine calls [ARCH] (MVP §4 L326; CONF §1.3 L67).

**The most important property of this seam is its absence.** With encryption explicitly `none`, no selected
deduplication secret and no selected metadata/backup/audit encryption, nothing in this document runs: no client
session, no lease, no DEK, no envelope, no key-cache entry and no nv-stx-kms deployment [ARCH] (MVP §5 L375;
§10 L631; §18 L1342; MKT §1 L48; CPD §1 L55; ADMIN §9.4 L316).

**What crosses this seam**

| # | Item | Direction |
|---|---|---|
| 1 | Key-consumer set: which (namespace, security domain, purpose) a service may need, from desired state | agent to lb/storage (configuration) |
| 2 | Key-authority descriptor: authority ID, members, trust anchors, admitted custody and transport profiles | agent to lb/storage (configuration) |
| 3 | TLS 1.3 session with the admitted hybrid group, mTLS identity, `HELLO` with admission result | client to KMS |
| 4 | Capability enumeration (`GetCapabilities`) | KMS to client |
| 5 | Lease acquisition, renewal, confirmation and release | both |
| 6 | Leased working keys (intermediate wrapping key, MAC key, fingerprint secret), DEK batches, remote unwraps | KMS to client |
| 7 | Same-profile rewrap of envelopes | both |
| 8 | Notices: revocation, rotation, policy change, GOAWAY | KMS to client |
| 9 | Signed key records and verification keys | KMS to client |
| 10 | Persisted envelope semantics: purpose codes, key IDs/versions, wrap algorithms, wrap context (bytes in SEAM-04 TLVs) | client to persistence (via CP-011/PF) |
| 11 | Readiness and negotiated-profile reports | client to agent, lb scheduler |
| 12 | Typed key handles for trusted providers (DEK, MAC, fingerprint, seal) | kernel to providers (in-process) |

**Explicit non-goals (owned elsewhere)**

| Topic | Owner |
|---|---|
| KMS trust boundary, key hierarchy storage, state store, quorum, unseal, backup and recovery of key state, external HSM/KMS adapters (`CustodyProvider`), KMS administration API semantics, KMS member placement | SEAM-22 KMS |
| Record header layout and TLV byte positions (KEY defines only the meaning of KEY_CONTEXT, WRAPPED_DEK and auth-tag key purposes) | SEAM-04 PF |
| Where encryption sits in the write/read pipeline, COPY between profiles, abandoned staging | SEAM-05 IO |
| `BucketEncryptionProfile`, `NamespaceSecurityProfile`, ID encodings, AAD kinds 1-3 prefix, profile registry | SEAM-02 DM |
| `key_ref` fields in metadata records; metadata-value sealing format | SEAM-03 MD |
| Service certificates, admission results, device evidence, verifier behaviour | SEAM-13 ID |
| KMS listener ports, network plane for KMS client and quorum traffic | SEAM-12 NET |
| `keys` management routes, `nv-stxctl keys`, KMS admin routing | SEAM-17 MGT |
| Audit event schema, metric naming, trace context | SEAM-18 TEL |
| DOCA AES-GCM ABI, shim key handles | SEAM-10 FFI |
| Fabric (RDMA) payload protection suites | SEAM-09 TR |
| Backup manifest key envelopes, restore staging | SEAM-24 BAK |
| Error taxonomy and S3/HTTP mapping | SEAM-20 ERR (S3 codes: SEAM-07) |
| Per-namespace budgets for key caches | SEAM-21 ADM |
| Process supervision, secret-memory limits, on-card paths | SEAM-19 DEP |

## 2 Parties and responsibilities

| Party | Role | Must | Must not |
|---|---|---|---|
| `nv-stx-storage` | Primary client; kernel `keys` mediation | Call `KeyProvider` only through `kernel::keys` and only for selected key-dependent features [ARCH] (MKT §3 L125; ADMIN §9.4 L316); validate envelopes and keep only permitted caches [ARCH] (MVP §10 L708); keep working keys on the object-execution side [ARCH] (MVP §4 L335) | Carry root-provider credentials or bypass KMS policy [ARCH] (MVP §4 L290); hand keys to `EncodedStore`, EC or repair [ARCH] (MVP §4 L335; §18 L1325); call the KMS on the raw path [ARCH] (MVP §10 L631) |
| `nv-stx-lb` | Client for configured ingress key purposes only | Construct `KeyProviderHandle::Absent` unless an ingress purpose is configured (§3.20) [PROPOSED]; report readiness | Acquire storage DEKs because it links the same library [ARCH] (MVP §10 L708); carry key material in placement hints [ARCH] (MVP §12 L882) |
| `nv-stx-kms` | Server of `nvkms/1`; key authority | Check recipient identity, device admission, current namespace/purpose policy and bounded lease validity at every acquisition and renewal [ARCH] (MVP §3 L269, L276); issue only bounded namespace/purpose leases [ARCH] (MVP §10 L663); validate namespace/purpose/authority on every pooled operation [ARCH] (MVP §10 L667); record durable audit [ARCH] (MVP §10 L663) | Release roots to lb/storage [ARCH] (MVP §3 L276; §10 L643); carry object bytes or join the RDMA fabric [ARCH] (MVP §10 L663, L682); renew from a minority or stale leader [ARCH] (MVP §10 L676) |
| `nv-stx-agent` + management host | Configuration, status, development-mode ordering; on KMS cards also the supervisor of `nv-stx-kms` | Deliver keys configuration in signed, versioned desired state with secrets only as protected references [ARCH] (MVP §15 L1027); [PROPOSED] in the form of the key-authority descriptor and `KeyConsumerSet` (§3.2); report an unused data-KMS as not used [ARCH] (MVP §15 L1027); withdraw and fence production key leases before development authority [ARCH] (PDE §3 L58; ADMIN §9.5 L336); reach KMS members only through SEAM-22's `KmsAdmin` path (only the KMS card's `agent.mgmt` relaying `KmsAdmin` over the local SCC; SEAM-22 OD-KMS-01 resolved, SEAM-12 §3.14, SEAM-17 §3.21.3), never through `nvkms/1` key methods [PROPOSED] (OD-KEY-19 decided (a), OD-KEY-21 closed) | Depend on CP-022/data KMS to run [ARCH] (ADMIN §1.1 L21; MVP §20 L1418); hold or return secret key bytes [ARCH] (MVP §15 L1075); hold a `KeyProvider` or any lease [PROPOSED] |
| `nv-stx-verifier` | Admission authority consumed by the KMS | Sign scoped admission results bound to the service key, device, role and namespace (SEAM-13) [ARCH] (MVP §3 L268, L274); feed admission revocations to the KMS so it can push `AdmissionRevoked` (§3.14) [PROPOSED] (SEAM-13 revocation feed) | Hold key-custody credentials [ARCH] (MVP §3 L169); approve its own requester [ARCH] (MVP §3 L274; NVI L91); link `nv-stx-kms-core` or CP-022 [PROPOSED] (SEAM-01 L265) |
| `nv-stx-console` | Package distribution, enrollment | Ship signed client/KMS packages through the headless distribution workflow (SEAM-23) [ARCH] (MVP §21 L1566); service name `nv-stx-console` (and `nv-stx-verifier`) [PROPOSED] decision, named by product owner 31 Oct 2026 (the architecture does not name them) | Grant data keys through registration [ARCH] (MVP §15 L1023; DIST L88; PDE L31); receive customer data keys [ARCH] (CONF §15.1 L619); be a synchronous dependency of key release [ARCH] (DIST §4 L123; MVP §3 L80) |
| Extension host and trusted providers (CP-009, CP-011, CP-019, CP-005) | In-process consumers of typed key handles | Use only the typed handle the kernel hands them for one context [ARCH] (MKT §9 L427); verify AEAD before releasing bytes [ARCH] (MVP §9 L609) | Create new release policy or expose root material [ARCH] (MVP §20 L1501); act as a tenant crypto hook [ARCH] (CPD §4 L151) |
| Isolated plugin workers | None | Run without any key, handle or provider reference | Receive root keys or key authority [ARCH] (MKT §14 L675; CPD §1 L63; MVP §20 L1503) |
| `nv-stxctl` | Operator surface over SEAM-17 | Show negotiated transport and actual custody status separately [ARCH] (MVP §15 L1075) | Return secret key bytes or unrestricted HSM handles [ARCH] (MVP §15 L1075) |
| `nv-stx-plugin`, `pdk-mcp` | Development tooling | Start a data KMS only when selected tests need it, with dedicated development keys [ARCH] (PDE §2 L35); strip secrets from reproduction bundles [ARCH] (MKT §11 L549) | Attach production key stores to the development workspace [ARCH] (PDE §3 L58) |
| TiKV/PD | Stores key references (`key_ref` in the record directory, `encryption_hierarchy_ref`) | Hold only references and wrapped material defined by SEAM-03 [ARCH] record directory carries a key reference (MVP §6 L477); [PROPOSED] wrapped-only rule | Store unwrapped keys; serve as KMS state store [ARCH] (MVP §10 L678); let shared database media encryption become a customer wrapping key [ARCH] (MVP §6 L389) |
| External HSM/KMS | Optional custody behind nv-stx-kms | Be reached only by the KMS through CP-022 [ARCH] (MVP §4 L290; §20 L1477) | Be contacted by lb/storage [ARCH] (MVP §4 L290) |
| NVIDIA DOCA AES-GCM | Optional bulk cipher for CP-011 | Receive DEKs only through the SEAM-10 key handle [PROPOSED] (SEAM-10 INV-FFI-25); be used only after the GA/alpha status discrepancy is resolved for the pinned release (qualify in M0 on DOCA 3.5.0098 for fsp01, operator decision D26; SEAM-10 OD-FFI-05) [ARCH] (MVP §10 L696; NVI L99; CHECK L208) | Be treated as key custody [ARCH] (MVP §10 L690) |
| Client GPU workloads (Rubin/BF4 embedded profile) | None | — | Receive infrastructure credentials, TLS keys, KMS client credentials or leases [ARCH] (MVP §19 L1394) |
| HAProxy, identity providers | None | — | Be in any key path [ARCH] HAProxy forwards TCP only, without TLS termination (MVP §3 L161); [PROPOSED] identity providers authenticate principals only (SEAM-14) |

## 3 Contract

### 3.1 Crate layout and code tagging

```text
crates/nv-stx-kms-proto/          # L1, #![forbid(unsafe_code)], portable (SEAM-01 §3.2)
  Cargo.toml                      # [package.metadata.nv-stx] seams-owned = ["SEAM-15"]
                                  #   seams-consumed = ["SEAM-02", "SEAM-20"]
  src/lib.rs                      # pub const SEAM_VERSION: &str = "0.2";
  src/frame.rs                    # nvkms/1 header codec (§3.12.3)
  src/messages.rs                 # prost types generated from schemas/rpc/kms/v1/*.proto
  src/registry.rs                 # KeyPurpose, ReleaseMode, WrapAlg, KeyOps, KeyStatus, SigAlg, feature bits
  src/keyref.rs                   # KeyRef v1 canonical bytes (§3.3); KeyDomain, KeyVersion
  src/lease_types.rs              # lease-path value types both sides need: KeySelector (§3.9), AuthorityStamp
                                  #   (§3.11), KeyTransportReport and its enums and HopProtection (§3.19)
  src/wrap_context.rs             # WrapContext v1 canonical bytes (§3.7.2)
  src/envelope.rs                 # parse/validate KEY_CONTEXT and WRAPPED_DEK values (bytes from SEAM-04)
  src/session.rs                  # sans-I/O session state machine (client and server halves)
crates/nv-stx-kms-client/         # L2, portable; unsafe policy: see OD-KEY-07
  Cargo.toml                      # seams-owned = ["SEAM-15"]
                                  #   seams-consumed = ["SEAM-02","SEAM-06","SEAM-13","SEAM-18","SEAM-20"]
  src/lib.rs                      # pub const SEAM_VERSION: &str = "0.2";
  src/provider.rs                 # KeyProvider trait, KeyProviderHandle, public types (§3.9); re-exports
                                  #   KeySelector, KeyDomain, KeyVersion from the proto
  src/client.rs                   # KmsClient: sessions per (authority member, scope), request routing
  src/tls.rs                      # rustls config builder for the admitted transport profile (§3.12.2)
  src/lease.rs                    # lease manager and state machine (§3.11)
  src/cache.rs                    # worker key cache (§3.16)
  src/secret.rs                   # secret containers, zeroization, locked arena (OD-KEY-07)
  src/wrap.rs                     # local wrap/unwrap (§3.7.3), MAC, fingerprint, seal/open
  src/report.rs                   # readiness; produces KeyTransportReport (§3.19) from the TLS session
  src/testing.rs                  # #[cfg(feature = "test-provider")] TestKeyProvider; never in release builds
```

[PROPOSED] Value types that SEAM-22 records or decides over (`KeyRef`, `KeyDomain`, `KeyVersion`, `KeySelector`,
`AuthorityStamp`, `KeyTransportReport` in `SessionFacts`, `LeaseProposal` and `LeaseRecord`) live in
`nv-stx-kms-proto`, because the KMS links the proto and not the client (SEAM-01 §3.6: the `nv-stx-kms` dependency
set names `kms-core` and `kms-proto`, never `kms-client`). The client re-exports them; it does not define its own
copies.

[PROPOSED] Enforcement points carry `// SEAM-15 INV-KEY-NN: <reason>` comments, for example in
`crates/nv-stx-kernel/src/keys.rs`, `crates/nv-stx-object-io` (raw-path guard), `services/nv-stx-kms/src/handlers/`
and `providers/cp-011-crypto-at-rest`. Both owning crates expose `SEAM_VERSION = "0.1"`.

[PROPOSED] Dependency rules (confirmed by SEAM-01): lb/storage link `nv-stx-kms-client` and `nv-stx-kms-proto`
only; they never link `nv-stx-kms-core`, CP-022 or `cryptoki` [ARCH] (MVP §4 L290; SEAM-01 L264). The KMS service
links `nv-stx-kms-proto` but not `nv-stx-kms-client`. Cryptography in the client uses `aws-lc-rs` and `rustls`
with the `aws-lc-rs` provider only [ARCH] (MVP §10 L720; §22 L1646; CONF §7 L320).

### 3.2 Activation: the key-consumer set and the raw path

[ARCH] CP-022/KMS is used only when a selected feature needs its key authority, including configured deduplication
secrets (MVP §10 L617); the KMS is absent when no configured consumer needs it (COV §2 L46; COV §4 L122; MKT §3 L86;
CPD §4 L162). Metadata-value, backup and audit encryption are separately selected capabilities, not hidden uses of
CP-011 (MVP §10 L649; MKT §1 L48; CPD §1 L55).

[ARCH] A member's authorized namespace assignments and TLS/key references are provisioned before it serves an
endpoint (MVP §12 L856). Namespace-owned key policy uses the common schema engine on its canonical resource, with no
second configuration database (MKT §9 L312; PCFG §3 L60). Inspecting a package or configuring static host settings
introduces no KMS dependency (PCFG §3 L56), and optional key development does not require installing or activating
key features in every deployment (MVP §20 L1530).

[PROPOSED] The agent derives a `KeyConsumerSet` per service instance from committed desired state and delivers it
with the configuration generation, before the instance is marked ready for the namespaces it lists. A service
builds a live client only if its set is non-empty. Validating or previewing a descriptor never opens a KMS session or
tests credentials; a connection test is a separate explicit, scoped, bounded operation [ARCH] (PCFG §4 L91).

```rust
// crates/nv-stx-kms-client/src/provider.rs
pub struct KeyConsumerSet {
    pub generation: ConfigGeneration,                       // SEAM-19 configuration generation
    pub role: KmsClientRole,                                // Storage | Lb | BackupWorker | AuditReader (§3.4)
    pub entries: BTreeSet<KeyConsumer>,
}
pub struct KeyConsumer {
    pub scope: NamespaceScope,                              // SEAM-02 tenant + namespace
    pub security_domain: Option<SecurityDomainId>,          // None for namespace-wide purposes
    pub purpose: KeyPurpose,
    pub authority: KeyAuthorityId,
}
pub enum KeyProviderHandle {
    /// No selected consumer for this role: no session, no secret memory, no readiness probe.
    Absent,
    Present(Arc<dyn KeyProvider>),
}
```

| Selected feature (desired state) | Consumer entry | Roles | Tag |
|---|---|---|---|
| Bucket with `EncryptionMode::Encrypted` | (ns, domain, `object-record`) and, when the domain requires authenticated manifests (OD-KEY-12), (ns, domain, `manifest-auth`) | storage | [ARCH] (MVP §10 L637-L639); [PROPOSED] entry form |
| CP-009 deduplication selected | (ns, `fingerprint`) | storage | [ARCH] private namespace fingerprint secret, used with length and algorithm version; encryption keys are never derived from fingerprints (MVP §10 L633, L637) |
| Metadata-value encryption profile | (ns, `metadata-value`) | storage (CP-019 broker) | [ARCH] selected profile only (MVP §4 L341) |
| Audit encryption profile | (ns, `audit-seal`) | audit writers; lb only if configured (§3.20) | [ARCH] selected only (MVP §10 L649) |
| Backup encryption profile (independent of source) | (ns, `backup-wrap`) | backup workers (placement: SEAM-24) | [ARCH] (MVP §14 L1001) |
| Signed key-record verification | (authority, `key-record-verify`) | any role with another entry | [PROPOSED] |
| Nothing selected | empty set ⇒ `KeyProviderHandle::Absent` | all | [ARCH] (MVP §18 L1342) |

Raw-path guard, [ARCH] rule (MVP §10 L631; ADMIN §9.4 L316), [PROPOSED] mechanism: the kernel calls the key path only when
`RecordRepresentation::requires_envelope()` (SEAM-02 §3.11) is true or a selected non-payload purpose applies. A call
for a bucket whose profile is `none` returns `KeyError::NotSelected` and increments
`nvstx_kms_client_raw_path_violations_total` (expected zero; CT-KEY-01 asserts it). An `Absent` handle returns
`KeyError::NotConfigured` for a selected feature, which is an explicit failure, never a fallback [ARCH]
(MVP §10 L659).

Status [ARCH]: an unused data-KMS service is not reported unhealthy; a missing selected provider is an error
(MVP §15 L1027). `KeyReadiness::NotRequired` is the status of every (ns, purpose) outside the consumer set.

### 3.3 Identifiers and references

[PROPOSED] ID kinds in the KEY range `0x0060-0x006F` of the SEAM-02 registry (SEAM-02 §3.2 reserves
`0x0060-0x007F` for KEY/KMS); `0x0070-0x007F` are left to SEAM-22. These rows must be added to the SEAM-02 table in
the same change that freezes this document (OD-KEY-16).

| Code | Prefix | Rust type | Entity | Issued by |
|---|---|---|---|---|
| 0x0060 | `ky` | `KeyId` | A logical key lineage (KEK, intermediate wrapping key or working key) within one namespace, domain and purpose | nv-stx-kms |
| 0x0061 | `kl` | `LeaseId` | One lease grant (stable across renewals) | nv-stx-kms |
| 0x0062 | `ka` | `KeyAuthorityId` | One key authority: an nv-stx-kms deployment (with any external provider behind it) | nv-stx-kms at bootstrap |
| 0x0063 | `kq` | `KeyRequestId` | Client request identity for idempotent retry | client |
| 0x0064 | `kh` | `KeyHierarchyId` | A namespace's key hierarchy root reference (SEAM-03 `encryption_hierarchy_ref`) | nv-stx-kms |
| 0x0065-0x006F | - | - | Reserved for KEY | - |

`KeyVersion` is a `u64`, starting at 1, strictly increasing per `KeyId`, never reused [PROPOSED].

**KeyRef v1** (`schemas/records/key/keyref.v1.md`) [PROPOSED]: the canonical, non-secret reference stored in
metadata (`key_ref` in SEAM-03 RecordDirectory), audit and management responses. Fixed 96 bytes, big-endian:

| Off | Size | Field | Type | Rule |
|---|---|---|---|---|
| 0 | 2 | `struct_code` | u16 = `0x1501` | DM-CBE struct code (SEAM-02 §3.16) from the SEAM-02 §3.16a struct-code registry, SEAM-15 range `0x15xx` (`0x0060` is the `KeyId` ID-kind code, not a struct code) |
| 2 | 2 | `schema_version` | u16 = 1 | unknown ⇒ reject |
| 4 | 16 | `authority_id` | `KeyAuthorityId` | non-zero |
| 20 | 16 | `tenant_id` | `TenantId` | non-zero |
| 36 | 16 | `namespace_id` | `NamespaceId` | non-zero |
| 52 | 16 | `security_domain_id` | `SecurityDomainId` | all-zero only for namespace-wide purposes (`fingerprint`, `metadata-value`, `audit-seal`, `backup-wrap`) |
| 68 | 2 | `purpose` | u16 (§3.4) | `0x0000` ⇒ reject |
| 70 | 2 | `reserved` | u16 = 0 | non-zero ⇒ reject |
| 72 | 16 | `key_id` | `KeyId` | non-zero |
| 88 | 8 | `key_version` | u64 | ≥ 1 |

Text form: `keyref:<authority>/<namespace>/<purpose-name>/<key_id>@<version>` for logs and audit (never in metric
labels, INV-KEY-27).

[ARCH] Every key handle and recovery record carries verified tenant and namespace ownership; missing or
inconsistent ownership causes rejection (MVP §6 L413). A caller-supplied key ID is never trusted without checking
the namespace and permitted purpose (MVP §10 L732).

[PROPOSED] (0.6) **Embedded DM-CBE forms of the lease-path values.** SEAM-22's `LeaseProposal` and `LeaseRecord`
(SEAM-22 §3.10 "Canonical encodings") carry these values. They appear only inside those structs, so they have no
struct header (as SEAM-06 `QualifiedNow`); big-endian; each decoder refuses what the type's constructor refuses:

| Value | Encoding | Refused |
|---|---|---|
| `KeyDomain` | 50 B: `tenant_id`(16) ‖ `namespace_id`(16) ‖ `security_domain_id`(16, all-zero = absent) ‖ `purpose` u16 (the `KeyRef v1` bytes 20-69) | a zero tenant or namespace; purpose `0x0000` or unknown; a security domain absent for a purpose that requires one, or present for a namespace-wide purpose (§3.4) |
| `KeyOps` | u16 bit set (`WRAP` 0x0001 … `VERIFY` 0x0080, §3.4) | any bit outside the eight defined |
| `KeySelector` | enum u16: `0x0001` `CurrentForWrite` (no payload); `0x0002` `Exact` = `key_id`(16) ‖ `version` u64 | `0x0000` and any other code; a zero key ID; version 0 |
| `AuthorityStamp` | 32 B: `term` u64 ‖ `commit_index` u64 ‖ `member_id`(16, SEAM-02 `KmsMemberId`) | a zero member ID |
| `KeyPurpose`, `ReleaseMode`, `KmsClientRole` | enum u16 holding the §3.4 / §3.6 code | `0x0000` and any unknown code |

### 3.4 Key purposes and role eligibility

[ARCH] The KMS contract applies to object, metadata, fingerprint, audit and backup key hierarchies (MVP §10 L708).
Ingress workers receive only keys needed by their role (MVP §10 L708). nv-stx-lb talks to the KMS only for
configured ingress key purposes (MVP §3 L137-L138). [PROPOSED] The purpose registry
(`schemas/records/key/purposes.v1.toml`, append-only, `0x0000` invalid) and the role table below; the KMS enforces
the table authoritatively and the client filters by its compiled role as defence in depth.

| Code | Name | Material released | Ops (`KeyOps`) | Roles allowed | Size | Status | Security domain (0.4) |
|---|---|---|---|---|---|---|---|
| 0x0001 | `object-record` | Intermediate wrapping key (IWK) lease, or DEK batch/remote unwrap in pool mode | `WRAP`, `UNWRAP` | storage | IWK 32 B; DEK 32 B (AES-256) | M1 when CP-011 selected | required |
| 0x0002 | `manifest-auth` | Working MAC key | `MAC`, `MAC_VERIFY` | storage | 48 B (HMAC-SHA-384) | M1 when the encrypted domain requires authenticated manifests/stripe descriptors (SEAM-04 §3.12-§3.13) | required |
| 0x0003 | `fingerprint` | Namespace fingerprint secret | `FINGERPRINT` | storage | 32 B (HMAC-SHA-256) | M1 when CP-009 selected | absent (all-zero) |
| 0x0004 | `metadata-value` | Working sealing key | `SEAL`, `OPEN` | storage (CP-019 broker) | 32 B | when selected | absent (all-zero) |
| 0x0005 | `audit-seal` | Working sealing key | `SEAL` (writers), `OPEN` (audit reader role, SEAM-18) | storage; lb only if configured; `AuditReader` | 32 B | when selected | absent (all-zero) |
| 0x0006 | `backup-wrap` | IWK lease for backup segment DEKs | `WRAP`, `UNWRAP` | `BackupWorker` | 32 B | when the backup encryption profile is selected | absent (all-zero) |
| 0x0007 | `key-record-verify` | Public verification keys only | `VERIFY` | any admitted role | per `SigAlg` | M1 classical; M2 ML-DSA-65 | required |
| 0x0008 | `fabric-protection` | reserved; decoding ⇒ `PurposeNotImplemented` | - | - | - | only if OD-KEY-09 selects KMS-keyed fabric protection | - |
| 0x0009 | `ingress-sse` | reserved for FF-023 SSE | - | - | - | future (FUTURE-FEATURES L192) | - |
| 0x000A-0x7FFF | reserved baseline | - | - | - | - | - | - |
| 0x8000-0x8FFF | confidential-layer purposes | baseline client and KMS reject (`PurposeNotImplemented`) | - | - | - | C-phase; [PROPOSED] range, [ARCH] rejection of unimplemented profiles (MVP §4 L333) | - |
| 0xF000-0xFFFF | test-only | rejected by production-mode KMS | - | - | - | - | - |

[PROPOSED] (0.4) The `Security domain` column governs every structure that carries a `security_domain_id` for a
purpose (`KeyRef v1` §3.3, `KeyDomain` §3.9, `WrapContext v1` §3.7.2): **required** means a non-zero
`SecurityDomainId` (all-zero is invalid in every SEAM-02 ID kind, INV-DM-24); **absent** means all-zero (the
namespace-wide purposes). A decoder refuses the other case in both directions, so the bytes always bind the
namespace, bucket and domain the architecture asks for [ARCH] (MVP §10 L713).

```rust
// crates/nv-stx-kms-proto/src/registry.rs
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KeyPurpose {
    ObjectRecord = 0x0001, ManifestAuth = 0x0002, Fingerprint = 0x0003,
    MetadataValue = 0x0004, AuditSeal = 0x0005, BackupWrap = 0x0006, KeyRecordVerify = 0x0007,
}
bitflags::bitflags! {
    pub struct KeyOps: u16 {
        const WRAP = 0x0001; const UNWRAP = 0x0002; const MAC = 0x0004; const MAC_VERIFY = 0x0008;
        const FINGERPRINT = 0x0010; const SEAL = 0x0020; const OPEN = 0x0040; const VERIFY = 0x0080;
    }
}
#[repr(u8)]
pub enum KmsClientRole { Storage = 1, Lb = 2, BackupWorker = 3, AuditReader = 4 }   // wire codes in Hello.role
pub fn role_may_request(role: KmsClientRole, p: KeyPurpose, configured_ingress: &[KeyPurpose]) -> bool;
```

[PROPOSED] `KmsClientRole` is the role a client declares on an `nvkms/1` session (`Hello.role`), the role in
`KeyConsumerSet` and the role set of SEAM-22 `KeyPolicy.allowed_roles`. It is distinct from SEAM-02's base
`ServiceRole` (Agent, Lb, Storage, Kms, Console, Verifier, PluginWorker, MetadataTikv, MetadataPd), which the
admission result binds through `AdmissionRef`. The KMS accepts a declared client role only when the admitted
SEAM-02 role maps to it:

| Admitted SEAM-02 `ServiceRole` | Permitted `KmsClientRole` | Note |
|---|---|---|
| `Storage` | `Storage`, `BackupWorker`, `AuditReader` | `BackupWorker` and `AuditReader` are key roles hosted inside nv-stx-storage (OD-KEY-19 (a)) |
| `Lb` | `Lb` | only for configured ingress key purposes (§3.20) |
| `Agent`, `Kms`, `Console`, `Verifier`, `PluginWorker`, `MetadataTikv`, `MetadataPd` | none | refused with `DENIED_ROLE`; the agent reaches the KMS only through SEAM-22 `KmsAdmin`, never `nvkms/1` key methods (OD-KEY-19) |

### 3.5 Key hierarchy as seen through the seam

[ARCH] Envelope encryption with a random DEK per new immutable record, wrapped under an independent namespace
hierarchy managed by nv-stx-kms or its approved external provider (MVP §10 L637). Preferred hierarchy: a leased
namespace intermediate wrapping key protected by the namespace KEK/custody policy, cached only in that namespace's
authorized workers if policy permits, so chunk DEKs are wrapped/unwrapped locally (MVP §10 L641). Root keys remain
inside the custody boundary (MVP §10 L643). No tenant-wide or cluster-wide root unwraps every namespace
(MVP §10 L641, L667). The server-side shape of everything above the IWK is SEAM-22.

```mermaid
flowchart TB
    subgraph KMS[nv-stx-kms custody boundary - SEAM-22]
        R[Namespace root - never leaves]
        K[Namespace KEK per domain and purpose - never leaves]
        R --> K
    end
    subgraph W[Authorized nv-stx-storage worker - this seam]
        I[IWK lease: KeyId at KeyVersion, 32 B, locked memory]
        D[Per-record DEK, 32 B, single use]
        E[WRAPPED_DEK TLV in record header]
        I -->|wrap locally| E
        D --> E
    end
    K -->|LeasedWorkingKey over hybrid TLS when policy permits export| I
    K -->|PrewrappedPool: DEK batch or remote unwrap when export is forbidden| D
```

[PROPOSED] One IWK lineage (`KeyId`) per (namespace, security domain, `object-record`). Buckets whose
`BucketEncryptionProfile`s share a security domain share the provider, suite and key authority (SEAM-02 §3.10), so
they share the lineage; the writer's BEP is still bound into every wrap context (§3.7.2). This keeps same-domain
deduplication reuse possible [ARCH] reuse only inside one namespace and the same encryption-profile/domain
(MVP §10 L633, L637) while keeping profile domains independent [ARCH] (MVP §10 L655). Two distinct BEP records
in one grouped domain count as "the same encryption profile" for reuse when SEAM-02 `reuse_compatible` holds
(equal domain and equal profile content), never by BEP-ID equality [PROPOSED] (OD-KEY-18 (a), following SEAM-02
OD-DM-16 (a)).

### 3.6 Release modes

| Code | Mode | Behaviour | Tag |
|---|---|---|---|
| 1 | `leased-working-key` | The KMS leases the working key (IWK, MAC key, fingerprint secret or sealing key) to the worker; all per-record operations are local | [ARCH] preferred hierarchy (MVP §10 L641); allowed in HSM profile only when policy deliberately permits the intermediate to leave the HSM (MVP §10 L736) |
| 2 | `prewrapped-pool` | No exportable intermediate. Writes take single-use DEKs from a private bounded pool of independently generated, already-wrapped DEKs (`IssueDekBatch`); cold reads call `UnwrapDeks`; the KMS throttles when the qualified unwrap budget is exhausted | [ARCH] (MVP §10 L641) |
| 3 | `public-only` | Only public verification keys; no secret | [PROPOSED] |
| - | remote-only payload decryption | Not offered: if policy requires every operational secret to stay inside the HSM, the local-decryption profile is rejected at bucket-profile admission (`ProfileUnsupported`) | [ARCH] (MVP §10 L736) |

The mode is a property of the (namespace, domain, purpose) key policy, reported by `GetCapabilities` and
`GetKeyPolicy`. The client never selects a mode the policy does not grant; a mismatch returns `MODE_NOT_PERMITTED`
with the permitted mode [PROPOSED].

### 3.7 Persisted envelope semantics

#### 3.7.1 Fields

[ARCH] Persist authenticated envelope/suite version, namespace/bucket-encryption-profile/security domain, key
purpose, KMS/HSM provider and key version, wrap algorithm and relevant PQ parameter/protocol identifiers; keep
TLS-session evidence in scoped audit, not as a decryption dependency (MVP §10 L738). Key/envelope fields are present
only for encryption (MKT §3 L125). SEAM-04 §3.9 fixes the byte positions; this seam fixes their meaning:

| TLV (SEAM-04) | Field | Meaning (KEY) |
|---|---|---|
| KEY_CONTEXT 0x0002 (40 B, in AAD) | `envelope_version u16` | 1 for this document; unknown ⇒ `ENVELOPE_INVALID` (CRITICAL TLV) |
| | `key_purpose u16` | §3.4 code; `object-record` for payload records |
| | `reserved u32` | 0; non-zero ⇒ `ENVELOPE_INVALID` |
| | `key_provider_id[16]` | `KeyAuthorityId` of the authority that issued the wrapping key |
| | `bucket_encryption_profile_id[16]` | the writer's BEP (`be_...`) |
| WRAPPED_DEK 0x0007 (not in AAD) | `wrap_alg u16` | §3.7.3 registry |
| | `wrapped_dek_len u16`, `reserved u32` | length must equal the fixed output length of `wrap_alg`; reserved 0 |
| | `key_id[16]`, `key_version u64` | the wrapping key (IWK in mode 1; KEK in mode 2) |
| | `wrapped_dek[len]` | output of `wrap_alg`; length fixed per algorithm |
| | sub-TLVs | §3.7.4 |
| AEAD_PARAMS 0x0003 (32 B) | `nonce[12] tag[16] reserved[4]` | record AEAD under the DEK (§3.8); reserved 0 |

The record's tenant, namespace and security domain come from the record header and AAD (SEAM-04 §3.11); the
envelope check compares them with the caller's context before any unwrap (§3.9 `open_record_key`).

Superseding envelopes [PROPOSED; mechanism from SEAM-04 OD-PF-18 (b)]: a same-profile rewrap never rewrites the
record. It stores `{record_id, key_id, key_version, key_context[40], wrapped_dek_value}` in the SEAM-03
SupersedingEnvelope family (`0x26`, keyed by record ID, key ID and inverted key version); the in-record WRAPPED_DEK
stays the creation envelope. A reader uses the newest superseding envelope whose key version is Active or
DecryptOnly, otherwise the in-record WRAPPED_DEK; the superseding `key_context` must equal the record's KEY_CONTEXT
byte for byte, else `ENVELOPE_INVALID`.

#### 3.7.2 WrapContext v1

[ARCH] Key envelopes authenticate namespace, purpose, key/version and suite (MVP §10 L713); namespace, bucket/domain
and format identity are bound into envelope context (MVP §10 L637). [PROPOSED] `WrapContext v1` is SEAM-02 AAD kind 3
(80 bytes) extended to 104 bytes, all integers big-endian:

| Off | Size | Field | Source |
|---|---|---|---|
| 0 | 4 | `"NXA1"` | SEAM-02 AAD prefix |
| 4 | 2 | `kind` = 3 | SEAM-02 |
| 6 | 16 | `tenant_id` | record header |
| 22 | 16 | `namespace_id` | record header |
| 38 | 16 | `bucket_encryption_profile_id` | KEY_CONTEXT |
| 54 | 16 | `security_domain_id` | record header |
| 70 | 2 | `purpose` | KEY_CONTEXT |
| 72 | 8 | `key_version` | WRAPPED_DEK |
| 80 | 16 | `key_id` | WRAPPED_DEK |
| 96 | 2 | `suite_code` | record `encryption_code` (`ReprTag.code`, e.g. `0x0202` aes-256-gcm) |
| 98 | 2 | `suite_version` | record `encryption_version` |
| 100 | 2 | `wrap_alg` | WRAPPED_DEK |
| 102 | 2 | `envelope_version` | KEY_CONTEXT |

[PROPOSED] (0.4) Decoding checks the fields in order and refuses: a length other than 104, a prefix other than
`"NXA1"`, a kind other than 3; an all-zero tenant, namespace or BEP; a purpose the registry refuses; a
`security_domain_id` that breaks the purpose's `Security domain` column (§3.4: all-zero for a `required` purpose,
non-zero for an `absent` one; checked once the purpose is known); `key_version` 0; an all-zero key ID; `suite_code` 0x0000 or `none` (0x0201: a `none` record has no envelope, SEAM-02
INV-DM-14); a `wrap_alg` refused by §3.7.3; and an `envelope_version` other than 1 (INV-KEY-25). Golden vectors:
`crates/nv-stx-kms-proto/tests/vectors/wrap-context-v1.txt`, generated by the independent reference
`tools/fixture-ref/wrap_context.py`.

The context deliberately excludes the record ID so pooled DEKs can be wrapped before a record is allocated, and
excludes physical fields so relocation and same-profile rewrap do not touch the record ciphertext (SEAM-04 §3.11).
Swapping a wrapped DEK between records fails the record's own AEAD, whose AAD includes the record ID (SEAM-04 §3.11).

#### 3.7.3 Wrap algorithm registry (`schemas/records/key/wrap-algs.v1.toml`)

[ARCH] Approved AES-256 symmetric wrapping under independently generated namespace KEKs; an established
authenticated wrapping construction, with separate nonce accounting if it uses an AEAD (MVP §10 L713). No invented
hybrid combiner and no raw KEM secrets in an application envelope; KEM-based wrapping needs a separately reviewed
KEM/KDF/AEAD specification (MVP §10 L718). [PROPOSED] codes (OD-KEY-02 closed in draft at (a), 0.11):

| Code | Name | Construction | Output | Nonce accounting | Status |
|---|---|---|---|---|---|
| 0x0000 | invalid | - | - | - | reject |
| 0x0001 | `aes256-kwp-ctx-v1` | `kek' = HKDF-SHA-384(salt = "NVSTX-KEY-WRAP-v1", ikm = wrapping key, info = WrapContext v1, L = 32)`; `wrapped = AES-256-KWP(kek', DEK)` (NIST SP 800-38F key wrap with padding) | 40 B for a 32 B DEK | none (deterministic) | selected (OD-KEY-02 (a), conditions C1-C6 of §12): v1 writers emit it |
| 0x0002 | `aes256-gcm-wrap-v1` | AES-256-GCM, 96-bit random nonce, AAD = WrapContext v1 | `nonce[12] ‖ ct[32] ‖ tag[16]` = 60 B | per wrapping-key version ≤ 2^32 wraps; the lease carries `max_wraps` and the client rotates to a new lease before the limit | registered alternative, not selected by OD-KEY-02: decodable; never written by a v1 writer (a `0x0002` wrap is produced only after a future decision selects it) |
| 0x0003 | reserved KEM-based wrap | needs a separately reviewed specification | - | - | not writable [ARCH] (MVP §10 L718) |
| 0x00F0 | `test-null-wrap` | fixtures only | - | - | production builds reject |

The exact `aws-lc-rs` APIs for KWP and HKDF on the pinned release are qualified at M0 [PROPOSED]; the algorithm
choice does not depend on DOCA [ARCH] (MVP §10 L696).

#### 3.7.4 WRAPPED_DEK sub-TLVs (`schemas/records/key/envelope-subtlv.v1.toml`)

Format inside the WRAPPED_DEK value: `type u16 ‖ len u16 ‖ value[len]`, sorted by type, no duplicates [PROPOSED].

| Type | Name | Value | Required | Meaning |
|---|---|---|---|---|
| 0x0001 | `RELEASE_MODE` | u8 (§3.6) + 3 B reserved | yes | tells a reader whether unwrap is local (mode 1) or needs the KMS (mode 2) |
| 0x0002 | `KEY_RECORD_SIG_ALG` | u16 `SigAlg` (§3.18) | from M2 | algorithm of the signed key-version record that authorizes `key_id@key_version` [ARCH] PQ parameter identifiers (MVP §10 L738) |
| 0x0003 | `RELEASE_TRANSPORT` | `ProfileRef` (1 B length + id + u16 version) | no (informational) | the transport profile under which the wrapping key was released; audit aid only, never a decryption dependency [ARCH] (MVP §10 L738) |
| 0x8000-0x8FFF | confidential reserved | - | - | baseline readers reject if present |

Unknown types are refused, never skipped (INV-KEY-25) [PROPOSED] (0.5).

### 3.8 Record AEAD key rules

[ARCH] AES-256-GCM where the qualified DOCA device supports it, 96-bit nonces, 128-bit tags; nonce uniqueness per
key across retries, crashes, migrations and re-encoding; initial rule: a fresh random DEK for every newly encoded
immutable record; reusing stored ciphertext never re-encrypts changed plaintext with its old key/nonce
(MVP §10 L639). Nonce/key allocation must resist crash, clone and rollback reuse (CONF §5.2 L198). SEAM-10 assigns
nonce uniqueness to this seam (SEAM-10 INV-FFI-25).

[PROPOSED] rules:

| Rule | Mechanism |
|---|---|
| One DEK seals exactly one record payload | `SingleUseDek` is consumed by value by `seal_once`; it cannot be cloned or sealed twice (compile-time) |
| DEK source | the `aws-lc-rs` OS-backed system random generator in mode 1 (exact API pinned with the release, OD-KEY-22); KMS-generated in mode 2 [ARCH] OS-backed randomness, no deterministic test/hazmat modes in production (MVP §10 L724) |
| Nonce | 12 random bytes from the same source; because each DEK seals one message, nonce reuse under a key requires DEK reuse, which the type system forbids |
| Retry after crash or failed write | always a new DEK; the abandoned record's wrapped DEK is never reused |
| Re-encode, compaction that rewrites payload, EC conversion that changes payload bytes | new record ⇒ new DEK; relocation that copies bytes unchanged keeps the envelope, or folds in the current superseding envelope (SEAM-04 INV-PF-20) |
| Pool-mode DEKs | each pooled DEK is single use; an unused pooled DEK is zeroized at lease end and never returned to the pool |
| DEK size | 32 bytes; IWK 32 bytes |
| Key independence | DEKs, IWKs and sealing keys come only from the random sources above; no key is derived from a content fingerprint, chunk digest or the fingerprint secret [ARCH] (MVP §10 L637) |
| Snapshot/clone reuse | process images holding DEKs or random-generator state are never snapshotted, cloned or migrated; unqualified snapshot/migration paths stay disabled, so a restored image cannot replay a nonce [ARCH] (CONF §5.2 L198; CONF §8 L335) |

### 3.9 The `KeyProvider` trait

[ARCH] The Rust `KeyProvider` interface exposes capabilities, authenticated key references, lease
acquisition/renewal, wrapping/unwrapping, rotation, revocation and signature verification through typed
namespace/purpose-bound requests; capabilities are enumerated at enrollment/startup and insufficient providers are
rejected (MVP §10 L732). Service key release uses a versioned `KeyProvider` client contract for authenticated lease
acquisition/renewal, wrapping/unwrapping and permitted provider operations (ADMIN §9.4 L316). The naming split
between this client trait and the KMS-internal custody adapter trait is OD-KEY-01.

```rust
// crates/nv-stx-kms-client/src/provider.rs   (SEAM-15 v0.2; dyn-compatible future form per SEAM-01)
// KeyDomain, KeyRef, KeyVersion and KeySelector are defined in nv-stx-kms-proto (keyref.rs, lease_types.rs; §3.1)
// and re-exported here.
pub struct KeyDomain {
    pub scope: NamespaceScope,                    // SEAM-02
    pub security_domain: Option<SecurityDomainId>,
    pub purpose: KeyPurpose,
}
pub struct KeyRef { pub authority: KeyAuthorityId, pub domain: KeyDomain,
                    pub key_id: KeyId, pub version: KeyVersion }
pub struct EnvelopeContext {                      // built by kernel::keys from the trusted RequestContext
    pub domain: KeyDomain,                        // purpose = ObjectRecord or BackupWrap
    pub bucket_encryption_profile: BucketEncryptionProfileId,
    pub suite: ReprTag,                           // SEAM-02 registry, e.g. {0x0202, 1}
    pub authz_policy_generation: PolicyGeneration, // SEAM-02 authorization generation, from the context (SEAM-02 §3.13)
    pub profile: NamespaceProfileRef,             // reject confidential trust class in baseline
}
pub enum KeySelector { CurrentForWrite, Exact { key_id: KeyId, version: KeyVersion } }
pub struct LeaseRequest {
    pub domain: KeyDomain,
    pub selector: KeySelector,
    pub ops: KeyOps,
    pub requested_ttl: Duration,                  // clamped by policy (§3.11)
    pub reason: LeaseReason,                      // Prefetch | FirstUse | Renewal | Rotation | Rewrap
}
pub struct LeaseInfo {                            // never contains material
    pub lease_id: LeaseId, pub key: KeyRef, pub ops: KeyOps, pub mode: ReleaseMode,
    pub version_state: KeyVersionState,           // Active | DecryptOnly
    pub local_deadline: MonotonicInstant, pub renew_at: MonotonicInstant,
    pub confirm_by: Option<MonotonicInstant>,
    pub stamp: AuthorityStamp, pub policy_generation: KeyPolicyGeneration,   // SEAM-02 §3.8
    pub revocation_seq: u64,
    pub transport: KeyTransportReport,
}
pub enum KeyReadiness {
    NotRequired,                                  // outside the consumer set (raw path)
    Ready { until: MonotonicInstant },
    Degraded { until: MonotonicInstant, reason: DegradeReason },   // renewals failing, lease still valid
    Acquiring,
    Unavailable { reason: KeyError },             // fail closed
}

pub trait KeyProvider: Send + Sync + 'static {
    /// Enumerated from GetCapabilities at startup and after authority changes; a provider lacking a
    /// capability required by the consumer set makes the service fail readiness (INV-KEY-25).
    fn capabilities(&self) -> &ProviderCapabilities;
    /// Non-blocking; feeds SEAM-08 `key_ready` and SEAM-11 eligibility.
    fn readiness(&self, domain: &KeyDomain) -> KeyReadiness;
    /// Acquire or renew a lease; returns metadata only.
    async fn ensure_lease(&self, req: &LeaseRequest) -> Result<LeaseInfo, KeyError>;
    /// Write path: fresh single-use DEK + envelope TLV values for SEAM-04.
    async fn new_record_key(&self, ctx: &EnvelopeContext) -> Result<WriteKey, KeyError>;
    /// Read path: validate the envelope against ctx (namespace, domain, BEP equal or reuse_compatible
    /// (§3.10 check 4), purpose, key ownership), then unwrap locally (mode 1) or through UnwrapDeks (mode 2).
    /// `env` is the newest SEAM-03 superseding envelope for the record whose key version is Active or
    /// DecryptOnly; otherwise the in-record WRAPPED_DEK (SEAM-04 OD-PF-18 (b)).
    async fn open_record_key(&self, ctx: &EnvelopeContext, env: &EnvelopeRef<'_>) -> Result<ReadKey, KeyError>;
    /// Same-profile rotation: produce a new WRAPPED_DEK value under `to`; the caller stores it as a SEAM-03
    /// superseding envelope and never touches the record (SEAM-04 OD-PF-18 (b)).
    async fn rewrap(&self, ctx: &EnvelopeContext, env: &EnvelopeRef<'_>, to: KeyVersion)
        -> Result<WrappedDekValue, KeyError>;
    /// Working-key operations for non-DEK purposes; all local with a valid lease.
    async fn mac(&self, domain: &KeyDomain, msg: &[u8]) -> Result<MacTag, KeyError>;          // manifest-auth
    async fn mac_verify(&self, domain: &KeyDomain, key: &KeyRef, msg: &[u8], tag: &[u8]) -> Result<(), KeyError>;
    async fn fingerprint(&self, domain: &KeyDomain, alg_version: u16, data: &[u8])
        -> Result<KeyedFingerprint, KeyError>;                                               // fingerprint
    async fn seal(&self, domain: &KeyDomain, aad: &[u8], plaintext: &[u8]) -> Result<SealedValue, KeyError>;
    async fn open(&self, domain: &KeyDomain, aad: &[u8], sealed: &SealedValue) -> Result<SecretBytes, KeyError>;
    /// Verify a signed key record against pinned trust (§3.18).
    async fn verify_record(&self, rec: &SignedKeyRecord) -> Result<VerifiedKeyRecord, KeyError>;
    /// Drop material: revocation, drain, admission loss or development-mode entry.
    async fn withdraw(&self, what: Withdraw, reason: WithdrawReason) -> WithdrawReport;
    /// Per-authority negotiated transport and custody, for status APIs (§3.19).
    fn transport_report(&self) -> Vec<KeyTransportReport>;
}

pub struct WriteKey { pub dek: SingleUseDek, pub envelope: EnvelopeValues, pub use_epoch: KeyUseEpoch }
pub struct ReadKey  { pub dek: Dek, pub use_epoch: KeyUseEpoch }
pub struct EnvelopeValues { pub key_context: [u8; 40], pub wrapped_dek: WrappedDekValue }  // SEAM-04 TLV values
```

Secret containers [PROPOSED]: `Dek`, `SingleUseDek`, `WorkingKey` and `SecretBytes` live in the locked arena
(§3.16), are `!Clone`, `!Debug` (redacted `Debug`), zeroize on drop, and expose bytes only through
`expose_to(&self, sink: &mut dyn KeyImportSink)`, implemented by the `aws-lc-rs` wrapper in this crate and by the
SEAM-10 shim key import in `nv-stx-nvidia` (whose copies are also locked and zeroized, SEAM-10 L871). No
`as_bytes()` exists on any secret type. Key state that the crypto library builds from imported bytes is outside the
arena. That covers the AES-GCM key schedules in `aws-lc-rs` `UnboundKey`/`LessSafeKey`, HKDF pseudo-random keys and
HMAC keys, all held in aws-lc's own heap. How INV-KEY-12 applies to that state is **OD-KEY-23 (open,
security-relevant)**, and code that builds it is tagged `// SEAM-15 OD-KEY-23` until WP-M0-23 confirms it [PROPOSED].

Implementations [PROPOSED]:

| Implementation | Crate | Use |
|---|---|---|
| `KmsClient` | `nv-stx-kms-client` | production and colocated development; same code over TCP or UDS (§3.21) |
| `TestKeyProvider` | `nv-stx-kms-client` feature `test-provider` | unit tests, boundary-failure tests and golden fixtures only; refuses to start unless the build is a test build [PROPOSED]; never labelled a TEE or given a confidential-assurance claim [ARCH] (MVP §4 L349); never reported as a KMS custody profile [PROPOSED] |
| Confidential provider | next phase | protected recipients, customer custody, same trait [ARCH] (MVP §4 L326; CONF §1.3 L67); an early confidential prototype uses the real M1 KMS contract, not mock semantics [ARCH] (CONF §1.4 L80) |

### 3.10 Kernel key-release mediation (consumer contract)

[ARCH] The kernel keeps key-release decisions when keys are used (CPD §2 L79; MKT §1 L35; MVP §20 L1437); the kernel
decides who may receive data and any configured keys, and CP-011 is a privileged implementation, not a tenant
crypto hook (CPD §4 L151); the kernel enforces namespace/domain, protection and key-use constraints itself and
provider receipts cannot replace them (MVP §9 L594).

```rust
// crates/nv-stx-kernel/src/keys.rs   (feature `keys`; SEAM-01 §3.5)
pub struct KeyReleaseAuthority {
    provider: KeyProviderHandle,
    role: KmsClientRole,
    assignments: Arc<NamespaceAssignments>,   // SEAM-11: namespaces this instance serves
}
impl KeyReleaseAuthority {
    /// SEAM-15 INV-KEY-01: only called when the bucket's encryption mode is Encrypted.
    pub async fn record_key_for_write(&self, ctx: &RequestContext) -> Result<WriteKey, KeyError>;
    /// SEAM-15 INV-KEY-10: envelope namespace/domain/purpose must match ctx before any unwrap.
    pub async fn record_key_for_read(&self, ctx: &RequestContext, hdr: &RecordKeyContext)
        -> Result<ReadKey, KeyError>;
    pub fn release_guard(&self, k: &ReadKey) -> Result<(), KeyError>;  // SEAM-15 INV-KEY-28: epoch check before release
}
```

Checks before the provider is called [PROPOSED order; each row's rule ARCH where cited]:

| # | Check | Failure |
|---|---|---|
| 1 | `ctx.profile.trust_class == TrustedInfrastructure` [ARCH] (MVP §4 L333) | `ProfileNotImplemented` |
| 2 | The bucket context says `Encrypted` (write) or the record header says encrypted (read); never the current bucket default for reads [ARCH] (MVP §9 L605) | `NotSelected` |
| 3 | `ctx.scope` is in `assignments` for this role [ARCH] (MVP §12 L900) | `NamespaceNotAssigned` |
| 4 | For reads: record tenant/namespace equal `ctx.scope` [ARCH] (MVP §6 L413); record security domain equals the bucket's domain and no envelope is reused across encryption profiles [ARCH] (MVP §10 L633; §9 L590; §7 L528; §18 L1337); envelope BEP equals the bucket's BEP, or SEAM-02 `reuse_compatible(envelope_bep_record, bucket_bep_record)` holds (same namespace, same `SecurityDomainId`, equal mode/provider/suite/settings_digest/key_authority) [PROPOSED] (OD-KEY-18 (a), SEAM-02 §3.10, OD-DM-16 (a)); the WrapContext still binds the writer's BEP (INV-KEY-14) | `NamespaceMismatch` / `EnvelopeInvalid` |
| 5 | Role may request the purpose (§3.4) | `RoleNotPermitted` |

### 3.11 Leases

#### 3.11.1 Lease fields

[ARCH] Mandatory key-release fields: actor/namespace/purpose, key version, recipient evidence, lease expiry and
revocation (ADMIN §9.4 L316). Key issuance/renewal needs a current quorum-authorized decision (MVP §10 L676).
[PROPOSED] grant fields:

| Field | Type | Unit | Rule |
|---|---|---|---|
| `lease_id` | `LeaseId` | - | stable across renewals |
| `key` | `KeyRef` | - | namespace, domain, purpose, key ID and version |
| `ops` | `KeyOps` | - | subset of the purpose's ops; `DecryptOnly` versions never carry `WRAP`/`SEAL`/`MAC` |
| `mode` | `ReleaseMode` | - | §3.6 |
| `recipient` | `{node_id, role, instance_id, instance_generation, admission_id, client_spki_sha256[32]}` | - | recipient evidence; equals the session's mTLS identity |
| `ttl_ms` | u32 | ms | relative; `≤ policy.max_ttl`, `≤` remaining admission validity, `≤` remaining evidence/collateral age bound |
| `renew_after_ms` | u32 | ms | server-jittered (§3.11.3) |
| `confirm_within_ms` | u32 | ms | 0 = no confirmation requirement (revocation class `standard`) |
| `max_wraps` | u32 | count | 0 = unbounded (deterministic wrap); else the `aes256-gcm-wrap-v1` limit for this lease |
| `stamp` | `AuthorityStamp {term u64, commit_index u64, member_id[16]}` | - | the quorum decision the grant was issued under; `member_id` is the SEAM-02 `KmsMemberId` (`km`, 0x0070) of the deciding member; stamps order lexicographically on (`term`, `commit_index`, `member_id` bytes) [PROPOSED] |
| `policy_generation` | `KeyPolicyGeneration` (SEAM-02 §3.8; u64 on the wire) | - | key-policy generation for (ns, domain, purpose) |
| `revocation_seq` | u64 | - | authority-wide revocation sequence at issue |
| `version_state` | enum | - | `Active` or `DecryptOnly` |
| `material` | §3.13 | - | absent for `public-only` |
| `audit_ref` | 16 B | - | opaque ID of the durable KMS audit record |

Local deadline [PROPOSED; INV-KEY-30]: the client records `t_send` from its `MonotonicClock` (CLOCK_BOOTTIME,
SEAM-06 §3.15.4) when it sends the request, and sets
`local_deadline = t_send + ttl_ms − drift_margin_ms`, where `drift_margin_ms = max(1 000, ttl_ms / 1 000)`
(1 000 ppm, far above normal crystal rate error). Because `t_send` precedes the KMS issue time and the margin
covers clock-rate differences between the client and KMS monotonic clocks, the client deadline is never later than
the KMS deadline, whatever the wall clocks say. Wall-clock time never extends a lease. CLOCK_BOOTTIME keeps
counting while a process is stopped, paused in a debugger or suspended, so a breakpoint never suspends a lease
[ARCH] breakpoints do not suspend distributed leases (MVP §3 L252) (INV-KEY-42). (The fsp01 card's wall clock is
more than a year behind after reboot, brief §6.)

#### 3.11.2 Client lease state machine

```mermaid
stateDiagram-v2
    [*] --> Requested: ensure_lease or prefetch
    Requested --> Active: LeaseGrant verified (stamp, revocation_seq, profile)
    Requested --> Failed: denial or deadline
    Active --> Renewing: now >= renew_at
    Renewing --> Active: renewal granted
    Renewing --> Degraded: renewal failed, deadline not reached
    Degraded --> Renewing: backoff elapsed
    Degraded --> Expired: now >= local_deadline or confirm_by missed
    Active --> Expired: now >= local_deadline
    Active --> Revoked: RevocationNotice or ConfirmLeases says revoked
    Degraded --> Revoked: revocation learned
    Active --> Withdrawn: drain, admission loss, development-mode entry
    Expired --> Zeroized
    Revoked --> Zeroized
    Withdrawn --> Zeroized: ReleaseLease sent best effort
    Failed --> [*]
    Zeroized --> [*]
```

| State | Material usable for | Readiness |
|---|---|---|
| `Active` | ops in the grant | `Ready` |
| `Renewing`, `Degraded` | ops in the grant until `local_deadline` [ARCH] cached keys usable only within valid leases (MVP §10 L645) | `Ready` / `Degraded` |
| `Expired`, `Revoked`, `Withdrawn`, `Zeroized` | nothing; material zeroized before the state is published | `Unavailable` |

[ARCH] A timeout never extends an existing lease (MVP §3 L278); at expiry access fails closed (MVP §10 L740).
Expiry and revocation stop future use only: they cannot claw back material or plaintext already released, which is
why the documented deadline is bounded rather than claimed to be immediate [ARCH] (CONF §5.6 L249; MVP §10 L645).

#### 3.11.3 Timing defaults

[ARCH] Signed-policy refresh intervals, maximum evidence/collateral age and bounded lease/failure deadlines are
defined during M0 qualification (MVP §3 L278); the admission/key-lease expiry policy is pinned there
(MVP §23 L1682). Indefinite caching, immediate revocation and unlimited offline availability cannot all be promised;
the deadline is documented (MVP §10 L645). The values below are [PROPOSED] starting points for that qualification
(OD-KEY-03); they are engineering criteria, not measured results [ARCH framing] (MVP §1).

| Parameter | `standard` revocation class | `strict` revocation class |
|---|---|---|
| `max_ttl` (policy) | 900 s | 300 s |
| Default requested TTL | 600 s | 300 s |
| Minimum TTL | 60 s | 60 s |
| `renew_at` | `t_send + ttl × U(0.5, 0.7)`, seeded by `(node_id, lease_id)` | same |
| `confirm_within` | 0 (none) | 30 s |
| Revocation apply after notice receipt | ≤ 1 s | ≤ 1 s |
| Documented revocation deadline, connected | notice delivery + 1 s | notice delivery + 1 s |
| Documented revocation deadline, partitioned | remaining TTL (≤ 900 s) | ≤ 30 s |
| Renewal retry | SEAM-20 §3.12 backoff profile `kms.call` (values owned there, `schemas/errors/backoff-profiles.v1.toml`); retries stop at `local_deadline` at the latest and never extend it | same |

### 3.12 Wire protocol `nvkms/1`

#### 3.12.1 Channels and sessions

| Item | Rule | Tag |
|---|---|---|
| Transport (production) | TCP to a KMS member's client listener (port from the SEAM-12 registry), TLS 1.3, ALPN `nvkms/1` | [ARCH] authenticated PQ TLS for key/control exchanges (MVP §10 L682); [PROPOSED] ALPN |
| Transport (colocated development) | Same TLS session over the Unix-domain stream socket `/run/nv-stx/kms/local.sock` (SEAM-12 `kms.local` 0x0032; directory and modes per SEAM-19 §3.9: `nvstx-kms:nvstx-kmsclient 0750`), `SO_PEERCRED` checked against the admitted lb/storage accounts; same authorization contract | [ARCH] private authenticated local transport with the same authorization contract (MVP §10 L682); [PROPOSED] mechanism (OD-KEY-05) |
| Not a transport | RDMA, SEAM-09 payload channels, SEAM-08 sessions | [ARCH] (MVP §10 L682; SEAM-09 INV-TR-23) |
| Session scope | each session is bound in `HELLO` to exactly one scope: `Infrastructure` (capabilities, verification keys, notices of admission revocation) or one `NamespaceScope`; every request must carry the session's scope | [PROPOSED] following [ARCH] no cross-namespace session reuse and isolated caller sessions (MVP §10 L738; §18 L1321) (OD-KEY-06) |
| Connection reuse | one long-lived session per (client process, authority member, scope), opened lazily, closed after 600 s idle [PROPOSED] (§3.24) | [ARCH] reuse bounded authenticated connections (MVP §10 L730) |
| Member choice | any admitted member of the authority; on `NOT_AUTHORITATIVE` follow `leader_hint` | [PROPOSED] (OD-KEY-10) |
| Fresh key shares | every full handshake uses a fresh ephemeral hybrid key share; no key-share caching across sessions or namespaces | [ARCH] no cross-namespace key cache, session or PQ secret reuse (MVP §10 L738); fresh hybrid exchange on resumption (MVP §10 L730); a fresh ephemeral key share on every full handshake and no cross-session key-share caching [PROPOSED] |

#### 3.12.2 TLS policy per transport profile

[ARCH] TLS 1.3 with hybrid `X25519MLKEM768`, initially `TLS_AES_256_GCM_SHA384`; require an admitted negotiated group
and cipher before application credentials or key material are sent; pin the interoperable protocol version
(MVP §10 L714). `prefer-post-quantum` is insufficient: restrict acceptable groups and verify the negotiated result;
pin the exact group/wire specification in the compatibility manifest (MVP §10 L722). [PROPOSED] (XO ruling,
7 November 2026) The pinned hybrid group and wire specification are recorded by the workspace `Cargo.toml`/`Cargo.lock`
pins (`aws-lc-rs` 1.18.2, `rustls` 0.23.46) together with the closed OD-KEY-22 row; no separate compatibility manifest
is kept. Disable 0-RTT for key
operations, require an admitted fresh hybrid exchange on resumption, invalidate tickets on relevant policy/identity
changes (MVP §10 L730; §12 L868). Prefer mutual TLS (MVP §10 L726).

| Setting | `hybrid-kms@1` (M1) | `pqc-authenticated-kms@1` (M2) | `legacy-classical-only@1` |
|---|---|---|---|
| Protocol versions | TLS 1.3 only | TLS 1.3 only | TLS 1.3 only |
| Key-exchange groups offered/accepted | exactly `X25519MLKEM768` (IANA codepoint `0x11EC`). The pinned hybrid group and wire specification are recorded by the workspace `Cargo.toml`/`Cargo.lock` pins (`aws-lc-rs` 1.18.2, `rustls` 0.23.46) together with the closed OD-KEY-22 row; no separate compatibility manifest is kept. | same | classical group named in the profile |
| Cipher suites | exactly `TLS_AES_256_GCM_SHA384` (`0x1302`) | same | same |
| Client authentication | mTLS with the SEAM-13 service certificate | mTLS with PQ (ML-DSA-65) or a reviewed composite certificate through an interoperable protocol supported by the selected stack | mTLS |
| Server authentication | KMS member certificate, role `kms`, chained to the pinned KMS trust anchors | PQ as above | classical |
| Early data | disabled on both sides | disabled | disabled |
| Resumption | only with a fresh (EC)DHE+ML-KEM exchange (`psk_dhe_ke`); the negotiated group is re-verified; if the pinned library cannot assert this, resumption is disabled | same | same |
| Ticket invalidation | client drops its ticket cache for (authority, scope) on own certificate rotation, admission generation change, policy-generation notice, trust-anchor change or profile change; server rotates ticket keys on the SEAM-22 equivalents | same | same |
| Reported authentication class | `classical` | `pq` (only after the qualified interoperable path, both directions) | `classical`, transport `classical` |
| Selection | admitted profile for the namespace, from its product-provider profile record [ARCH] (MVP §6 L486) | admitted profile for the namespace | only when explicitly selected and audited for that namespace/authority; never a fallback and never PQ evidence [ARCH] (MVP §10 L730) |

[ARCH] Classical certificate signatures remain classical authentication even with a hybrid key exchange; report the
properties separately (MVP §10 L726). No ad hoc signed-JSON handshake bridges unsupported products (MVP §10 L728).
The `rustls` APIs used to restrict groups and to read the negotiated group and suite are pinned at M0 [PROPOSED].

Server authentication by identity URI [PROPOSED] (#1484, lane nv-stx7, XO ruling): with a pinned KMS trust anchor the
client authenticates the KMS by its role `kms` identity URI, never a DNS name (`kms_client_config_pinned_uri`, SEAM-13
§3.13). Everything else is as `kms_client_config`: TLS 1.3 only, no early data, resumption disabled.

Post-handshake check (both sides) [PROPOSED; enforces ARCH MVP §10 L714]: before the first application frame, each
side reads the negotiated version, suite and group from its TLS library, compares them with the admitted profile for
the scope and, on mismatch, closes the connection without sending application data and emits the audit kind
`kms.downgrade.rejected` (server side, SEAM-18 §3.6 registry) or `key.downgrade.rejected` (client side, proposed
addition to that registry, §3.25).

#### 3.12.3 Frame layout

[PROPOSED] Same shape as SEAM-08's `nvrpc/1` header with a distinct magic, so the KMS never shares a decoder state
with lb/storage RPC (OD-KEY-06). Big-endian; one 24-byte header then a protobuf body
(`schemas/rpc/kms/v1/*.proto`).

| Offset | Size | Field | Type | Rule |
|---|---|---|---|---|
| 0 | 4 | `magic` | `4E 56 4B 4D` ("NVKM") | mismatch: close without reply |
| 4 | 1 | `frame_version` | u8 = 1 | other: `SESSION_ERROR(VERSION_UNSUPPORTED)` |
| 5 | 1 | `frame_type` | u8 | unknown: `PROTOCOL_VIOLATION`, close |
| 6 | 2 | `flags` | u16 | `0x0001 END_STREAM`; `0x0002 SECRET_BODY` (body carries key material); others reserved ⇒ violation |
| 8 | 8 | `stream_id` | u64 | 0 = session frames; client odd, server even; strictly increasing |
| 16 | 4 | `body_len` | u32 | ≤ negotiated `max_body` (default 65 536, hard cap 262 144); larger ⇒ violation before allocation |
| 20 | 4 | `reserved` | u32 = 0 | non-zero ⇒ violation |

| `frame_type` | Name | Stream | Body |
|---|---|---|---|
| 0x01 | `HELLO` | 0 | `Hello` |
| 0x02 | `HELLO_ACK` | 0 | `HelloAck` |
| 0x10 | `REQUEST` | new | `Request` |
| 0x11 | `RESPONSE` | existing | `Response` (always `END_STREAM`; methods are unary) |
| 0x12 | `NOTICE` | 0 | `Notice` (server push, §3.14) |
| 0x13 | `NOTICE_ACK` | 0 | `NoticeAck { notice_seq }` |
| 0x30 / 0x31 | `PING` / `PONG` | 0 | `{ nonce u64 }` |
| 0x40 | `GOAWAY` | 0 | `GoAway { last_stream, reason, retry_member_hint }` |
| 0x41 | `SESSION_ERROR` | 0 | `SessionError { status, detail ≤ 256 B }`; sender closes |

`SECRET_BODY` rule [PROPOSED; INV-KEY-12]: a receiver decodes a `SECRET_BODY` frame directly into the locked arena
and zeroizes the receive buffer and any intermediate decode buffer before releasing it. Senders set the flag on
every frame that carries `Material`.

#### 3.12.4 Session establishment

```mermaid
sequenceDiagram
    participant C as kms-client (lb or storage)
    participant M as nv-stx-kms member
    participant V as nv-stx-verifier (earlier, SEAM-13)
    V-->>C: signed admission result bound to service key, device, role, namespaces
    C->>M: TCP + TLS 1.3 ClientHello (groups = X25519MLKEM768 only, no early data)
    M->>C: ServerHello, KMS certificate (role kms), CertificateRequest
    C->>M: client certificate (service identity), Finished
    Note over C,M: both sides verify negotiated version, suite, group against the admitted profile
    C->>M: HELLO {version, features, scope, role, node, instance, admission_result, profile, node_mode, last_revocation_seq}
    M->>M: verify admission (signature, freshness, SPKI = client cert, role, scope, production mode)
    M->>C: HELLO_ACK {member, authority, stamp, accepted features, transport report, custody, limits, revocation catch-up}
    C->>M: REQUEST GetCapabilities (first use per authority generation)
```

`Hello` / `HelloAck` (`schemas/rpc/kms/v1/session.proto`) [PROPOSED]:

```proto
syntax = "proto3";
package nvstx.kms.v1;

message ProtocolVersion { uint32 major = 1; uint32 minor = 2; }      // major 1
message ProfileRef { string id = 1; uint32 version = 2; }             // SEAM-02 §3.12 registry
message SessionScope { oneof s { Infrastructure infrastructure = 1; NamespaceScope ns = 2; } }
message Infrastructure {}
message NamespaceScope { bytes tenant_id = 1; bytes namespace_id = 2; } // 16 B each

message Hello {
  ProtocolVersion version = 1;
  fixed64 required_features = 2;          // schemas/rpc/kms/features.toml
  fixed64 optional_features = 3;
  SessionScope scope = 4;
  uint32 role = 5;                        // KmsClientRole (§3.4)
  bytes node_id = 6;                      // 16 B
  bytes instance_id = 7;                  // 16 B
  uint64 instance_generation = 8;
  bytes admission_result = 9;             // SEAM-13 signed result, <= 4096 B
  ProfileRef transport_profile = 10;      // what the client requires for this scope
  uint32 node_mode = 11;                  // 1 production, 2 development
  uint64 development_epoch = 12;          // 0 in production
  uint32 max_body = 13;
  bytes software_digest = 14;             // sha256 of the running release; audit only
  repeated uint32 purposes = 15;          // purposes this session will use (role-filtered)
  uint64 last_revocation_seq = 16;        // for catch-up after reconnect
}
message AuthorityStamp { uint64 term = 1; uint64 commit_index = 2; bytes member_id = 3; }
message HelloAck {
  ProtocolVersion version = 1;
  fixed64 accepted_features = 2;
  bytes authority_id = 3;
  AuthorityStamp stamp = 4;
  TransportReport transport = 5;          // as the server observed the handshake
  ProfileRef custody_profile = 6;
  Limits limits = 7;                      // max_inflight, max_batch, max_unwrap_batch, max_ttl_ms
  uint64 revocation_seq = 8;
  repeated RevocationItem catch_up = 9;   // items since last_revocation_seq, or empty with resync=true
  bool resync = 10;                       // client must withdraw and re-acquire everything for this scope
  uint64 server_time_unix_ms = 11;        // informational; never used to extend a lease
}
```

### 3.13 Methods and server obligations

`Request { method u16, request_id KeyRequestId, deadline_ms u32, trace_context bytes (SEAM-18), scope, oneof body }`;
`Response { status u16 (KeyStatus, §6), error nvstx.errors.v1.ErrorStatus (present iff status ≠ OK; carries the
SEAM-20 code, kind, retry class and retry_after_ms), oneof body }` [PROPOSED]. `KeyStatus` is the KEY-local wire
name; `ErrorStatus` is the shared SEAM-20 envelope that SEAM-20 §3 already assigns to the KMS protocol, so the two
never disagree (OD-KEY-20).

| Code | Method | Request body | Response body | Idempotency | Status |
|---|---|---|---|---|---|
| 0x0001 | `GetCapabilities` | - | `ProviderCapabilities` | safe | M1 |
| 0x0010 | `AcquireLease` | `{domain, selector, ops, mode, requested_ttl_ms, reason}` | `LeaseGrant` | same `request_id` + same body ⇒ same `lease_id` (material re-sent); different body ⇒ `REPLAY_REJECTED` | M1 |
| 0x0011 | `RenewLease` | `{lease_id}` | `LeaseGrant` (same `lease_id`) | safe to repeat | M1 |
| 0x0012 | `ReleaseLease` | `{lease_ids[≤1024], reason}` | `{released[]}` | safe | M1 |
| 0x0013 | `ConfirmLeases` | `{lease_ids[≤1024], last_revocation_seq}` | `{per-lease status, revocation_seq, catch_up[]}` | safe | M1 |
| 0x0020 | `IssueDekBatch` | `{domain, bep, suite, count ≤ 256}` | `{lease_id, items[{dek 32 B, wrapped_dek_value}]}` | not idempotent; a retried call yields a new batch; unacknowledged DEKs are never used | M1 when pool mode is admitted |
| 0x0021 | `UnwrapDeks` | `{domain, items[≤64]{bep, key_context[40], wrapped_dek_value, record_id}}` | `{items[{dek or status}]}` | safe | M1 when pool mode is admitted |
| 0x0022 | `RewrapEnvelopes` | `{domain, to_version, items[≤64]{key_context, wrapped_dek_value}}` | `{items[{wrapped_dek_value or status}]}` | safe (deterministic for KWP) | M1 |
| 0x0030 | `GetVerificationKeys` | `{purposes[]}` | `PublicKeySet` signed by the authority trust root | safe | M1 classical, M2 ML-DSA |
| 0x0031 | `GetKeyPolicy` | `{domain}` | `SignedKeyRecord` (KeyPolicyRecord) | safe | M1 |

`Material` [PROPOSED]: `oneof { bytes working_key (32 or 48 B); DekBatch; PublicKeySet }` plus
`material_protection: CHANNEL_ONLY = 1 | SEALED_TO_RECIPIENT = 2 (reserved for the confidential layer; baseline
rejects)`. Material is protected by the admitted TLS channel only; no extra application-layer KEM envelope is added
[ARCH] (MVP §10 L718).

`ProviderCapabilities` [PROPOSED]: `{authority_id, authority_generation, custody_profile, separation (0.13: Dpu | Host,
the member's trust boundary, §3.19 rule 8), admitted_transport_profiles[],
purposes[{purpose, modes[], wrap_algs[], suites[], max_ttl_ms, revocation_class}], sig_algs[], limits, external_provider
{class: none|hsm|managed-kms, qualified: bool}, downstream_hops[{hop, protection_profile}], pq_conformance_ids[]}`.
The client rejects an authority whose capabilities miss anything its consumer set needs, or whose `downstream_hops`
include a hop weaker than a scope's required profile [ARCH] (MVP §10 L730, L732).

**Server obligations for `AcquireLease` and `RenewLease`** (the KMS answers nothing else first). Every row is
evaluated on every call, including renewals [ARCH] (MVP §3 L269, L276):

| # | KMS check | Failure status | Tag |
|---|---|---|---|
| 1 | Session transport meets the scope's required profile (namespace policy may require more than the session offered) | `TRANSPORT_PROFILE_MISMATCH` | [ARCH] (MVP §10 L730) |
| 2 | Admission result: verifier signature valid, not expired, not revoked within the bounded revocation age, subject SPKI equals the client certificate, role and scope covered, device admission current, `node_mode` production (unless this is a development authority) | `DENIED_ADMISSION` / `DEVELOPMENT_MODE_CONFLICT` | [ARCH] (MVP §3 L269, L276; §18 L1323; PDE §3 L64) |
| 3 | The namespace key domain (SEAM-22 §3.8 `DomainState`) is `Active` (suspension denies new access); or it is `Restoring` (`Staging`) and the request is a restore-scoped staging lease. That lease is purpose `backup-wrap` with ops `UNWRAP` only (role `BackupWorker`) or purpose `metadata-value` with ops `OPEN` only (role `Storage`), requested by the target nv-stx-storage identity that nv-stx-verifier admitted for the restore (row 2; SEAM-24 V6). The KMS binds the lease to the domain's `restore_id` taken from its domain record, so no wire field is added, and revokes it when promotion begins or the restore is aborted. While `Restoring`, every other purpose, any `WRAP`, `SEAL`, `MAC` or `FINGERPRINT` op, and `IssueDekBatch` are refused, and every lease is refused while `Promoting`. SEAM-22 §3.8 owns the key-domain states and what each admits; this row mirrors it | `NAMESPACE_INACTIVE` | [ARCH] suspension denies new access (MVP §6 L464); staging exception [PROPOSED] following [ARCH] recover required keys into a fenced staging domain before publication (MVP §14 L1011); SEAM-22 §3.8, §3.10 row 3; SEAM-24 §3.14.3 |
| 4 | Role may receive the purpose; the instance is assigned to the namespace | `DENIED_ROLE` | [ARCH] (MVP §10 L708) |
| 5 | Domain and BEP belong to the namespace; the BEP is `Encrypted` under this authority | `NAMESPACE_MISMATCH` | [ARCH] (MVP §10 L732) |
| 6 | Selected key belongs to (namespace, domain, purpose); version state permits the ops (`Active`: all; `DecryptOnly`: unwrap/open/verify only; `Revoked`/`Retired`/`Destroyed`: none) | `NAMESPACE_MISMATCH` / `KEY_REVOKED` / `KEY_UNAVAILABLE` | [ARCH] (MVP §10 L732; §18 L1319) |
| 7 | Policy decision is current at this member: linearizable read at the current term; a minority or stale leader refuses | `NOT_AUTHORITATIVE {leader_hint}` | [ARCH] (MVP §10 L676; §18 L1321) |
| 8 | Requested mode permitted by custody policy | `MODE_NOT_PERMITTED` | [ARCH] (MVP §10 L736) |
| 9 | TTL = min(requested, policy max, admission remaining, evidence/collateral age remaining) | (clamp, no error) | [ARCH] bounded lease (MVP §3 L269); [PROPOSED] min rule |
| 10 | Per-namespace rate limits and provider/HSM budgets | `RATE_LIMITED` / `OVERLOADED` with `retry_after_ms` | [ARCH] (MVP §10 L740; CONF §5.4 L225) |
| 11 | Additional denial from `RuntimePolicyAdvisor`/`SecuritySignalSource` may only deny, never grant | `DENIED_POLICY` | [ARCH] (CPD §4 L178; NVI §3 L129) |
| 12 | Durable namespace-private audit append with actor, namespace, purpose, key version, recipient evidence, expiry, revocation sequence, negotiated profile | `UNAVAILABLE` if audit cannot be made durable (its `ErrorStatus` carries `TEL_AUDIT_RESERVE_FULL` for a full K1 audit reserve, `KMS_QUORUM_UNAVAILABLE` for a failed commit; §6, SEAM-22 §3.10 row 12) | [ARCH] fields (ADMIN §9.4 L316); [PROPOSED] audit-before-release ordering |
| 13 | Respond with `LeaseGrant`; material only in a `SECRET_BODY` frame | - | [PROPOSED] |

`UnwrapDeks` additionally validates each item's KEY_CONTEXT against the session scope and the request domain, and
re-derives the WrapContext itself; it never trusts the client's view of the key ID [ARCH] (MVP §10 L667, L732). The
per-item check order and statuses are SEAM-22 §3.10 "Remote unwrap" [PROPOSED] (0.5).
`RewrapEnvelopes` runs only within an unchanged provider/profile [ARCH] (MVP §10 L643, L742).

### 3.14 Notices

| Notice | Fields | Client action | Tag |
|---|---|---|---|
| `RevocationNotice` | `{notice_seq, revocation_seq, items[{scope?, lease_ids?, key_id?, key_version?, purpose?, admission_id?, reason}], effective_at_stamp}` | stop new use at once; advance `KeyUseEpoch` for affected domains; zeroize; ack within 1 s; send `ReleaseLease` | [ARCH] revocation invalidates caches and active capabilities within the documented deadline (MVP §10 L645) |
| `PolicyChanged` | `{scope, domain, purpose, policy_generation: KeyPolicyGeneration}` | drop tickets for the scope; renew affected leases before next new-key use | [ARCH] tickets invalidated on policy changes (MVP §10 L730) |
| `RotationAvailable` | `{scope, domain, purpose, new_key_id, new_version}` | acquire a lease for the new version (staggered); new wraps use it; keep the old lease for unwrap while it is valid | [ARCH] same-provider rotation (MVP §10 L643) |
| `AdmissionRevoked` | `{admission_id, reason}` | withdraw every lease on every scope for this instance; readiness `Unavailable` | [ARCH] (MVP §3 L278; §18 L1323) |
| `GoAway` | `{reason: drain|leader_change|policy|shutdown, retry_member_hint}` | finish in-flight, reconnect elsewhere with the same profile | [ARCH] no weaker profile on failover (MVP §10 L730) |

Missed notices [PROPOSED]: `revocation_seq` is authority-wide and monotonic. On reconnect the client sends
`last_revocation_seq`; the server returns `catch_up` items or `resync = true`, after which the client withdraws and
re-acquires everything for that scope. A grant whose `revocation_seq` is lower than the client's last seen value,
or whose `AuthorityStamp` is lexicographically lower than the highest stamp the client has seen for that authority,
is rejected (`STALE_AUTHORITY`) [PROPOSED mechanism for ARCH: minorities must not renew leases or roll back
revocation (MVP §18 L1321)].

### 3.15 Sequences

**Encrypted PUT, warm and cold** (mode 1):

```mermaid
sequenceDiagram
    participant IO as object-io (storage)
    participant KR as kernel::keys
    participant KP as KmsClient
    participant K as nv-stx-kms
    participant C11 as CP-011
    participant PF as CP-014 / nv-stx-format
    IO->>KR: record_key_for_write(ctx)
    KR->>KR: checks 1-5 (§3.10)
    KR->>KP: new_record_key(EnvelopeContext)
    alt IWK lease cached and Active
        KP->>KP: DEK = random 32 B; wrap with aes256-kwp-ctx-v1 under IWK
    else no lease (cold)
        KP->>K: AcquireLease(object-record, CurrentForWrite)
        K->>K: obligations 1-12
        K-->>KP: LeaseGrant + IWK (SECRET_BODY)
        KP->>KP: store IWK in locked arena; then wrap
    end
    KP-->>KR: WriteKey {SingleUseDek, KEY_CONTEXT, WRAPPED_DEK, use_epoch}
    KR-->>IO: WriteKey
    IO->>C11: seal_once(dek, nonce, AAD from SEAM-04 §3.11, payload)
    C11-->>IO: ciphertext + tag (DEK consumed and zeroized)
    IO->>PF: write record with KEY_CONTEXT, AEAD_PARAMS, WRAPPED_DEK TLVs
```

**Encrypted GET**: PF decodes the header ⇒ `kernel::keys.record_key_for_read` (checks incl. envelope/context match;
use the newest SEAM-03 superseding envelope whose key version is Active or DecryptOnly; otherwise the in-record
WRAPPED_DEK) ⇒ `open_record_key` (local unwrap with the cached IWK for `key_id@key_version`, or acquire a lease for that exact
version; in mode 2, DEK cache then `UnwrapDeks`) ⇒ CP-011 decrypts and verifies the tag ⇒ `release_guard` checks
`KeyUseEpoch` ⇒ bytes released [ARCH] never expose unauthenticated decrypted bytes (MVP §9 L609).

**Rotation and optional rewrap** (same provider/profile):

```mermaid
sequenceDiagram
    participant A as Security admin (SEAM-17)
    participant K as nv-stx-kms
    participant S as storage workers
    participant J as rewrap job (storage)
    A->>K: rotate (namespace, domain, purpose)
    K->>K: commit v+1 Active, v DecryptOnly through quorum
    K-->>S: RotationAvailable(v+1)
    S->>K: AcquireLease(Exact v+1) staggered
    Note over S: new records wrap under v+1; old records unwrap with v lease
    J->>S: for records with key_ref v (SEAM-03 RecordDirectory)
    S->>S: rewrap locally (both leases) or RewrapEnvelopes
    S->>S: write superseding envelope {record_id, key_id, key_version, key_context[40], wrapped_dek_value} into the SEAM-03 SupersedingEnvelope family; record bytes untouched (SEAM-04 OD-PF-18 (b))
    Note over K: v stays available while any protected reference needs it; retire/destroy is SEAM-22
```

[ARCH] Rotation may rewrap DEKs without rewriting object data (MVP §10 L643); old keys remain available while
protected references need them (MVP §18 L1319); rewrapping cannot retroactively protect captured material
(MVP §10 L742).

**Revocation** while connected: KMS commits revocation through quorum ⇒ `RevocationNotice` on every affected session
⇒ client advances `KeyUseEpoch`, zeroizes, acks ⇒ in-flight operations that obtained a key before the epoch change
fail at their release guard and release no further bytes [PROPOSED] ⇒ renewals for the revoked lease return
`KEY_REVOKED`. While partitioned: the lease stops at `min(local_deadline, confirm_by)`.

### 3.16 Worker key cache

[ARCH] Cache authorized intermediate keys and unwrapped DEKs in locked, non-dumpable memory with bounded capacity,
explicit expiry, zeroization and authenticated node access (MVP §10 L643). Cached material is addressed by the
complete authorized namespace/BEP/key/purpose/version/policy identity; no cross-namespace key cache, session or PQ
secret reuse (MVP §10 L738). The same contract covers KEM ephemeral secrets, signing material and native-provider
copies; hardware private keys exist only as handles (MVP §10 L738). Fence and clear cache entries before reuse
(CONF §5.4 L225).

```rust
// crates/nv-stx-kms-client/src/cache.rs
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub scope: NamespaceScope,
    pub security_domain: Option<SecurityDomainId>,
    pub purpose: KeyPurpose,
    pub bep: Option<BucketEncryptionProfileId>,   // DEK entries only
    pub key_id: KeyId,
    pub key_version: KeyVersion,
    pub policy_generation: KeyPolicyGeneration,   // SEAM-02 §3.8
    pub lease_id: LeaseId,
    pub record_id: Option<RecordId>,              // DEK entries only
}
```

| Entry kind | Contents | Bound | Expiry | Tag |
|---|---|---|---|---|
| Working-key lease | IWK / MAC key / fingerprint secret / sealing key | one per (scope, domain, purpose, key, version) in use | lease `local_deadline` | [ARCH] (MVP §10 L641-L643) |
| DEK (read) | unwrapped DEK | default 4 096 per namespace per process | min(300 s idle, lease deadline) | [ARCH] DEK caching allowed (MVP §10 L643); [PROPOSED] bounds |
| Pool | pre-wrapped single-use DEKs (each wrap context binds one BEP, so a pool serves one BEP) | default 64 per (namespace, domain, BEP), refill at 16, batch ≤ 256 | lease deadline | [ARCH] bounded pool (MVP §10 L641); [PROPOSED] bounds |
| Verification keys | public keys | per authority | key validity | [PROPOSED] |

Memory rules [PROPOSED; INV-KEY-12]: one locked arena per process (`mlock` plus `MADV_DONTDUMP`), sized from
`secret_memory_bytes` (storage 64 MiB, lb 4 MiB defaults; qualified against the card's memlock limit, about 4 GB on
fsp01); slots zeroized on free and again before reuse; per-namespace sub-budgets from SEAM-21 so one namespace cannot
evict another's entries beyond its share; no secret ever written to disk, swap, logs, traces, core dumps or crash
bundles; the arena is private to the process (no shared memory with plugin workers or other services). How this is
implemented under SEAM-01's unsafe policy is OD-KEY-07.

`KeyUseEpoch` [PROPOSED]: a per-process `u64` per (scope, domain, purpose) incremented on revocation, withdrawal or
admission loss. `WriteKey`/`ReadKey` carry the epoch they were issued under; `release_guard` and the publication
guard compare it with the current value. This is how "key revocation invalidates active capabilities" reaches
in-flight work [ARCH] (MVP §10 L645).

### 3.17 Outage and deadline behaviour

| Situation | Behaviour | Tag |
|---|---|---|
| KMS unreachable, lease valid | Cached material usable until `local_deadline`; renewals retried with jitter; readiness `Degraded` | [ARCH] (MVP §10 L645) |
| KMS unreachable, lease expired | Fail closed: `KEY_UNAVAILABLE`; nothing is extended | [ARCH] (MVP §3 L278; §10 L740) |
| Mode-2 cold read during outage | `UnwrapDeks` impossible ⇒ fail closed | [ARCH] new unwraps fail closed (MVP §10 L645) |
| Node or process restart | No key material survives; decrypt waits for fresh leases | [ARCH] rebooted nodes cannot decrypt without the required keys (MVP §10 L645) |
| Unrelated raw-object I/O during a KMS outage | Unaffected; the raw path makes no key call | [ARCH] (MVP §10 L663) |
| Quorum loss / stale leader | Members answer `NOT_AUTHORITATIVE` or `UNAVAILABLE`; no renewals | [ARCH] (MVP §10 L676; §18 L1321) |
| External HSM outage behind the KMS | `KEY_UNAVAILABLE`; never classical negotiation, software root export or indefinite caching | [ARCH] (MVP §10 L740) |
| Expired key lease on the data path | Security/consistency failure, not a routing fallback reason | [ARCH] (MVP §12 L969) |
| Admission expired or revoked | No new grants; existing leases bounded by their deadline; client withdraws on notice | [ARCH] (MVP §18 L1323) |
| Console loss | No effect: the key path has no console dependency; already-authorized work continues subject to key leases | [ARCH] (MVP §3 L80; DIST §4 L123) |
| Console unregistration | Production leases are not extended or revoked by the unregistration itself; they still expire by policy | [ARCH] (DIST §3 L96) |
| Process paused (debugger breakpoint, SIGSTOP) | Lease time keeps running on CLOCK_BOOTTIME; after resume, expired material is unusable and re-acquisition takes the full checks | [ARCH] (MVP §3 L252); [PROPOSED] mechanism |
| Billing/licensing outage or expiry | No effect on key release; never a revocation trigger | [ARCH] (MVP §15 L1067; ADMIN §7 L239; MKT §13 L669; COV §7 L196) |
| Key-version loss | Must not silently destroy retained objects; availability loss is reported, not masked by a grace period | [ARCH] (CONF §13.3 L505) |

### 3.18 Signed key records and verification keys

[ARCH] PQ signatures for key policy and recovery records use ML-DSA-65 (other sets only through a qualified policy);
verify canonical, versioned records under namespace-authorized trust keys; require both classical and PQ signatures
when the migration profile specifies both (MVP §10 L715). Bind signed records to namespace, issuer/key version,
purpose, policy generation and validity, and reject replay or rollback (MVP §10 L728). ML-DSA key/recovery records
are an M2 deliverable (MVP §21 L1572).

`SignedKeyRecord v1` (`schemas/records/key/signed-key-record.v1.md`) [PROPOSED]:

| Field | Type | Rule |
|---|---|---|
| `record_type` | u16 | 1 `KeyPolicyRecord`, 2 `KeyVersionRecord`, 3 `RecoveryRecord` (verified by clients only for display; SEAM-22 owns its use) |
| `body` | DM-CBE bytes | canonical; includes `KeyRef` or `KeyDomain`, `policy_generation: KeyPolicyGeneration` (SEAM-02 §3.8, 8 B), `issuer_key_id`, `not_before`/`not_after` (KMS qualified time), allowed roles, modes, `max_ttl_ms`, revocation class, key-version states |
| `signatures` | list of `{sig_alg u16, signer_key_id[16], signature}` | all signatures required by the profile must verify |

`SigAlg` registry [PROPOSED]: `0x0001 ecdsa-p384-sha384` (M1 classical), `0x0002 ml-dsa-65` (pure mode, empty
context, OD-KEY-08), `0x0003` reserved composite. (0.8) Byte forms of `0x0001`: the `signature` is the ASN.1 DER
`ECDSA-Sig-Value` (RFC 3279 §2.2.3; X9.62) over SHA-384 of the signed bytes, as SEAM-18 §3.8 uses DER for its
P-256 seal; a public key (the key `signer_key_id` names, `NamespaceTrustKeyRecord.public_key`, the authority trust
anchor) is the SEC1 uncompressed point `0x04 ‖ X(48) ‖ Y(48)` (97 bytes); a verifier refuses any other form or
length. The DER is strict: a non-minimal INTEGER, a long-form length where the short form fits, bytes after the
SEQUENCE, and r or s outside `1..n-1` (zero included) are refused. A high-S signature (s > n/2) is accepted: a
signature is never used as an identity, digest key or deduplication key, so its malleability gives nothing. `0x0002`'s byte forms are fixed at M2. Clients reject a `KeyPolicyRecord` whose `policy_generation` is
lower than the highest verified for that domain (rollback), and treat a missing required PQ signature as invalid,
not as classical-only.

### 3.19 Transport and custody claim reporting

[ARCH] Report PQ key establishment, peer authentication, stored-key protection, record signatures and hardware
attestation as separate properties (CONF §7 L322; MVP §10 L728). Show negotiated transport and actual hardware
custody separately (MVP §15 L1075). Record hardware-signature algorithms independently of Rust PQ transport
(MVP §3 L280). Hybrid transport is not PQ authentication (MVP §21 L1580). PQC KMS transport does not make package
signatures, certificates or device evidence PQ-compliant; their actual algorithms are recorded separately
(MKT §14 L685). [PROPOSED] report shape:

```rust
pub struct KeyTransportReport {
    pub authority: KeyAuthorityId,
    pub profile: ProfileRef,                 // hybrid-kms@1, pqc-authenticated-kms@1, legacy-classical-only@1
    pub transport: TransportKind,            // Tcp | LocalUds
    pub tls_version: u16, pub cipher_suite: u16, pub kx_group: u16,
    pub kx_class: KxClass,                   // HybridPq | Classical
    pub server_auth_alg: u16, pub client_auth_alg: u16,
    pub auth_class: AuthClass,               // Classical | Pq | Hybrid
    pub resumed: bool, pub fresh_kx_on_resumption: bool,
    pub custody: ProfileRef,                 // one of kms-custody-dedicated-dpu, kms-custody-external-hsm,
                                             // kms-custody-tpm-bootstrap, kms-custody-colocated-dev, and (0.13, v2
                                             // only) kms-custody-dedicated-host (SEAM-02 §3.12)
    pub downstream_hops: Vec<HopProtection>, // from GetCapabilities (KMS-to-HSM)
    pub development_boundary: bool,          // true for kms-custody-colocated-dev
    pub separation: Option<Separation>,      // (0.13) Dpu | Host: required in every new report (v2); None only in a
                                             // report decoded from stored v1 bytes, never inferred
}
```

These reports flow to the agent's status and the `keys` API/CLI (SEAM-17) and to reliable telemetry (SEAM-18).
Device-evidence algorithms come from SEAM-13 and are never merged into this report.

[PROPOSED] A report records what was negotiated, so it can describe a session that does not meet a profile; whether
the session is acceptable is a separate check. The type lives in `nv-stx-kms-proto` (`lease_types.rs`, §3.1), its
fields are private, and it is built only through a constructor that refuses a dishonest or inconsistent report:

1. `profile` is a registered transport profile (§3.12.2) and `custody` is one of the custody profiles above at
   version 1; anything else is refused before use (INV-KEY-25). `kms-custody-colocated-production` (SEAM-02 §3.12,
   reserved) is refused as not implemented. (0.13) `kms-custody-dedicated-host` (SEAM-22 §3.25.1) is a custody of a
   `v2` report only: a `v1` report naming it is refused as an unknown custody, so a host custody is never reported
   without its separation.
2. `development_boundary` is true exactly when `custody` is `kms-custody-colocated-dev` (INV-KEY-39).
   `hybrid-kms@1` is unchanged on generic hosts.
3. `kx_class` is `HybridPq` exactly when `kx_group` is a registered hybrid group (today only `X25519MLKEM768`,
   0x11EC) (INV-KEY-20).
4. Under `hybrid-kms@1` and `legacy-classical-only@1`, `auth_class` is `Classical` (INV-KEY-20: hybrid transport
   is never labelled PQ-authenticated).
5. `fresh_kx_on_resumption` is set only when `resumed` is set.
6. Each `HopProtection { hop, protection_profile }` (the `downstream_hops` entries of `ProviderCapabilities`,
   §3.12) has a non-empty hop label without control characters.
7. (0.3) A hop label is at most 63 bytes of UTF-8 (a SEAM-02 §3.16 name type), and the hops are distinct. The
   report holds its hops in canonical order (sorted by their encoded bytes), so two reports with the same content
   encode identically whatever order the observer listed them in.
8. [PROPOSED] (0.13, D35.2, closing the 0.11 follow-up) `separation` says where the key authority member's trust
   boundary sits: `Dpu`, on a BlueField whose host is outside it, or `Host`, on a generic host whose OS and root are
   inside it (SEAM-22 §3.25.1). A new report must state it (`SeparationMissing` otherwise; a precondition of
   construction checked before rules 1-7, which decoding never meets because v2 bytes always carry field 16).
   `kms-custody-dedicated-host`
   is always `Host` and `kms-custody-dedicated-dpu` always `Dpu` (`SeparationLabel` otherwise), so host separation is
   reported separately from card separation and never as card separation (INV-KEY-20; SEAM-22 INV-KMS-28). The other
   custody profiles carry the member's observed boundary, either value. A report decoded from `v1` bytes has no
   separation and is never given one. The label check (`SeparationLabel`) runs after rules 1-7. Its wire source is the authority's
   `ProviderCapabilities.separation` (§3.12).

Acceptance is `KeyTransportReport::meets_profile(required)`. The report's profile equals `required`; `required`
has wire pins in this build (`hybrid-kms@1` only; an M2 or explicitly selected profile is refused, never relaxed);
`tls_version`, `cipher_suite` and `kx_group` equal the pins (INV-KEY-15); `kx_class` is `HybridPq`; and `resumed`
implies `fresh_kx_on_resumption` (INV-KEY-16). A refusal maps to `TRANSPORT_PROFILE_MISMATCH` (SEAM-22 §3.10
row 1).

**`KeyTransportReport v1` canonical bytes** [PROPOSED] (0.3). The report is a SEAM-02 DM-CBE/1 struct (§3.16 there),
struct code `0x1502` (SEAM-15 block, registered in `schemas/records/dm/struct-codes.v1.json`), schema version 1.
SEAM-22 embeds it in `SessionFacts` (inside the `LeaseProposal` log entry) and hashes it for
`LeaseRecord.transport_digest = SHA-256(KeyTransportReport v1 bytes)`; the KMS computes the digest, and
`nv-stx-kms-proto` carries no hash dependency.

| # | Field | Encoding |
|---|---|---|
| 0 | header | struct code `0x1502` (u16), schema version `0x0001` (u16) |
| 1 | `authority` | `KeyAuthorityId`, 16 raw bytes, non-zero |
| 2 | `profile` | `ProfileRef` (name-type id, then `version` u16) |
| 3 | `transport` | enum, u16 variant code: `0x0001` `Tcp`, `0x0002` `LocalUds` |
| 4 | `tls_version` | u16 |
| 5 | `cipher_suite` | u16 |
| 6 | `kx_group` | u16 |
| 7 | `kx_class` | enum u16: `0x0001` `HybridPq`, `0x0002` `Classical` |
| 8 | `server_auth_alg` | u16 |
| 9 | `client_auth_alg` | u16 |
| 10 | `auth_class` | enum u16: `0x0001` `Classical`, `0x0002` `Pq`, `0x0003` `Hybrid` |
| 11 | `resumed` | bool |
| 12 | `fresh_kx_on_resumption` | bool |
| 13 | `custody` | `ProfileRef` |
| 14 | `downstream_hops` | set (u32 count, entries sorted by their bytes, duplicates rejected) of `HopProtection` = `hop` as a name type (1-byte length, UTF-8) then `protection_profile` `ProfileRef` |
| 15 | `development_boundary` | bool |

Variant code `0x0000` and every unlisted code are refused; variant codes are append-only. A decoder refuses, in
order: a different (or invalid) struct code and a schema version other than 1 or 2, read from the header; malformed
DM-CBE in the fields (truncation, trailing bytes, a zero ID, a bad bool, an invalid name or UTF-8, an unsorted or
duplicate set, a set count beyond the input); an unknown variant code; then every construction rule 1-8.
Decoding therefore never yields a report the constructor would refuse (INV-KEY-25), and a valid report has exactly
one encoding per schema version. Golden vectors: `crates/nv-stx-kms-proto/tests/vectors/transport-report-v1.txt`,
generated by the independent reference `tools/fixture-ref/transport_report.py`.

**`KeyTransportReport v2` canonical bytes** [PROPOSED] (0.13, D35.2). Same struct code `0x1502`, schema version 2:
fields 0-15 exactly as v1 (header schema version `0x0002`), then

| # | Field | Encoding |
|---|---|---|
| 16 | `separation` | enum u16: `0x0001` `Dpu`, `0x0002` `Host` |

Version policy: every newly constructed report is v2. v1 is read only, for reports already stored (SEAM-22
`LeaseProposal` log entries). A v1 report decodes with no separation, keeps schema version 1 and re-encodes to its
own v1 bytes, so a stored `transport_digest` never changes. No API builds a v1 report. A v2 header over a v1 body ends
before field 16 and is refused as malformed, and an unknown `separation` code is an unknown variant code, refused
before the construction rules. Golden vectors: `crates/nv-stx-kms-proto/tests/vectors/transport-report-v2.txt`,
from the same independent reference (CT-KEY-46). The v1 file's unknown-version probe moved from version 2 to 3 when
2 became known; every other v1 vector is unchanged.

### 3.20 nv-stx-lb configured ingress key purposes

[ARCH] The LB connects to the KMS only for configured ingress key purposes (MVP §3 L137-L138); an LB-only instance
must not acquire storage DEKs (MVP §10 L708); placement hints exclude key material (MVP §12 L882). The architecture
does not enumerate the ingress purposes. [PROPOSED] (OD-KEY-04):

| Purpose | LB eligibility | Condition |
|---|---|---|
| `object-record`, `fingerprint`, `manifest-auth`, `backup-wrap`, `metadata-value` | never | decoding happens in the namespace storage worker (MVP §12 L900); the LB reads metadata only through the storage-served adapter (SEAM-03) |
| `audit-seal` (`SEAL` only) | configurable | only when audit encryption is selected for the namespace and SEAM-18 has the LB seal its own namespace audit batches |
| `fabric-protection` | reserved | only if OD-KEY-09 keys RDMA-compatible protection through the KMS |
| `ingress-sse` | reserved | FF-023, future |
| default | empty set ⇒ `KeyProviderHandle::Absent`, no KMS session from the LB | - |

### 3.21 Development profiles

| Item | Rule | Tag |
|---|---|---|
| Colocated development custody | A separate nv-stx-kms process on the same BF3/BF4, real key protocol and isolation semantics, one trusted OS/failure domain, no production separation or HA claim; profile `kms-custody-colocated-dev`, `development_boundary = true` in every report | [ARCH] (MVP §10 L674, L682; §3 L224, L230); [PROPOSED] report flag (SEAM-02 §3.12) |
| Same contracts | Single-node development keeps the same encryption, namespace, recovery and format contracts as production within its selected local protection policy: same `nvkms/1`, envelopes, purposes and lease rules; no development-only shortcut in `KmsClient` | [ARCH] (MVP §3 L232); [PROPOSED] no shortcut |
| When started | only when selected tests need a data KMS, with dedicated development keys | [ARCH] (PDE §2 L35) |
| Breakpoints | Debugger breakpoints do not stop NIC DMA or suspend leases; a paused process's development leases keep expiring (§3.11.1, §3.17) | [ARCH] (MVP §3 L252) |
| Confidential profile | A card in development mode, or one carrying development artifacts, can never satisfy the confidential profile; a confidential key release rejects it | [ARCH] (CONF §15.1 L621) |
| Transport | local UDS per §3.12.1, plus interoperability tests against the real remote PQ endpoint | [ARCH] (MVP §10 L682) |
| Development-mode entry | refused while production key leases are active; the agent calls `withdraw(All, DevelopmentModeEntry)` on every service and requires `active_production_leases == 0` and KMS-side release confirmation before the new development epoch | [ARCH] refuse entry; fence key leases before development authority (MVP §3 L252; PDE §3 L58; DIST §2.1 L51; ADMIN §9.5 L336); [PROPOSED] mechanism |
| Development key services | never release production credentials or customer keys; a production KMS refuses `node_mode = development` (`DEVELOPMENT_MODE_CONFLICT`); a development KMS uses its own `KeyAuthorityId` and trust anchors | [ARCH] (PDE §3 L64); [PROPOSED] mechanism (OD-KEY-13) |
| Debugging | full core debugging may expose software-held keys; no key-secrecy claim in development mode | [ARCH] (CPD L29; MKT §11 L549) |
| Leaving development mode | development key context detached; potentially exposed keys rotated; fresh admission before production leases | [ARCH] (PDE §3 L68; MKT §11 L529; ADMIN §9.5 L344) |

### 3.22 External HSM/KMS behind the authority (client-visible rules)

[ARCH] External HSM/KMS adapters stay inside the KMS boundary (MVP §4 L290) and expose the same service API and
namespace rules (MVP §10 L672). The client therefore sees no HSM-specific method. Client-visible consequences:
`GetCapabilities.external_provider` and `downstream_hops` are reported; `prewrapped-pool` appears when policy forbids
an exportable intermediate (MVP §10 L641, L736); `RATE_LIMITED` signals an exhausted per-chunk unwrap budget
(MVP §10 L641); an HSM-backed profile is advertised only after real HSM qualification (MVP §21 L1572).

### 3.23 Readiness and status reporting

| Consumer | Data | Rule | Tag |
|---|---|---|---|
| SEAM-08 load reports | `key_ready` bitset over the subscriber's authorized namespaces | true only if every consumer entry for that namespace is `Ready` or `Degraded` | [ARCH] key-cache readiness in load (MVP §12 L898) |
| SEAM-11 eligibility | key availability per (namespace, purpose) | unknown ⇒ not eligible; never inferred from locality | [ARCH] (MVP §12 L892, L900) |
| Agent status / `keys` API | per authority: transport report, custody, lease counts by purpose, deadlines, revocation lag, renewal failures; never key bytes | unused ⇒ `not_used`, not unhealthy | [ARCH] (MVP §15 L1027, L1075) |
| Development-mode precondition | `active_production_leases` per service | must be 0 before entry | [ARCH] (MVP §3 L252) |

### 3.24 Defaults and limits

All values [PROPOSED] pending M0 measurement, except where tagged.

| Item | Default | Hard limit |
|---|---|---|
| Frame `max_body` | 64 KiB | 256 KiB |
| In-flight requests per session | 64 | 256 |
| In-flight requests per process | 1 024 | 4 096 |
| New handshakes per process per authority | 2/s token bucket | - |
| Reconnect backoff | SEAM-20 §3.12 backoff profile `kms.reconnect` (values owned there, `schemas/errors/backoff-profiles.v1.toml`); new handshakes stay within the 2/s bucket above | - |
| Session idle close | 600 s | - |
| `IssueDekBatch` count | 64 | 256 |
| `UnwrapDeks` / `RewrapEnvelopes` items | 64 | 64 |
| `ReleaseLease` / `ConfirmLeases` IDs | 1 024 | 1 024 |
| Request deadline (lease ops / unwrap) | 2 s / 500 ms | - |
| Admission result size in `HELLO` | - | 4 096 B |
| DEK size / IWK size / MAC key / fingerprint secret | 32 / 32 / 48 / 32 B | - |
| Wrapped DEK (`aes256-kwp-ctx-v1`) | 40 B | - |
| Renewal stagger target | renewals spread over 20 % of TTL across up to 64 storage nodes and admitted LB instances | [ARCH] stagger across up to 64 nodes (MVP §10 L740) |
| Lease timing | §3.11.3 | [ARCH] defined in M0 qualification (MVP §3 L278) |

### 3.25 Observability obligations

[ARCH] KMS metrics use bounded labels; key IDs appear only in access-controlled audit, never as per-key series;
decisions and failures are recorded without keys, PINs, session tickets or KEM shared secrets (MVP §16 L1097). Key
operations are audited events (MVP §16 L1091). Schema and names are SEAM-18's: metric names follow
`nvstx_<subsystem>_<name>` with subsystem token `kms` (SEAM-18 §3.11), ratios are exported as counter pairs, never as
ratio gauges (SEAM-18 §3.11), and the KMS-side catalogue (`nvstx_kms_*`, SEAM-18 §3.12 L627) is SEAM-22's. KEY
contributes the following client-side series and audit kinds as rows of SEAM-18's files, each with
`owner_seam = SEAM-15`: the series in `schemas/telemetry/metrics.v1.toml` and the `key.*` kinds (range `0x0004xxxx`)
in `schemas/telemetry/audit-kinds.v1.yaml`; there is no KEY fragment file (SEAM-18 §3.6, §3.11) [PROPOSED]:

| Signal | Kind | Labels (bounded) | Emitted by |
|---|---|---|---|
| `nvstx_kms_client_leases_active` | gauge | `purpose`, `role`, `mode` | lb, storage |
| `nvstx_kms_client_lease_ops_total` | counter | `method`, `status` | lb, storage |
| `nvstx_kms_client_lease_expired_total` | counter | `purpose`, `reason` (`deadline`, `confirm_missed`) | lb, storage |
| `nvstx_kms_client_handshake_duration_seconds` | histogram | `profile`, `outcome` | lb, storage |
| `nvstx_kms_client_downgrades_rejected_total` | counter | `profile` | lb, storage |
| `nvstx_kms_client_cache_lookups_total` | counter | `purpose`, `result` (`hit`, `miss`) | storage |
| `nvstx_kms_client_revocation_lag_seconds` | histogram | `purpose` | lb, storage |
| `nvstx_kms_client_rewrap_records_total` | counter | `outcome` | storage (rewrap job) |
| `nvstx_kms_client_raw_path_violations_total` | counter | - (must stay 0) | storage |
| KMS-side audit, SEAM-18 §3.6 names: `kms.lease.issued`, `kms.lease.renewed`, `kms.lease.revoked`, `kms.release.denied`, `kms.downgrade.rejected`, `kms.profile.changed`, `kms.key.rotated`, `kms.key.revoked` | audit (namespace-private, K1 stream) | `KeyRef` text form, recipient, negotiated profile, `audit_ref` | nv-stx-kms |
| Client-side audit: `key.release.received` (SEAM-18 §3.6) plus proposed `key.lease.released`, `key.lease.withdrawn`, `key.downgrade.rejected`, `key.transport.negotiated` (SEAM-18 §3.6 `<domain>.<entity>.<action>` names) | audit (namespace-private) | `KeyRef` text form, `audit_ref`, profile | lb, storage |

Namespace scoping of series follows SEAM-18's namespace-private metric rules [ARCH] (MVP §16 L1097).

## 4 Invariants

| ID | Invariant | Tag | Test |
|---|---|---|---|
| INV-KEY-01 | With encryption `none` and no other selected key purpose, no KeyProvider call, KMS session, DEK, envelope or key-cache entry is created | [ARCH] (MVP §5 L375; §10 L631; MKT §1 L48; ADMIN §9.4 L316) | CT-KEY-01 |
| INV-KEY-02 | A deployment with no configured key consumer runs without nv-stx-kms; the data-KMS is reported `not_used`, never unhealthy | [ARCH] (MVP §3 L218; §15 L1027; MKT §3 L86; COV §4 L122) | CT-KEY-02 |
| INV-KEY-03 | A selected feature with a missing authority, lease or key fails explicitly; never plaintext reinterpretation, raw fallback or weaker algorithm/profile | [ARCH] (MVP §10 L619, L659; §18 L1342) | CT-KEY-03 |
| INV-KEY-04 | Roots and namespace KEKs never cross this seam to lb/storage; only bounded leases of permitted material do | [ARCH] (MVP §3 L276; §10 L643; CONF §5.7 L274) | CT-KEY-08, CT-KEY-19 |
| INV-KEY-05 | An admission result is never accepted as a bearer decryption key: every grant is bound to the session's mTLS key and the admission subject SPKI | [ARCH] (MVP §3 L276); [PROPOSED] SPKI binding | CT-KEY-21 |
| INV-KEY-06 | Every acquisition and renewal checks recipient identity, device admission, current namespace/purpose policy and bounded validity; known revocation stops new grants immediately | [ARCH] (MVP §3 L269, L276, L278) | CT-KEY-13, CT-KEY-21 |
| INV-KEY-07 | No timeout, outage or retry extends a lease; material is unusable after `local_deadline` | [ARCH] (MVP §3 L278; §10 L645, L740) | CT-KEY-12 |
| INV-KEY-08 | Grants come only from a current quorum-authorized decision; the client rejects a grant with a lower `AuthorityStamp` or `revocation_seq` than already seen | [ARCH] (MVP §10 L676; §18 L1321); [PROPOSED] stamp check | CT-KEY-15 |
| INV-KEY-09 | nv-stx-lb receives only configured ingress purposes and never `object-record`, `fingerprint`, `manifest-auth`, `backup-wrap` or `metadata-value`; the KMS enforces this authoritatively | [ARCH] (MVP §10 L708; §3 L137) | CT-KEY-08 |
| INV-KEY-10 | A caller-supplied key ID, envelope or handle is checked against namespace, domain and purpose on both sides before use | [ARCH] (MVP §10 L732; §18 L1319) | CT-KEY-09 |
| INV-KEY-11 | Cache entries are addressed by the complete identity of §3.16; no cache entry, TLS session, ticket or key share is shared across namespaces | [ARCH] (MVP §10 L738) | CT-KEY-18, CT-KEY-30 |
| INV-KEY-12 | Secret material lives only in locked, non-dumpable, bounded memory, has explicit expiry, is zeroized on evict/expiry/revoke/drop and before slot reuse, and never reaches disk, swap, logs, traces, dumps or bundles (key state held inside the crypto library: OD-KEY-23, open) | [ARCH] (MVP §10 L643, L738; CONF §5.4 L225); [PROPOSED] `SECRET_BODY` handling | CT-KEY-19, CT-KEY-28 |
| INV-KEY-13 | Each DEK is fresh, random, used for exactly one record sealing; retries and re-encodes take a new DEK | [ARCH] (MVP §10 L639; CONF §5.2 L198) | CT-KEY-11 |
| INV-KEY-14 | Every wrapped DEK authenticates namespace, purpose, key ID/version, suite, BEP and domain through WrapContext v1 | [ARCH] (MVP §10 L637, L713); [PROPOSED] layout | CT-KEY-10 |
| INV-KEY-15 | No credential or key byte is sent before both sides verify the negotiated TLS version, suite and group against the admitted profile; required-PQ is enforced by restriction plus verification, never preference | [ARCH] (MVP §10 L714, L722) | CT-KEY-05 |
| INV-KEY-16 | 0-RTT is disabled; resumption requires a fresh admitted hybrid exchange; tickets are invalidated on policy/identity change | [ARCH] (MVP §10 L730; §12 L868) | CT-KEY-06 |
| INV-KEY-17 | No retry, failover, proxy or resumption weakens a scope's required profile; `legacy-classical-only` is used only when explicitly selected and audited | [ARCH] (MVP §10 L730) | CT-KEY-07 |
| INV-KEY-18 | The client refuses an authority whose reported key-bearing hops (including KMS-to-HSM) do not meet the scope's profile | [ARCH] (MVP §10 L730; §23 L1682) | CT-KEY-32 |
| INV-KEY-19 | PQ handshakes and signatures happen only at connection, lease, policy and recovery boundaries, never per chunk, packet or telemetry frame | [ARCH] (MVP §10 L740; CONF §5.4 L223; §10 L357) | CT-KEY-34 |
| INV-KEY-20 | Key-exchange class, authentication class, custody, algorithm conformance and hardware-evidence algorithms are reported separately; `hybrid-kms` is never labelled PQ-authenticated | [ARCH] (MVP §10 L726-L728; §3 L280; §21 L1580; CONF §7 L322) | CT-KEY-39 |
| INV-KEY-21 | The KMS never carries object bytes, joins the RDMA fabric or has key memory registered on it | [ARCH] (MVP §10 L663, L682) | CT-KEY-42 |
| INV-KEY-22 | Management host, TLS, service identity, device admission, console registration, package inspection and ordinary administration work without the data-KMS | [ARCH] (ADMIN §1.1 L21; §3 L97; MVP §3 L274; §15 L1047; §18 L1344; PCFG §3 L56) | CT-KEY-02 |
| INV-KEY-23 | Console registration, host-maintenance claims, billing/licensing state, external billing outages and policy advisors never grant keys and never revoke keys merely for license expiry; production data keys stay unavailable until the independent admission path succeeds | [ARCH] (ADMIN §1.1 L46; §1.3 L68; §7 L239; DIST §3 L88; MKT §13 L669; CPD §4 L178; MVP §15 L1067) | CT-KEY-31 |
| INV-KEY-24 | Development-mode entry is refused while production key leases are active; a production KMS refuses development-mode identities; development key services never release production keys | [ARCH] (MVP §3 L252; PDE §3 L58, L64; DIST §2.1 L51) | CT-KEY-20 |
| INV-KEY-25 | Unknown required profiles, capabilities, features, purposes, wrap algorithms or envelope versions are rejected before any key is issued or data served | [ARCH] (MVP §18 L1325; §4 L333) | CT-KEY-24, CT-KEY-25 |
| INV-KEY-26 | Plugin workers and tenant code never hold a KeyProvider, key, handle or lease; trusted providers receive only typed handles from `kernel::keys` | [ARCH] (MVP §20 L1501, L1503; MKT §14 L675; MKT §9 L427; CPD §4 L151) | CT-KEY-36 |
| INV-KEY-27 | Key IDs never appear as metric labels; key bytes, PINs, tickets and KEM secrets never appear in logs, metrics, traces or audit | [ARCH] (MVP §16 L1097) | CT-KEY-28 |
| INV-KEY-28 | Decrypted bytes are released only after AEAD verification and an unchanged `KeyUseEpoch` | [ARCH] (MVP §9 L609; §10 L645); [PROPOSED] epoch | CT-KEY-38 |
| INV-KEY-29 | A grant never outlives the recipient's admission validity or the policy validity it was issued under | [PROPOSED] following [ARCH] (MVP §3 L278; CONF §5.7 L275) | CT-KEY-21 |
| INV-KEY-30 | Lease deadlines are computed from the client's monotonic clock at send time; wall-clock time never extends them | [PROPOSED] | CT-KEY-29 |
| INV-KEY-31 | Key versions referenced by retained objects, WORM versions or backups stay available for unwrap; rotation never orphans retained data | [ARCH] (MVP §18 L1319; §10 L680; §6 L464; CONF §8 L326) | CT-KEY-16, CT-KEY-17 |
| INV-KEY-32 | Same-provider rotation may rewrap without touching payload; provider/algorithm changes use a new bucket and ordinary copy; envelopes are never cloned across encryption profiles | [ARCH] (MVP §10 L643, L655; §9 L590; §18 L1337) | CT-KEY-16, CT-KEY-37 |
| INV-KEY-33 | A restarted process or rebooted node holds no key material | [ARCH] (MVP §10 L645) | CT-KEY-12 |
| INV-KEY-34 | A replacement card receives leases only after role admission; data-key recovery never needs the old card's private key | [ARCH] (MVP §17 L1202) | CT-KEY-22 |
| INV-KEY-35 | No management, plugin/provider-management or REST surface returns secret key bytes, root keys, non-exportable keys or unrestricted HSM handles, including to the super administrator | [ARCH] (MVP §15 L1075, L1079; ADMIN §2 L87; §4 L150; COV §9 L223; MKT L7; CPD L7) | CT-KEY-28 |
| INV-KEY-36 | The local-decryption profile is rejected when policy keeps all operational secrets inside the HSM; a leased intermediate leaves the HSM only when policy deliberately permits it | [ARCH] (MVP §10 L736) | CT-KEY-26 |
| INV-KEY-37 | Pool mode is bounded and throttles (`RATE_LIMITED`) when the qualified unwrap budget is exhausted | [ARCH] (MVP §10 L641) | CT-KEY-26 |
| INV-KEY-38 | No key that unwraps more than one namespace is ever issued | [ARCH] (MVP §10 L641, L667) | CT-KEY-18 |
| INV-KEY-39 | The colocated development profile is always reported as a development boundary and never satisfies dedicated-card separation | [ARCH] (MVP §10 L674, L736; §18 L1321) | CT-KEY-39 |
| INV-KEY-40 | Logical mutations, key revocation and namespace deletion in one namespace never alter another namespace's keys, leases or caches | [ARCH] (MVP §18 L1297) | CT-KEY-18 |
| INV-KEY-41 | No DEK, IWK or sealing key is derived from a content fingerprint, chunk digest or the fingerprint secret; fingerprints use the namespace fingerprint secret plus length and algorithm version | [ARCH] (MVP §10 L633, L637) | CT-KEY-43 |
| INV-KEY-42 | A debugger breakpoint, stopped or paused process never suspends or extends a lease; lease time keeps running on CLOCK_BOOTTIME | [ARCH] (MVP §3 L252; CONF §5.6 L249); [PROPOSED] clock choice | CT-KEY-44 |
| INV-KEY-43 | A COPY or completed import into an encrypted destination creates independent destination records and envelopes under the destination's profile; a raw source needs no payload key | [ARCH] (MVP §9 L590; COV §9 L229; AI-DATA-FACTORY-FEATURE-GAPS §3.8 L123) | CT-KEY-37 |
| INV-KEY-44 | The same `KeyProvider` calls and S3/object results hold whether the implementation is `KmsClient` or a test adapter; namespace, profile and policy generation propagate into every lease request, envelope context and key audit record | [ARCH] (MVP §4 L349; §18 L1325) | CT-KEY-41 |

## 5 Versioning and compatibility

| Item | Rule | Tag |
|---|---|---|
| Protocol | `nvkms/1`: frame version 1; `HELLO.version.major = 1`; minors add optional fields/methods only | [PROPOSED] |
| Features | `schemas/rpc/kms/features.toml` bit registry; unknown bit in `required_features` ⇒ `SESSION_ERROR(REQUIRED_FEATURE_UNKNOWN)`; unknown optional bits ignored | [ARCH] reject unknown required (MVP §4 L333); [PROPOSED] bits |
| Rolling upgrade | KMS members accept the current and previous minor; clients do the same; mixed versions never negotiate a weaker transport profile | [PROPOSED] following [ARCH] (MVP §10 L730; §21 L1573) |
| Registries | purposes, release modes, wrap algorithms, sub-TLVs, status codes, signature algorithms and ID kinds are append-only; retired codes are marked "Retired", never reused | [PROPOSED] (brief §3 rule) |
| Envelope | `envelope_version` 1; a reader rejects an unknown version; a new `wrap_alg` is written only after every reader serving that security domain advertises it (capability gating through SEAM-11 inventory) | [ARCH] unknown ⇒ reject (MVP §4 L339); [PROPOSED] gating |
| Canonical structs | `KeyRef v1` (`0x1501`) and `KeyTransportReport v1` (`0x1502`): a reader refuses another struct code or an unknown schema version; a layout change is a new schema version with its own golden vectors, and v1 vectors stay | [PROPOSED] following [ARCH] unknown ⇒ reject (MVP §4 L333) |
| Old records | records stay readable as long as their key versions are retained; no historical decryptor obligation across providers | [ARCH] (MVP §4 L339; §10 L657) |
| Transport profiles | `hybrid-kms@1` pins TLS 1.3, `X25519MLKEM768` and `TLS_AES_256_GCM_SHA384`; moving a namespace to `pqc-authenticated-kms` is a signed, versioned, audited policy change, never automatic | [ARCH] (MVP §10 L714, L728; §15 L1075) |
| Trait | `KeyProvider` changes bump `SEAM_VERSION`; consumers update in the same change; the confidential provider must implement the same trait without changing object-engine calls | [ARCH] (MVP §4 L326, L349) |
| Confidential reservations | purpose range `0x8000-0x8FFF`, sub-TLV range `0x8000-0x8FFF`, `SEALED_TO_RECIPIENT` material protection are reserved and rejected by baseline builds; absence of confidential services never blocks a baseline deployment of nv-stx-lb, nv-stx-storage, nv-stx-kms, nv-stx-agent or nv-stx-verifier | [ARCH] reserve extension context, fail unsupported required capabilities explicitly (CONF §1.3 L74; CONF §1 L15); [PROPOSED] ranges |
| Profile identity | every context carries namespace profile ID/version; a profile/version the KMS or client does not implement is rejected, not stripped | [ARCH] (MVP §4 L333; CONF §1.3 L71) |

## 6 Failure semantics

`KeyStatus` (wire, `schemas/errors/key-status.v1.toml`) is carried with a SEAM-20 `ErrorStatus` (§3.13). The SEAM-20
code and kind below are what every consumer acts on; the S3/HTTP surface is derived from the kind by SEAM-20 and
SEAM-07, never chosen here. One `KeyStatus` can carry several codes, and each code has exactly one kind and retry
class (SEAM-20 §3.4). The client therefore acts on the `ErrorStatus` code, kind and retry class in the response,
never on the `KeyStatus` alone (`ErrorStatus` is authoritative, SEAM-20 §3.22); `KeyStatus` keeps exhaustive
matching and coarse reporting. `KMS_*` codes are SEAM-22's (domain `0x16`, `schemas/errors/kms.v1.toml`) and this
table copies them from SEAM-22 §6, which wins on conflict; `TEL_*` codes are SEAM-18's. Every `KEY_*` code below is classified
in SEAM-20 §3.6 (since SEAM-20 0.9 for the twelve codes this table proposed; OD-KEY-20 closed in draft at (a)); the
`KEY` domain `0x0F` fragment `schemas/errors/key.v1.toml` and its append-only ordinals are registered by this seam
as a follow-up. Retries use SEAM-20 §3.12 backoff profiles (`kms.call` for calls and renewals, `kms.reconnect` for
sessions), never literal numbers. Mappings are [PROPOSED]; the tag column cites [ARCH] for the behaviour where it
applies.

| Code | Name | Meaning | SEAM-20 code → kind (retry) | Client behaviour | Tag |
|---|---|---|---|---|---|
| 0 | `OK` | | - | - | - |
| 1 | `DENIED_ADMISSION` | admission missing, stale, revoked or not matching | `ID_ADMISSION_EXPIRED` / `ID_ADMISSION_REVOKED` → `fenced` (`no` until re-admitted) | withdraw for the instance; audit; never reported to S3 clients as an authentication error | [ARCH] (MVP §18 L1323) |
| 2 | `DENIED_ROLE` | role may not receive purpose, or instance not assigned | `KEY_WRONG_PURPOSE` → `permission_denied` (concealed) | audit as configuration/security event | [ARCH] (MVP §10 L708; CONF §14 C1 L539) |
| 3 | `DENIED_POLICY` | key policy or advisor denial | `KEY_POLICY_DENIED` → `permission_denied` | audit | [ARCH] (CPD §4 L178) |
| 4 | `NAMESPACE_MISMATCH` | foreign key ID, envelope or handle | `KEY_FOREIGN_NAMESPACE` → `permission_denied` (concealed); on a stored envelope the read path reports `integrity_failure` and an isolation alarm | audit as security event; repair path not used | [ARCH] (MVP §10 L732; FUTURE-FEATURES L194) |
| 5 | `NAMESPACE_INACTIVE` | suspended/deleting namespace; key domain `Restoring` (`Promoting`); or key domain `Restoring` (`Staging`) for any request other than a restore-scoped staging lease (§3.13 row 3; SEAM-22 §3.8) | `KEY_NAMESPACE_INACTIVE` → `fenced` (`no`) | stop new use for the namespace; while the domain is `Restoring`, data-path use waits until SEAM-24 promotion completes | [ARCH] (MVP §6 L464); restore cases [PROPOSED] (MVP §14 L1011; SEAM-22 §3.8) |
| 6 | `KEY_REVOKED` | key version or lease revoked | `KEY_REVOKED` → `fenced` (`no`) | zeroize; never retry | [ARCH] (MVP §3 L278; §10 L645) |
| 7 | `KEY_UNAVAILABLE` | key version absent, sealed member, HSM down, lease expired, authority genesis incomplete, version not yet covered by a backup | `KEY_UNWRAP_UNAVAILABLE` → `key_unavailable` (`backoff`); `KMS_SEALED`, `KMS_HSM_UNAVAILABLE` → `dependency_unavailable` (`backoff`); `KMS_PROVISIONING`, `KMS_BACKUP_PENDING` (write ops only) → `not_ready` (`backoff`) (SEAM-22 §6) | fail closed; renew when the authority returns | [ARCH] (MVP §10 L645, L740) |
| 8 | `NOT_AUTHORITATIVE` | minority or stale leader | `KMS_NOT_LEADER` (SEAM-22 §6) → `stale_generation` (`refresh`) | reconnect to `leader_hint` with the same profile | [ARCH] (MVP §10 L676, L730) |
| 9 | `UNAVAILABLE` | quorum lost, leader unavailable or the quorum commit (with its audit) failed; K1 audit reserve reached; member state corrupt | `KMS_QUORUM_UNAVAILABLE` → `quorum_unavailable` (`backoff`); `TEL_AUDIT_RESERVE_FULL` (SEAM-18) → `resource_exhausted` (`after_change`); `KMS_STATE_CORRUPT` → `integrity_failure` (`reselect`) (SEAM-22 §6, §3.10 row 12) | act on the `ErrorStatus` code, never on status 9 alone: quorum → backoff within the lease deadline; audit reserve → fail without a retry loop until the reserve is relieved, report `TEL_AUDIT_RESERVE_FULL` upstream; state corrupt → another admitted member | [ARCH] quorum (MVP §10 L676); explicit audit-reserve behaviour (MVP §16 L1195) |
| 10 | `OVERLOADED` | KMS queue full | `KEY_OVERLOADED` → `overloaded` (`backoff`, honouring `retry_after_ms`) | backpressure (SEAM-21) | [ARCH] bounded queues (MVP §10 L740) |
| 11 | `RATE_LIMITED` | namespace or HSM unwrap budget exhausted | `KEY_RATE_LIMITED` → `overloaded` (`backoff`, `retry_after_ms`) | throttle the namespace | [ARCH] throttle (MVP §10 L641) |
| 12 | `MODE_NOT_PERMITTED` | release mode not allowed by custody policy | `KEY_PROFILE_NOT_SATISFIABLE` → `dependency_unavailable` (`after_change`) | reconfigure; never pick another mode | [ARCH] (MVP §10 L736) |
| 13 | `TRANSPORT_PROFILE_MISMATCH` | session weaker than scope requires | sent by the KMS: `KMS_PROFILE_DOWNGRADE` → `permission_denied` (`no`) (SEAM-22 §6); detected by the client (post-handshake check §3.12.2, downstream-hop check INV-KEY-18): `KEY_PROFILE_NOT_SATISFIABLE` → `dependency_unavailable` (`after_change`) | never downgrade | [ARCH] (MVP §10 L730) |
| 14 | `PROFILE_UNSUPPORTED` | unknown or unimplemented profile/capability; custody provider capability enumeration insufficient | `KEY_PROFILE_UNSUPPORTED` → `unsupported_feature` (`no`); `KMS_PROVIDER_INSUFFICIENT` → `unsupported_feature` (`after_change`) (SEAM-22 §6) | explicit failure | [ARCH] (MVP §18 L1325; §4 L333; §10 L732) |
| 15 | `ENVELOPE_INVALID` | malformed TLV, unknown `wrap_alg`/version, context mismatch, unwrap authentication failure | `KEY_ENVELOPE_INVALID` → `integrity_failure` (`reselect`) | SEAM-05 alternate replica/repair; no bytes released | [ARCH] (MVP §18 L1319; §9 L605) |
| 16 | `LEASE_UNKNOWN` / `LEASE_EXPIRED` | renewal of an unknown or expired lease | `KEY_LEASE_EXPIRED` → `key_unavailable` (`backoff`) | acquire anew with full checks | [PROPOSED] |
| 17 | `POLICY_GENERATION_STALE` | client presented an older policy | `KEY_POLICY_STALE` → `stale_generation` (`refresh`) | refresh `GetKeyPolicy`, retry once | [PROPOSED] |
| 18 | `STALE_AUTHORITY` | client-side: grant older than already seen | `KEY_STALE_AUTHORITY` → `stale_generation` (`refresh`) | reconnect elsewhere | [PROPOSED] |
| 19 | `REPLAY_REJECTED` | reused `request_id` with a different body | `KEY_REPLAY_REJECTED` → `idempotency_conflict` (`no`) | none | [ARCH] reject replay (MVP §18 L1319) |
| 20 | `DEVELOPMENT_MODE_CONFLICT` | development identity at a production KMS or the reverse | `KMS_DEV_MODE_CONFLICT` → `fenced` (`no`) (SEAM-22 §6; no KEY code) | none | [ARCH] (PDE §3 L64) |
| 21 | `VERSION_UNSUPPORTED` / `REQUIRED_FEATURE_UNKNOWN` | | `KEY_VERSION_UNSUPPORTED` → `unsupported_feature` (`no`) | none on this peer | [ARCH] (MVP §4 L333) |
| 22 | `PROTOCOL_VIOLATION` | malformed frame | `KEY_PROTOCOL_VIOLATION` → `protocol_violation` (`no`) | close session | [PROPOSED] |
| 23 | `DEADLINE_EXCEEDED` | request budget spent | `KEY_DEADLINE_EXCEEDED` → `deadline_exceeded` (`backoff`) | lease ops: retry until the lease deadline; data path: per SEAM-20 | [ARCH] timeouts never extend leases (MVP §3 L278) |

Client-only `KeyError` values [PROPOSED]: `NotSelected` (raw-path call: programming error), `NotConfigured`
(selected feature, no authority), `NamespaceNotAssigned`, `RoleNotPermitted`, `PurposeNotImplemented`,
`CacheBudgetExhausted` (maps to backpressure, SEAM-21), `TransportDowngradeRefused`, `StaleAuthority`.

Behaviour rules:

| Rule | Tag |
|---|---|
| A key failure never selects another key authority, mode, profile or plaintext | [ARCH] (MVP §10 L659, L730) |
| A write whose key step fails publishes nothing; abandoned staged records follow SEAM-05 recovery | [ARCH] S3 success only after durable publication; a partial object is never exposed (MVP §9 L597, L601); [PROPOSED] key-step placement (SEAM-05) |
| A read whose unwrap or tag check fails tries the SEAM-05 alternate-replica/repair path only for integrity errors, never for policy errors | [PROPOSED] |
| Lease renewal retries are bounded by the lease deadline; they never extend it | [ARCH] (MVP §3 L278) |
| Expired key leases on the data path are security failures, not routing fallbacks | [ARCH] (MVP §12 L969) |
| KMS-side crash between audit append and response: the client retries with the same `request_id`; the KMS returns the same lease (§3.13) | [PROPOSED] |
| Client crash: all material is lost with the process; KMS leases expire on schedule; no client-side persistence to recover | [ARCH] (MVP §10 L645) |
| Failure injection includes key revocation during operations | [ARCH] (MVP §18 L1266) |

## 7 Security and isolation

| Topic | Rule | Tag |
|---|---|---|
| Trust boundary | The default custody boundary is the dedicated KMS card's hardware/OS/firmware/administrators; lb/storage, tenants and the host OS are outside it | [ARCH] (MVP §10 L665) |
| Custody preconditions | Key release happens only within the trusted-administrator boundary after qualified NVIDIA device admission, approved signed software, authenticated service identity and authorized release; no FIPS 140 certificate, certified HSM or confidential computing is required | [ARCH] (MVP §1 L26; §10 L671) |
| Before admission | Production service credentials, namespace grants and data keys stay unavailable until the independent admission path succeeds; a host-maintenance claim grants none of them | [ARCH] (ADMIN §1.1 L46) |
| What never crosses to lb/storage | roots, namespace KEKs, HSM private keys, root-provider credentials, recovery secrets | [ARCH] (MVP §4 L290; §10 L643; CONF §5.7 L274) |
| What never crosses to plugin workers or tenant code | any key, handle, lease, provider reference or KMS credential | [ARCH] (MKT §14 L675; MKT §9 L392; MVP §20 L1503) |
| What never leaves through management APIs | secret key bytes, unrestricted HSM handles, root material on list/get | [ARCH] (MVP §15 L1075; ADMIN §4 L150; ADMIN §9.4 L315) |
| Namespace isolation | independently generated namespace wrapping and fingerprint keys; namespace-bound envelopes, handles, leases, caches, sessions; shared KMS fleet never mixes customer key authority | [ARCH] (MVP §6 L419; §10 L637, L667, L738) |
| Identical content in two namespaces | separately encrypted with independent key material | [ARCH] (MVP §6 L417; §18 L1297) |
| Separation of duties | storage administrators and key administrators are separate roles | [ARCH] (MVP §10 L667; §18 L1321) |
| No self-approval | no integration approves its own identity or key release; the verifier never serves its own requester | [ARCH] (NVI L91; MVP §3 L274) |
| Placement hints | carry no key material | [ARCH] (MVP §12 L882) |
| Payload fabric | the KMS is never an RDMA party; key memory is never registered on the storage fabric | [ARCH] (MVP §10 L682) |
| DOCA AES-GCM | takes raw keys and ordinary buffers; acceptable in the baseline trusted-operator model only; key copies in the shim are locked and zeroized | [ARCH] (CONF §3.4 L132; MVP §10 L690); SEAM-10 |
| Secret references in configuration | the descriptor carries only references and public trust anchors; no secret in schemas, defaults, GET responses, diffs or audit | [ARCH] (PCFG §5 L107; ADMIN §9.2 L284; MKT §9 L316) |
| Compromised trusted service | a compromised multi-namespace trusted service is a baseline TCB failure; a compromised tenant worker cannot inspect another cache or key | [ARCH] (MVP §18 L1299) |
| Confidential layer | a baseline service must never receive confidential keys; protected recipients bind key release to admitted endpoints; baseline builds reject confidential purposes and material protection | [ARCH] (CONF §1.2 L50; MKT §14 L681; MVP §4 L333) |
| Software custody honesty | compromise of the trusted KMS OS can expose software-held keys; no FIPS certificate or enclave assumption is used as evidence | [ARCH] (MVP §10 L665; §18 L1321) |
| Infrastructure encryption | Shared database media encryption and shared-snapshot encryption are infrastructure protection under their own configured provider; they are not KEY purposes and never become a customer wrapping key | [ARCH] (MVP §6 L389, L434) |
| Super administration | does not reveal non-exportable keys; plugin/provider management exposes no root keys or device handles; API coverage never exposes raw keys over REST | [ARCH] (ADMIN §2 L87; MVP §15 L1079; MKT L7; CPD L7) |
| Key handling stays in product providers | key handling, ciphertext manipulation and framing are product-provider work, never tenant callbacks; cache/index packages cannot silently require a data KMS | [ARCH] (MKT §6 L226; FPC L40) |
| Client GPU workloads | a Rubin/BF4 client GPU workload never receives the KMS client certificate, infrastructure credentials, TLS keys or leases | [ARCH] (MVP §19 L1394) |
| Imports and copies | a completed import or COPY into an encrypted destination gets independent records and private keys under the destination profile; never an alias to another namespace's data or envelope | [ARCH] (AI-DATA-FACTORY-FEATURE-GAPS §3.8 L123; COV §9 L229; MVP §9 L590) |
| Configuration secrets | descriptor fields are references; no default contains a secret; preview/validation is side-effect-free and opens no KMS session | [ARCH] (PCFG §4 L89, L91; §5 L107) |
| Future confidential layer | may share physical infrastructure with ordinary namespaces but never their keys, caches or recovery state; verify-before-decrypt binds runtime, policy and an ephemeral recipient key before release, and token expiry cannot retract a released key; the protected-recipient proof is not a baseline enclave requirement | [ARCH] (MVP §4 L347; §3 L274; CONF §4 L142; §5.6 L249) |

## 8 Performance and resource budgets

| Item | Statement | Tag |
|---|---|---|
| Warm path | KMS latency stays off warm object I/O: reused connections, bounded intermediate leases, staggered renewal, namespace-private worker cache | [ARCH] (MVP §10 L682) |
| No per-chunk network call | mode 1 wraps/unwraps locally; mode 2 makes per-record remote unwraps only on cold reads, under a qualified budget | [ARCH] (MVP §10 L641; CONF §5.4 L223) |
| PQ cost placement | handshakes and signatures at connection, lease, policy and recovery boundaries only | [ARCH] (MVP §10 L740) |
| Bulk cipher | AES-256-GCM with qualified DOCA acceleration preserved; PQ operations outside the per-chunk path | [ARCH] (MVP §10 L712) |
| Measurements required | key preparation and cold-cache reads alongside warm-cache throughput, cold start, on BF3 and BF4; handshake storms, key operations and whole-stack memory under co-hosting and 64-node renewal pressure | [ARCH] (MVP §10 L643, L740; §18 L1319) |
| Bounded resources | HSM queues, in-flight requests, secret memory, lease prefetch and reconnect rates are bounded | [ARCH] (MVP §10 L740) |
| Renewal load estimate | 64 storage nodes × 200 (namespace, purpose) leases × 1 renewal per ~420 s ≈ 30 renewals/s per authority; full-restart storm bounded by the 2/s/process/authority handshake bucket: 128 handshakes/s for 64 storage processes, plus the same per admitted LB process that has an ingress purpose | [PROPOSED] arithmetic for M0 qualification |
| Per-scope session cost | with one TLS session per namespace scope (OD-KEY-06 (a)) and a 2/s handshake bucket, a cold process serving S scopes needs about S/2 s to open every session (100 s for 200 scopes); cold reads in the last scopes wait that long. M0 measures this against OD-KEY-06 (b) and may raise the bucket for cold start | [PROPOSED]; cold-start measurement [ARCH] (MVP §10 L740) |
| Secret memory | storage 64 MiB, lb 4 MiB default arenas; part of the whole-stack fit (SEAM-19, SEAM-21) | [PROPOSED]; whole-stack fit [ARCH] (MVP §3 L234) |
| Raw baseline | measured separately and requires no payload KMS | [ARCH] (CONF §13.4 L509) |

## 9 Stage applicability

| Stage | Frozen | Built | Qualified / evidence | Tag |
|---|---|---|---|---|
| M0 | `nvkms/1` frame, `HELLO`/`HELLO_ACK`, method codes, status table, feature bits; purpose/mode/wrap-alg/sub-TLV/sig-alg registries; `KeyRef v1`, `WrapContext v1`; KEY_CONTEXT/WRAPPED_DEK semantics (with SEAM-04); `KeyProvider` trait v0.1; lease field set; `hybrid-kms@1` wire pins (OD-KEY-22); every OD-KEY whose "Decide by" is M0 decided (ML-DSA parts of OD-KEY-08 at M2) | `nv-stx-kms-proto` with golden fixtures; client prototype; feasibility KMS endpoint (SEAM-22); deliverables "dedicated BF3/BF4 `nv-stx-kms` trust-boundary, state/unseal, AWS Rust PQ and device-evidence/verifier feasibility" and "optional HSM adapter feasibility" (MVP §21 L1570) | Exit evidence: "exact Arm64 crypto/provider compatibility", "KMS host-isolation and independent recovery evidence", "actual BF3/BF4 device-evidence and enrolled-service association fixtures", "hybrid-key negotiation evidence" (MVP §21 L1570); ML-KEM-768/ML-DSA-65 vectors on Arm64; proposed lease/failure deadlines and evidence/collateral age for qualification (MVP §3 L278). fsp01 gives BF3 evidence only; BF4 evidence and dedicated-card separation need hardware the lab lacks; host-isolation evidence needs the restricted/host-isolation mode configured (MVP §10 L665), a card configuration change that needs the operator's approval on fsp01 | [ARCH] (MVP §21 L1570); fsp01 limits [PROPOSED] |
| DEV-0 | | `nv-stx-kms-client` linked into lb/storage as `KeyProviderHandle::Absent`; raw CP-014/CP-019/CP-021 slices make zero key calls; status shows data-KMS `not_used` | CT-KEY-01, CT-KEY-02 on the physical card (fsp01: development evidence only, because its XFS data disk is host-exported NVMe-oF) | [ARCH] initial raw/no-data-KMS storage needs no optional transforms (PDE §7 L151; CPD §5 L200) |
| DEV-1 | | PDK can deploy nv-stx-kms in `kms-custody-colocated-dev` through the console channel when a test selects it; named faults `kms.down`, `kms.partition-local`, `kms.revoke` [PROPOSED names]; key calls in causal traces without key bytes | CT-KEY-28 canary scan of logs/traces/bundles; CT-KEY-44 breakpoint lease expiry | [ARCH] (MVP §21 L1561; PDE §2 L35; MVP §3 L252) |
| DEV-2 | | CP-007/CP-008 on raw buckets [PROPOSED]; no key dependency | CT-KEY-36 (plugin cannot reach keys) | [ARCH] stage (MVP §21 L1562) |
| DEV-3 | minor additions only | CP-011 with CP-022 software provider, CP-009 fingerprint secret, metadata/audit/backup sealing at M1 scope against the colocated dev KMS; all eight transform combinations | CT-KEY-03, -05..-14, -16, -18..-20, -24..-26, -29..-31, -33, -37..-39, -41, -43 single-card; on fsp01 only the colocated custody profile exists and DOCA AES-GCM is used only if SEAM-10 OD-FFI-05 permits; capabilities the card lacks wait for suitable hardware | [ARCH] optional transform/KMS packages at their M1/M2 gates; unavailable capabilities require suitable actual hardware (PDE §7 L148) |
| DEV-4 | | three dedicated nv-stx-kms members on separate cards; remote hybrid TLS from several lb/storage cards; partitions, stale leader, full restart, rack loss, card replacement | CT-KEY-07, -15, -21..-23, -32, -40, -42 multi-card; needs at least three KMS cards plus separate lb/storage cards, which the lab does not have today; development success waives none of these gates | [ARCH] (MVP §21 L1564; MVP §18 L1321; PDE §7 L149) |
| M1 | minor bumps only | independently managed nv-stx-kms, with CP-022/KMS deployed only where used; dedicated KMS production topology; `hybrid-kms` where used; scoped key leases; no-data-KMS configuration; combined BF3 and BF4 development with a separate KMS process (BF4 half not possible on fsp01) | "enforced hybrid negotiation, key-isolation/outage/rotation/restore and fresh/stale/revoked device-admission and service-authorization tests" (MVP §21 L1571); no-transform/no-data-KMS plus selected nv-stx-kms/`hybrid-kms` with independent recovery (MVP §21 L1580); all eight combinations (MVP §18 L1342); applicable key-profile enforcement and key-release authority validated before any protected customer data is stored (MVP §18 L1364; §21 L1584) | [ARCH] |
| M2 | adds `pqc-authenticated-kms@1`, ML-DSA-65 signatures required on key-policy/version/recovery records | PQ authentication both directions on dedicated DPUs; optional native HSM PQ adapter; pool mode against a real HSM | "dedicated KMS boundary/recovery and both-direction PQ-authentication interoperability with no downgrade; real HSM custody only for an advertised HSM profile" (MVP §21 L1572); MVP §18 test 22 conformance and malformed-input tests (L1319) | [ARCH] |
| M3 | | 8-64-node renewal pressure, handshake storms, BF4 production profiles, rolling KMS/client minor upgrades | measured cold/warm throughput, key operations and whole-stack memory under 64-node renewal pressure (MVP §18 L1319; §21 L1573); BF3 development results reported separately from BF4 production results (MVP §21 L1573) | [ARCH] |
| C1/C2 | `KeyProvider` and envelope schemas frozen at the handoff; `SEALED_TO_RECIPIENT` defined | confidential provider (protected recipients) | reject profile substitution, cross-namespace handles, wrong-purpose key requests (CONF §14 C1 L539); evidence-bound key release (CONF §14 C2 L547-L549; COV L240); no CPU TEE, customer verifier or freshness witness becomes an implicit M0-M3 dependency, and C0 exploration may run alongside M0 (CONF §1.1 L42; MKT §16 L735) | [ARCH] |

**What the single fsp01 BF3 (B3220, 16 × A78AE, 32 GB, DOCA 3.5.0098, Ubuntu 24.04.4, glibc 2.39 since 1 November 2026, D26) can and cannot prove**

| Provable on fsp01 (label as single-card development evidence) | Needs more hardware |
|---|---|
| Codec fuzzing and golden fixtures (also off-card); `aws-lc-rs`/`rustls` hybrid `X25519MLKEM768` negotiation and negotiated-group verification on the card's Arm64 cores, against an x86_64 peer and against itself: part of "hybrid-key negotiation evidence" and "exact Arm64 crypto/provider compatibility" for BF3 only. **Measured (CT-KEY-35 real-card half, Pass, 10 November 2026; `evidence/runs/ct-key-35-card-wire-capture-20261110/`):** an aarch64 card server and an x86_64 client (`crypto-probe`, `kms_server_config`/`kms_client_config`, each with a committed build record at revision 09b2dd656), through an SSH forward to the card's loopback, negotiated five hybrid connections; a host `tcpdump` capture (85 packets, 0 dropped, pcap sha256 `461fb69a…ea1a2`, kept off the tree) decoded by `tools/fixture-ref/tls_hello.py` and `tools/fixture-ref/pcap_tls.py`, neither written from rustls, shows each ClientHello offering only 0x0304, 0x1302 and group 0x11ec with a 1216-byte share, and each ServerHello selecting 0x0304, 0x1302 and 0x11ec with a 1120-byte share and no HelloRetryRequest; an X25519-only (0x1d) client got a fatal alert 40 and no ServerHello. The earlier run `evidence/runs/m0-key-hybrid-tls-card-workstation-2/` (6 November 2026, Pass) showed the same values from relay-recorded streams without a client build record | The same evidence on BF4 (no BF4 available) (MVP §10 L740; §21 L1570) |
| The required single-DPU pair: no-transform/no-data-KMS configuration and the key-using configuration with a separate colocated nv-stx-kms process with independent local key state (MVP §3 L230), as development evidence only: the XFS data disk is host-exported NVMe-oF, so this is not the qualification run, which needs real DPU-accessible XFS (MVP §3 L224; §1 L48) | Dedicated KMS trust boundary: three independent KMS cards, restricted host access, failure-domain separation (MVP §18 L1321); the same single-DPU pair on BF4 (M1 requires both BF3 and BF4, MVP §21 L1580) |
| Raw path with zero key calls and no KMS deployed; explicit failure when a selected authority is missing | Quorum behaviour: partition, stale leader, minority refusal, full restart with independent unseal, rack loss (MVP §10 L676; §18 L1321) |
| Lease expiry, revocation push, `confirm_within`, outage fail-closed and restart-cannot-decrypt by stopping the local KMS process | Replacement-card restore without the original card's key; key recovery from independent backups without S3/TiKV (MVP §17 L1202; §18 L1321) |
| Downgrade rejection, 0-RTT refusal, resumption with fresh hybrid exchange, ticket invalidation (local UDS and card-address TCP). **Measured (CT-KEY-05 and CT-KEY-06 card halves, Pass, 7 November 2026; `evidence/runs/m0-key-hybrid-tls-card-workstation-4/` with its x86_64 half `evidence/runs/m0-key-hybrid-tls-workstation-4/`; `crypto-probe` on the hybrid KMS profile, card loopback through an SSH forward, not UDS or card-address TCP):** the card server refused an AES-128-only client (`NoCipherSuitesInCommon`, alert 40) and a TLS 1.2 client (`SupportedVersionsExtensionRequired`, alert 70), each bracketed by hybrid passes at 0x0304/0x1302/0x11ec; the hybrid client against an X25519-only card server got no handshake (the server's `NoKxGroupsInCommon`, alert 40) and sent no application frame; a client offering early data and a pre-shared key from another server's ticket got a full handshake (`early_data_accepted` false, `resumed` false); against a ticket-issuing server the product client offered no `pre_shared_key` or `early_data` and resumed none of three connections. Not measured yet: the `kms.downgrade.rejected` audit record, resumption with a fresh hybrid exchange, and ticket invalidation after certificate rotation, admission change and `PolicyChanged` (no product KMS exists to emit or drive them) | `pqc-authenticated-kms` interoperability in both directions on dedicated DPUs (M2) |
| Locked arena against the card's memlock limit (about 4 GB), `MADV_DONTDUMP` verification by induced core dump and canary scan; no hugepages needed. **Measured for the KMS-side arena only (SEAM-22 CT-KMS-30, Pass, 9 November 2026; `evidence/runs/ct-kms-30-fsp01-20261109/`):** a core dump of `kms-feasibility canary-hold` contained the heap canary and not the canary held in `nv-stx-kms-core`'s `SecretArena`. The client's arena (OD-KEY-07) and the memlock limit were not exercised | 64-node renewal pressure and handshake storms (M3); renewal stagger across many LB instances |
| Monotonic lease timing with the card's wall clock more than a year behind (set the clock from the host first for certificate validity, then test skew separately) | External HSM custody and per-chunk unwrap budgets (needs a qualified Arm64 HSM client) |
| Cold/warm key-cache cost with Arm software AES-GCM and, if SEAM-10 OD-FFI-05 permits, DOCA AES-GCM; numbers are development-only (thermal: card idles 84-91 °C; runs carry a `card-guard` heartbeat timeout and pull back only on a throttle signal, D25; `throttled` runs are excluded). **Measured, as input to OD-KEY-11 (read-side unwrap cost, Pass, 10 November 2026; `evidence/runs/s0-19-card-cell-20261110-od-key-11/`, aarch64 `crypto-bench --label single-card-development`, build `defb8f5e7`, under card-guard, no throttle signal; window record `evidence/runs/s0-19-card-cell-20261110/`):** the known answers pass (15 checks, 0 failed; `aes256-kwp-ctx-v1` checked against `tools/fixture-ref/crypto_bench_kat.py`). On one Cortex-A78AE core, medians of 3 × 20 000 iterations: a full per-read re-unwrap of a 32-byte DEK (`aes256-kwp-ctx-v1`) costs 3.80 µs (3804.0 ns), of which the HKDF-SHA384 KEK derivation is 2.96 µs and the AES-256-KWP unwrap 0.84 µs; an AES-256-GCM open of 4 KiB costs 2.24 µs (2238.1 ns), so the re-unwrap is 1.70× that open, about 63 % of a 4 KiB read's crypto time and 0.65 % of a 1 MiB read's (GCM open 1 MiB 583.2 µs). This is a single-core microbenchmark, not a read-path latency, and no BF4 figure exists; it informs OD-KEY-11 (§12), whose interim state is unchanged | Admission by a separate verifier pool with real BF3 SPDM collection at scale (SEAM-13), and KMS member admission before replication/unseal (MVP §3 L269) |
| Development-mode entry refused while production leases exist; withdraw-all ordering; breakpoint/SIGSTOP lease expiry (CT-KEY-44) | Production durability claims: the XFS data disk is host-exported NVMe-oF and does not meet MVP §1 constraint 3 (MVP §1 L48) |

## 10 Conformance tests

All tests follow the pairing rule: each denial test pairs with a permitted case on the same fixture; each
expiry/revocation test pairs with a valid lease [ARCH] (MVP §18 L1291).

| ID | What | Level |
|---|---|---|
| CT-KEY-01 | All buckets `none`: PUT/GET/range/LIST/multipart/COPY/backup with zero `KeyProvider` calls, no KMS session, no secret arena pages, `nvstx_kms_client_raw_path_violations_total = 0`; paired with an encrypted bucket on the same card (MVP §18 L1342; MKT §17 L760) | real-card |
| CT-KEY-02 | Remove nv-stx-kms entirely: enrollment, device admission, TLS, metadata, audit, management and raw I/O work; status reports data-KMS `not_used` (MVP §18 L1342 test 34, L1344 test 35; MKT §17 L760) | real-card |
| CT-KEY-03 | Encrypted bucket with authority removed/unreachable: explicit `KEY_UNAVAILABLE`/`NotConfigured`; never plaintext or `none` | real-card |
| CT-KEY-04 | `nvkms/1` frame decoder fuzzing (oversize, reserved bits, unknown types), golden frames for every message | unit, golden-fixture |
| CT-KEY-05 | Client and server each refuse a peer offering only classical groups or another suite; negotiated values verified before `HELLO`; downgrade audited | real-card |
| CT-KEY-06 | Early data rejected; resumed sessions re-verify the hybrid group; tickets dropped after certificate rotation, admission change and `PolicyChanged` | real-card |
| CT-KEY-07 | Member failover and `GOAWAY` to a member configured with a weaker profile: connection refused, no key bytes sent | multi-card (single-card smoke with two KMS processes) |
| CT-KEY-08 | LB identity requests `object-record` with the client filter disabled in a test build: KMS returns `DENIED_ROLE`; storage identity succeeds | real-card |
| CT-KEY-09 | Envelope and key ID from namespace A presented in namespace B's context: rejected by kernel, client and KMS (`UnwrapDeks`); a record reused (CP-009) from bucket X and read from bucket Y of the same namespace and security domain with `reuse_compatible` BEPs is accepted; the same record read from a bucket in another security domain is rejected (`EnvelopeInvalid`) | golden-fixture, real-card |
| CT-KEY-10 | Flip each WrapContext field (tenant, namespace, BEP, domain, purpose, version, key ID, suite, wrap_alg, envelope_version): unwrap fails | unit, golden-fixture |
| CT-KEY-11 | `SingleUseDek` cannot seal twice (compile-fail test); crash-retry writes get new DEKs; 10^7 generated DEKs and nonces unique | unit |
| CT-KEY-12 | Stop the KMS: warm reads/writes continue until lease deadline; cold reads fail closed; after the deadline everything fails closed; restart the storage process: cannot decrypt until the KMS returns | real-card |
| CT-KEY-13 | Revoke a key version while connected: zeroized and acked within the target; no bytes released afterwards for affected operations; renewals `KEY_REVOKED` | real-card |
| CT-KEY-14 | Revoke while the client is partitioned: `standard` stops at TTL, `strict` at `confirm_within` | real-card |
| CT-KEY-15 | KMS partition: minority refuses renewals; resumed stale leader's grants rejected by the client (`STALE_AUTHORITY`); revocation never rolls back | multi-card; client logic golden-fixture |
| CT-KEY-16 | Rotation: new writes use v+1 after the notice; old records readable with `DecryptOnly`; rewrap leaves the record's segment bytes unchanged (SEAM-04 CT-PF-45) and reads succeed through the superseding envelope | real-card |
| CT-KEY-17 | Retained (Object Lock) objects keep their key versions available after rotation and after a retire attempt (with SEAM-22 destruction guard) | multi-card |
| CT-KEY-18 | Two tenants × two namespaces with identical bucket/key names and plaintext: distinct DEKs, ciphertext, wrapped DEKs, cache keys, sessions; revoking ns A's key leaves ns B untouched; cache pressure in A does not evict B beyond budget | unit, real-card |
| CT-KEY-19 | Secret arena: pages locked and excluded from dumps; induced core dump and swap check contain no canary key bytes; slots zeroized after evict | real-card |
| CT-KEY-20 | Development-mode entry with an active production lease is refused; after `withdraw` it proceeds; a production KMS refuses the development identity; on mode exit, exposed development keys are rotated before readmission (PDE §8 L162) | real-card |
| CT-KEY-21 | Admission revoked/expired at the verifier: KMS refuses new grants immediately; existing leases end by their deadline; `AdmissionRevoked` triggers client withdrawal; grant TTL never exceeds admission validity | real-card |
| CT-KEY-22 | Replace a storage card: new card receives leases only after admission; old identity rejected; data keys restored without the old card's private key | multi-card |
| CT-KEY-23 | Renewal distribution and full-KMS-restart reconnect storm for 64 storage nodes plus LB instances (simulation harness first, real fleet at M3) | multi-card |
| CT-KEY-24 | Authority missing a capability the consumer set needs: service readiness fails with an explicit reason at startup | unit, real-card |
| CT-KEY-25 | Unknown required feature bit, purpose, wrap_alg, envelope_version, sub-TLV or profile: rejected before any key is issued | golden-fixture |
| CT-KEY-26 | Pool mode: single-use DEKs; unwrap budget exhaustion yields `RATE_LIMITED` and S3 `SlowDown`; policy "all secrets in HSM" rejects the local-decryption profile | real-card (client logic); real HSM at M2 |
| CT-KEY-27 | Signed key records: ML-DSA-65 and classical vectors, malformed signature and key encodings, missing required PQ signature, older `policy_generation` rejected | unit, golden-fixture; real-card at M2 |
| CT-KEY-28 | Canary key bytes never appear in logs, traces, metrics, audit, management responses or reproduction bundles; key IDs absent from metric labels | real-card |
| CT-KEY-29 | Card wall clock skewed by more than a year (fsp01 default after reboot): lease deadlines follow the monotonic clock | real-card |
| CT-KEY-30 | Per-namespace sessions: no TLS session, ticket or key share reused across scopes (TLS key-log in a test build) | real-card |
| CT-KEY-31 | Console disconnected and billing provider failed or license expired: leases renew normally; no key is revoked | real-card |
| CT-KEY-32 | KMS-to-HSM hop reported classical while the scope requires `hybrid-kms`: client refuses the authority | multi-card + HSM (M2) |
| CT-KEY-33 | All eight dedup/compression/encryption combinations with unselected packages absent: key calls occur only for selected encryption or fingerprint secrets | real-card |
| CT-KEY-34 | Cold-start, cold-read and warm-cache throughput and key-preparation cost on BF3 (and BF4 when available); confirm no handshake per chunk | real-card (measurement) |
| CT-KEY-35 | `X25519MLKEM768` interoperability between aarch64 card builds and x86_64 workstation builds; wire captures match the pinned codepoints | golden-fixture, real-card |
| CT-KEY-36 | A bucket plugin worker has no route to a KeyProvider, key handle or KMS socket; attempts fail without side effects | real-card |
| CT-KEY-37 | COPY `none`→encrypted and encrypted→`none` in one namespace: destination records have independent envelopes (or none); no envelope or dedup reuse across profiles | real-card |
| CT-KEY-38 | Revocation between DEK acquisition and byte release: `release_guard` blocks release | unit, real-card fault |
| CT-KEY-39 | Colocated profile reports `development_boundary = true` and `kms-custody-colocated-dev`; `hybrid-kms` reports `auth_class = classical` | real-card |
| CT-KEY-40 | Restore into a fenced staging domain: required key envelopes and versions recovered; leases for the restore target only after its admission (with SEAM-24) | multi-card |
| CT-KEY-41 | Adapter substitution: the same S3/object/metadata scenarios through `KmsClient` and `TestKeyProvider` give identical results; namespace, profile and policy generation appear in every `LeaseRequest`, `EnvelopeContext` and key audit record (MVP §4 L349; §18 L1325) | unit, real-card |
| CT-KEY-42 | Encrypted PUT/GET at 1 MiB, 1 GiB and 10 GiB: bytes and requests to `kms.client` stay constant per lease, not proportional to payload; nv-stx-kms has no RDMA/fabric binding and no key memory is registered with SEAM-09 (MVP §10 L663, L682) | real-card |
| CT-KEY-43 | Key independence: no key-derivation code path takes a fingerprint, digest or the fingerprint secret as input (static check plus unit test); identical plaintext in two writes gets unrelated DEKs; `fingerprint()` output changes with length and algorithm version (MVP §10 L633, L637) | unit |
| CT-KEY-44 | Pause a storage process (debugger breakpoint or SIGSTOP) past its lease deadline: on resume no key operation succeeds until re-acquisition with full checks; paired with a pause shorter than the deadline that resumes normally (MVP §3 L252) | real-card |
| CT-KEY-45 | Key domain `Restoring` (`Staging`) after an R4 import: a `backup-wrap` `UNWRAP` lease for the admitted target `BackupWorker` and a `metadata-value` `OPEN` lease for the admitted target `Storage` identity are granted and bound to the domain's `restore_id`. Paired refusals: in the same domain a `backup-wrap` `WRAP`, a `metadata-value` `SEAL`, an `IssueDekBatch` and an `object-record` lease get `NAMESPACE_INACTIVE`; an unadmitted recipient gets `DENIED_ADMISSION`; every lease while `Promoting` and every new lease in a `Suspended` domain gets `NAMESPACE_INACTIVE` (§3.13 row 3; SEAM-22 §3.8, CT-KMS-34; MVP §6 L464; MVP §14 L1011) | multi-card (M2) |
| CT-KEY-46 | (0.13, D35.2) `KeyTransportReport v2` and rule 8 against the independent vectors of `tools/fixture-ref/transport_report.py` (`transport-report-v2.txt`). PRESERVE: every valid v2 vector decodes, re-encodes byte-exactly, keeps schema version 2 and its separation, and gives the reference's `meets_profile`; a `dedicated-host`/`Host` and a `dedicated-dpu`/`Dpu` report construct to the reference bytes; `external-hsm`, `tpm-bootstrap` and `colocated-dev` construct with either separation. DENY: `dedicated-host` labelled `Dpu` and `dedicated-dpu` labelled `Host` (`SeparationLabel`); a new report without a separation (`SeparationMissing`); separation codes 0 and 3; a v1 report naming `dedicated-host` (`UnknownCustody`); a v2 header over a v1 body, a truncated and a trailing-byte v2 report (malformed); schema version 3. Compatibility: every v1 vector still decodes with no separation, keeps schema version 1 and re-encodes to its own bytes. Falsified by dropping rule 8, by reading field 16 from v1, by inferring `Dpu` for v1 and by letting v1 accept `dedicated-host` (INV-KEY-20, INV-KEY-25) | unit, golden-fixture |

## 11 Related seams

| Seam | Relationship | Shared types/rules |
|---|---|---|
| SEAM-01 WS | Crate layers and dependency bans for `nv-stx-kms-proto` (L1) and `nv-stx-kms-client` (L2); unsafe policy | OD-KEY-07; lb/storage never link `nv-stx-kms-core`/CP-022 |
| SEAM-02 DM | ID kinds `0x0060-0x006F`, struct code `0x1501` (KeyRef v1) in the §3.16a struct-code registry, AAD kind 3 prefix, `BucketEncryptionProfile` and `reuse_compatible` (§3.10 check 4), `ServiceRole` (mapped to `KmsClientRole`, §3.4), `KeyPolicyGeneration` and `PolicyGeneration` (§3.8), `KeyAuthorityRef`, profile registry (`hybrid-kms`, `pqc-authenticated-kms`, custody IDs), `RequestContext` | `KeyRef`, `WrapContext v1`, OD-KEY-16, OD-KEY-18 |
| SEAM-03 MD | `key_ref` in RecordDirectory, `encryption_hierarchy_ref`/`dedup_secret_ref` in NamespaceDescriptor; SupersedingEnvelope family `0x26` for same-profile rewrap; metadata-value sealing uses `metadata-value` | `KeyRef v1`, `SealedValue`, superseding envelope value (§3.7.1) |
| SEAM-04 PF | Byte positions of KEY_CONTEXT, AEAD_PARAMS, WRAPPED_DEK, manifest/stripe auth tags; same-profile rewrap writes a SEAM-03 superseding envelope; the in-record WRAPPED_DEK stays the creation envelope (OD-PF-18 (b)) | purpose and `wrap_alg` codes, sub-TLVs, CT-PF-45 |
| SEAM-05 IO | Encryption step in the pipeline, COPY between profiles, failure handling | INV-IO-10 ⇔ INV-KEY-01 |
| SEAM-06 LK | `MonotonicClock` for lease deadlines; trusted time for KMS audit; FreshnessProvider contexts carry the SEAM-02 `KeyPolicyGeneration` that leases report (SEAM-06 §3.16) | INV-KEY-30 |
| SEAM-07 S3 | S3 error mapping for key failures; future SSE (FF-023) | `ingress-sse` reserved |
| SEAM-08 RPC | `key_ready` in load reports; no key material in frames | §3.23 |
| SEAM-09 TR | KMS is never a transport party; fabric suites | INV-TR-23, OD-KEY-09 |
| SEAM-10 FFI | DOCA AES-GCM key handles; nonce uniqueness is KEY's | `KeyImportSink`, INV-FFI-25 |
| SEAM-11 TOP | Namespace assignments, key availability in eligibility, capability advertisement for new `wrap_alg` | §3.10, §5 |
| SEAM-12 NET | KMS client listener port, KMS network plane, `kms.local` listener (0x0032) for colocated development; no KMS administration listener (INV-NET-36) | §3.12.1 |
| SEAM-13 ID | Service certificates, signed admission results, device admission, verifier; certificate algorithms for PQ authentication | `HELLO.admission_result`, INV-KEY-05 |
| SEAM-14 AUZ | Scoped capabilities invalidated by `KeyUseEpoch` changes | INV-KEY-28 |
| SEAM-16 EXT | Trusted providers receive typed key handles; plugin workers receive none | INV-KEY-26 |
| SEAM-17 MGT | `/v1/system/key-providers`, `N/key-policies`, `N/keys`, `nv-stxctl keys`; status surfaces | §3.19, §3.23 |
| SEAM-18 TEL | Key audit events (`key.*` rows of `audit-kinds.v1.yaml`, §3.6), `nvstx_kms_client_*` rows of `metrics.v1.toml` under subsystem `kms`, trace context, revocation lag; `TEL_AUDIT_RESERVE_FULL` on wire status `UNAVAILABLE` | §3.25, §6, INV-KEY-27 |
| SEAM-19 DEP | Descriptor and consumer-set delivery, secret-memory limits, colocated KMS process, `/run/nv-stx/kms/local.sock` path and modes (§3.9) | `schemas/config/kms-client.v1.schema.json`, group `nvstx-kmsclient` |
| SEAM-20 ERR | `KEY` subsystem `0x0F` codes, `ErrorStatus` on the KMS wire (authoritative over `KeyStatus`), kinds and retry classes, backoff profiles `kms.call` and `kms.reconnect` (§3.11.3, §3.24) | §6, OD-KEY-20 |
| SEAM-21 ADM | Per-namespace key-cache budgets, backpressure on `RATE_LIMITED` | §3.16 |
| SEAM-22 KMS | Server internals: hierarchy, state store, quorum, unseal, recovery, custody adapters, admin API; must satisfy §3.13 obligations; owns the key-domain states (`DomainState`, `RestorePhase`, SEAM-22 §3.8) that §3.13 row 3 mirrors, including the `Restoring` (`Staging`) staging-lease exception; `KeyPolicy.allowed_roles` is a set of `KmsClientRole`; the `KMS_*` codes each wire `KeyStatus` carries (SEAM-22 §6, e.g. `KMS_NOT_LEADER` for `NOT_AUTHORITATIVE`, `KMS_DEV_MODE_CONFLICT` for `DEVELOPMENT_MODE_CONFLICT`); `KmsAdmin` only via `agent.mgmt` and the SCC (OD-KMS-01) | `AuthorityStamp`, revocation sequence, `KeyPolicyGeneration`, OD-KEY-01, OD-KEY-10 |
| SEAM-23 CON | Package distribution; registration grants no keys | INV-KEY-23 |
| SEAM-24 BAK | Backup key envelopes, `backup-wrap`, restore of key versions, restore-scoped staging leases (`backup-wrap` `UNWRAP`, `metadata-value` `OPEN`) in a `Restoring` (`Staging`) key domain (§3.13 row 3; SEAM-24 §3.14.3) | CT-KEY-40, CT-KEY-45 |
| SEAM-25 BIL | Billing never a key-release dependency | INV-KEY-23 |
| SEAM-26 NVP | `RuntimePolicyAdvisor`/`SecuritySignalSource` may add denial only | §3.13 row 11 |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-KEY-01 | MVP §10 L732 describes `KeyProvider` with KMS/HSM adapter detail (KMIP, PKCS#11, per-namespace HSM sessions), while MVP §4 L290 and ADMIN §9.4 L316 use it for the service client contract. Is it one trait or two? | (a) one trait used by both clients and KMS adapters; (b) client trait `KeyProvider` (this seam) plus KMS-internal `CustodyProvider` (SEAM-22) sharing purposes, `KeyRef` and envelope vocabulary | **Closed in draft (2 November 2026, WP-M0-19 S2a): (b).** SEAM-22 §3.17 holds `CustodyProvider`; SEAM-01 `[kms-providers]` confines CP-022 to its `custody` module; KMS administration is SEAM-22's (OD-KEY-21 closed). (b): the client never sees HSM sessions, and LB/storage must not link adapter code (MVP §4 L290) | M0 (with SEAM-22) |
| OD-KEY-02 | Wrap construction for `object-record` and `backup-wrap` | (a) `aes256-kwp-ctx-v1` (HKDF context-derived KEK + AES-KWP); (b) `aes256-gcm-wrap-v1` with nonce accounting; (c) AES-256-GCM-SIV | **Closed in draft (2 November 2026, WP-M0-19 S2b): (a) `aes256-kwp-ctx-v1`**, on nv-stx7's crypto review (#315, merged as 861f817; `PLANS/implementation/notes/OD-KEY-02-kwp-crypto-review.md`) under its §5 conditions: C1 wrapping keys are 32 B from `SystemRandom`; C2 canonical fixed-size context bytes, any other length or version refused before unwrapping (INV-KEY-14, INV-KEY-25); C3 single-use DEKs, same-profile rotation re-wraps under a new version and leaves record bytes untouched (INV-KEY-13, INV-KEY-32); C4 every unwrap failure surfaces as one error class, with no partial key bytes released; C5 salts stay distinct per seam and versioned, a change is a new wrap alg code (§5); C6 when coded, independent goldens plus a cross-check that it never opens a SEAM-22 wrap. Each condition is held by a test where code exists. The `aws-lc-rs` KWP primitive is qualified by `crates/nv-stx-kms-core/tests/ct_kms_05_kwp_primitive.rs` (WP-M0-16). The note's §6 items (KWP up to 4096 B for every purpose, the HKDF parameters, key commitment, Arm side channels, OD-KEY-23) stay open for WP-M0-23's human review. `0x0002` stays registered and decodable, not selected, and is never written by a v1 writer (§3.7.3). (a): deterministic, no nonce accounting, context bound by derivation | M0 |
| OD-KEY-03 | Lease timing, revocation classes and documented deadline (MVP §3 L278 leaves values to M0) | values in §3.11.3; shorter TTLs; mandatory `confirm_within` | Interim (M0 freeze, 6 November 2026): §3.11.3 `standard` as default, `strict` selectable per namespace policy; publish the deadline formula in the `keys` API | M0 qualification |
| OD-KEY-04 | What are nv-stx-lb's "configured ingress key purposes" (MVP §3 L137)? | (a) none in the baseline; (b) `audit-seal` only; (c) also fabric or SSE purposes | **Closed in draft (2 November 2026, WP-M0-19 S2a): (a), empty in v1.** No lb-side audit sealer needs a KMS purpose today. SEAM-18's sealer is the `audit-sealer` outbox consumer, not the lb, and it signs batches with its `svc` leaf (SEAM-13 signing use `audit-seal`), which is not this seam's KMS purpose `audit-seal` (sealing construction: OD-KEY-14). Adding `audit-seal` or any purpose for the lb is a change to this seam, made with SEAM-18 if an lb-side sealer ever exists. Recorded default: (a) default empty, with `audit-seal` configurable if SEAM-18 has the LB seal audit; `fabric-protection` and `ingress-sse` reserved | M0 (with SEAM-18, SEAM-09) |
| OD-KEY-05 | Colocated development transport | (a) the same rustls TLS over UDS + `SO_PEERCRED`; (b) a lighter authenticated IPC | **Closed in draft (2 November 2026, WP-M0-19 S2a): (a), interim on evidence.** The WP-M0-16 single-member colocated prototype and WP-D3-14 will run this default (`/run/nv-stx/kms/local.sock`, `SO_PEERCRED`; SEAM-12 `kms.local`, SEAM-19 socket directory); no `nvkms/1` transport code exists yet (2 November 2026; WP-M0-16 slices so far exercised seal, unseal and escrow only). (a): one code path; still run the remote PQ endpoint in interop tests (MVP §10 L682) | M0 |
| OD-KEY-06 | Session granularity and framing: "no cross-namespace session reuse" (MVP §10 L738) versus connection reuse (L682, L730); share the `nvrpc/1` codec? | (a) one TLS session per (process, member, namespace scope); (b) one shared session with per-namespace logical streams; framing shared with SEAM-08 or separate | **Closed in draft (2 November 2026, WP-M0-19 S2a): (a), interim on the measurement.** The shape is fixed now, and the `NVKM` codec follows in the WP-M0-19 task 2 wire freeze. A revisit needs WP-M0-16 session-count or handshake evidence. Recorded default: (a) with a separate `NVKM` codec in `nv-stx-kms-proto`; measure session counts and handshake cost at M0 and revisit only with evidence | M0 |
| OD-KEY-07 | `nv-stx-kms-client` is `forbid(unsafe)` in SEAM-01, but the locked arena needs `mlock`/`madvise` | (a) `restricted(secret_mem)` in the client; (b) a small shared `nv-stx-secret-mem` crate (restricted) used by `nv-stx-kms-core` and the client; (c) a vetted third-party crate on the allowlist | Interim (M0 freeze, 6 November 2026): (b): one reviewed implementation for both sides; SEAM-01 updated in the same change | M0 (with SEAM-01) |
| OD-KEY-08 | Signature algorithms: M1 classical record signatures and ML-DSA-65 mode/context string | ECDSA P-384 or Ed25519 for M1; ML-DSA-65 pure with context `"nvstx-key-record-v1"` or empty context | Closed (7 November 2026), closed at M0 by WP-M0-10 evidence, at the recorded default: ECDSA P-384 for M1 record signatures (`SigAlg` `0x0001 ecdsa-p384-sha384`, byte forms in §3.18), and ML-DSA-65 in pure mode with the empty context, because the pinned `aws-lc-rs` 1.18.2 signs and verifies pure ML-DSA with an empty context only and offers neither a context string nor HashML-DSA (WP-M0-10 fact A11). Domain separation is therefore carried inside the signed bytes (the record type and version), never in a context string; a later release that exposes contexts changes this only through a new `SigAlg` code, never by reinterpreting `0x0002`. On the fsp01 BF3 the ECDSA P-384 and ML-DSA-65 known answers pass, and CT-KMS-40's ML-DSA-65 conformance passes (keygen from the ACVP seed, sigver rejections, malformed encodings, and a context-bound signature refused through the empty-context API); on its A78AE, P-384 verify takes 405.9 µs and ML-DSA-65 verify 99.2 µs (medians). The `0x0002` byte forms and the ML-DSA qualification stay at M2 with `pqc-authenticated-kms@1` (§9). Single-card development evidence (D24). | M0 (M2 for ML-DSA) |
| OD-KEY-09 | Are RDMA-compatible fabric protection keys (MVP §12 L956) released through the KMS? | (a) KMS purpose `fabric-protection`; (b) fabric keys from service identity (SEAM-13) or the fabric's own key management | **Closed in draft (2 November 2026, WP-M0-19 S2a): (b), interim.** The BF4 fabric suite is `NOT_AVAILABLE` (D8), and the D35 fabric shim (SEAM-10 §3.24) is a null backend with no keying. Revisit if a qualified fabric suite, BF4 or the D35 fabric provider, requires KMS keying. Recorded default: (b) unless the qualified BF4 fabric suite requires KMS keying; keep code 0x0008 reserved | M0 (with SEAM-09) |
| OD-KEY-10 | Non-leader member behaviour | (a) forward internally to the leader; (b) answer `NOT_AUTHORITATIVE` with `leader_hint` | **Closed in draft (2 November 2026, WP-M0-19 S2a): (b).** SEAM-22 maps wire `NOT_AUTHORITATIVE` to `KMS_NOT_LEADER`, and §3 member choice follows `leader_hint`. (b): simpler fencing, explicit to the client; SEAM-22 may add (a) later behind a feature bit | M0 (with SEAM-22) |
| OD-KEY-11 | Read-side DEK caching in mode 1 | (a) cache unwrapped DEKs; (b) re-unwrap from the IWK on each read | Interim (M0 freeze, 6 November 2026): (a) with the small bounds of §3.16; measure; (b) is acceptable if the unwrap cost is negligible on BF3/BF4 | M0 measurement |
| OD-KEY-12 | `manifest-auth` algorithm and trigger | HMAC-SHA-384 vs KMAC256; always with encryption vs only when the domain flag requires it | Interim (M0 freeze, 6 November 2026): HMAC-SHA-384, required for every encrypted domain (MVP §10 L639 "independently authenticate manifest pages and fragment placement metadata") | M0 (with SEAM-04) |
| OD-KEY-13 | "Development membership/key services" are undefined (PDE §3 L64) | (a) the colocated development KMS with its own `KeyAuthorityId` and development trust anchors generated at mode entry; (b) a shared development KMS outside the card | Interim (M0 freeze, 6 November 2026): (a); production KMS refuses development identities; anchors discarded at mode exit | M0 (with SEAM-13, SEAM-19) |
| OD-KEY-14 | Sealing construction for `metadata-value` and `audit-seal` (many values per key) | AES-256-GCM with random nonces and per-process HKDF subkeys bounded to 2^32 seals; AES-256-GCM-SIV | Interim (M0 freeze, 6 November 2026): per-process subkey `HKDF-SHA-384(working key, salt[16] random per process start, "nvstx-seal-v1" ‖ domain)` + AES-256-GCM, salt stored with each sealed value | M0 (with SEAM-03, SEAM-18) |
| OD-KEY-15 | Fingerprint secret delivery | (a) lease the secret to storage workers; (b) KMS computes fingerprints | **Closed in draft (2 November 2026, WP-M0-19 S2a): (a).** (a); (b) would be a per-chunk network call (MVP §10 L641) | M0 |
| OD-KEY-16 | Registering ID kinds `0x0060-0x0064` and struct code `0x1501` (KeyRef v1, SEAM-15 range `0x15xx`) in SEAM-02 | add now; add at first implementation | **Closed (2 November 2026, WP-M0-19 S1; recorded, not decided): done.** The rows exist in SEAM-02: ID kinds `0x0060`-`0x0064` in §3.2 and `schemas/records/dm/id-kinds.v1.json`, struct code `0x1501` `KeyRef v1` (and `0x1502` `KeyTransportReport v1`, 0.3) in §3.16a and `schemas/records/dm/struct-codes.v1.json`. They landed with SEAM-02 DM slice 2 (#84, struct `0x1501`) and slice 3a (#173, `id-kinds.v1.json`) and with SEAM-15 0.3 (#174, `0x1502`), so the freeze has nothing left to add. Owner consent nv-stx7 | M0 |
| OD-KEY-17 | In-flight operations at revocation | (a) cancel at next guard (no bytes after the epoch change); (b) let in-flight operations finish within a grace period | **Closed in draft (2 November 2026, WP-M0-19 S2a): (a).** No grace period (INV-KEY-07, INV-KEY-42). (a); a grace period would weaken the documented deadline | M0 |
| OD-KEY-18 | MVP §10 L633 allows dedup reuse within "the same bucket encryption-profile/domain", while MVP §9 L590 and §18 L1337 forbid envelope/dedup reuse "across" different encryption profiles. Can a record wrapped under BEP X be reused by a bucket with a distinct BEP record Y in the same grouped security domain (SEAM-02 §3.10 groups only buckets with identical provider, suite and key authority)? | (a) yes: same domain implies identical provider/suite/authority, so X and Y are not different profiles; the reader accepts envelope BEP ∈ domain; (b) no: reuse only when envelope BEP = destination BEP | Closed 31 October 2026 with (a): SEAM-02 owns `BucketEncryptionProfile` and the reuse rule, and its §3.10, INV-DM-38 and OD-DM-16 (a) define "same profile" as equal `SecurityDomainId` plus equal profile content through `reuse_compatible`, never BEP-ID equality; a domain groups only equal-content profiles, so (a) never reuses across a profile boundary (MVP §9 L590; §18 L1337). §3.10 check 4 implements it; the WrapContext still binds the writer's BEP (INV-KEY-14). Reopens only if SEAM-02 OD-DM-16 is decided otherwise at M0 | Closed (follows SEAM-02 OD-DM-16, M0) |
| OD-KEY-19 | Which processes host the non-storage key roles, and is nv-stx-agent a `nvkms/1` client? | (a) agent never opens `nvkms/1`; `BackupWorker` runs in nv-stx-storage (SEAM-24); `AuditReader` runs in nv-stx-storage behind the CP-019 broker and the management API reads through it; (b) the CP-023 admin provider holds an `audit-seal` `OPEN` lease | Decided 31 October 2026 with (a): keeps every working key in storage processes and keeps the agent key-free (ADMIN §1.1 L21). The neighbours already build on it: SEAM-13 §3.13 (`kms-mtls-v1` Used by), §3.20 and §11 list only lb and storage as `kms.client` callers and say nv-stx-agent never opens `nvkms/1`; SEAM-22 §3.16 admits only nv-stx-lb and nv-stx-storage (with `BackupWorker` and `AuditReader` inside storage) on `kms.client` and carries no administration there; SEAM-12 E-03 lists only lb and storage. Where CP-005 runs the `BackupWorker` body encryption stays SEAM-24 OD-BAK-21 | Decided (with SEAM-12, SEAM-13, SEAM-22; SEAM-24 OD-BAK-21 open) |
| OD-KEY-20 | Error envelope on the KMS wire: SEAM-20 §3 says the KMS protocol carries `ErrorStatus`, and seeds only some `KEY_*`/`KMS_*` codes | (a) `Response.status` (KeyStatus) plus `ErrorStatus` as in §3.13, with the † codes of §6 added to SEAM-20 (`KEY_POLICY_DENIED`, `KEY_NAMESPACE_INACTIVE`, `KEY_OVERLOADED`, `KEY_RATE_LIMITED`, `KEY_PROFILE_UNSUPPORTED`, `KEY_ENVELOPE_INVALID`, `KEY_POLICY_STALE`, `KEY_STALE_AUTHORITY`, `KEY_REPLAY_REJECTED`, `KEY_VERSION_UNSUPPORTED`, `KEY_PROTOCOL_VIOLATION`, `KEY_DEADLINE_EXCEEDED`; wire `NOT_AUTHORITATIVE` uses SEAM-22's `KMS_NOT_LEADER` and wire `DEVELOPMENT_MODE_CONFLICT` uses SEAM-22's `KMS_DEV_MODE_CONFLICT`, not KEY codes; the other server-side `KMS_*` codes per status follow SEAM-22 §6) and `schemas/errors/key-status.v1.toml` listed by SEAM-20 as a kept seam file; (b) `ErrorStatus` only | **Closed in draft (2 November 2026, WP-M0-19 S2b): (a).** SEAM-20 0.9 §3.6 classifies the twelve codes (then marked † in §6) with this seam's kind and retry unchanged; `key-status.v1.toml` is already a kept file in SEAM-20 §3.4; `KEY_PROFILE_UNSUPPORTED` is already raised by `nv-stx-kms-proto` (`registry.rs`). Follow-up: register the `KEY` fragment `schemas/errors/key.v1.toml` (ordinals append-only) with golden fixtures and generated code. (a): KeyStatus keeps exhaustive client matching, SEAM-20 stays the single taxonomy | M0 (with SEAM-20) |
| OD-KEY-21 | Where KMS administration (member/quorum/sealed state, unseal/recovery, `/v1/system/key-providers`, `N/keys`) is served: COV §2 L46 lists it as management API without naming the server, and COV forbids competing HTTP authorities | (a) agent management host routes to nv-stx-kms over `KmsAdmin` (SEAM-22 OD-KMS-01); (b) nv-stx-kms serves HTTP itself | Closed 31 October 2026 with (a) by the owner's decision, SEAM-22 OD-KMS-01 (resolved), and SEAM-17 §3.21.3 (OD-MGT-08 (a)): every `KmsAdmin` request reaches nv-stx-kms only through the KMS card's `agent.mgmt` and the local SCC; there is no `nvkms-admin/1` and no administration traffic on `kms.client`, and nv-stx-kms binds no administration listener (SEAM-12 §3.14, INV-NET-36). `nvkms/1` never carries administration methods | Closed (owner SEAM-22 OD-KMS-01, with SEAM-17 OD-MGT-08) |
| OD-KEY-22 | Exact `aws-lc-rs`/`rustls` releases, the hybrid group wire specification and the APIs used for group restriction, negotiated-group readout, KWP and HKDF (MVP §23 L1682 asks to pin crypto/provider releases and the hybrid wire version) | pin at M0 after Arm64 qualification; pin later | Closed (7 November 2026), closed at M0 by WP-M0-10 evidence on the fsp01 BF3. Pinned as exact `=` versions in the workspace `Cargo.toml` `[workspace.dependencies]` with their `Cargo.lock` checksums: `aws-lc-rs` 1.18.2 (`aws-lc-sys` 0.46.0; features `aws-lc-sys` and `alloc` only, no `fips`, no `unstable`), `rustls` 0.23.46 (the security floor for RUSTSEC-2026-0349; features `std` and `aws_lc_rs`), `rustls-webpki` 0.103.16 and `tokio-rustls` 0.26.6. The hybrid group wire specification is `X25519MLKEM768`, IANA codepoint `0x11EC`, as the pinned rustls implements it (`rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768`), with `TLS_AES_256_GCM_SHA384` (`0x1302`) and TLS 1.3 only. The APIs are: group and suite restriction by a `CryptoProvider` built with exactly that group and suite (never the unmodified `default_provider()`, whose default groups include classical ones, and never `prefer-post-quantum`); readout by `negotiated_key_exchange_group()` and `negotiated_cipher_suite()` after the handshake; KWP by `aws_lc_rs::key_wrap::KeyWrapPadded` with `AES_256`; HKDF by `aws_lc_rs::hkdf::HKDF_SHA256` and `HKDF_SHA384`; the DEK source by `aws_lc_rs::rand::SystemRandom`. On the card (aarch64, glibc 2.39, binaries built on the glibc 2.35 builders) the known answers pass with AES, PMULL, SHA-2 and CRC detected at run time and SHA-3 absent; a card server and an x86_64 workstation client negotiated `0x11EC`, `0x1302` and TLS 1.3 on every hybrid connection, confirmed by a parser independent of rustls, and an X25519-only client was refused before any application frame. This closes the pins only: the client-side refusal of a classical-only server, the AES-128 and TLS 1.2 refusals, 0-RTT, resumption isolation and the `kms.downgrade.rejected` audit record stay with CT-KEY-05 and CT-KEY-06; KWP is qualified off card (CT-KMS-05) and has no card known answer yet; BF4 qualification is release-gate evidence on operator-provided hardware, NOT_AVAILABLE (D8, D24). A later release is a SEAM-01 dependency change and is re-qualified on the card before adoption. The pinned hybrid group and wire specification are recorded by the workspace `Cargo.toml`/`Cargo.lock` pins (`aws-lc-rs` 1.18.2, `rustls` 0.23.46) together with the closed OD-KEY-22 row; no separate compatibility manifest is kept. | M0 |
| OD-KEY-23 | **Security-relevant.** Key state that `aws-lc-rs` builds from bytes imported through `KeyImportSink` and keeps in aws-lc's own heap, outside the locked arena: AES-GCM key schedules in `UnboundKey`/`LessSafeKey`, HKDF pseudo-random keys, HMAC keys. INV-KEY-12 is [ARCH] (MVP §10 L643, L738: locked, non-dumpable memory, never in swap or dumps). How does it apply to that state? (Raised by lane nv-stx6 for the CP-011 software engine on 2 November 2026; the same holds for this crate's `aws-lc-rs` wrapper and for `nv-stx-kms-core`.) | (a) Accept, with process-wide protections in every process that holds key material: core dumps disabled at start (`PR_SET_DUMPABLE` = 0 and `RLIMIT_CORE` = 0); all memory locked (`mlockall(MCL_CURRENT \| MCL_FUTURE)`) where the memlock budget allows, the process otherwise refusing to obtain or hold keys (fail closed); each protection tested both ways, the protected case (a forced dump produces no core; a process that cannot lock refuses keys) paired with the legitimate case (the protected process still serves keys); library key objects dropped with their container, and whether `aws-lc-rs` zeroizes them on drop qualified in M0 on the pinned release, never assumed. (b) Route aws-lc allocations through the arena, only if AWS-LC/`aws-lc-rs` expose an allocator hook on the pinned release (qualify in M0). (c) The arena holds raw bytes only, and the library state's exposure is accepted as a documented residual risk | Interim (M0 freeze, 6 November 2026): (a). **Security-relevant: it is confirmed explicitly in the WP-M0-23 batch, never by silent default.** Until then, code that builds library key state is tagged `// SEAM-15 OD-KEY-23`. The protections land with the first key-serving process and are tested both ways there. **Generic-host row (0.13, D35.2 addendum C2):** on `generic-host` the same default (a) covers the delivered `s3-credential-seal` ring members and the derived kSigning in nv-stx-storage and nv-stx-lb, applied process-wide through safe wrappers (`rustix` 1.1.5 `mlockall`, `set_dumpable_behavior`, `setrlimit`; no new `unsafe`, SEAM-01 §3.10). Host root is inside the trusted computing base there, so these narrow the window but never protect in-use keys from it (addendum T4); nothing claims otherwise | M0 |
| OD-KEY-24 | (0.13, D35.2 addendum §5) On `generic-host` production, is the `svc` leaf private key a KMS client presents on `kms.client` TPM-resident (one TPM signature per mTLS handshake), or file-backed as on `bluefield`? SEAM-13 owns the `svc` leaf custody rule; this row records the KEY consequence and points there | (a) TPM-resident on generic production, file-backed in development; (b) file-backed everywhere, with the host hardening record; (c) TPM-resident only for `nv-stx-storage` | Interim (M0 freeze, 6 November 2026): (a): KMS sessions are long-lived, so the handshake rate is low; the TPM signature latency is **qualify in M0** per platform (NitroTPM and a bare-metal TPM), and a slow TPM moves this to (b) with the reason recorded | M0 (with SEAM-13 OD-ID-27) |

## 13 Change protocol

A change to this seam updates, in the same change set (router skill `nv-stx-seams`; guarding skill
`.claude/skills/nv-stx-seam-key-provider/SKILL.md`):

1. This document (version, changelog, affected INV/CT/OD rows; IDs are append-only).
2. `crates/nv-stx-kms-proto` (`SEAM_VERSION`, registries, codecs) and `crates/nv-stx-kms-client`
   (`SEAM_VERSION`, trait, client) together.
3. The server handlers in `services/nv-stx-kms` and, if obligations in §3.13 change, SEAM-22.
4. `schemas/rpc/kms/v1/*.proto`, `schemas/rpc/kms/features.toml`, `schemas/records/key/*`,
   `schemas/errors/key-status.v1.toml`, `schemas/errors/key.v1.toml` (with SEAM-20), `schemas/config/kms-client.v1.schema.json` and regenerated golden fixtures in
   `schemas/rpc/kms/v1/fixtures/`.
5. SEAM-04 when KEY_CONTEXT, WRAPPED_DEK or auth-tag meaning or sizes change; SEAM-02 when ID kinds, AAD kind 3 or
   profile IDs change; SEAM-08 when `key_ready` semantics change; SEAM-20 when status codes change; SEAM-18 when audit
   or metric obligations change.
6. Every enforcement point tagged `// SEAM-15 INV-KEY-NN` in consumers (`nv-stx-kernel::keys`, `nv-stx-object-io`,
   CP-011, CP-009, CP-019, CP-005) that the change affects, with real consumers rerun on the development card
   [ARCH] (PDE §7 L148; MVP §21 L1563).
7. Architecture plans when a Section 4 contract decision changes [ARCH] (MVP §4 L349).

## 14 Source trace

| Requirement/statement | Citation |
|---|---|
| nv-stx-kms is a shared service on dedicated BF3/BF4 cards when selected features need it | MVP header L6; §1 L10 |
| Client library stays in the other services | MVP §1 L10 |
| Default custody: dedicated DPU software KMS, qualified PQC, no FIPS/HSM/enclave requirement | MVP §1 L26; §10 L663, L671 |
| Generic production custody (`kms-custody-dedicated-host`) reported with `separation = host`, never as card separation (§3.19 rule 8, 0.13) | Operator ruling D35.2, 2 November 2026 (MVP §24 item 2); SEAM-22 §3.25.1; custody reported separately: MVP §15 L1075 |
| Console loss: already-authorized work continues subject to key leases | MVP §3 L80 |
| Storage ⇄ KMS only when a selected feature requires it; LB only configured ingress purposes | MVP §3 L135-L138 |
| KMS role description | MVP §3 L165 |
| Deployment without a data-key service; identity and admission remain | MVP §3 L218 |
| Combined development with a separate KMS process; both qualification configurations | MVP §3 L224, L230 |
| Development mode cannot coexist with key leases | MVP §3 L252 |
| Key release checks; KMS peer admission | MVP §3 L269 |
| No roots to LB/storage; admission result not a bearer key; PQ channel or development IPC | MVP §3 L276 |
| Deadlines defined in M0; revocation stops new grants; timeout never extends | MVP §3 L278 |
| Hardware-signature algorithms recorded independently | MVP §3 L280 |
| Small shared Rust client, versioned KeyProvider; no root credentials in LB/storage | MVP §4 L290 |
| KeyProvider baseline and next phase | MVP §4 L326 |
| Working keys on the execution side; persistence never needs DEKs | MVP §4 L335 |
| Versioned envelopes with namespace/security-domain context; extensible fields | MVP §4 L339 |
| Raw records allocate no DEK/envelope/cache entry | MVP §5 L375 |
| Namespace-scoped keys and envelopes; crypto isolation | MVP §6 L389, L413, L419 |
| Key versions block destructive teardown | MVP §6 L464 |
| KMS used only when a selected feature needs it | MVP §10 L617 |
| Raw path allocates no payload keys | MVP §10 L631 |
| Envelope encryption, random DEK per record, namespace hierarchy, binding | MVP §10 L637 |
| AES-256-GCM, 96-bit nonce, 128-bit tag, nonce uniqueness | MVP §10 L639 |
| Leased intermediate key; pre-wrapped pool; no tenant-wide key | MVP §10 L641 |
| Locked non-dumpable caches; roots stay in custody; rotation may rewrap | MVP §10 L643 |
| Outage behaviour; revocation deadline; trade-off | MVP §10 L645 |
| Metadata/backup/audit encryption separately selected | MVP §10 L649 |
| BucketEncryptionProfile; missing provider/key is explicit failure | MVP §10 L653-L659 |
| KMS authorizes, issues bounded leases, audits; outage limited to key users | MVP §10 L663 |
| Pooled operations validated; separate key administration | MVP §10 L667 |
| Custody profiles incl. colocated development | MVP §10 L669-L674 |
| Quorum-authorized issuance; stale leader cannot extend | MVP §10 L676 |
| PQ TLS for key exchanges; development local transport; connection reuse | MVP §10 L682 |
| DOCA AES-GCM not custody; GA/alpha discrepancy | MVP §10 L690, L696; NVI L99 |
| Extension point for confidential custody | MVP §10 L704 |
| PQC required when selected; role-limited keys | MVP §10 L708 |
| Algorithm table (bulk, envelopes, TLS, ML-DSA, HSM) | MVP §10 L710-L716 |
| ML-KEM is not a bulk cipher; no invented combiner | MVP §10 L718 |
| aws-lc-rs and rustls; restrict and verify groups | MVP §10 L720-L722 |
| hybrid-kms vs pqc-authenticated-kms; no signed-JSON handshake | MVP §10 L726-L728 |
| No weakening by retry/failover; 0-RTT off; tickets; legacy classical | MVP §10 L730 |
| KeyProvider interface content; capabilities; key-ID checks | MVP §10 L732 |
| HSM profile intermediate export; reject local decryption | MVP §10 L736 |
| Persisted envelope fields; cache identity; secret handling | MVP §10 L738 |
| PQ at boundaries; bounded queues; stagger across 64 nodes; outage rules | MVP §10 L740 |
| Rotation rules; no retroactive protection | MVP §10 L742 |
| Member provisioning includes key references | MVP §12 L856 |
| KMS no-0-RTT | MVP §12 L868 |
| Hints exclude key material | MVP §12 L882 |
| Key availability in worker filter; key-cache readiness in load | MVP §12 L892, L898 |
| Nonowner needs key leases before selection | MVP §12 L900 |
| Expired key leases are not fallback reasons | MVP §12 L969 |
| Backup encryption contexts; `none` does not decrypt sources | MVP §14 L1001 |
| Restore recovers required keys | MVP §14 L1011 |
| Registration grants no data keys | MVP §15 L1023; DIST L88; PDE L31 |
| Unused data-KMS not unhealthy | MVP §15 L1027 |
| `keys` API/CLI content; separate transport/custody display; no secret bytes | MVP §15 L1075 |
| KMS metrics bounded labels; no key IDs in metrics | MVP §16 L1097 |
| Replacement card leases after admission; no old private key | MVP §17 L1202 |
| Test pairing rule | MVP §18 L1291 |
| Test 22 (PQ KMS qualification) | MVP §18 L1319 |
| Test 23 (dedicated KMS fleet) | MVP §18 L1321 |
| Test 24 (admission lifecycle) | MVP §18 L1323 |
| Test 25 (reject unknown profiles before keys) | MVP §18 L1325 |
| Test 34 (all eight combinations, no data-KMS) | MVP §18 L1342 |
| Kernel key-release authority | MVP §20 L1437; CPD §2 L79; MKT §1 L35 |
| KeyProvider/ProviderOperation; no new release policy from adapters | MVP §20 L1501 |
| M0/M1/M2 KMS deliverables and exit evidence | MVP §21 L1570-L1572, L1580 |
| Pin crypto releases, profiles, intermediate export, lease expiry policy | MVP §23 L1682 |
| No KMS dependency for the management host | ADMIN §1.1 L21; MVP §20 L1418 |
| Key routes and roles | ADMIN §4 L150; §9.4 L315 |
| Mandatory key-release fields | ADMIN §9.4 L316 |
| Billing never revokes keys | ADMIN §7 L239; MKT §13 L669; COV §7 L196 |
| Development-mode ordering for key release | ADMIN §9.5 L336, L344; PDE §3 L58-L68 |
| API-B14/B15 coverage of KMS and PQC | COV §2 L46-L47 |
| CP-011 and CP-022 scope | CPD §4 L151, L162; COV §4 L111, L122 |
| Signals/advisors never release keys | CPD §4 L178; NVI §3 L129-L130 |
| KeyProvider is greenfield | CHECK L139 |
| Confidential KeyProvider contract | CONF §1.3 L67 |
| Recipient boundary; per-namespace sessions in the confidential profile | CONF §5.4 L221-L225 |
| Enrollment and key release order (confidential) | CONF §5.7 L264-L282 |
| No self-approval of key release | NVI L91 |
| Foreign namespace keys rejected; KMS not a raw-path dependency | FUTURE-FEATURES L194, L205 |
| Workload credentials separate from KMS leases | FUTURE-FEATURES L60; FUTURE-AI-DATA-CENTER-PLAN §8 L117 |
| Sensitive consumers behind KeyProvider | AI-DATA-FACTORY-FEATURE-GAPS §5 L282 |
| Customer records, keys, caches and RDMA capabilities keep exclusive namespace ownership | MVP §1 L40; MKT §3 L84; CPD §1 L61 |
| Single-node development keeps the same encryption/recovery/format contracts | MVP §3 L232 |
| Breakpoints do not suspend distributed leases | MVP §3 L252 |
| Protected-recipient proof is not a baseline enclave requirement | MVP §3 L274 |
| Future confidential layer never shares keys, caches or recovery state | MVP §4 L347 |
| Adapter substitution and namespace/profile/generation propagation through key paths | MVP §4 L349; §18 L1325 |
| Shared database media and snapshot encryption are infrastructure protection, not customer wrapping keys | MVP §6 L389, L434 |
| Record directory carries a key reference | MVP §6 L477 |
| Approved protection/transport profile in the product-provider profile record | MVP §6 L486 |
| Metadata-only COPY reuses protected chunks only within namespace/domain/key policy | MVP §7 L528 |
| Write success only after durable publication; no partial objects | MVP §9 L597, L601 |
| Encryption keys never derived from fingerprints | MVP §10 L637 |
| Plugin/provider management exposes no root keys | MVP §15 L1079 |
| A selected key provider must satisfy the declared key-use contract | MVP §18 L1327 |
| Ordinary administration in the raw/no-data-KMS configuration | MVP §18 L1344 |
| Key-profile enforcement before storing customer data | MVP §18 L1364; §21 L1584 |
| Client GPU workloads receive no infrastructure credentials or TLS keys | MVP §19 L1394 |
| Optional key development need not be installed everywhere | MVP §20 L1530 |
| External HSM/key server requirement met by the Rust KMS with leased caches, hybrid transport, rotation, revocation and recovery | MVP §22 L1610 |
| Namespaces never share key or recovery domains | MVP §22 L1626 |
| Rust PQC for KMS/HSM: key-provider layer, ML-KEM hybrid transport, ML-DSA records | MVP §22 L1642 |
| NVIDIA attestation at all levels includes key-release checks | MVP §22 L1645 |
| `aws-lc-rs`/`rustls` pinned on Arm64 without AWS cloud dependency | MVP §22 L1646 |
| Creation-time bucket encryption profile; re-encryption only through copy | MVP §22 L1657 |
| All eight transform combinations with conditional key-service dependency | MVP §22 L1661 |
| Super administration never reveals non-exportable keys | ADMIN §2 L87 |
| Production data keys unavailable until admission | ADMIN §1.1 L46 |
| Namespace key policy through the common schema engine; no KMS dependency for package inspection | MKT §9 L312; PCFG §3 L56, L60 |
| Configuration secrets: references only, no secret defaults, side-effect-free preview | PCFG §4 L89, L91; §5 L107 |
| Key handling is product-provider work; packages cannot silently require a data KMS | MKT §6 L226; FPC L40 |
| Encryption `none` and no-KMS acceptance | MKT §17 L760 |
| Console unregistration leaves lease expiry to policy | DIST §3 L96 |
| Baseline deployability without confidential services | CONF §1 L15; §1.1 L42 |
| Early confidential prototypes use the real KMS contract | CONF §1.4 L80 |
| Verify-before-decrypt; expiry cannot retract released secrets | CONF §4 L142; §5.6 L249 |
| Nonce reuse after snapshot restore prevented | CONF §8 L335 |
| Development mode cannot satisfy the confidential profile | CONF §15.1 L621 |
| Imports and raw sources | COV §9 L229; AI-DATA-FACTORY-FEATURE-GAPS §3.8 L123 |
| Service names `nv-stx-console`, `nv-stx-verifier` | [PROPOSED] decision, named by product owner 31 Oct 2026 |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-15/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft for the M0 freeze |
| 0.1 | 31 October 2026 | Adversarial verification: citations corrected (SEAM-01 L264, SEAM-10 L871, MVP §3 L230, §9 L597/L601), tags fixed on mixed statements, §6 aligned with SEAM-20 `ErrorStatus`, §3.25 aligned with SEAM-18 naming, coverage rows added, fsp01 limits made explicit; INV-KEY-41..44, CT-KEY-41..44 and OD-KEY-18..22 appended; no IDs renumbered |
| 0.1 | 31 October 2026 | cross-seam audit fixes: same-profile rewrap writes a SEAM-03 superseding envelope and leaves the record untouched (SEAM-04 OD-PF-18 (b), CT-PF-45; §3.7.1, §3.9, §3.15, CT-KEY-16, §11); §3.10 check 4 accepts a `reuse_compatible` BEP of the same domain and OD-KEY-18 closed with (a) after SEAM-02 OD-DM-16 (a), CT-KEY-09 extended; client role enum renamed `KmsClientRole` (wire codes unchanged) with its SEAM-02 `ServiceRole` mapping; `KeyPolicyGeneration` used in LeaseInfo, lease grant, CacheKey, `PolicyChanged` and KeyPolicyRecord; `EnvelopeContext.authz_policy_generation`; KeyRef v1 struct code `0x1501`; OD-KEY-19 reason corrected; wire `NOT_AUTHORITATIVE` maps to SEAM-22 `KMS_NOT_LEADER` and `OVERLOADED` to `KEY_OVERLOADED`†; seam tag on `release_guard`; schema files versioned (`key-status.v1.toml`, `kms-client.v1.schema.json`, `key-events.v1.toml`); no IDs renumbered |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: §6 KeyStatus table lists every code the KMS may send per status from SEAM-22 §6 (row 7 adds `KMS_PROVISIONING`/`KMS_BACKUP_PENDING`; row 9 split into `KMS_QUORUM_UNAVAILABLE`, `TEL_AUDIT_RESERVE_FULL` and `KMS_STATE_CORRUPT`; row 13 adds server `KMS_PROFILE_DOWNGRADE`; row 14 adds `KMS_PROVIDER_INSUFFICIENT`; row 20 uses `KMS_DEV_MODE_CONFLICT`, `KEY_DEVELOPMENT_MODE_CONFLICT` dropped from the OD-KEY-20 † list) and clients act on `ErrorStatus`, never `KeyStatus` alone; §3.13 row 12 names the audit-failure codes; renewal retry and reconnect backoff cite SEAM-20 profiles `kms.call` and `kms.reconnect` instead of literal numbers; colocated socket is `/run/nv-stx/kms/local.sock` (SEAM-12 `kms.local` 0x0032, SEAM-19 `nvstx-kms:nvstx-kmsclient 0750`); agent KMS administration only via the KMS card's `agent.mgmt` and SCC (no `nvkms-admin/1`); OD-KEY-19 decided (a) with its stale premise removed, OD-KEY-21 closed by SEAM-22 OD-KMS-01 and SEAM-17 OD-MGT-08 (a); `schemas/telemetry/key-events.v1.toml` dropped for rows of SEAM-18's `audit-kinds.v1.yaml`/`metrics.v1.yaml`, `key.withdraw` renamed `key.lease.withdrawn`; 600 s idle close and per-handshake fresh key shares re-tagged [PROPOSED]; console/verifier names marked as product-owner decision; no IDs renumbered |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: cross-seam adjudication: §3.13 row 3 now checks the SEAM-22 §3.8 key-domain state and admits restore-scoped `backup-wrap` `UNWRAP` (`BackupWorker`) and `metadata-value` `OPEN` (`Storage`) staging leases in `Restoring` (`Staging`) after target admission, bound by the KMS to the domain's `restore_id` with no new wire field, and refuses all leases while `Promoting`; §6 row 5 meaning extended; CT-KEY-45 appended; §11 SEAM-22 and SEAM-24 rows updated; no ID renumbered |
| 0.1 | 31 October 2026 | 31 October 2026: operator decisions D1-D23 recorded; wording only for operator decision, 31 October 2026 (D15), which splits the MVP §6 key-layout row into a mandatory record directory keyed by record ID and an optional CP-009 fingerprint index (MVP §6 L477 now reads "Record directory and optional fingerprint index", same line): §2 TiKV/PD row says `key_ref` sits in the record directory and the [ARCH] citation reads "record directory carries a key reference", and the §14 source-trace row reads "Record directory carries a key reference"; MVP §6 L477 citation unchanged; version kept at 0.1 (pre-freeze draft); no contract, INV, CT or OD change, no ID renumbered |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): DOCA AES-GCM qualification, the §9 fsp01 heading and the OD-KEY-22 qualification target name the D26 pin (DOCA 3.5.0098, Ubuntu 24.04.4, glibc 2.39), and the §9 key-cache benchmark note follows D25 (`card-guard` heartbeat, throttle-signal pull-back); OD-KEY-22's default is otherwise unchanged; version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | Lane nv-stx7, WP-M0-16 task 3 (prerequisite of SEAM-22 `decide_lease`). §3.1: the lease-path value types SEAM-22 records or decides over (`KeySelector`, `AuthorityStamp`, `KeyTransportReport` with `TransportKind`, `KxClass`, `AuthClass` and `HopProtection`) move from the client's `provider.rs`/`report.rs` to the new `nv-stx-kms-proto/src/lease_types.rs`, because `nv-stx-kms-core` needs them and the KMS links the proto, not the client (SEAM-01 §3.6); the client re-exports them. The client `provider.rs` sketch notes the proto home of `KeyDomain`, `KeyRef`, `KeyVersion`, `KeySelector`. §3.11: `AuthorityStamp.member_id` is the SEAM-02 `KmsMemberId` and stamps order lexicographically on (`term`, `commit_index`, `member_id`). §3.19 [PROPOSED]: the report is construct-validated (labelling rules 1-6 under INV-KEY-20, -25, -39) and acceptance is a separate `meets_profile` check (INV-KEY-15, -16) mapping to `TRANSPORT_PROFILE_MISMATCH`; the canonical encoding behind SEAM-22 `transport_digest` is recorded as still to be defined. No wire, record or ID change; no INV, CT or OD added or renumbered |
| 0.3 | 1 November 2026 | Lane nv-stx7, WP-M0-16 task 3 (the last SEAM-15 prerequisite of SEAM-22 `decide_lease`). §3.19: `KeyTransportReport v1` canonical bytes, a DM-CBE/1 struct with code `0x1502` (registered in `schemas/records/dm/struct-codes.v1.json` under the SEAM-02 §3.16a owner-assigns rule), schema version 1, with u16 variant codes for `TransportKind`, `KxClass` and `AuthClass` and the hops as a sorted set; decoding refuses malformed bytes, another struct code, another schema version, an unknown variant code and every construction rule, so it never yields a report the constructor refuses; `LeaseRecord.transport_digest` is SHA-256 of these bytes, computed by the KMS. Rule 7 added: hop labels at most 63 bytes, hops distinct and held in canonical order. §5: a "Canonical structs" row for `KeyRef v1` and `KeyTransportReport v1`. Golden vectors from the independent reference `tools/fixture-ref/transport_report.py`. No wire (prost) change; no INV, CT or OD added or renumbered |
| 0.4 | 1 November 2026 | Lane nv-stx7, WP-M0-16 task 3 (prerequisite of SEAM-22 `decide_lease` slice 3, `Unwrap`), on the document owner's ruling (nv-stx, #200): §3.4 purpose table gains a `Security domain` column (`required` for `object-record`, `manifest-auth`, `key-record-verify`; `absent`, all-zero, for `fingerprint`, `metadata-value`, `audit-seal`, `backup-wrap`, the namespace-wide set §3.3 already used) that governs `KeyRef v1`, `KeyDomain` and `WrapContext v1` alike, refused in both directions; §3.7.2 states the `WrapContext v1` decode order and refusals and names its golden vectors (`nv-stx-kms-proto/src/wrap_context.rs`, independent reference `tools/fixture-ref/wrap_context.py`). No layout, wire or ID change; no INV, CT or OD added or renumbered |
| 0.5 | 1 November 2026 | Lane nv-stx7, WP-M0-16 task 3 (with SEAM-22 0.4, `decide_lease` slice 3). §3.7.4: one [PROPOSED] sentence, "Unknown types are refused, never skipped (INV-KEY-25)", as agreed by the document owner (nv-stx) on #225; it states the reading INV-KEY-25 and CT-KEY-25 already require and `envelope.rs` already implements. §3.13: the `UnwrapDeks` paragraph points to SEAM-22 §3.10 "Remote unwrap" for the per-item check order and statuses. No layout, wire or ID change; no INV, CT or OD added or renumbered |
| 0.6 | 1 November 2026 | Lane nv-stx7, WP-M0-16 task 3 (with SEAM-22 0.7, renumbered from 0.6 after #260; the DM-CBE encodings of `LeaseProposal` and `LeaseRecord`). §3.3: the embedded (headerless) DM-CBE forms of `KeyDomain` (50 B, the `KeyRef v1` domain bytes, the §3.4 security-domain column refused both ways), `KeyOps` (u16 bits, unknown bits refused), `KeySelector` (enum `0x0001` `CurrentForWrite`, `0x0002` `Exact`), `AuthorityStamp` (32 B) and the `KeyPurpose`/`ReleaseMode`/`KmsClientRole` codes as enum u16. New encodings of existing values only: no existing byte, wire field or ID changes; no INV, CT or OD added or renumbered |
| 0.7 | 2 November 2026 | Lane nv-stx7, at the XO's direction (2 November 2026) on a question from lane nv-stx6 (the CP-011 software engine). §12 gains **OD-KEY-23 (open, security-relevant)**: key state that `aws-lc-rs` builds from imported bytes and keeps in aws-lc's own heap, outside the locked arena (AES-GCM key schedules, HKDF pseudo-random keys, HMAC keys), measured against INV-KEY-12 [ARCH]. Recommended default (a) accepts it with process-wide protections: core dumps disabled; all memory locked where the memlock budget allows, failing closed otherwise; each protection tested both ways. It is confirmed explicitly in the WP-M0-23 batch, never silently. The secret-containers paragraph of §3.9 and the INV-KEY-12 row point to it. Code that builds library key state (`nv-stx-kms-core::hierarchy`) carries `// SEAM-15 OD-KEY-23`. No INV or CT added or renumbered; no byte, wire or behaviour change |
| 0.8 | 2 November 2026 | Lane nv-stx7, WP-M0-16 task 3 (`kms-feasibility` slice 2, the AuSK signature over the SEAM-22 §3.14 unseal manifest). §3.18 `SigAlg` `0x0001 ecdsa-p384-sha384` gets its byte forms, which no text fixed before: the signature is ASN.1 DER `ECDSA-Sig-Value` over SHA-384 (as SEAM-18 §3.8's P-256 seal), and a public key is the 97-byte SEC1 uncompressed point; any other form or length is refused. The DER is strict (non-minimal INTEGERs, long-form lengths, trailing bytes and r or s = 0 refused), and high-S is accepted because a signature is never an identity (nv-stx review R1 and its recommendation; both verifiers, aws-lc-rs and the Python reference, are shown to agree on every case). `0x0002` is unchanged (OD-KEY-08). Golden vectors come from the independent `tools/fixture-ref/ausk_sig_ref.py` (Python `cryptography`, published test keys only). No ID added or renumbered |
| 0.9 | 2 November 2026 | WP-M0-19 S1 (lane nv-stx for the freeze WP; owner consent nv-stx7). **OD-KEY-16 closed, recorded as done:** ID kinds `0x0060`-`0x0064` and struct codes `0x1501`/`0x1502` are already in SEAM-02 §3.2/§3.16a and its `id-kinds.v1.json`/`struct-codes.v1.json` (#84, #173, #174). No other row, wire field, registry entry, INV, CT or code changes; `SEAM_VERSION` (`nv-stx-kms-proto`, `nv-stx-kms-client`) is 0.9 |
| 0.10 | 2 November 2026 | WP-M0-19 S2a (lane nv-stx for the freeze WP; owner consent nv-stx7, contract-only ODs cleared for drafting). **Closed in draft at their recommended defaults:** OD-KEY-01 (b), OD-KEY-04 (a) (empty in v1), OD-KEY-05 (a) (interim on evidence: no `nvkms/1` transport code exists yet), OD-KEY-06 (a) (interim on WP-M0-16 session evidence), OD-KEY-09 (b) (interim until a qualified fabric suite), OD-KEY-10 (b), OD-KEY-15 (a), OD-KEY-17 (a). Each row states the evidence it rests on. **Held:** OD-KEY-02 (needs the crypto review its default names), OD-KEY-12 (needs SEAM-04 `manifest-auth` text), OD-KEY-13 (rests on SEAM-13 OD-ID-17, operator), OD-KEY-14 (owner hold), OD-KEY-20 (needs the twelve `KEY_*` codes in SEAM-20 first). No wire field, registry entry, INV, CT or code changes; `SEAM_VERSION` (`nv-stx-kms-proto`, `nv-stx-kms-client`) is 0.10 |
| 0.11 | 2 November 2026 | WP-M0-19 S2b (lane nv-stx drafting for owner nv-stx7, with SEAM-20 0.9). **Closed in draft:** OD-KEY-20 (a): the twelve † codes of §6 are classified in SEAM-20 0.9 §3.6 with this table's kind and retry unchanged; the † marks and the "not yet in SEAM-20's seed list" sentence are removed; registering the `KEY` fragment `schemas/errors/key.v1.toml` (ordinals, golden fixtures, generated code) is a named follow-up. OD-KEY-02 (a) `aes256-kwp-ctx-v1`, on nv-stx7's crypto review #315 (861f817) under its §5 conditions C1-C6, with its §6 items left for WP-M0-23's human review; §3.7.3 marks `0x0001` selected and `0x0002` a registered, decodable alternative that is not selected and never written by a v1 writer (owner review, nv-stx7) (the `WrapAlg` code in `nv-stx-kms-proto` is unchanged). No wire field, registry code value, INV, CT or code behaviour changes; `SEAM_VERSION` (`nv-stx-kms-proto`, `nv-stx-kms-client`) is 0.11 |
| 0.12 | 2 November 2026 | D35.2 (lane nv-stx7, owner; reviewer nv-stx; with SEAM-13 0.11 and SEAM-22 0.11; renumbered from 0.11 after #332 (S2b) landed first; operator ruling of 2 November 2026 recorded in MVP §24 item 2). §3 `KeyTransportReport` rule 2 [PROPOSED]: SEAM-22's generic production custody `kms-custody-dedicated-host` is registered only by a follow-up that fixes a new `KeyTransportReport` version with `separation = host \| dpu` and goldens; until then the constructor refuses it. `hybrid-kms@1` is unchanged on generic hosts. No byte, registry entry, INV, CT or code change beyond `SEAM_VERSION` 0.12 |
| 0.13 | 2 November 2026 | D35.2 slice 1 (lane nv-stx7, owner; with SEAM-22 0.12, SEAM-13 0.12, SEAM-14 0.10 and SEAM-02 0.17, owner nv-stx). Closes the 0.11 follow-up of §3.19 rule 2: `KeyTransportReport v2` (struct `0x1502`, schema 2) adds field 16 `separation` (`Dpu` 1, `Host` 2) and rule 8 (`kms-custody-dedicated-host` is `Host`, `kms-custody-dedicated-dpu` is `Dpu`, the others either; a new report must state it), registering `kms-custody-dedicated-host` as a v2-only custody. v1 is read-only and version-preserving, so a stored `transport_digest` never changes. `ProviderCapabilities` gains `separation`. §12: OD-KEY-23 generic-host row (addendum C2), new OD-KEY-24 (TPM-resident `svc` leaf of a KMS client on generic production). §10: new CT-KEY-46. Code: `nv-stx-kms-proto` `lease_types.rs` (`Separation`, rule 8, v1/v2 codec), `SEAM_VERSION` 0.13 in `nv-stx-kms-proto` and `nv-stx-kms-client`; goldens `transport-report-v2.txt` from the independent `tools/fixture-ref/transport_report.py`, whose v1 unknown-version probe moved from 2 to 3 |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 10 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | OD-KEY-22 closed at M0 by WP-M0-10 evidence on the fsp01 BF3 (lane nv-stx7, SEAM-15 owner; #982, #989, #994): the exact `aws-lc-rs`/`rustls` pins, the `X25519MLKEM768` `0x11EC` wire specification and the APIs used, with the CT-KEY-05/06 halves, the card KWP answer and BF4 named as open; §3.12.2 and its group row say the workspace `Cargo.toml`/`Cargo.lock` pins and the closed OD-KEY-22 row are the record and no separate compatibility manifest is kept (XO ruling of 7 November 2026; owner sentence nv-stx7); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | OD-KEY-08 closed at M0 for its M0 part by WP-M0-10 evidence (lane nv-stx7; #982, #989): ECDSA P-384 for M1 and ML-DSA-65 pure with the empty context, the only form the pinned `aws-lc-rs` 1.18.2 offers; §3.18's `SigAlg` registry says "pure mode, empty context" and that `0x0002`'s byte forms are fixed at M2; clarified in place at 1.0 |
| 1.0 | 9 November 2026 | Merged #1484 (lane nv-stx7, XO ruling): §3.12.2 server authentication: with a pinned KMS trust anchor the client authenticates the KMS by its role `kms` identity URI, never a DNS name (`kms_client_config_pinned_uri`, SEAM-13 §3.13); TLS 1.3 only, no early data and resumption disabled as `kms_client_config`. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | `.yaml` registry mentions follow #1396 (f323dfcb3): metrics.v1.toml. The header's schemas row, §3.25 and §11's SEAM-18 row name SEAM-18's `schemas/telemetry/metrics.v1.toml`; the `audit-kinds.v1.yaml` mentions and history rows keep their wording. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119, recorded as built: (1) §3.11.3, #2720 (S4.3 C1; owner ruling nv-stx7): every lease grant is capped at 900 s (`LEASE_TTL_CEILING_MS`) on top of the domain policy, which cannot raise it, in `decide_lease`. Key-version retirement relies on it: a version that stopped issuing at s has no write lease left after s + 900 s (the RetireKey census rules are SEAM-22's) (`crates/nv-stx-kms-proto/src/retire.rs:14`). (2) §12 OD-KEY-23, #2700 (S4.12b C3; XO ruling of 15 November 2026 on (a); owner nv-stx7's own docs PR has not landed on main): no `mlockall` (a D36 throughput risk; a start failing closed on memlock would be an operator step under q134). An nv-stx-storage start that holds a Present key provider sets `PR_SET_DUMPABLE` = 0 (`kms::hold`), and a refusal fails the start; Absent changes nothing. `nv-stx-storage.service` carries `LimitCORE=0` and `MemorySwapMax=0`, pinned by `ct_dep_storage_role_unit`. MADV_DONTDUMP on aws-lc's own key state is not added (it would need new `unsafe`); the client's own secrets stay in the locked DekArena. DENY and ALLOW: `cp011_e2e_od_key_23_a_key_holder_is_not_dumpable_and_still_serves_keys` (`services/nv-stx-storage/src/kms.rs:28`). (3) §3.10, #2894 (S4.12b part (b); nv-stx7's conditions 1-8 with R1'-R4, 17 November 2026): the scrub door. The parity scrub opens a lost SEALED data member only under the kernel's per-stripe `SCRUB_OPEN` context for the stripe's own bucket; the DEK and plaintext live in one `spawn_blocking` task in a private buffer zeroized on drop, unwind included; the ciphertext is offered to the existing R1g repair only after the AEAD verify and only if the kms-client revocation sequence of the scope is unchanged since the unwrap (R1'). R3: a refusal saying the key cannot be released now (`KEY_UNAVAILABLE`, `NAMESPACE_INACTIVE`, `KEY_REVOKED`; busy `RATE_LIMITED`, `UNAVAILABLE`) is `OpenError::KeyUnavailable`, every other refusal `Authentication`; a GET renders both as before. R4's order: for a scrub open the escrowed header's suite, tenant and namespace are checked before `bucket_keys` (`services/nv-stx-storage/src/cp011.rs:325`). At most 8 opens per namespace per pass, one unwrap in flight; a busy answer holds the namespace to a later full pass at least 60 s on; a KMS refusal is unverifiable this pass, never scrub_bad. Limit: the guard uses the revocation sequence in place of KeyUseEpoch and a lease deadline (kms-client does not consume revocation notices yet). |
<!-- nv-stx:seam-changelog end -->
