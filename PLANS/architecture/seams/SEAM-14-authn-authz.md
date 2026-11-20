# SEAM-14 Authentication, principals and authorization

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-14 / authn-authz / AUZ |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-authn-authz/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-lb** (verifies SigV4 through CP-021 against AUZ signing-key grants, binds credential to endpoint namespace, evaluates data-plane authorization through CP-018, issues the first scoped capability to the selected worker); **nv-stx-storage** (re-verifies capabilities at its trust boundary, re-checks current authority and the policy guard set at publication, filters LIST/search output, issues attenuated capabilities to peer storage workers, transport leases and providers; links CP-018 for data-plane evaluation and for cluster-scope management requests dispatched from the nv-stx-agent router, and hosts the `CredentialAuthority` beside the CP-019 broker, OD-AUZ-01); **nv-stx-agent** with its built-in management host (hosts the authentication broker, `LocalAccountAuthenticator`, the built-in node-admin evaluator, node-local accounts in the host journal, `/v1/auth`, `/v1/me`, identity-provider administration, bootstrap and `/v1/recovery` authentication, and, once CP-018/CP-019/CP-023 are installed, routes cluster-scope RBAC, product-realm accounts, roles, role bindings and S3 credential administration by typed dispatch to the CP-023 provider process and to CP-018 in nv-stx-storage, never linking a provider itself, SEAM-17 §3.2, SEAM-01 §3.3; stays off the S3 data path, SEAM-13 §3.20); **nv-stx-console** (runs its own instance of the broker for console administrators, enforces device-management grants, and presents only the delegated node-management grant of its binding to a card; never receives node-local passwords); **nv-stx-verifier** (its admission results gate capability, credential and grant issuance to services; its reference/policy changes require the `system.security-admin` authority and separation of duties; it never self-approves); **nv-stx-kms** (consumes the key-administrator role separation and the AUZ decision that an operation needs a key purpose; applies its own key policy; verifies the AUZ `KmsAdminAssertion` on every `KmsAdmin` request, §3.20.1; never accepts an AUZ capability or session as a key grant; its revocations invalidate dependent capabilities); **extension host and isolated plugin workers** (the processing broker computes invocation rights as the AUZ intersection, holds destination grants and the invocation capability, hands workers only SEAM-16 session-local handles, and never treats a plugin `Continue` as a grant; `AuthenticationProvider` packages run as admitted provider processes over `nvpv/1`, family `nv-stx.authn.v1`, SEAM-16 §3.19.5); **nv-stxctl** (local and remote login, token storage, the SEAM-17 §3.24 groups `login`, `logout`, `me`, `user`, `service-account`, `group`, `role` (roles and role bindings), `identity` (identity providers) and the identity-scoped `s3-credentials` verbs under `user`/`service-account`, local root bootstrap and explicit node-local recovery login); **nv-stx-plugin** and the **PDK MCP adapter** (create disposable identities on the explicit development target, carry development grants bound to the development epoch, ship the `AuthenticationProvider` author harness and the reference provider template). Third parties: TiKV/PD (store AUZ records through CP-019; never an authorization boundary); HAProxy (sees no credential and confers no authority; PROXY-protocol source data is audit-only); external identity providers (OIDC, SAML, directory/AD, MFA) reached only through admitted `AuthenticationProvider` packages; NVIDIA DOCA/DTS and other security-signal sources (additional-denial input only, through SEAM-26 adapters) |
| Owning crates | `crates/nv-stx-auth/` (owner; `seams-owned = ["SEAM-14"]`); `providers/cp-018-authz/` (implementing provider of `AuthorizationEvaluator` and the Windows ACL/SID resolver; `seams-owned = []`, `seams-consumed = ["SEAM-14", ...]`: providers implement a seam and own none, SEAM-01 §3.2, §3.8); enforcement modules `crates/nv-stx-kernel/src/authority.rs` and `crates/nv-stx-kernel/src/authority/capability.rs` (`kernel::authority` and `kernel::authority::capability`, SEAM-01 §3.5; co-owned with SEAM-05, tagged `SEAM-14`; the kernel crate itself keeps `seams-owned = []`); `providers/authn-reference/` (proposed path: M1 developer reference `AuthenticationProvider`, no CP number; `seams-owned = []`) |
| Consuming crates/services | `crates/nv-stx-kernel/`, `crates/nv-stx-s3/` and `providers/cp-021-s3/` (SigV4 key grants, credential binding), `crates/nv-stx-rpc/` (capability carriage), `crates/nv-stx-transport/` (lease issuance under capabilities), `crates/nv-stx-encoded-store/` (`ScopedCapabilityId` in `StoreScope`), `crates/nv-stx-metadata/` and `providers/cp-019-tikv-metadata/` (record storage, guard reads), `crates/nv-stx-locks/` (`s3:BypassGovernanceRetention`, legal-hold authority, lock-control actions), `crates/nv-stx-extension/` and `crates/nv-stx-plugin-sdk/` (invocation grants), `crates/nv-stx-provider-sdk/` (`AuthenticationProvider` provider-process harness, feature `authn-provider`), `crates/nv-stx-mgmt-api/` and `providers/cp-023-admin/` (routes, OpenAPI action requirements), `crates/nv-stx-identity/` (service identity, admission references, key custody for token keys), `crates/nv-stx-kms-client/` (key-purpose request context), `crates/nv-stx-telemetry/` (AUZ audit payloads), `crates/nv-stx-admission/` (actor attribution for quotas), `crates/nv-stx-console-proto/` (console delegated grant), `crates/nv-stx-testkit/`; services `services/nv-stx-agent/`, `services/nv-stx-lb/`, `services/nv-stx-storage/`, `services/nv-stx-console/`, `services/nv-stx-verifier/`, `services/nv-stx-kms/`; tools `tools/nv-stxctl/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/` |
| Machine-readable schemas | `schemas/records/auz/host-journal-auz.v1.cddl` (deterministic-CBOR payloads of SEAM-19 host-journal records `0x8060`, `0x0061` and the AUZ fields of `0x8012`, §3.19), `schemas/errors/auz.v1.toml` (SEAM-20 §3.4 fragment) |
| Planned schemas (created with the code that first needs them) | `schemas/records/auz/principal.v1.json`, `realm.v1.json`, `provider-instance.v1.json`, `local-credential.v1.json`, `account-mapping.v1.json`, `session.v1.json`, `api-key.v1.json`, `s3-credential.v1.json`, `credential-reset.v1.json`, `group.v1.json`, `namespace-membership.v1.json`, `role.v1.json`, `role-binding.v1.json`, `bucket-policy.v1.json`, `policy-guard.v1.json`, `destination-grant.v1.json`, `actions.v1.json` (action registry), `roles-builtin.v1.json`, `schemas/records/auz/windows/security-descriptor.v1.json`, `folder-security.v1.json`, `identity-mapping.v1.json`, `propagation-job.v1.json`, `s3-rights-map.v1.json`, `schemas/rpc/auz/capability.v1.json` (binary layout + common fields; operation-specific IO fields stay in `schemas/rpc/io-capability.v0.1.schema.json` of SEAM-05), `schemas/rpc/auz/authn-provider.v1.proto` (`nv-stx.authn.v1` `nvpv/1` bodies, §3.6), `schemas/rpc/auz/credential-authority.v1.json`, `schemas/rpc/auz/authz-decision.v1.json` (also the request and result bodies of the SEAM-17 §3.2.1 host-internal dispatch operation `internal.auz.evaluate`, §3.20), `schemas/rpc/auz/tokens.v1.json`, `schemas/rpc/auz/kms-admin-assertion.v1.cddl` (§3.20.1), `schemas/openapi/components/auz.v1.json`, AUZ audit kinds as rows of SEAM-18's `schemas/telemetry/audit-kinds.v1.toml` with their details schema `schemas/telemetry/auz-audit-details.v1.proto` (§3.21), golden fixtures under `schemas/records/auz/fixtures/` and `schemas/rpc/auz/fixtures/` (all to be created) |
| Architecture sources | MVP §1 (L18, L24, L28, L42, L47, L48), §3 (L162, L173, L185, L187, L206, L227-L232, L244-L250, L258-L283), §4 (L333, L345), §6 (L383, L387, L420-L426, L440, L446-L466, L479, L498, L500), §7 (L504, L508, L517-L530, L544-L568), §9 (L592, L596, L605, L607, L613), §10 (L645, L663, L708, L732), §12 (L818-L828, L848, L860, L866-L886, L900, L934, L954, L969), §13 (L975-L993), §14 (L1001), §15 (L1023, L1041-L1073), §16 (L1091, L1095, L1107, L1145-L1189), §18 (L1291-L1364), §20 (L1416-L1552), §21 (L1554-L1585), §22 (L1621, L1625, L1636, L1662), §23 (L1682, L1704, L1732); ADMIN §1-§10 (L11-L376, esp. §1.1 L21-L46, §1.3 L58-L68, §2 L78-L91, §3 L95-L106, §3.1 L108-L130, §4 L136-L154, §5 L163-L176, §6 L208-L212, §7 L222, §8 L249-L251, §9.1 L271, §9.2 L280-L289, §9.4 L314-L322, §9.5 L332-L338, §9.7 L362-L364, §10 L376); MKT §1, §3, §4 (L131-L157), §5 L184, §6 (L192-L242), §8 (L269-L271), §9 (L281-L438), §10, §11 L551, §14 L673-L677, §16, §17 (L743-L770); CPD §1 (L35-L53), §2 (L72-L91), §3, §4 (L158-L163), §5, §6 (L248-L263); PDE §2-§7; DIST §2-§6; PCFG §1-§5, §7; COV §1-§10; CONF §1, §5, §8, §12, §15; NVI §2-§6; FPC §2-§8; FUTURE-FEATURES FF-001 L60, FF-010 L114, FF-018 L164, Shared requirements L206; FUTURE-AI-DATA-CENTER-PLAN §3 L48, §8 L117, L123; AI-DATA-FACTORY-FEATURE-GAPS §3.1 L67, §5 L282; CHECK L9, L25, L155-L156 |

## 1 Purpose and boundary

This seam fixes who a caller is and what the caller may do, for every nv-stx surface: S3 requests, the
management API on cards and on the console, the minimal recovery API, internal service-to-service requests and
plugin invocations. It owns the authentication broker and its session model, the built-in
`LocalAccountAuthenticator`, the out-of-process `AuthenticationProvider` contract, the mapping of verified
identity evidence to explicit product principals, S3 access-key records and the credential-to-namespace binding,
the action/role/role-binding model and its delegation rules, the data-plane decision composition (product policy,
bucket policy, CP-018 Windows ACL, source dependencies and additional denials), the `AuthorizationEvaluator`
provider contract and how the kernel accepts its decisions, policy generations and the guard keys that make a
decision current at commit, the CP-018 security-descriptor and SID-mapping schema, and the format, issuance,
attenuation, verification and revocation of the short-lived scoped capabilities that carry authority to workers,
providers and transports.

The architecture's split is the spine of this document [ARCH] (MVP §1 L18; MVP §13 L977; MVP §20 L1426-L1428,
L1467-L1468; ADMIN §3.1 L116-L118):

```text
  identity evidence             principal                    decision                       authority in flight
  (who presented what)  ──►  (explicit account)  ──►  (may this principal do X)  ──►  (scoped capability)
  LocalAccountAuthenticator   broker: immutable        CP-018 AuthorizationEvaluator    nv-stx-kernel issues,
  AuthenticationProvider      mapping, sessions         + kernel gates and guards        every boundary re-verifies
  CP-021 SigV4 (S3)           (never by name match)     (claims never grant roles)       (no raw secrets travel)
```

What crosses the seam:

| Item | From → to |
|---|---|
| `AuthenticationResult` (issuer, subject, realm, auth time, assurance, expiry, claim provenance) | `LocalAccountAuthenticator`, or an `AuthenticationProvider` provider process over `nvpv/1` (family `nv-stx.authn.v1`, SEAM-16 §3.19.5) → broker |
| Sessions, access/refresh tokens, API keys, node-maintenance and recovery sessions | broker → `nv-stxctl`, console, automation; validated by every management endpoint |
| `SigningKeyGrant` (date-scoped SigV4 key, `CredentialRef`; type defined by SEAM-07 §3.6.4) | `CredentialAuthority` in `nv-stx-storage` → `nv-stx-lb` as the response of the CP-019 LB adapter operation `LookupCredential` (SEAM-03 §3.16, OD-MD-12) on SEAM-08 C2 method 4, carried as the SEAM-03 `CredentialAnswer` (the grant's fields as plain values) that nv-stx-lb maps into the grant; `services/nv-stx-lb` implements SEAM-07's `SigningKeyProvider` over it for CP-021 (OD-AUZ-01) |
| `PrincipalContext` (DM type), group/SID token | kernel → `RequestContext` (DM) → evaluator |
| `AuthzRequest` / `AuthzDecision` with `DecisionBinding` | kernel ⇄ CP-018 (statically linked in `nv-stx-lb` and `nv-stx-storage`; cluster-scope management requests reach CP-018 in the local nv-stx-storage through typed `ProductDispatch(Authorization)` from the nv-stx-agent router. This is carried by the SCC pair `ProductDispatch`/`ProductDispatchResult` as host-internal operation `internal.auz.evaluate` (SEAM-17 §3.2.1, §3.21.1). Reach from a card without nv-stx-storage is SEAM-17 OD-MGT-19. CP-018 is never linked into the agent, SEAM-01 §3.3) |
| `PolicyGuardSet` | evaluator → kernel → publication transaction (SEAM-05 G2, SEAM-03 mechanism) |
| `ScopedCapability` bytes | kernel-to-kernel hops only: `nv-stx-lb` kernel → `nv-stx-storage` kernel → peer storage kernels and transport brokers (SEAM-08 C1/C4, SEAM-09); in-process value form to CP-014 (SEAM-04 `StoreScope`) and to the CP-019 broker's `InfraCatalog` (`CapKind::BudgetExtend`, SEAM-21 `budget.extend`, OD-ADM-09). Untrusted plugin workers and provider processes never receive capability bytes (§3.15) |
| Role, role-binding, group, membership, bucket-policy, credential, descriptor and mapping records | CP-023 provider process (reached by dispatch from the nv-stx-agent router) and the built-in host → CP-019 broker in nv-stx-storage over authenticated RPC (SEAM-03 OD-MD-09; MD families of §3.3) |
| `InvocationGrant`, `DestinationGrant` | AUZ → extension host broker (holds the capability) → plugin worker session-local handles (SEAM-16 §3.14.3) |
| `KmsAdminAssertion` (signed with the minter's `svc` leaf under the SEAM-13 §3.19.1 signing use `authz-assertion`, audience `Kms(KeyAuthorityId)`, bound to the op digest) | node evaluator in the KMS card's nv-stx-agent, or CP-018 for cluster operations → nv-stx-kms inside `KmsAdminRequest` (SEAM-22 §3.19; §3.20.1) |
| `AdditionalDenial` | SecuritySignal/RuntimePolicyAdvisor adapters (SEAM-26), plugin hooks (SEAM-16) → kernel |
| AUZ audit payloads | every enforcing party → SEAM-18 envelope |

Explicit non-goals (owned by neighbours):

| Not in this seam | Owner |
|---|---|
| Identity types and encodings (`PrincipalId`, `CredentialId`, `PrincipalContext`, `ExternalIdentityKey`, `AuthorityScope`, `PolicyGeneration`, `CredentialGeneration`, `RequestContext`, `CapabilityBinding`, DM-CBE/1) | SEAM-02 DM |
| TiKV key bytes for AUZ record families, transaction mechanism of the guard (pessimistic lock or other), cursor semantics | SEAM-03 MD |
| Where G2 sits in the commit sequence; IO-specific capability fields (`commit_id`, `record_ids`, allocation) | SEAM-05 IO |
| Object Lock/retention/legal-hold semantics, writer locks, trusted time (`TrustedClock`) | SEAM-06 LK |
| SigV4 canonicalization, presign/streaming parsing, S3 error rendering, endpoint resolution algorithm | SEAM-07 S3 |
| RPC envelope that carries a capability; HELLO fields `cap_key_id`/`cap_key_share` that carry the session's capability key material (the key derivation itself is §3.15.1 here) | SEAM-08 RPC |
| Registered-buffer leases and windows granted under a capability | SEAM-09 TR |
| Endpoint registry, TLS listeners, SNI | SEAM-12 NET |
| Service identities, mTLS, device evidence, admission results, custody of token/credential sealing keys, card-side identity of enrollment | SEAM-13 ID |
| Key purposes, leases, KMS key policy | SEAM-15 KEY / SEAM-22 KMS |
| Package admission, hook catalogue, worker RPC framing and handle tables, the `nvpv/1` provider channel and contract-family registry, binding records, receipts | SEAM-16 EXT |
| Route spelling, OpenAPI documents, `/dev/v1`, `/v1/recovery` operation list, CLI command tree | SEAM-17 MGT |
| Audit envelope, ordering, sinks and the audit-kind registry (`audit-kinds.v1.toml`) | SEAM-18 TEL |
| Host-journal file layout, frame and record-type registry (AUZ supplies payloads, §3.19) | SEAM-19 DEP |
| Error numbering and S3/HTTP/problem-document rendering | SEAM-20 ERR |
| Quota reservations charged to the authenticated actor | SEAM-21 ADM |
| Console registry, enrollment channel, device authorization ceremony | SEAM-23 CON |
| Restore of credentials/ownership semantics beyond "never reactivated" | SEAM-24 BAK |
| Billing roles' business rules | SEAM-25 BIL |
| Security-signal and enforcement-proposal adapters | SEAM-26 NVP |

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-lb` (`services/nv-stx-lb/`) | S3 authentication and first authorization point; capability issuer for the selected worker | Validate S3 authentication/authorization after TLS termination [ARCH] (MVP §12 L874); verify SigV4 against the original host/path and require credential, endpoint binding and namespace service identity to agree [ARCH] (MVP §6 L448); derive immutable namespace context per request including multiplexed requests [ARCH] (MVP §12 L866); key authentication caches by namespace [ARCH] (MVP §6 L440); issue capabilities bound to the chosen worker [ARCH] (MVP §9 L613) | Hold raw client secret keys or distribute them [ARCH] (MVP §12 L874); authorize from a connection-local default namespace, a raw IP, route hint or untrusted forwarded header [ARCH] (MVP §12 L866, L874); acquire storage DEKs because it links the same library [ARCH] (MVP §10 L708); fall back on loss of namespace authority [ARCH] (MVP §12 L969) |
| `nv-stx-storage` (`services/nv-stx-storage/`) | Capability verifier, current-authority re-checker, attenuated-capability issuer, LIST/search filter; CP-018 host for dispatched cluster-scope management evaluation; host of the `CredentialAuthority` (OD-AUZ-01) | Revalidate capability, current authority and commit guards rather than trusting the LB [ARCH] (MVP §12 L874); open sealed S3 secrets only in the `CredentialAuthority` beside the CP-019 broker and return only date-scoped signing keys [PROPOSED] (OD-AUZ-01); apply checks at the data-serving worker before usable RDMA authority [ARCH] (MVP §20 L1524); recheck authorization before results, counts or facets [ARCH] (MVP §7 L524); check source-read and destination-write separately on COPY [ARCH] (MVP §7 L528) | Disclose a chunk because it holds a location or RDMA token [ARCH] (MVP §9 L613); accept a bucket plugin `Continue` as authority [ARCH] (MKT §9 L424); serve stale authorization from an unvalidated cache [ARCH] (MVP §6 L500) |
| `nv-stx-agent` + built-in management host (`services/nv-stx-agent/`) | Authentication broker and session authority; node-scope evaluator; management router that dispatches to CP-023 (`nv-stx-provider@cp-023`, SEAM-19 §3.2) and to CP-018 in nv-stx-storage | Keep `LocalAccountAuthenticator`, node-local user/credential management and the session broker built in [ARCH] (MVP §20 L1424); own the `/v1/auth` facade and all session issuance/refresh/revocation [ARCH] (ADMIN §3.1 L118); bind node responses, sessions and cursors to `authority_scope=node` and `node_id` [ARCH] (ADMIN §1.1 L34); derive the actor from authenticated identity, validate the full parent chain and recheck at commit [ARCH] (MVP §15 L1045) | Redirect a tenant login to the node-local store when product metadata is missing [ARCH] (ADMIN §3.1 L110); let a plugin replace authentication, package-management or recovery routes [ARCH] (ADMIN §1.1 L40); turn a node-maintenance token into a cluster/tenant credential [ARCH] (ADMIN §3 L97); link or load CP-018 or any other provider code [ARCH] (MVP §20 L1416-L1418; COV §3 L77; SEAM-01 §3.3, INV-WS-33); open S3 secrets or take part in the S3 data path [PROPOSED] (SEAM-13 §3.20; OD-AUZ-01) |
| `nv-stx-console` (`services/nv-stx-console/`, name [PROPOSED] decision "named by product owner 31 Oct 2026") | Separate authentication authority for console administrators; holder of a card's delegated management grant | Authenticate console administrators through its own `/v1/auth/sessions` authority [ARCH] (ADMIN §1.3 L58); require explicit device-management grants for registered-device list/get/actions [ARCH] (ADMIN §1.3 L64); revalidate the frozen target set and current permissions when each deployment action executes [ARCH] (DIST §4 L113) | Receive or forward node-local passwords [ARCH] (ADMIN §1.3 L58; DIST §3 L90); treat its deployment credential as a publisher key or a tenant-object read grant [ARCH] (DIST §4 L121); hold an independent tenant authorization ledger [ARCH] (DIST §6 L151); turn an untrusted binary into an approved release by wrapping or re-signing it [ARCH] (DIST §2 L37); infer tenant/object authority from card registration, or share local credentials with the card [ARCH] (CPD §2 L74; DIST §5 L129; COV §5 L144) |
| `nv-stx-verifier` (`services/nv-stx-verifier/`, name [PROPOSED] decision "named by product owner 31 Oct 2026") | Producer of admission results that AUZ requires before issuing service credentials, keys or capabilities | Mark service/role/namespace bindings as administrator-authorized where not hardware-measured [ARCH] (MVP §3 L274); accept reference/policy changes only from authenticated security-administrator authority [ARCH] (MVP §15 L1073) | Approve its own requester [ARCH] (MVP §3 L169, L274; MVP §18 L1323); let an ordinary caller submit an acceptance verdict [ARCH] (ADMIN §9.4 L314) |
| `nv-stx-kms` (`services/nv-stx-kms/`) | Consumer of AUZ role separation and of the operation's key-purpose need | Keep storage administrators and key administrators as separate roles; reject foreign key IDs [ARCH] (MVP §18 L1321; MVP §10 L732); invalidate caches and active capabilities on key revocation within a documented deadline [ARCH] (MVP §10 L645); verify the `KmsAdminAssertion` of every `KmsAdmin` request itself rather than trusting the relaying agent [PROPOSED] (§3.20.1; SEAM-22 §3.19) | Treat an admission result as a transferable bearer decryption key [ARCH] (MVP §3 L276), or accept an AUZ session or capability as a key grant [PROPOSED]; give LB/storage root-provider credentials [ARCH] (MVP §18 L1321) |
| Extension host and isolated plugin workers (`crates/nv-stx-extension/`, `plugins/`, `providers/`) | Processing broker computes invocation rights and holds the invocation capability; workers see only session-local handles (§3.16); `AuthenticationProvider` packages run as admitted provider processes over `nvpv/1` (§3.6) | Compute effective processing rights as the intersection of package approval, namespace profile, binding, principal, object ACL, destination grants, retention and budgets [ARCH] (MKT §4 L155); require a separate destination grant for another bucket [ARCH] (MKT §4 L151; MKT §8 L269) | Mint authority or self-select another tenant/namespace [ARCH] (MKT §4 L155); let `Continue` act as an ACL grant [ARCH] (MKT §9 L412); let an authentication provider return roles, grants or a final session [ARCH] (CPD §2 L83); register login routes [ARCH] (MKT §9 L285) |
| CP-018 (`providers/cp-018-authz/`) | Trusted `AuthorizationEvaluator`: product policy, bucket policy, Windows descriptors, inheritance, SID mapping | Return decisions bound to principal, action, namespace/object identity, source-dependency set and policy generation [ARCH] (MVP §13 L977); pass the complete conformance contract [ARCH] (MVP §13 L977, L991) | Accept provider claims as roles [ARCH] (COV §4 L118); be replaced by a tenant plugin allow [ARCH] (MVP §13 L977); edit trusted identity mappings for itself (confidential profile) [ARCH] (CONF §12 L423) |
| CP-021 (`providers/cp-021-s3/`) | SigV4/presigned verifier | Verify against admitted credential context [ARCH] (CPD §2 L85; MKT §9 L434) | Become a management session or role issuer [ARCH] (MKT §9 L434); accept a tenant code's authentication verdict [ARCH] (CPD §4 L161) |
| CP-019 (`providers/cp-019-tikv-metadata/`) | Stores AUZ records; reads guard keys; checks the in-process `CapKind::BudgetExtend` value (tenant, namespace, `grant_id`, `grant_generation`, `fence`) before a SEAM-21 grant-extension transaction (§3.15, SEAM-21 OD-ADM-09) | Derive scope from the kernel-verified principal, endpoint and capability [ARCH] (MVP §6 L387) | Accept a caller-supplied prefix as scope [ARCH] (MVP §6 L387) |
| CP-023 (`providers/cp-023-admin/`) | Product/tenant administration of principals, groups, roles, bindings, credentials | Administer product-local accounts held in CP-019 [ARCH] (ADMIN §3.1 L110) | Create a local substitute ledger or global role authority when failing [ARCH] (CPD §4 L163) |
| `nv-stxctl` (`tools/nv-stxctl/`) | Login client, local console, admin CLI | Use the same management API and authorization as remote clients [ARCH] (MVP §3 L173; MVP §15 L1071); keep the local/SSH login console role-based, session-audited, with a controlled break-glass path [ARCH] (MVP §15 L1071) | Send node-local passwords to the console [ARCH] (MVP §15 L1023); let break-glass bypass retention or admission [ARCH] (MVP §15 L1071, L1073) |
| `nv-stx-plugin` + PDK MCP adapter (`tools/nv-stx-plugin/`, `tools/pdk-mcp/`) | Development identities and grants | Create authorized disposable identities on the explicit development target [ARCH] (MKT §11 L551); bind development grants to node, binding, principal, mode epoch, target and expiry [ARCH] (ADMIN §9.5 L336) | Use development grants as production execution authorization [ARCH] (PDE §3 L60); suspend authority checks to make a debug run pass [ARCH] (PDE §5 L119) |
| TiKV/PD (third party) | Durable store of AUZ records through CP-019 | - | Act as an authorization boundary (keyspaces partition, they do not authorize) [ARCH] (MVP §6 L387) |
| HAProxy (third party) | TCP round robin | Forward the original TLS stream [ARCH] (MVP §12 L828) | Supply namespace/authentication authority, including via PROXY protocol [ARCH] (MVP §12 L828) |
| External identity providers (third party) | Issuers of evidence through admitted providers | - | Assign roles, namespace membership or capabilities [ARCH] (ADMIN §3.1 L116) |
| NVIDIA/OEM security-signal sources (third party, via SEAM-26) | Observations | - | Act as a login or grant source [ARCH] (NVI §2 L23; MKT §9 L448) |

## 3 Contract

### 3.1 Crate layout, module ownership and tagging

[PROPOSED] Layout of the owning crate (SEAM-01 may refine paths with a rationale). `nv-stx-auth` holds types,
codecs, pure evaluation helpers and traits; I/O-bearing stores are trait objects implemented in the services, so
the crate builds and tests off card without TiKV.

```text
crates/nv-stx-auth/                 [package.metadata.nv-stx] seams-owned = ["SEAM-14"]
                                    seams-consumed = ["SEAM-02","SEAM-03","SEAM-06","SEAM-13","SEAM-18","SEAM-20"]
  src/lib.rs                        #![forbid(unsafe_code)]  pub const SEAM_VERSION: &str = "0.1";
  src/ids.rs                        AUZ ID kinds proposed for the DM registry (§3.2)
  src/principal.rs                  PrincipalRecord, PrincipalState, Group, GroupMembership, NamespaceMembership
  src/realm.rs                      IdentityRealm, ProviderInstance, Audience
  src/mapping.rs                    AccountMapping, ClaimMappingRule, mapped-group computation
  src/local/                        LocalAccountAuthenticator, PasswordPolicy, PHC verifier, AttemptLimiter
  src/broker/                       AuthBroker, LoginTransaction, mechanism catalogue, session issuance
  src/provider.rs                   AuthenticationProvider provider-process contract (nv-stx.authn.v1 bodies, result types)
  src/session.rs                    SessionRecord, SessionStore trait (NodeJournalStore, ProductStore impls in services)
  src/token.rs                      access/refresh token, API key, claim token codecs
  src/s3cred.rs                     S3CredentialRecord, CredentialRestriction, CredentialAuthority, DerivedSigningKey;
                                    no nv-stx-s3 or nv-stx-net edge (SEAM-01 §3.3): SEAM-07's SigningKeyProvider
                                    is implemented in services/nv-stx-lb (below)
  src/action.rs                     re-exports nv_stx_types::action::ActionId (the text type, SEAM-02 §3.13c, 0.5);
                                    the ActionDescriptor registry, generated from schemas/records/auz/actions.v1.json
  src/rbac.rs                       Role, RoleBinding, ResourceScope, Condition, effective permission, delegation check
  src/bucket_policy.rs              BucketPolicy grammar, validation, evaluation helper
  src/decision.rs                   AuthorizationEvaluator trait, AuthzRequest, AuthzDecision, DecisionBinding
  src/guard.rs                      stripe function, digest; re-exports PolicyGuardKey, PolicyGuardSet, declared in
                                    nv-stx-types (encoding SEAM-02, kinds and semantics here; SEAM-03 OD-MD-25 (a))
  src/capability.rs                 ScopedCapability codec, MAC, session capability-key derivation (§3.15.1),
                                    attenuation, verification steps
  src/assertion.rs                  KmsAdminAssertion payload codec and checks (§3.20.1)
  src/grant.rs                      InvocationGrant intersection, DestinationGrant, AdditionalDenial
  src/node.rs                       NodeAdminEvaluator, node roles, bootstrap, recovery and console-delegate rules
  src/windows/                      Sid, Ace, Acl, SecurityDescriptor, MS-DTYP self-relative and SDDL codecs (no evaluation)
  src/cache.rs                      AuthCache and its validity modes
  src/audit.rs                      AUZ audit payloads (envelope is SEAM-18)
  src/error.rs                      AuthError (codes registered with SEAM-20)
providers/cp-018-authz/             impl AuthorizationEvaluator; Windows access check/inheritance; SID resolver
                                    seams-owned = [], seams-consumed = ["SEAM-14", ...] (SEAM-01 §3.2, §3.8)
providers/authn-reference/          M1 reference AuthenticationProvider provider process (OD-AUZ-13)
services/nv-stx-lb/ (L7)            implements SEAM-07 §3.6.4 SigningKeyProvider for CP-021: namespace-keyed grant
                                    cache, misses served by C2 LookupCredential, whose CredentialAnswer it maps into the grant (SEAM-03 §3.16; §3.8)
crates/nv-stx-kernel/src/authority.rs             kernel::authority: decision acceptance, gates L0/L1/L5,
                                                  guard-set hand-off (SEAM-01 §3.5)          // SEAM-14 + SEAM-05
crates/nv-stx-kernel/src/authority/capability.rs  kernel::authority::capability: issue/verify/attenuate call sites
                                                  (scoped capability minting, SEAM-01 §3.5)  // SEAM-14 + SEAM-05
crates/nv-stx-provider-sdk (feature "authn-provider")  nvpv/1 provider-process harness for AuthenticationProvider
                                                    authors (L2 facade, SEAM-01 §3.1; providers are not plugin workers)
```

[PROPOSED] Every enforcement point carries `// SEAM-14 INV-AUZ-NN: <reason>`. Cryptographic primitives (HMAC-SHA256,
SHA-256, AEAD, Argon2id) come from the workspace-pinned crypto crates (SEAM-01); `nv-stx-auth` never calls them
through `unsafe`.

[PROPOSED] (0.28) Each `AuthError` variant maps to one §6 code, or to none (`InvalidInput`, `OutcomeUnknown`). Two
variants share one code: `SealIntegrity` (a held ring did not open one record's sealed secret, §3.8 `derive` step 7)
has `AUZ_CREDENTIAL_UNKNOWN`, the code of `CredentialUnknown`. The code is shared so that a corrupt record renders
exactly like an unknown key; the variant is distinct so that the host can still raise its integrity alarm, which
`nv-stx-auth` cannot (no I/O, no `tracing`). No registry row is added for it.

### 3.2 Identifier kinds used by this seam

DM owns identifier encodings and registers `PrincipalId` (`pr`, 0x000F) and `CredentialId` (`cr`, 0x0018)
with AUZ semantics (SEAM-02 §3.2) [PROPOSED in SEAM-02; the architecture only requires immutable IDs, ADMIN §3 L98;
MKT §9 L281]. [PROPOSED] AUZ uses `CredentialId` for every authenticator-bearing record (local
password credential, API key, S3 access-key record, session, credential reset) with a `CredentialKind`
discriminator, and registers these rows in the DM registry. The range `0x00A0-0x00BF` used by the first draft
collides with the TEL (`0x00A0-0x00AF`) and ADM (`0x00B0-0x00BF`) ranges already recorded in SEAM-02 §3.2, and
`0x00C0-0x00CF` is CON's (SEAM-23); the range `0x00D0-0x00DF` is allocated to AUZ by SEAM-02 §3.2 (OD-DM-20).
The prefixes `rl`, `ds` and `dg` of the first draft collide with the EXT kind `ReleaseId` (`rl`, 0x0041, SEAM-16),
the MGT kind `DevSessionId` (`ds`, 0x001D) and the first-draft `dg` of SEAM-17 debug grants (now `db`, 0x001E) and
SEAM-16 0x0049, so AUZ uses `rm`, `sx` and `gt`; and `cp` collides with the TEL kind `CaptureId` (`cp`, 0x00A8,
SEAM-18), so AUZ uses `sk`. The checks cover every range of the SEAM-02 registry (DM, MGT, EXT, KEY, KMS, BAK, BIL,
TEL, ADM, CON, ID, NET). The scoped-capability type is named `ScopedCapabilityId` because SEAM-02 §3.12 already
uses `CapabilityId` for feature-capability strings. Codes and prefixes as recorded in SEAM-02 §3.2 (OD-DM-20;
OD-AUZ-25):

| Code | Prefix | Rust type | Entity | Issued by |
|---|---|---|---|---|
| 0x00D0 | `rm` | `RealmId` | Identity realm (system realm, one per tenant, one per namespace SID realm) | Built-in host / CP-023 |
| 0x00D1 | `pi` | `ProviderInstanceId` | Configured `AuthenticationProvider` instance | Built-in host |
| 0x00D2 | `gr` | `GroupId` | Tenant or system group | CP-023 |
| 0x00D3 | `ro` | `RoleId` | Role definition (built-in or custom) | Built-in registry / CP-023 |
| 0x00D4 | `rb` | `RoleBindingId` | Role binding | CP-023 / built-in host (node scope) |
| 0x00D5 | `lt` | `LoginTransactionId` | One login exchange (the `challenge_id` of SEAM-17 §3.10.1) | Broker |
| 0x00D6 | `sk` | `ScopedCapabilityId` | One scoped capability (consumed by SEAM-04 `StoreScope`, SEAM-05, SEAM-09, SEAM-21 `budget.extend`) | Kernel |
| 0x00D7 | `sx` | `DescriptorId` | Stored security descriptor | CP-018 |
| 0x00D8 | `gt` | `DestinationGrantId` | Destination grant | Management host |
| 0x00D9 | `am` | `AccountMappingId` | External identity → principal mapping | Management host |

`DestinationGrantId` (0x00D8 `gt`) is the only ID kind for the bounded grant to write into another bucket of the
same namespace (MKT §4 L151; §3.16); this seam owns the `DestinationGrant` record semantics
(`destination-grant.v1.json`). SEAM-02 §3.2 moved SEAM-16's first-draft 0x0049 `dg` `DestinationGrantId` to
`EgressGrantId` (`xg`), which identifies a different type, the outbound network/HTTPS `EgressGrant` of SEAM-12 and
the SEAM-16 broker; an `EgressGrant` never authorizes a bucket write and a `DestinationGrant` never authorizes
network egress [PROPOSED] (OD-DM-20).

`CredentialKind`: `LocalPassword = 1`, `Session = 2`, `ApiKey = 3`, `S3AccessKey = 4`, `CredentialReset = 5`,
`RecoveryKey = 6`, `EnrollmentClaim = 7` **Retired** (never issued; code kept, append-only) [PROPOSED]. Enrollment
claims are identified by SEAM-02 `EnrollmentClaimId` (`nc`, 0x001B), not by a `CredentialId`: SEAM-17 owns the
claim resource and its consume sequence (§3.10.3, §3.17.1), the record is SEAM-19 host-journal `0x8023` (with
SEAM-23 record `0x8020` for console enrollment), identity fields come from SEAM-13 §3.6 and the console flow
from SEAM-23; AUZ only turns a verified claim result into a restricted `NodeMgmt` session (§3.7, §3.19).

### 3.3 Principals, realms and where their records live

[ARCH] External identities are mapped to explicit product principals and then authorized separately (MVP §1 L18).
Identity binds to `(authority_scope, tenant_or_realm, provider_instance_id, issuer, subject)` plus explicit account
mappings; local and external users are never merged by email or username; a new provider with the same display
name cannot inherit an old provider's grants (ADMIN §3.1 L116). Platform users may hold system roles;
tenant-created users cannot (ADMIN §2 L91). System and tenant identity administration use separate scopes (ADMIN
§3 L97). Tenant local-account records use the shared product metadata authority, never the host journal (MVP §1
L18; CPD §1 L41; COV §3 L89). Human administration, workload identities and emergency local CLI access remain
distinct identity paths (FUTURE-AI-DATA-CENTER-PLAN §8 L123); workload credentials stay separate from device
admission and KMS leases (FUTURE-AI-DATA-CENTER-PLAN §8 L117; FUTURE-FEATURES FF-001 L60).

[PROPOSED] Principal record (logical schema `schemas/records/auz/principal.v1.json`; key bytes owned by SEAM-03):

| Field | Type | Notes |
|---|---|---|
| `principal_id` | `PrincipalId` | Immutable, never reused (insert-if-absent against tombstones) |
| `home` | `PrincipalHome` (DM) | `System` or `Tenant(TenantId)`; never a namespace [PROPOSED; basis: platform users may hold system roles, tenant-created users cannot (ADMIN §2 L91)] |
| `kind` | `PrincipalKind` (DM) | `LocalUser`, `ServiceAccount`, `MappedExternal`, `ServiceIdentity`, `NodeMaintenance` |
| `login_name` | `LoginName`: 1-64 bytes `[a-z0-9._-]`, starts alphanumeric | Unique within its realm only; never used to find a principal in another realm |
| `display_name` | UTF-8 ≤ 128 bytes | Alias only, never authority [ARCH] (MKT §9 L281) |
| `state` | `Active` \| `Suspended` \| `Deleted` | `Deleted` is a tombstone |
| `state_generation` | `PrincipalStateGeneration` (SEAM-02 §3.8 `Generation<K>` alias, non-zero u64) | Bumped on every state change; the administrative `Principal(p)` guard and source of its namespace mirrors (§3.12) |
| `created_by`, `created_at_ms`, `revision` | `PrincipalId`, u64, u64 | ADMIN §3 L98 resource fields |

[PROPOSED] (0.14; OD-AUZ-30, XO ruling of 3 November 2026) **Tenant root.** Each tenant has exactly one root
principal, recorded as a body field of the administrative `TenantRecord` (SEAM-03 tenant scope `01 20`, family
`0x01`): `root_principal: PrincipalId`.
- It is the tenant's first administrator, created with the tenant, with home `Tenant(t)`.
- It changes only by an explicit tenant-ownership transfer. A role binding never makes a principal the root.
- With no authorization provider selected, the root is the namespace owner of every namespace in the tenant: the
  only principal allowed namespace-scope actions (§3.11.1 rule 3).
- The data plane never reads the `TenantRecord`. Each namespace sees the root through its namespace-local tenant
  mirror (§3.12, OD-MD-24 (a) two-step fenced write), served as SEAM-03 0.18 `PolicyStateAnswer.namespace_owner`.
- A root change is step 1 of a tenant-level change: step 2 writes each namespace's mirror and bumps
  `TenantMirror(ns)` in every namespace of the tenant.

| Principal family | Store | Administered by | Available with zero plugins |
|---|---|---|---|
| Node-local accounts (`NodeMaintenance`, node realm) | Host journal (bounded, crash-safe) [ARCH] (ADMIN §1.1 L36; COV §3 L79) | Built-in host, node authority | yes [ARCH] (MVP §20 L1424) |
| System (platform) principals | CP-019, SEAM-03 administrative domain `0x20`, system scope (family `0x04`) [PROPOSED] | CP-023 + built-in host with cluster authority | no |
| Tenant principals | CP-019 [ARCH] (ADMIN §3.1 L110); SEAM-03 administrative domain `0x20`, tenant scope (family `0x04`) [PROPOSED] | CP-023 | no |
| Service identities (`ServiceIdentity`) | SEAM-13 enrolled identities | SEAM-13 | n/a |

[PROPOSED] Identity realm record (`realm.v1.json`): `realm_id`, `authority: AuthorityScope`, `owner: System |
Tenant(TenantId)`, `public_login_alias: Option<LoginName>` (the only realm handle accepted before authentication),
`local_accounts_enabled: bool`, `providers: Vec<ProviderInstanceId>` (ordered for display only, never for
fallback), `generation: RealmGeneration`. A tenant may own several realms; a namespace SID realm (§3.14) is
separate from login realms.

[PROPOSED] Account mapping (`account-mapping.v1.json`): `mapping_id`, `key: ExternalIdentityKey` (DM),
`principal_id`, `created_by`, `valid_from_ms`, `valid_until_ms: Option`, `generation`, `state`. Lookup is exact on
the full key tuple. No mapping ⇒ the login fails with `AUZ_NO_ACCOUNT_MAPPING`; there is no automatic linking.
Just-in-time creation of a pending account is OD-AUZ-20 (default off).

[PROPOSED] Groups and memberships: `Group { group_id, home: System | Tenant(TenantId), name, generation }`;
`GroupMembership { group_id, principal_id, valid_from_ms, valid_until_ms, source: Admin | ClaimRule(rule_id),
generation }` [ARCH: group membership and revocation have explicit validity periods] (MVP §13 L979).
`NamespaceMembership { tenant_id, namespace_id, principal_id, state, generation, granted_by }` is stored in the
namespace's policy domain so data-plane checks stay namespace-local [PROPOSED]. A system-home principal may hold
memberships in several tenants; grants are never combined across tenants [ARCH] (ADMIN §2 L89).

[PROPOSED] AUZ generation types: `PrincipalStateGeneration`, `RealmGeneration`, `ProviderGeneration`,
`RoleGeneration` and `DescriptorGeneration` are SEAM-02 §3.8 `Generation<K>` aliases declared in `nv-stx-types`
(non-zero u64, DM-CBE 8 bytes big-endian), with AUZ owning their semantics; SEAM-02 §3.8 records all five rows.
Plain `generation: u64` fields of AUZ records below are record revisions, not DM generation types.

[PROPOSED] Record placement. AUZ owns the logical schemas and SEAM-03 the key bytes (OD-AUZ-17); the families are
those of SEAM-03 §3.4.4 (namespace domain `0x30`) and §3.4.6 (administrative domain `0x20`, scope system or tenant
from the record's owner):

| AUZ record (schema) | MD domain | SEAM-03 family | Key tuple after the family byte |
|---|---|---|---|
| `PrincipalRecord` (`principal.v1`) | administrative, scope = `home` | `0x04` Principal | `principal_id` |
| Login-name index | administrative | `0x05` PrincipalByLoginName | `realm_id`, `login_name` |
| `IdentityRealm` (`realm.v1`) | administrative | `0x03` ProductRealm | `realm_id` |
| Provider instance (`provider-instance.v1`) | administrative | `0x0E` ProviderInstance | `provider_instance_id` |
| `AccountMapping` (`account-mapping.v1`) | administrative | `0x0C` AccountMapping | `ExternalIdentityKey` (`authority_scope`, `tenant_or_realm`, `provider_instance_id`, `issuer`, `subject`) |
| `LocalCredentialRecord` (`local-credential.v1`), product realms | administrative | `0x25` LocalCredential | `principal_id`, `credential_id` |
| `CredentialReset` (`credential-reset.v1`) | administrative | `0x27` CredentialReset | `credential_id` |
| `SessionRecord` (`session.v1`), cluster scope | administrative | `0x28` Session | `session_id` |
| API key (`api-key.v1`) | administrative | `0x26` ApiKey | `credential_id` |
| Token and API-key hash index (§3.7) | administrative | `0x29` CredentialHashIndex | `credential_kind`, `token_hash` |
| Multi-step `LoginTransaction` (only under OD-AUZ-15 (a)) | administrative | `0x2A` LoginTransaction | `login_transaction_id` |
| `Group`, `GroupMembership` (`group.v1`) | administrative | `0x23` Group, `0x24` GroupMembership | `group_id`; `group_id`, `principal_id` |
| Custom `Role` (`role.v1`; built-in roles are code) | administrative | `0x0F` Role | `role_id` |
| `RoleBinding` with scope `System` or `Tenant` | administrative | `0x06` RoleBinding | `binding_id` |
| `RoleBinding` with scope `Namespace`, `Bucket` or `Prefix` | namespace | `0x43` NamespaceRoleBinding | `binding_id` |
| `NamespaceMembership` (`namespace-membership.v1`) | namespace | `0x42` NamespaceMembership | `principal_id` |
| `S3CredentialRecord` (`s3-credential.v1`) | namespace | `0x08` S3Credential | `access_key_id` |
| `BucketPolicy` (`bucket-policy.v1`) | namespace | `0x06` PolicyDocument | `scope_kind` `0x02` (Bucket), `scope_id` = `bucket_id`, `doc_kind` `0x01` (`bucket-policy.v1`), the values SEAM-03 0.16 assigned (§3.6.11 R15) |
| Policy guards (`policy-guard.v1`) | namespace | `0x05` PolicyStripe, `0x40`, `0x08` | §3.12 |
| `DescriptorRecord` (`windows/security-descriptor.v1`) | namespace | `0x41` SecurityDescriptor | `descriptor_id` |
| `FolderSecurityRecord` (`windows/folder-security.v1`) | namespace | `0x40` FolderSecurity | `bucket_id`, `exact_prefix` |
| `IdentityMapping` (`windows/identity-mapping.v1`) | namespace | `0x07` IdentityMapping, subject row | `subject_kind` (`0x01` Principal, `0x02` Group), `subject_id` (`PrincipalId` or `GroupId`) |
| SID lookup index (§3.14) | namespace | `0x07` IdentityMapping, SID lookup row | `0xFF`, `sid` (MS-DTYP binary form); value `{subject_kind, subject_id, mapping_generation, state}` (SEAM-03 §3.4.4) |
| Propagation job (`windows/propagation-job.v1`) | namespace | `0x82` Job (SEAM-03 §3.6.10) | `job_id` |
| `DestinationGrant` (`destination-grant.v1`) | namespace | `0x44` DestinationGrant | `grant_id` |
| `ObjectSecurityRef` | namespace | inside the `0x11` ObjectVersion value | - |
| Node-local accounts, node sessions, recovery policy | SEAM-19 host journal, not MD | records `0x8060`, `0x0061`, `0x8012` (§3.19) | - |

### 3.4 LocalAccountAuthenticator

[ARCH] A small `LocalAccountAuthenticator` in the core performs local-user credential verification, secure
password storage, rotation/reset and session revocation, and supports node-local administration and recovery with
zero plugins (ADMIN §3.1 L110; MVP §20 L1424). In an operational product realm it verifies that realm's local
accounts through the same identity contract, reading CP-019 records administered by CP-023 (ADMIN §3.1 L110; PCFG
§3 L64). It does not implement Windows ACLs, external federation or tenant authorization (ADMIN §3.1 L110). Only
password verification material is stored, under the qualified password policy (ADMIN §3.1 L126). Password hashing
is never weakened to meet footprint targets (MVP §3 L206).

```rust
// crates/nv-stx-auth/src/local/mod.rs
pub trait LocalCredentialStore: Send + Sync {
    /// Node realm: host journal. Product realm: CP-019 through the scoped broker. Never both.
    fn store_scope(&self) -> AuthorityScope;
    fn lookup(&self, realm: RealmId, login: &LoginName) -> Result<Option<LocalCredentialRecord>, StoreError>;
    /// (0.15; code: WP-D0-05 S4b) `generation` is the one the verification read. A credential no longer `Active` at
    /// it gets nothing written and the distinct `Stale` outcome, and the login fails. `None` is the standing check;
    /// `Some` is the compare-and-set rehash write after a `Current` check (step 6 below).
    fn record_verified(&self, cred: CredentialId, generation: CredentialGeneration, rehash: Option<PhcString>)
        -> Result<Recorded, StoreError>;        // Recorded::Current | Recorded::Stale
}

pub struct LocalCredentialRecord {
    pub credential_id: CredentialId,          // kind LocalPassword
    pub principal_id: PrincipalId,
    pub realm: RealmId,
    pub verifier: PhcString,                  // "$argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>"
    pub policy_id: PasswordPolicyId,
    pub generation: CredentialGeneration,
    pub must_change: bool,
    pub state: CredentialState,               // Active | Disabled | Revoked
}

pub struct LocalAccountAuthenticator<S: LocalCredentialStore> { /* store, policy, limiter, hash permits */ }

impl<S: LocalCredentialStore> LocalAccountAuthenticator<S> {
    /// SEAM-14 INV-AUZ-04: the store is fixed at construction; a product-realm authenticator never
    /// consults the node journal and vice versa.
    pub fn verify(&self, txn: &LoginTransaction, login: &LoginName, secret: SecretBytes)
        -> Result<AuthenticationResult, AuthError>;
    pub fn set_password(&self, principal: PrincipalId, new: SecretBytes, proof: ChangeProof)
        -> Result<CredentialGeneration, AuthError>;
}
```

| Rule | Default | Tag |
|---|---|---|
| Hash | Argon2id v1.3, 16-byte random salt, 32-byte output, PHC string | [PROPOSED] (OD-AUZ-03, closed 0.3: (a), from the pinned `argon2` 0.6.0) |
| Parameters | m = 65,536 KiB, t = 3, p = 1; floor m = 19,456 KiB, t = 2; parameters below the current policy are rehashed on next successful login | [PROPOSED]; never lowered for footprint [ARCH] (MVP §3 L206) |
| Concurrent hash computations per host | 2 (bounded semaphore; excess queued within the pre-auth budget); the login-attempt throttle is checked before a permit is taken, and local-socket attempts are served before queued remote ones (§3.5.1) | [PROPOSED] |
| Login-attempt throttle | per-account and per-(account, source) windows with exponential backoff and `Retry-After`, no hard lockout of node-local, break-glass or recovery login (§3.5.1) | [PROPOSED] (§3.5.1); bounded rate limits [ARCH] (ADMIN §3.1 L126) |
| Unknown login name | Verify against a fixed dummy verifier so timing does not reveal existence; same `AUZ_LOGIN_FAILED` | [PROPOSED]; no user-existence disclosure [ARCH] (ADMIN §3.1 L126) |
| Password length | 15-256 bytes UTF-8; checked against a bundled blocklist; no composition rules | [PROPOSED] |
| Own change | `/v1/me/login-credentials` requires the current password or an authentication within the last 300 s | Route [ARCH] (ADMIN §3 L97); window [PROPOSED] |
| Administrative reset | `CredentialReset { credential_id, target, issued_by, expires_at_ms (default 1 h, max 24 h), secret_hash, single_use }`; consuming it sets a new password, bumps `CredentialGeneration` and revokes every session and refresh token of the principal | Single-use expiring scoped resets that revoke sessions and reveal no old password or verifier [ARCH] (ADMIN §3 L97); field set [PROPOSED] |
| Recovery | Follows enrolled recovery policy, never possession of a guessed user ID | [ARCH] (ADMIN §3 L97) |

**Implementation of the verify path (0.11, WP-D0-05 S3a; `nv_stx_auth::local`)** [PROPOSED]:
1. **Policy.** `PasswordPolicy::new(m, t, p)` refuses any parameter below the floor or above the **ceiling**
   (m = 262,144 KiB, t = 10, p = 4). Both are construction errors, not wire codes, because no request carries a
   policy. Tests use the floor itself, never less.
2. **Verifier.** `PasswordPolicy::verify` accepts only an Argon2id v1.3 PHC string with a 16-byte salt, a 32-byte
   output, and a parameter list of exactly `m`, `t` and `p`, in that order, each once, whose values lie within the
   floor and the ceiling. (0.18, owed from the #613 review) A missing, repeated, reordered or extra name is `Malformed`;
   `m`, `t`, `p` is the PHC order of the Argon2 reference encoding and the only form `PasswordPolicy::hash` writes.
   - Any other algorithm, version, salt or output length, or a parameter list with any other parameter (`keyid`,
     `data`), is `Malformed`, which never matches: it fails closed and is not treated as a stale form to rehash. The
     host-journal decoder refuses the same forms as a damaged record (§3.19, `0x8060`).
   - The stored verifier of such a form is never computed. The login still costs exactly the one dummy computation
     (A1 below), so the form is not observable by timing.
   - (0.15; code and test: WP-D0-05 S4b) The salt-length and parameter-name checks are S4b's, in both `verify` and
     the decoder. The 0.14 `verify` (`local/password.rs`) checks the algorithm, the version, the output length and the
     cost bounds only, and the pinned `argon2` accepts `keyid` and `data`.
   - A stored verifier below the floor never authenticates (INV-AUZ-44).
   - A stored verifier above the ceiling is never computed, so a record cannot make a login allocate without bound
     while it holds one of the two hash permits. Both are `Malformed`.
   - A match below the current policy, but within bounds, returns `needs_rehash`.
   (nv-stx7's review F1 of #457.)
   - The record carries no separate `policy_id`: the verifier's own PHC parameters are the policy it was made under.
3. **`verify` signature.** `LocalAccountAuthenticator::verify(realm, &LoginName, &SecretBytes)` returns
   `LocalVerified { principal_id, credential_id, generation, must_change }`. The `&LoginTransaction` parameter of
   the sketch above arrives with the broker slice (§3.5), which calls this.
4. **Hash permits and the dummy.** The whole check holds one of the 2 hash permits.
   - An unknown login is verified against a dummy verifier computed once, at construction, under the same policy, so
     it costs one Argon2id computation like a known login.
   - A malformed or out-of-bounds stored verifier computes nothing itself, so the dummy is computed in its place (A1).
   - The permit wait has no deadline of its own. The broker calls `verify` only within the SEAM-12 `PreAuthGate`
     budget (`ADM_PREAUTH_BUDGET`, SEAM-21), which bounds the queue and the wait (A3; §3.5.1 "Hash permits").
5. **Same answer every time.** A wrong password, an unknown login, a malformed verifier, and a disabled, revoked or
   other-realm credential all give `AUZ_LOGIN_FAILED` after that one computation (INV-AUZ-41).
   - After a match, a failed or `Stale` standing check (step 6) is still `AUZ_LOGIN_FAILED`, after the same one
     computation. A caller who can make the store fail must not have a correct password confirmed, by the answer or
     by its cost (A2).
   - Only a failed credential lookup, before any secret is checked, is `AUZ_DEPENDENCY_UNAVAILABLE`.
6. **Success.** A match is recorded in two calls of
   `LocalCredentialStore::record_verified(cred, generation, rehash)`, where `generation` is the
   `CredentialGeneration` the verification read. (0.15; code and test: WP-D0-05 S4b) [PROPOSED]
   - **The standing check.** First, `record_verified(cred, generation, None)` writes nothing. It answers
     `Recorded::Current` if the credential is still `Active` at that generation, and `Recorded::Stale` otherwise.
     `Stale`, or any store failure (`Unavailable`, and from S4b `OutcomeUnknown`), makes the login answer
     `AUZ_LOGIN_FAILED` and issue no session. That is the same answer, after the same single computation, that step
     5 gives a wrong password or a disabled, revoked or reset credential. So a login racing a reset or disable with
     the old password gets nothing and learns nothing, from neither the answer nor the cost (no oracle).
   - **The rehash.** Only after a `Current` check, and only when the verifier needs a rehash, is the new verifier
     computed and written by `record_verified(cred, generation, Some(rehash))`. That write is a compare-and-set at the
     same generation, so a stale rehash never overwrites a newer verifier and never revives a credential disabled,
     revoked or reset while the hash ran.
     - A `Stale` answer here means a reset or disable landed between the check and the write: the login fails
       `AUZ_LOGIN_FAILED` with no session. Only that race window costs two computations.
     - A store failure of the rehash write (`Unavailable` or `OutcomeUnknown`) is best effort: the stored verifier
       still verifies this password, so the login stands. After `Unavailable` the rehash is retried at the next
       login; after `OutcomeUnknown` the write may have landed, and the restart refold decides it. Failing the
       login there would bring the oracle back (two computations, then a refusal only a correct password reaches).
       A reset, disable or revoke the failed write could not see is still caught: the session is issued at
       `generation`, each of those changes advances the principal's credential generation (§3.7 `session_generation`;
       the disable bump is 0.15, code: WP-D0-05 S4), and §3.7 compares standing by equality at every use and refresh,
       so the session is refused (`AUZ_SESSION_REVOKED`) at its first use.
     - (0.18, owed from the #613 review) **The node store latches.** On the node realm's host-journal store, a rehash
       write that fails with `OutcomeUnknown` (a failed `write()` or `fdatasync()`, or a failed segment roll, §6)
       latches the store as damaged until the restart refold, because its in-memory fold may lack a batch that is
       durable. This login still stands. Every later node-local login then fails its credential lookup
       (`StoreError::Unavailable`) and answers `AUZ_DEPENDENCY_UNAVAILABLE` until the restart refolds the journal;
       after `Unavailable` nothing was written and no latch is set.
7. **Secrets.** `SecretBytes` is zeroized and never printed. A new password must be 15–256 bytes of UTF-8; a
   submitted one has no length rule, because it simply never matches. `PhcString` prints only its parameter fields.
   The bundled-blocklist check of the "Password length" row belongs to `set_password`, which arrives with the
   broker slice; 0.11 implements only the length and UTF-8 rule of `SecretBytes::new_password`.
8. **`LoginName`** follows the §3.3 grammar exactly: no case folding and no trimming.

### 3.5 Authentication broker and login transactions

[ARCH] The core broker owns the `/v1/auth` facade and all nv-stx session issuance, refresh and revocation; it pins
realm/provider/generation before dispatch and owns endpoint/audience binding, challenge/state/nonce/CSRF and
replay controls, session lifetimes and final principal binding (ADMIN §3.1 L118; CPD §2 L85; MKT §9 L422).
Requests bind a broker-selected provider instance, realm, audience, initiating browser/client, operation/challenge
ID, nonce/state, configuration generation, expiry and cancellation (ADMIN §3.1 L114). Credentials go only to the
explicitly selected mechanism; a password is never tried against a chain of providers (ADMIN §3.1 L114).
Pre-authentication discovery and errors expose only configured public choices, never private tenant inventories
or user existence (ADMIN §3.1 L126). Local and external mechanisms get bounded rate limits, challenge lifetimes and
anti-replay (ADMIN §3.1 L126). A partial or unsatisfied MFA challenge cannot create a session (ADMIN §3.1 L114).

```rust
// crates/nv-stx-auth/src/broker/txn.rs
pub struct LoginTransaction {
    pub id: LoginTransactionId,
    pub authority: AuthorityScope,              // Node(NodeId) | Cluster(ClusterId) (+ Console, OD-AUZ-18)
    pub audience: Audience,                     // the endpoint authority that will accept the session
    pub realm: RealmId,                         // pinned before any credential is accepted
    pub mechanism: MechanismId,                 // "local-password", "ref-keypair", "oidc-code", ...
    pub provider: Option<(ProviderInstanceId, ProviderGeneration)>, // None = built-in local
    pub config_generation: ConfigGeneration,
    pub client_binding: [u8; 32],               // SHA-256 of a client-held verifier (PKCE-style)
    pub state_nonce: [u8; 32],                  // CSPRNG; echoed by provider, compared constant-time
    pub step: u16,                              // current step, 1-based
    pub partial: FactorSet,                     // factors satisfied so far; never yields a session
    pub created_at_ms: u64,
    pub expires_at_ms: u64,                     // default created + 300 s, max 600 s
    pub state: LoginTxnState,
}
pub enum LoginTxnState { Begun, Challenged, Completed, Failed, Expired, Cancelled, Fenced }
```

```mermaid
stateDiagram-v2
    [*] --> Begun: begin (realm + mechanism pinned, nonce issued)
    Begun --> Challenged: provider/local returns Continue
    Challenged --> Challenged: further step (step < max_steps)
    Begun --> Completed: Verified + broker validation + mapping + session issued
    Challenged --> Completed: Verified + broker validation + mapping + session issued
    Begun --> Failed: failure (explicit, no fallback)
    Challenged --> Failed: failure / MFA unsatisfied
    Begun --> Expired: expires_at passed
    Challenged --> Expired: expires_at passed
    Begun --> Cancelled: client cancel
    Challenged --> Cancelled: client cancel
    Begun --> Fenced: provider disabled/revoked/removed or config generation changed
    Challenged --> Fenced: provider disabled/revoked/removed or config generation changed
    Completed --> [*]
    Failed --> [*]
    Expired --> [*]
    Cancelled --> [*]
    Fenced --> [*]
```

Logical `/v1/auth` operations [ARCH: facade ownership and operation families] (ADMIN §3.1 L123; MKT §9 L285).
Route spelling is owned by SEAM-17 §3.10.1 and is repeated here only to attach the AUZ semantics; [PROPOSED: the
AUZ request fields below]:

| Operation (SEAM-17 spelling) | Request | Response | AUZ notes |
|---|---|---|---|
| `GET /v1/auth/methods` | `realm_alias?` | public mechanism list | Unknown alias returns the authority's default public list (no oracle) |
| `POST /v1/auth/sessions` | `{realm_alias?, mechanism: "local", login, password, client_verifier_hash}` | session tokens or `AUZ_LOGIN_FAILED` | Single-step local password login (ADMIN §3 L96) |
| `POST /v1/auth/challenges` | `{realm_alias?, mechanism, client_verifier_hash}` | `{challenge_id, challenge}` | Begins a `LoginTransaction`; `challenge_id` is its `LoginTransactionId` |
| `POST /v1/auth/challenges/{challenge_id}/complete` | `{step, response, client_verifier}` | next challenge (`Continue`), tokens, or failure | One call per step; response body ≤ 16 KiB; partial MFA never yields tokens |
| `GET`/`POST /v1/auth/callbacks/{provider_instance_id}` | redirect parameters | completes the bound transaction | Broker validates origin, `state`, redirect allowlist |
| `POST /v1/auth/sessions/refresh` | refresh token | new access + refresh token | Refresh tokens rotate; reuse revokes the session (§3.7) |
| `GET`/`DELETE /v1/auth/sessions/current`, `GET /v1/me`, `GET /v1/me/sessions`, `DELETE /v1/me/sessions/{session_id}`, `POST /v1/me/login-credentials` | - | - | ADMIN §3 L96-L97 |

Broker completion check (all must pass, in order) [PROPOSED; implements the ARCH rules above]:

1. Transaction `Begun`/`Challenged`, unexpired, `step` matches, `client_verifier` hashes to `client_binding`.
2. Provider instance and `ProviderGeneration` still current and `Enabled`; `config_generation` unchanged.
3. Result realm equals the pinned realm; issuer is in the instance's configured issuer set; `state_nonce` echo
   matches; result is unexpired.
4. Required assurance for the realm/audience satisfied (`FactorSet` complete); otherwise `AUZ_ASSURANCE_INSUFFICIENT`.
5. Exact `AccountMapping` lookup on `ExternalIdentityKey` (or local credential's principal) → principal `Active`.
6. Mapped groups computed only through configured `ClaimMappingRule`s; validity = min(rule, claim expiry).
7. Session issued with audience = this authority; audit `mgt.session.created` (SEAM-18 §3.6; §3.21).

#### 3.5.1 Login-attempt throttle

[ARCH] Local and external mechanisms get bounded rate limits, and pre-authentication errors never reveal whether a
user exists (ADMIN §3.1 L126). A failed external login must not disable healthy local node authentication (ADMIN
§3.1 L126), and authorized users can select the separate built-in node-local maintenance login for recovery (ADMIN
§3.1 L118). The local login console keeps a controlled break-glass path (MVP §15 L1071).

[PROPOSED] The broker throttles failed login attempts with two windows and exponential backoff, and never locks an
account out. This subsection applies M0 plan §11 recommendation F38 (operator decision, 31 October 2026 (D22)); its
values are the current contract awaiting the M0 freeze:

| Rule | Contract | Tag |
|---|---|---|
| What is counted | A failed credential-bearing step: `AUZ_LOGIN_FAILED` from `POST /v1/auth/sessions`, and a failed factor or `AUZ_LOGIN_FAILED` from `POST /v1/auth/challenges/{challenge_id}/complete`, for the local mechanism and for provider mechanisms alike. Not counted: `AUZ_PROVIDER_UNAVAILABLE`, `AUZ_TXN_EXPIRED`, `AUZ_TXN_FENCED`, `AUZ_REPLAY`, and attempts the throttle itself rejects. (0.22) The remote claim consume, `POST /v1/system/enrollment-claims/{claim_id}/consume`, whose claim secret can be guessed, keeps its own attempt budget (SEAM-17 §3.17.1 and INV-MGT-30; SEAM-21 `ClaimAttemptBudget`). The local claim routes on `agent.mgmt.local`, `POST /local/v1/node/claim` and `POST /local/v1/node/claim-info` (SEAM-17 §3.10.5), take no secret to guess, have no attempt budget and are not counted here: their caller is `node-root` by `SO_PEERCRED`, which this throttle never applies to ("Local sockets and break-glass" below). S3 SigV4 failures stay under SEAM-21 pre-authentication budgets | [PROPOSED] |
| Account key | `(authority, realm, mechanism, normalized login identifier as submitted)`. It is computed the same way whether or not the account exists, so a throttle response is no existence oracle (INV-AUZ-41). The table holds it only as HMAC-SHA-256 under a random per-boot in-memory key, so no login name is stored | [PROPOSED] |
| Source key | The SEAM-21 `SourceKey` of the connection (SEAM-21 §3.16, OD-ADM-16; `UnixUid` on the local sockets), passed to `nv-stx-auth` as its encoded bytes, so the crate takes no `nv-stx-admission` edge (SEAM-01 §3.3) | [PROPOSED] |
| Per-(account, source) window | 5 counted failures are free. Each further failure sets a backoff of 2^(n − 5) s, where n is the counted failures (1 s, 2 s, 4 s, ...), capped at 900 s. The counter resets on a successful login from that pair, or after 3,600 s with no counted failure | [PROPOSED] |
| Per-account window (all remote sources) | 20 counted failures are free. Each further failure sets a backoff of 2^(n − 20) s, capped at 900 s. The counter resets after 3,600 s with no counted failure. A success does not reset it, so the owner's login does not clear a distributed guesser's count | [PROPOSED] |
| While a backoff is active | The attempt is rejected before credential verification and before a hash permit is taken, with `AUZ_RATE_LIMITED` (HTTP 429, §6) and `Retry-After` set to the whole seconds until the later of the two backoffs ends. A rejected attempt is not counted and does not extend the backoff. Body, status and timing are the same for existing and unknown accounts | [PROPOSED]; no existence disclosure [ARCH] (ADMIN §3.1 L126) |
| No hard lockout | No state locks an account until an administrator acts; every backoff ends by itself within 900 s. Throttle state is held in memory by each broker instance and timed on the monotonic clock, so it needs no trusted time (§3.7 time rules). It is never written to the host journal or CP-019, and a restart clears it. Broker instances do not share state, so the effective limit for an authority is the per-instance limit times the number of broker instances serving it | [PROPOSED] |
| Local sockets and break-glass | An attempt over `agent.mgmt.local` (SEAM-12 0x0002; `SourceKey::UnixUid` from `SO_PEERCRED`, SEAM-17 §3.10.4) is checked only against its own (account, uid) window. The per-account window that remote failures fill never applies to it, so a remote guessing flood never blocks a node-local or break-glass (`--local --authority node`, §3.19) login. The uid-0 `node-root` mapping presents no credential and is never throttled | [PROPOSED]; local node authentication stays usable [ARCH] (ADMIN §3.1 L118, L126; MVP §15 L1071) |
| Recovery login | The recovery challenge-response (§3.19, OD-AUZ-23) has no guessable secret. It is throttled only per (recovery key, source), never per account, and takes no hash permit | [PROPOSED] |
| Hash permits | Order: SEAM-12 `PreAuthGate` budget (`ADM_PREAUTH_BUDGET`, SEAM-21) → throttle check → one of the 2 per-host hash permits (§3.4) → verification against the real or dummy verifier → outcome recorded in both windows. A throttled attempt never holds or waits for a permit. Local-socket attempts are served before any queued remote attempt, so a remote flood delays a break-glass login by at most one hash computation (≤ 1 s p99, §8) | [PROPOSED] |
| Table bound | 16,384 entries per window per broker instance. When a table is full, the entry with the oldest last counted failure is evicted. Refilling a table costs one hash computation per entry, so eviction is not a cheap reset | [PROPOSED] |
| Audit | When a key enters backoff, and at most once per backoff period per key afterwards, the broker emits `mgt.session.login_throttled` (§3.21; SEAM-18 row requested). Details: authority, realm, mechanism, key class (`account` or `account_source`), counted failures, backoff seconds, the `SourceKey`, and the number of attempts rejected in the previous period. The login identifier appears only as the per-boot keyed digest of the account key, never in clear, and never the secret or whether the account exists | [PROPOSED]; authentication audited [ARCH] (MVP §16 L1091; ADMIN §3 L106) |

(1.0, #1033) Refused logins are audited as SEAM-18 `mgt.session.login_failed` (0x00070006) and
`mgt.session.login_throttled` (0x00070007), and the source key is the interim peer-address encoding (IPv4 address,
IPv6 /64) until SEAM-21 `SourceKey` exists [PROPOSED].

### 3.6 AuthenticationProvider contract

[ARCH] External identity mechanisms (selected OIDC, SAML, directory/AD, MFA) are independently installable,
admitted `AuthenticationProvider` plugins; they are product identity providers, not bucket hooks (ADMIN §3.1 L112;
MVP §20 L1426). One typed family offers `begin`, `challenge`, `complete`, protocol-supported `refresh`, `revoke` and
`health`; the result is verified issuer, stable subject, pinned realm, assurance/expiry and bounded evidence or a
typed continuation/failure, never roles, grants, a tenant-selected namespace or a final session; an unsupported
operation cannot report success (CPD §2 L83; MKT §9 L422). Plugins run through admitted bounded dispatch outside the
management host process and cannot replace reserved authentication, package-management or recovery handlers (ADMIN
§3.1 L114). Host local-password/recovery secrets are never forwarded to an external provider (ADMIN §3.1 L114).
Untrusted provider output never changes broker-owned session scope or grants (MKT §9 L438). The package manifest
and standard configuration APIs expose supported mechanisms, scopes, assurance levels, secret references, deadlines
and required capabilities (ADMIN §3.1 L112); identity-provider configuration schemas cover issuer/realm, bounded
endpoint/audience settings, credential references, assurance requirements and permitted claim-mapping inputs, and
returned claims cannot by themselves grant roles or permissions (PCFG §3 L62). The framework/CP-018 identity
workstream builds the family and the M1 reference plugin on the host facade, configuration and session broker,
without embedding external protocols in the zero-plugin host or coupling login-provider choice to the ACL
evaluator (CPD §5 L236).

[PROPOSED] Provider messages. An `AuthenticationProvider` is a confined provider process (`nv-stx-provider@<cp>`),
not a plugin worker: it speaks SEAM-16 §3.19.5 `nvpv/1` to the nv-stx-agent host as family `nv-stx.authn.v1`
(SEAM-16 §3.19.2); framing, sessions and process isolation are SEAM-16's. This seam declares the family's
`nvpv/1` registry facts, which SEAM-16 enters in `ext-contract-families.v1.json`:

| Fact | Value |
|---|---|
| `body_encoding` | `protobuf` (as the dispatch header and the `nv-stx.mgmt-handler.v1` family on the same agent session) |
| `body_schema` | `schemas/rpc/auz/authn-provider.v1.proto` (messages below) |
| `methods[]` (u16, all unary, host → provider `DISPATCH`) | 1 `Discover`, 2 `Begin`, 3 `Challenge`, 4 `Complete`, 5 `Refresh`, 6 `Revoke`, 7 `Health` (provider-reported upstream health; `nvpv/1` `HEALTH` frames stay the liveness probe) |
| `host_methods[]` | none: a provider never calls the host with `REQUEST` |
| `session_secret` | `false` |

The Rust shapes of the bodies:

```rust
// crates/nv-stx-auth/src/provider.rs
pub const AUTHN_PROVIDER_API: (u16, u16) = (1, 0);

pub struct ProviderInvocation {
    pub api_version: (u16, u16),
    pub provider_instance: ProviderInstanceId,
    pub provider_generation: ProviderGeneration,
    pub realm: RealmId,
    pub audience: Audience,
    pub transaction: LoginTransactionId,
    pub state_nonce: [u8; 32],
    pub config_generation: ConfigGeneration,
    pub deadline_ms: u32,                        // per step, default 10_000, max 30_000
}

pub enum ProviderRequest {
    Discover,
    Begin { mechanism: MechanismId, client_hints: BoundedMap<64, 1024> },
    Challenge { step: u16, response: BoundedBytes<16_384> },
    Complete { step: u16, response: BoundedBytes<16_384> },
    Refresh { external_session: BoundedBytes<512> },
    Revoke { external_session: BoundedBytes<512> },
    Health,
}

pub enum ProviderResponse {
    Mechanisms(Vec<MechanismDescriptor>),        // ≤ 16
    Continue(ChallengeStep),                     // opaque challenge for the client, ≤ 16 KiB
    Verified(AuthenticationResult),
    Failed(ProviderFailure),                     // InvalidCredentials | Expired | Replay | Misconfigured | Upstream
    Unsupported,                                 // never success (INV-AUZ-09)
    Refreshed { expires_at_ms: u64, assurance: Assurance },
    Revoked { remote_revocation_confirmed: bool },
    Health(HealthReport),
}

/// Has no role, grant, namespace, tenant-selection or session field by construction;
/// unknown fields in the wire form are rejected (INV-AUZ-08).
pub struct AuthenticationResult {
    pub issuer: Issuer,                          // DM: 1-1024 bytes, byte-exact
    pub subject: Subject,                        // DM: stable subject, byte-exact
    pub realm: RealmId,                          // must equal the pinned realm
    pub auth_time_ms: u64,
    pub assurance: Assurance,                    // { aal: u8 (1..=3), factors: FactorSet (u16 bitset) }
    pub expires_at_ms: u64,
    pub claims: Vec<ProvenancedClaim>,           // ≤ 64 claims, ≤ 8 KiB total; inputs to mapping rules only
    pub external_session: Option<BoundedBytes<512>>,
    pub evidence_digest: [u8; 32],               // SHA-256 of the bounded protocol evidence (for audit)
    pub state_nonce_echo: [u8; 32],
}
```

[PROPOSED] (0.15) `FactorSet` bit registry. `FactorSet` is a `u16` bitset; in code it is `session::Assurance.factors`.
Each bit names one authentication factor that the broker or the local authenticator verified for the session. The
registry is append-only: a bit is never renumbered or reused, and a withdrawn factor is marked "Retired". Bits 4-15 are
unassigned, and no producer sets one. An unassigned bit that is set anyway never satisfies a realm's or audience's
factor requirement, and every consumer ignores it for grants: it can neither raise assurance nor confer anything. A factor's text form in SEAM-17's `SessionView.assurance` is SEAM-17's to spell
(§3.10.2 there); the names below are this registry's. The library carries the bits and interprets none of them. A
realm's or audience's required factors are evaluated by the broker slice (§3.5 check 4).

| Bit | Factor | Verified by | Introduced by |
|---|---|---|---|
| 0 | `password` | `LocalAccountAuthenticator` (§3.4), or a provider's password mechanism | 0.15 |
| 1 | `public_key` | a challenge-response over an enrolled public key: the recovery identity (§3.19, OD-AUZ-23) or a provider mechanism such as OD-AUZ-13 (a) | 0.15 |
| 2 | `claim_secret` | the activation-claim secret of the remote bootstrap (§3.19 "Node bootstrap, remote") | 0.15 |
| 3 | `local_peer` | a uid-0 peer credential on `agent.mgmt.local` mapped to `node-root` (§3.19 "Node bootstrap, local", break-glass) | 0.15 |

| Lifecycle state | Entered by | Effect on sessions and transactions | Tag |
|---|---|---|---|
| `Staged` | package admitted by super administrator | none | [ARCH] admission is a system operation (ADMIN §3.1 L112) |
| `Configured` | system or tenant realm configuration through the descriptor engine | none | [ARCH] (PCFG §3 L62) |
| `Enabled` | enable action | mechanisms appear in discovery for that realm | [PROPOSED] |
| `Disabled` | disable action | `ProviderGeneration` bumped; pending transactions `Fenced`; provider-bound sessions and dependent temporary credentials revoked; refresh fails | [ARCH] (ADMIN §3.1 L118; PCFG §3 L64) |
| `Revoked` | revoke action | as `Disabled`, plus cannot be re-enabled by replaying an old enable; re-admission needs a new generation | [ARCH] (ADMIN §5 L172) |
| `Removed` | remove action | as `Revoked`; configuration retained for audit | [ARCH] removal does not need a healthy callback (PCFG §3 L64) |

[ARCH] Local revocation success must not claim that an external session was revoked; unsupported refresh/remote
logout and claim-freshness behaviour must be declared (ADMIN §3.1 L118). `Revoked { remote_revocation_confirmed }`
carries that distinction to the caller [PROPOSED].

### 3.7 Sessions, tokens and API keys

[ARCH] Management authentication uses short-lived access tokens and revocable sessions, or explicitly scoped
service-account authentication (ADMIN §3 L97); session/token generation, expiry and revocation checks, including
current role/account state, run at use and at refresh (ADMIN §3.1 L118). Administrative credentials are distinct
from S3 credentials and carry an explicit audience/scope (ADMIN §3 L96). Node-maintenance sessions have a distinct
issuer/audience and cannot become cluster/tenant sessions (ADMIN §3.1 L116). New API secrets are returned once;
verification material is stored securely; secrets never appear in list/get, logs or diagnostics (ADMIN §3 L97).
TLS and identity stay available without data-KMS (ADMIN §3 L97).

[PROPOSED] Session record (`session.v1.json`):

| Field | Type | Notes |
|---|---|---|
| `session_id` | `CredentialId` (kind `Session`) | |
| `principal_id` | `PrincipalId` | |
| `authority`, `audience` | `AuthorityScope`, `Audience` | Session audiences: `NodeMgmt(NodeId)` \| `ClusterMgmt(ClusterId)` \| `ConsoleMgmt(ConsoleId)` \| `Recovery(NodeId)`. `Dev(NodeId, DevelopmentEpoch)` is **Retired** (never issued; no route issues it): card-side development operations are channel-only and authorized by the SEAM-17 §3.18.4 `DevBinding`/`DebugGrant` under the `node.console-delegate` and `dev.session` roles, and `/dev/v1` runs on the PDK console under console sessions (SEAM-23 §3.22) (OD-AUZ-18). `Kms(KeyAuthorityId)` is an assertion audience only (§3.20.1), never a session audience. Text forms are SEAM-17's (§3.1 rule 2 there) |
| `realm`, `provider` | `RealmId`, `Option<(ProviderInstanceId, ProviderGeneration)>` | provider generation is re-checked at use |
| `assurance`, `auth_time_ms` | `Assurance`, u64 | step-up raises assurance without a new session ID |
| `mapped_groups` | `Vec<(GroupId, valid_until_ms)>` | from claim rules; never persisted as memberships |
| `session_generation` | `CredentialGeneration` | bumped on revoke, privilege change, reset and (0.15; code: WP-D0-05 S4) a credential disable, so that every change that refuses a login also refuses the sessions it issued (§3.4 step 6) |
| `refresh_hash`, `refresh_seq` | `[u8; 32]`, u32 | SHA-256 of the current refresh secret; rotation counter |
| `idle_expires_at_ms`, `absolute_expires_at_ms` | u64 | |
| `boot_id` | `[u8; 16]` | node-scope only: host boot identity (see time rules) |
| `state` | `Active` \| `Revoked { reason }` \| `Expired` | |
| `restriction` | `None` \| `HostMaintenance` | (0.15) A restriction on a `NodeMgmt` session, never a new `Audience` variant: a new variant would break SEAM-17 §3.1 rule 2's one-to-one audience mapping. `HostMaintenance` is the `restricted_host_maintenance` session of the claim consume (SEAM-17 §3.10.2, §3.10.3): the `NodeAdminEvaluator` allows it only the enrollment and host-maintenance actions of §3.19 [ARCH] (ADMIN §1.1 L46). It is fixed at issue and survives refresh (code: WP-D0-05 S4). (0.18) Its action set is OD-AUZ-35, default (a): self-service, the `node.read-only` set and the ADMIN §1.1 L46 enrollment packages, everything else denied |

Token text forms and wire shape are owned by SEAM-17 §3.10.2: opaque `nvx1a_` (access), `nvx1r_` (refresh),
`nvx1s_` (service account) and `nvx1v_` (recovery) prefixes followed by base64url of 32 random bytes, stored
server-side only as SHA-256. AUZ owns what each token resolves to and the checks at use (`tokens.v1.json` holds the
AUZ-side records) [PROPOSED; the first draft's MACed self-contained `nvat1.`/`nvrt1.`/`nvak1.` forms are withdrawn
in favour of the SEAM-17 shape, see OD-AUZ-14]:

| Token | Resolves to | Verified by (in order) |
|---|---|---|
| Access (`nvx1a_`) | `SessionRecord` via `SHA-256(token)` index, with `access_expires_at_ms` | constant-time hash lookup; record `audience` equals this endpoint's authority; access expiry; `session_generation`, provider generation, principal state and role generations current through the validated cache (§3.18); node scope: `boot_id` equals the current boot ((0.25) always: a previous-boot session is refused even once trusted time is established, time rules below) |
| Refresh (`nvx1r_`) | `SessionRecord.refresh_hash`, `refresh_seq` | constant-time compare; a previously rotated refresh token presented again revokes the whole session; account/role state rechecked at refresh [ARCH] (ADMIN §3.1 L118) |
| Service account (`nvx1s_`) | API-key record `{credential_id, principal_id, scopes (narrowing), expires_at_ms, secret_sha256, generation, state}` | SHA-256 lookup (a 256-bit random secret needs no password hash); scopes narrow the principal's bindings, never widen them |
| Recovery (`nvx1v_`) | recovery session record (§3.19), audience `Recovery(NodeId)` | as access; no refresh; only the declared `/v1/recovery` operation set |
| Node claim | SEAM-17 `EnrollmentClaimId` resource (§3.10.3, §3.17.1 there; identity fields SEAM-13 §3.6, console flow SEAM-23) | the consume creates the first `node.admin` account and yields a restricted `NodeMgmt` maintenance session only [ARCH] (ADMIN §1.1 L46), recorded as `restriction = HostMaintenance` (0.15); single use, never reset (INV-AUZ-65); the claim secret's text form is OD-AUZ-31 |

| Parameter | Default | Bound | Tag |
|---|---|---|---|
| Access-token lifetime | 15 min | 5-60 min | [PROPOSED] |
| Cluster session idle / absolute | 60 min / 12 h | idle ≤ 4 h, absolute ≤ 24 h | [PROPOSED] |
| Node-maintenance session idle / absolute | 30 min / 8 h | absolute ≤ 12 h | [PROPOSED]; (0.15) SEAM-17 §3.10.2 lists the same values and defers to this table (OD-AUZ-14); code `session::NodeLifetimes` |
| Recovery session | absolute 10 min, no refresh (aligned with SEAM-17 §3.10.2) | ≤ 60 min | [PROPOSED] |
| Login transaction lifetime | 300 s | ≤ 600 s | [PROPOSED] |
| API key expiry | default 90 days | ≤ 397 days; no non-expiring keys | [PROPOSED] |
| Active sessions per principal | 32 | oldest evicted with audit | [PROPOSED] |
| Node-scope session table | 4,096 sessions (`MAX_NODE_SESSIONS`); per session, at most `PRIOR_REFRESH` = 8 rotated refresh hashes are kept for reuse detection | (0.15) the records alone are ≈ 2.25 MiB: 4,096 × 576 B, a 320 B `SessionRecord` plus 8 × 32 B prior hashes (measured on the x86_64 builder, evidence `seam14-0.15-owed-and-s4b.json`). Hash indexes are not in that figure: an in-memory store with an access index and a refresh index (1 + up to 9 entries per session, as the test `MemSessionStore`) holds about 7 MiB in all. The S4 host-journal store states its own figure | [PROPOSED] |

Time rules [PROPOSED; OD-AUZ-05]: cluster-scope expiry uses SEAM-06 `TrustedClock`; if trusted time is
unavailable on the verifying node, cluster tokens are rejected with `AUZ_TIME_UNTRUSTED` (retryable) rather than
accepted on a local clock. Node-scope session records carry the host `boot_id`; the host measures idle/absolute
lifetimes on its monotonic clock and rejects sessions from a previous boot. (0.25) It rejects them always, even once
trusted time is established. A node session's idle and absolute expiries are monotonic times of its own boot (the
`SessionRecord` fields), so no clock can evaluate them on another boot. Accepting a previous-boot session would need a
wall-clock expiry recorded at issue, and no record carries one (OD-AUZ-05 (b): node tokens are boot-bound). This
matches `nv_stx_auth::session`, whose expiry check treats another `boot_id` as expired. This keeps node
login usable on a card whose wall clock is wrong after reboot (the fsp01 BF3 boots more than a year behind, brief
§6) without accepting stale tokens.

[PROPOSED] (0.15) Node-session rules. The code is `nv_stx_auth::session` (WP-D0-05 S3c); "S4" marks a rule for
the host-journal store that S4 adds.
- **Two refusals, two layers.** `AUZ_TOKEN_INVALID` is the token-level answer: a token that is malformed or unknown
  (an access token a refresh rotated away is unknown), or whose session record names an audience other than the
  verifying endpoint's, checked first so the token learns nothing about its session (INV-AUZ-49, CT-AUZ-46). A rotated
  refresh token presented again while its hash is among the `PRIOR_REFRESH` kept is not `AUZ_TOKEN_INVALID`: it
  revokes the session and answers `AUZ_SESSION_REVOKED` (the refresh row above). SEAM-17's `MGT_AUTHORITY_MISMATCH`
  (kind `misdirected`, 421) is route authority, decided from the accepting listener and the request before any
  handler and before this seam reads the token (SEAM-17 §3.1 rules 1-2). An opaque token's audience is in its session
  record, which only this seam reads, so a token bound to another audience is `AUZ_TOKEN_INVALID`, never 421. The two
  never stand in for each other. Until SEAM-17 0.16, SEAM-17 also gave a wrong-audience token 421 in four places;
  0.16 (S4c-1, which this 0.19 follows) aligns all four with this split, and the wording is SEAM-17's:
  - §3.1 rule 2 ("a token whose audience does not equal the accepting endpoint's authority");
  - INV-MGT-03;
  - CT-MGT-03;
  - the meaning of `MGT_AUTHORITY_MISMATCH` in the §3.8 table (row 8).
- **Standing by equality.** At every use and refresh, the session's `session_generation` and policy generation are
  compared with the principal's current ones by equality. A generation that differs in either direction refuses
  with `AUZ_SESSION_REVOKED`; an absent principal is `AUZ_PRINCIPAL_INACTIVE`; a failed read is
  `AUZ_DEPENDENCY_UNAVAILABLE`. No comparison is "at least".
- **Eviction order when the node table is full.** Before a new session is written, every record that is not
  `Active`, or is expired for the current boot, is removed first. Only if the table is still full are live
  sessions evicted, least recently used first (`last_used_ms`, ties broken by the record revision), each with an
  eviction event. The per-principal bound counts only live sessions and evicts that principal's oldest one
  (`auth_time_ms`, ties broken by the revision), with an eviction event.
- **Revoke retries a lost compare-and-set (S4).** A revoke, or a revoke of all of a principal's sessions, that loses
  the compare-and-set to a concurrent write (an idle extension, a refresh) re-reads the record and retries while it
  is still `Active`, a bounded number of times, as the refresh-reuse revocation does. Exhausted attempts are
  `AUZ_DEPENDENCY_UNAVAILABLE`, never a claimed revocation. The S3c library answers the first lost
  compare-and-set with `AUZ_DEPENDENCY_UNAVAILABLE`; that is not silent, and it cannot happen with one `Sessions`
  per store under its lock, but the shared host-journal store must retry.

[PROPOSED] API secrets are returned exactly once, in the creating response, and no secret is stored for replay
(INV-AUZ-42; OD-AUZ-24 (a), never re-deliver). An idempotent replay (SEAM-17/20 idempotency) answers SEAM-20 §3.16's
recorded result, which never holds the secret. (0.22) There are two renderings, one per route kind:
- **Credential creates** (API keys, S3 credentials): the replay returns the same `credential_id` with
  `secret: null` and `secret_status: "already_delivered"`. A client that lost the response revokes and recreates.
- **SEAM-17 §3.10.5's claim routes** (`POST /local/v1/node/claim` and `POST /local/v1/node/claim-info`): the record
  keeps only the status and the resource ID, the replay omits the secret-bearing field and carries the warning
  `secret_not_replayed` (SEAM-17 §3.9), and the operator then logs in with the password (claim) or runs `claim-info`
  again (claim-info). SEAM-17 owns that rendering.

(0.25) [PROPOSED] A request that reuses an `Idempotency-Key` with a different binding digest is not a replay. It
answers SEAM-20 §3.16's `409 idempotency_conflict` (`ERR_IDEMPOTENCY_KEY_REUSED`) and is never executed, on both route
kinds (for the claim routes, SEAM-17 §3.10.5's own 409 rows, which compare the password against the recorded
verifier). The 409 neither reveals nor re-delivers the secret. It is no existence oracle: idempotency records are scoped
per actor and bind actor scope, target, operation and body (SEAM-20 INV-ERR-24, §7), so only the actor that made the
first request can reach the comparison. SEAM-17's CT-MGT-10 tests the conflict.

[PROPOSED] Neither replay answers `AUZ_SECRET_ALREADY_DELIVERED` (OD-AUZ-37 closed in draft at (a): nv-stx's ruling
as SEAM-20 co-owner, 5 November 2026). The code stays registered, is raised nowhere and is reserved: a later
non-replay use needs its own §6 row, and the code is never reused for a replay.

### 3.8 S3 credentials and the SigV4 credential binding

[ARCH] The MVP issues namespace-bound S3 credentials; SigV4 is validated against the original host/path; credential,
endpoint binding and namespace service identity must agree; unsigned scope headers, URL rewrites, guessed IDs or
forwarded hosts cannot change the namespace; presigned URLs have the same binding (MVP §6 L448). CP-021 retains
SigV4/presigned verification (MVP §20 L1428; ADMIN §3.1 L128). No raw client secret key is distributed (MVP §12
L874). S3 credentials support create/list/rotate/revoke and effective-scope discovery (COV §2 L36; ADMIN §9.2
L282). A management or OIDC token is never automatically an S3 credential; S3 credential issuance (including
future STS) consumes approved identities and downscoped grants (ADMIN §3.1 L128). Restore never reactivates old
credentials (MVP §6 L466).

[PROPOSED] S3 credential record (`s3-credential.v1.json`), stored in the namespace's policy domain and looked up
only under the endpoint's namespace:

| Field | Type | Notes |
|---|---|---|
| `credential_id` | `CredentialId` (kind `S3AccessKey`) | |
| `access_key_id` | 20 ASCII chars: `NX` + 18 RFC 4648 base32 (`A-Z2-7`) | 90 random bits; unique within the namespace by insert-if-absent |
| `tenant_id`, `namespace_id` | DM | Immutable binding |
| `principal_id` | `PrincipalId` | Must hold an active `NamespaceMembership` |
| `kind` | `Permanent` \| `Temporary { parent_session: CredentialId }` | `Temporary` reserved for FF-001; rejected until qualified [ARCH] (COV §6 L163); when qualified, temporary credentials revalidate authorization through the existing request context and cache verification only within an explicit revocation policy [ARCH] (AI-DATA-FACTORY-FEATURE-GAPS §3.1 L67) |
| `restriction` | `Option<CredentialRestriction { buckets: Vec<BucketId> ≤ 64, actions: Vec<ActionId> ≤ 64 }>` | Narrows only; never wider than the principal |
| `sealed_secret` | `{ key_id: u32, nonce: [u8;12], ct: [u8;30], tag: [u8;16] }` | 30-byte secret, AEAD-sealed under the credential sealing key (OD-AUZ-02); text form is 40 base64 characters |
| `state` | `Active` \| `Disabled` \| `Revoked` \| `Expired` | `Revoked` is terminal |
| `credential_generation` | `CredentialGeneration` | Guard key (§3.12) |
| `created_at_ms`, `expires_at_ms: Option<u64>` | u64 | Tenant policy may cap age |

| Limit | Default | Tag |
|---|---|---|
| Active S3 credentials per principal per namespace | 2 (rotation overlap) | [PROPOSED] |
| Signing-key grant cache entries per LB member | 65,536, LRU, namespace-keyed | [PROPOSED] |

`SigningKeyProvider`/`SigningKeyGrant` are defined by SEAM-07 §3.6.4 (call contract), with
`restriction: Option<CredentialRestrictionView>` (a field-for-field copy of this seam's `CredentialRestriction`) and
`not_after_ms: u64` (min(credential expiry, end of the SigV4 scope date + 7 days + 15 min)). `CredentialRestriction`
(record table above) is defined here. [PROPOSED] Crate split (SEAM-01 §3.3): `nv-stx-auth` provides only
`S3CredentialRecord`, `CredentialRestriction`, the `CredentialAuthority` trait and its `derive`, and the AUZ value
`DerivedSigningKey`. It names no `nv-stx-s3` type and `nv-stx-s3` names no `nv-stx-auth` type (SEAM-01 §3.3 lists
neither edge; auth → net is forbidden), so `derive` takes the access key ID, SigV4 date and region as plain values
with SEAM-07 §3.6.4 bounds. The SEAM-07 `SigningKeyProvider` is implemented in `services/nv-stx-lb` (L7), which holds
the grant cache and builds each SEAM-07 `SigningKeyGrant` field for field from the SEAM-03 `CredentialAnswer` that
nv-stx-storage fills from a `DerivedSigningKey`.

[PROPOSED] The `CredentialAuthority` runs in `nv-stx-storage` beside the CP-019 broker, which alone reads sealed
credential records (SEAM-03); it receives the credential sealing key as the SEAM-13 §3.19 secret-ring purpose
`s3-credential-seal`, delivered only to `storage/q/cp-019` (requested from SEAM-13). `nv-stx-lb` reaches it only
through the CP-019 LB adapter operation `LookupCredential { endpoint, endpoint_generation, access_key_id, date,
region }` of the SEAM-03 §3.16 closed set (OD-MD-12), carried as SEAM-08 C2 method 4 on `storage.rpc.local` /
`storage.rpc`. Its response is the SEAM-03 `CredentialAnswer`: the SEAM-07 §3.6.4 `SigningKeyGrant` fields as plain
values, which nv-stx-storage fills from the `DerivedSigningKey` and nv-stx-lb maps into the grant, plus (0.28, 0.29;
SEAM-03 0.32, nv-stx, pending) the principal's kind, home and membership state, which nv-stx-lb keeps beside the
grant for its `PrincipalContext` and credential binding check 4; the grant itself is unchanged. So
no new listener or adapter method exists and `nv-stx-agent` stays off the S3 data path (SEAM-13 §3.20; OD-AUZ-01).

```rust
// crates/nv-stx-auth/src/s3cred.rs
/// Runs in nv-stx-storage beside the CP-019 broker (OD-AUZ-01) and serves C2 `LookupCredential` (SEAM-03 §3.16).
/// Only date-scoped derived keys leave it. Inputs are plain values with SEAM-07 §3.6.4 bounds: no nv-stx-s3 type.
pub trait CredentialAuthority: Send + Sync {
    fn derive(&self, scope: NamespaceScope,
              access_key_id: &[u8],  // ASCII, ≤ 128 bytes, as received (SEAM-07 `AccessKeyId`)
              date: [u8; 8],         // ASCII yyyymmdd (SEAM-07 `SigV4Date`)
              region: &str,          // ASCII, ≤ 32 bytes (SEAM-07 `SigningRegion`)
              caller: &ServiceInstanceRef) -> Result<DerivedSigningKey, AuthError>;
}
/// The SEAM-07 §3.6.4 `SigningKeyGrant` fields with this seam's own `CredentialRestriction`. nv-stx-storage copies
/// it into the SEAM-03 `CredentialAnswer` (the C2 `LookupCredential` response); nv-stx-lb builds the grant from that.
/// (0.28, 0.29) SEAM-03 0.32 (pending) adds the principal's kind, home and membership state to the answer beside
/// these fields, never to the grant.
pub struct DerivedSigningKey {
    pub k_signing: zeroize::Zeroizing<[u8; 32]>,   // never logged
    pub credential: CredentialRef,                 // SEAM-02: CredentialId + CredentialGeneration
    pub principal: PrincipalId,
    pub namespace_id: NamespaceId,
    pub restriction: Option<CredentialRestriction>,
    pub not_after_ms: u64,   // min(credential expiry, end of scope date + 7 days + 15 min); a validity bound, not a deadline
}
```

(0.25) [PROPOSED] **Expiry is checked at the head; withdrawal is caught at publication.** `not_after_ms` is checked
once, at the request head: by the credential binding checks below (check 3, against the SEAM-07 `SigningKeyGrant`
that carries it; (0.27) it may run before the signature is verified, under the placement rule below the check
table). It is a validity bound, never a deadline the body must meet, so a body that is still streaming when
`not_after_ms` passes is not refused for that. A credential withdrawn while the body streams is caught at publication
by SEAM-05 G2 instead. Withdrawn means disabled, revoked, or its configured expiry changed, shortened or extended. G2
can catch it because the request's decision binds the guard `Credential(c)` (§3.12) at the `CredentialGeneration` its
evidence carries (the grant's SEAM-02 `CredentialRef`), and each of those writes advances that generation. Recording
the `Expired` state because a credential's configured expiry passed is not an expiry change: it does not advance
`CredentialGeneration`, so a natural expiry during the body never refuses publication. Any other move to `Expired` is
a withdrawal and does advance it: an administrative change to the expiry, and namespace deletion, which expires every
S3 credential of the namespace (§3.23). The binding of `Credential(c)` into an S3 data decision's guard set is owed
with nv-stx8's C2 line (P5-3d-3: (0.26) the kernel's acceptance, which precedes the request-context mint, binds it,
§3.11), and G2's re-read at publication with the PUT
publication slice. Until P5-3d-3 binds it, nothing catches a credential withdrawn during the body, neither G2 nor
the §3.15 re-run (an explicit capability revoke is still caught by step 7 at the re-run), so until then the S3 data
path falls short of INV-AUZ-30's in-flight half for credentials. The unit halves are owed with SEAM-07's C2 (#673).

[PROPOSED] (0.8) `derive` checks in this order, and the first failure wins:
1. The caller's role is `Lb`, else `AUZ_SERVICE_NOT_ASSIGNED`. Only nv-stx-lb receives derived keys (INV-AUZ-19).
   This check runs before any lookup, so a refused caller learns nothing about the key.
2. The SigV4 date (`yyyymmdd`, 1970 or later, a real calendar date) and the region (SEAM-07 §3.6.4: ASCII, at most
   32 bytes, printable, no `/`) are valid. A failure is a caller-contract violation with no `AUZ_*` code.
3. Trusted time is available, else `AUZ_TIME_UNTRUSTED` (OD-AUZ-05). This runs before the lookup, so a time
   outage gives the same answer for every key.
   - 3a. (0.28, OD-AUZ-29 (r2)) The opener holds every `s3-credential-seal` ring that may seal a record of the
     endpoint's scope (`SecretOpener::holds_ring(scope)`): the `Cluster` ring and, where the namespace's policy
     requires one, its `Namespace` ring (SEAM-13 §3.19 purpose table). Else `AUZ_DEPENDENCY_UNAVAILABLE`. This runs
     before the key is validated or looked up, so a ring outage (a storage restart before re-delivery) gives the same
     answer for every key, as step 3 does for time. One ring (one purpose, one scope, one generation) arrives whole as
     one HPKE envelope or not at all (SEAM-13 §3.19), so "held" is a per-scope fact storage knows from its own memory
     (the members live there, "Production custody" below). The method is required, with no default, so a wrapper that
     forgets to forward it does not compile rather than fail open. An opener that can swap its ring answers step 3a and
     step 7 of one `derive` from one snapshot of the ring.
4. The access key ID is 1-128 printable ASCII bytes, and the record is looked up under exactly the endpoint's
   `(tenant, namespace)`, with the record's own scope re-checked. Any miss, including a malformed ID that could
   never name a record, is `AUZ_CREDENTIAL_UNKNOWN`: one answer for "elsewhere" and "nowhere" (check 1).
5. The record is `Active`, unexpired and `Permanent`, else `AUZ_CREDENTIAL_REVOKED`.
6. `not_after_ms` is later than now, else a caller-contract violation.
7. The sealed secret opens. (0.28) Two failures, told apart by the opener:
   - The held ring lacks the member the record's `key_id` names: `AUZ_DEPENDENCY_UNAVAILABLE`. This is the
     generation-skew residual below, never an integrity fault.
   - The member is held and the AEAD does not open (corruption, tampering, a record moved to another scope, wrong key
     bytes under a held `key_id`): `AuthError::SealIntegrity`, whose code and every rendering are
     `AUZ_CREDENTIAL_UNKNOWN` (nv-stx's option (i), 5 November 2026). `derive` passes it through unchanged, never
     mapped to `CredentialUnknown`, so the host can still raise the integrity alarm of the placement rule.

[PROPOSED] (0.28) **The host checks step 3a before its read.** In nv-stx-storage, CP-019's
`LbAdapter::lookup_credential` reads the `0x08` record before it calls `derive` over the prefetched record, so
"before the lookup" inside `derive` alone would still cost a TiKV read per key on the wire path. The adapter therefore
checks `holds_ring(scope)` itself, after the role, endpoint and assignment checks (all key-independent) and before
`read_credential`, and answers `AUZ_DEPENDENCY_UNAVAILABLE` with no snapshot opened. There a no-ring answer comes
before `derive`'s trusted-time check; both are key-independent, so their order reveals nothing. The answer is the
same either way: the host gate removes the per-key read (its cost and its found-against-absent decode time) and the
TiKV load of a probe storm during an outage. `derive`'s step 3a stays as defence in depth. The adapter writes one
`tracing::warn!` (endpoint and reason only) per transition into the no-ring state, never one per request. A bed source
whose `s3_credential_seal` list is empty loads, holds no ring, and answers every key 503. (0.29) [PROPOSED] The
transition flag is adapter-wide, and its healthy path only reads it (it is written only on a transition), so a held
ring costs no shared write per request. It is correct while one cluster ring seals every record. Once per-namespace
rings exist (`holds_ring` answering per scope), the transition must be keyed by scope: an adapter-wide flag would
warn once per request when requests alternate between an endpoint whose ring is held and one whose ring is not. That
keying is owed with per-namespace rings. A held ring passes the gate and can still answer 503 for one record: a
record sealed under a member the held ring lacks ("Step 7 under a held ring, and the residuals" below).

`sealed_secret` is AES-256-GCM under the `s3-credential-seal` ring member that `key_id` selects (SEAM-13 §3.19), with
a 96-bit random nonce. The AAD binds the record, so a sealed secret copied into another record, namespace or tenant
does not open: `"nvstx-s3cred-seal-v1"` (20 bytes) ‖ `tenant_id` (16) ‖ `namespace_id` (16) ‖ `credential_id` (16) ‖
`key_id` (u32 big-endian) = 72 bytes. The WP-D0-17 slice 1 code (`nv_stx_auth::s3cred::seal`) seals and opens
dev-only test credentials under ring keys the host supplies, and makes no production-custody claim. Production ring
delivery (the SEAM-13 §3.19 HPKE envelope to `storage/q/cp-019`) and ring-state handling (`Active` seals and opens,
`VerifyOnly` only opens) arrive with ring delivery.

[PROPOSED] (S1.14 task 3, #993; XO rulings of 7 November 2026) **Sealing a new record's secret.** `SecretSealer`
(`nv_stx_auth::s3cred`) is the counterpart of `SecretOpener`: `seal_active(scope, credential_id, secret)` seals the
secret for the record `(scope, credential_id)` under the ring's `Active` member with a fresh nonce, and the
implementation picks the member, so a caller never holds or chooses a raw ring key. `RingSecretSealer`
(`s3cred::seal`) holds the `Active` member only, never a `VerifyOnly` one; with none held every seal is refused
`AuthError::DependencyUnavailable` (`AUZ_DEPENDENCY_UNAVAILABLE`), never a fallback to another member, and so is a
key or random-source failure. The byte form and the AAD are those above.

[PROPOSED] (0.10, D35.2 addendum C2, C3; `PLANS/implementation/notes/D35.2-addendum-threat-model-credential-custody.md`
§3-§4) **Production custody of the `s3-credential-seal` ring.**
- The `sealed_secret` byte form and its 72-byte AAD do not change. Production only changes where the ring members come
  from: `RingSecretOpener` is built from the ring delivered under SEAM-13 §3.19, never from host-supplied keys, and
  `seal_secret` is called only by credential creation, with the `Active` member.
- Delivered members live only in nv-stx-storage's memory: never written to disk, zeroized on rotation and exit, the
  process protected process-wide (`mlockall` within the SEAM-19 preset fit, not dumpable, `RLIMIT_CORE` = 0; SEAM-15
  OD-KEY-23's generic-host row). On a restart they come back only by re-delivery after current admission. On
  `generic-host` the ring-recipient key is TPM-resident (SEAM-13 §3.19 rule 1, 0.12). Host root can still read the
  members in use, and nothing here claims otherwise (addendum T4).
- Re-delivery needs the ring holder. A storage restart while the verifier is unreachable leaves `derive` failing with
  `AUZ_DEPENDENCY_UNAVAILABLE` ((0.28) at step 3a, before the lookup, for every key alike; step 7 until 0.27), so new
  S3 requests fail with 503 once cached grants pass the revocation deadline (§3.18). That is fail-closed. The
  availability trade-off is OD-AUZ-29.
- (0.28) Re-delivery must re-install the members after a restart even when the envelope's generation equals the
  installed (persisted) one. Read literally, SEAM-13 §3.19 rule 5 ("an equal generation changes nothing") would leave a
  restarted storage without its members until the next generation; §13 asks SEAM-13 for the re-install.

[PROPOSED] (0.10, the addendum's §4 concealment rule; nv-stx8's review of #385; implemented in nv-stx-lb under WP-D0-16
S2) **No recency oracle during a ring outage.** A badly signed request must not answer 403 for a key whose grant is
cached and 503 for one whose grant is not, because that would reveal recent use of an `Active` key before
authentication (INV-AUZ-41). A signature failure on a cached grant is therefore never answered from the cache: nv-stx-lb
refetches the grant with `LookupCredential` and answers from the refetch. Waiters time out within the request's head
deadline with the same 503 as the uncached path.
- **Keyed by the grant-cache key** (nv-stx8's review of #412): the single-flight and the ≤ 1 s reuse of a refetch's
  outcome are keyed by the full grant-cache key, `(endpoint namespace, access key ID, SigV4 date, region)`, never by
  the access key ID alone. The cache is namespace-keyed and the lookup runs under the endpoint's namespace
  (INV-AUZ-18), so a probe on one namespace's endpoint never joins or reuses another namespace's refetch.
- **A refetch replaces or evicts.** A successful refetch replaces the cached grant, generation-checked, so a stale
  grant never outlives a newer one. A refetch that finds the credential unknown, revoked or rotated evicts the entry at
  once.
- **Valid requests during an outage.** A validly signed request on a cached grant is still served, but only while
  the grant is within the ≤ 5 s revocation deadline (§3.18). That is no oracle: only the key holder can sign validly.
- **The pre-authentication budget is charged first.** SEAM-21 `ADM_PREAUTH_BUDGET` is charged before the cache
  lookup, so whether the budget refuses a request never depends on which key it names.
- Outside an outage the answer to a bad signature is still 403 `SignatureDoesNotMatch`.
- Two residuals are named, never claimed closed: the hit-against-refetch timing of a first probe (one-shot per
  grant-cache key per second; microseconds against one local RPC), and the ≤ 1 s reuse of a successful refetch, which
  leaves a one-shot window at the start of an outage (nv-stx's review). The rule makes the answers identical once both
  cases go through a refetch; it does not make them identical unconditionally.
- The cost is at most one storage round trip per grant-cache key per second for badly signed traffic, under the
  pre-authentication budget. SEAM-07 gets a pointer, with a both-halves CT row, in its next change (lane nv-stx8).

A proxy's or inspection gateway's authenticated workload context may supplement policy but never replaces the
client's SigV4 verification or namespace authorization [ARCH] (NVI §5 L152). Credential binding checks, at the
request head after the grant lookup, in the order of the placement rule below [PROPOSED; implements MVP §6 L448]:

| # | Check | Failure (S3 rendering by SEAM-07) |
|---|---|---|
| 1 | Lookup was performed under `(endpoint.tenant, endpoint.namespace, akid)`; not found ⇒ the same error whether the AKID exists elsewhere or nowhere | `AUZ_CREDENTIAL_UNKNOWN` → `InvalidAccessKeyId` |
| 2 | `grant.namespace_id == endpoint.namespace_id` (defence in depth; unreachable by construction). (0.28) A failure is an integrity fault in the peer's `LookupCredential` answer (an answer for another namespace) | (0.28) the unknown-key answer, byte for byte: `AUZ_CREDENTIAL_UNKNOWN` → `InvalidAccessKeyId` (placement rule, site 3). The grant is never cached and is never a binding answer; the operator alarm names (0.29) the endpoint's namespace and, on the cache path, the answer's namespace (SEAM-18 0.16, pending, makes `answer_namespace` cache-path only; neither lb path logs the `EndpointId`), never the key. Before 0.28: `AUZ_NAMESPACE_MISMATCH` → `AccessDenied` |
| 3 | Credential `Active`, unexpired, `credential_generation` current (guard key) | `AUZ_CREDENTIAL_REVOKED` → `InvalidAccessKeyId` |
| 4 | Principal `Active` and namespace membership `Active` (namespace-local guard keys: the principal's namespace mirror and `NsPolicy`, §3.12) | `AUZ_PRINCIPAL_INACTIVE` → `AccessDenied` |
| 5 | This member's admitted service identity holds an assignment for the namespace (SEAM-13) | `AUZ_SERVICE_NOT_ASSIGNED` → `AccessDenied` |
| 6 | Request falls inside `restriction` (buckets, actions) | `AUZ_DENIED` → `AccessDenied` |

(0.27) [PROPOSED] **Where each check runs relative to the signature** (INV-AUZ-41). A check may run before CP-021
verifies the signature only if its refusal tells a caller without the secret nothing about the named access key.
(0.28) Every pre-signature refusal is in one of the two classes below. The principle was agreed with nv-stx as SEAM-03
owner on 5 November 2026. A refusal is classified by its cause, never by a count: no switch to 503 after N faults.
- **Key-independent conditions: the same answer for every key, before the lookup.** The caller's role, the endpoint
  at its generation, this member's assignment (check 5, answered by SEAM-03 `LookupCredential` before any read,
  SEAM-03 §3.16 item (c); `derive` step 1) and trusted time (`AUZ_TIME_UNTRUSTED`, step 3). (0.28) Two more: no
  `s3-credential-seal` ring is held for the scope (`AUZ_DEPENDENCY_UNAVAILABLE`, step 3a and CP-019's host gate before
  any read), and the store is unreachable (its own failure class, a 503 such as `MD_QUORUM_UNAVAILABLE`, never an
  answer; SEAM-03 INV-MD-19).
- **Or the unknown-key answer, byte for byte.** Check 1, and check 3's `AUZ_CREDENTIAL_REVOKED` →
  `InvalidAccessKeyId`, whether `derive` step 5 answers it or the grant's `not_after_ms` bound does in CP-021. The
  whole response is identical to an unknown key's apart from the request ID (SEAM-07 CT-S3-49
  `ct_s3_49_an_expired_grant_is_refused_on_the_protective_side`,
  `ct_s3_49_unknown_and_revoked_refusals_through_verify_render_alike`). The lb never serves a cached grant at or past
  `not_after_ms`: it evicts it and looks the key up again, so an expired key costs the same round trip as an unknown
  one. Any remaining cache-hit timing is the residual that "No recency oracle" (above) names.

(0.28) [PROPOSED] **A fault confined to one record answers exactly like an unknown key.** Only an existing key can
have such a record, so any other answer would be an existence oracle for as long as the fault lasts. The status,
error code, body and headers are identical to an unknown key's apart from the request ID. Nothing is cached for it,
positively or negatively, so a repaired record works on the next request, and an operator alarm fires. There are three
sites:
1. `derive` step 7: the AEAD fails while the ring is held (`AuthError::SealIntegrity`, nv-stx's option (i)).
2. CP-019 `read_credential`: a stored `0x08` value that is malformed (`MD_VALUE_MALFORMED`) or foreign-owned
   (`MD_OWNERSHIP_MISMATCH`, SEAM-03 INV-MD-05). The record is never used. The host answers it as no record, so
   `derive` gives the unknown key's answer for every input, untrusted time and bad dates included.
3. nv-stx-lb's grant cache receives a `LookupCredential` answer for another namespace (check 2). This is nv-stx8's
   #701 3b, where the option-(a) ruling is revised from 503 to this answer, because a 503 would leak cross-tenant
   existence. Its code and test are #701's.

Before 0.28, sites 1 and 2 answered 503 `AUZ_DEPENDENCY_UNAVAILABLE`, a key-specific answer. CP-019 keeps typed
internal reasons (`Aead`, `Malformed`, `ForeignOwner`). The reason reaches the log only, and only the edge renders
`AUZ_CREDENTIAL_UNKNOWN`. Each site is tested on both halves. The DENY shows the answer is byte-identical to an
unknown key's. The PRESERVE shows the alarm fires and a healthy key in the same namespace still works. A mutant that
answers 503 at the site turns the DENY red. Sites 1 and 2 are tested here (CT-AUZ-61 and CP-019's adapter tests), site
3 in #701.

(0.28) [PROPOSED] **The integrity alarm.**
- **Target, owed by SEAM-18.** The SEAM-18 kind `auz.credential.seal_integrity_failed` is accepted by nv-stx3 as
  SEAM-18 owner: code `0x00010003`, stream `infrastructure`, requirement A1, with one counter labelled by `reason`.
  Site 3, the lb's peer-answer fault, gets the kind `auz.peer.namespace_mismatch` (`0x00010004`) and its own counter.
  §13 names both counters as owed. (0.29) Kind 1's records are deduplicated per record and reason, subject to
  eviction and lock contention (the interim rate rule below); a per-window bound is SEAM-18's. Kind 2's are bounded
  per window by SEAM-18, so the audit reserve cannot be flooded. They carry the credential ID and generation when the
  record decoded (both absent when it did not), the tenant and namespace IDs and the reason. They never carry the
  access key ID, the secret or the sealed bytes, as the interim below does not. The exact details are SEAM-18's to fix
  in its row, which lands in a later SEAM-18 version (§13; (0.29) SEAM-18 0.16, pending).
- **Interim.** nv-stx3 ruled it as SEAM-18 owner on 5 November 2026, and it holds until those rows exist. In the CP-019
  host, where the per-record refusal is decided, one `tracing::error!` is written with SEAM-18 field names only:
  `credential_id`, `credential_generation`, `tenant_id`, `namespace_id` (IDs, never names) and `reason` (`aead`,
  `malformed` or `foreign_owner`). It never carries the access key ID, the secret, the sealed bytes, ciphertext lengths
  or the ring version. (0.29) [PROPOSED] A value that did not decode (`malformed`, `foreign_owner`) also carries
  `record_fingerprint`, SEAM-18 0.16's operator-only locator (pending, nv-stx3): the first 8 bytes of SHA-256 over the
  stored `0x08` record's metadata key bytes (the key `read_credential` read under, SEAM-03 §3.4), as 16 lowercase hex
  characters. It is never the access key ID or a hash of it alone. A record that decoded is located by its IDs and
  carries no fingerprint. Only a system-scope audience reads it (MVP §16 L1107). It is unkeyed, so it confirms an
  access key ID its reader already holds and reveals none, because the ID carries 90 random bits against the
  fingerprint's 64. If access key IDs of lower entropy are ever admitted (an imported or caller-chosen ID), the
  fingerprint must first become keyed.
- **Interim rate rule.** (0.29) [PROPOSED] The event is deduplicated per `(credential_id, credential_generation,
  reason)` per process, in a bounded set of 1,024 keys with LRU eviction. A value that did not decode (`malformed`,
  `foreign_owner`) has no credential ID or generation: both fields are absent from its event, and it is deduplicated
  by (read scope, stored key, reason), the stored key being the one it was read under. A record faulting for a second
  reason raises a second event, never suppressed by the first (nv-stx3's F2 ruling for SEAM-18 0.16: `reason` is in
  the dedupe key). Eviction may repeat an event. A key never seen before is never suppressed, so an overflow never
  silences the alarm. A restart re-arms the set.
- **Answer first.** On a per-record fault path the caller's answer waits on nothing the unknown-key path does not also
  do: raising the alarm adds no fsync, no I/O of its own and no wait. The counter is one atomic add. The dedup set is
  taken without waiting; when another fault holds it, the event is emitted unremembered (a possible repeat, never a
  loss). The event goes to the installed `tracing` subscriber; nv-stx-storage installs none today, and SEAM-18's
  subscriber must not block on this callsite. (0.29) The fingerprint is CPU-only (one SHA-256 over a key of about 60
  bytes; no I/O and no wait), and it is computed only for an event that is written, so a suppressed repeat costs
  nothing more.
- **Interim counter.** (0.29) [PROPOSED] One plain in-process occurrence counter per reason (the SEAM-18 counter's
  `reason` label) counts every fault, deduplicated or not, for the SEAM-18 counter to be wired to later. Each event
  logs its own reason's count as `faults`. It is not exported as a metric until SEAM-18's §3.11 row lands. The reason
  set is open (nv-stx3's ruling for 0.16: registered in the row, append-only, 0 refused), and CP-019's counter array
  fails to compile until it grows with a new reason.
- The alarm never changes the answer.

(0.28) [PROPOSED] **Cost: a systemic fault becomes a 403.** If wrong ring bytes are delivered under a held `key_id`,
or a bed `key_file` is misconfigured, every key turns into 403 `InvalidAccessKeyId` instead of a retryable 503. Clients
do not retry it, and the alarm is the operator's only signal; it raises at most one event per credential ((0.29) and
reason), not one per request. That is the price of never answering one record's fault with a key-specific 503.

(0.28) [PROPOSED] **Stated residual: timing.** A faulty record costs a fetch, an unseal attempt and a check, while a
true miss returns after the lookup. The response bytes are identical, but the latency can differ. The alarm adds
nothing that waits (no fsync, no I/O of its own, no blocking lock; "Answer first" above), only bounded in-memory work.
0.28 claims nothing beyond the response bytes and does not pad the miss path.

Every check whose answer depends on the key and renders otherwise (checks 4 and 6, both `AccessDenied`) runs only
after the signature verifies, and so does check 3's generation half, which needs `ReadPolicyState`. A caller who
reaches them has proven the secret. (0.28) Check 2 is no longer one of them. Its failure depends on the key only
under a broken peer, never by the caller's choice, and it renders as the unknown-key answer (site 3).

`derive` step 6 (a `not_after_ms` at or before now, a caller-contract violation) also runs before the signature.
(0.28) It is unreachable for a request CP-021 accepts, from #701 on, because three checks run first:
1. `parse_head`'s scope check requires the `x-amz-date` day to equal the credential-scope date, before any lookup
   (cp-021-s3 `adapter.rs` L234 at origin/main `acb03212`, `ct_s3_49_scope_is_checked_before_the_lookup`).
2. `precheck_time` refuses an `x-amz-date` more than 15 minutes from nv-stx-lb's trusted now, on both sides of the
   qualified interval (`adapter.rs` L682 over `sigv4::check_skew`, `sigv4/mod.rs` L482, `SKEW_MS` = 900,000).
3. nv-stx-lb runs both before the grant lookup (`services/nv-stx-lb/src/pipeline/mod.rs` at #701's head `151398f3`).
   At origin/main no lb code calls `precheck_time` yet, so the claim holds from #701, not before.

With these, the scope date starts at or after the lb's now − 15 min − 1 day. The scope bound `date_start + 1 day + 7
days + 15 min` is therefore at least now + 7 days. The credential-expiry half of `not_after_ms` is already refused
at step 5. Step 6 is reachable only if storage's trusted clock leads the lb's by about 7 days, which trusted time
excludes. If it is ever reached, it must render as the unknown-key answer. Without check 1, an old scope date with a
current `x-amz-date` would reach step 6 for an `Active` key only, which is an oracle.

(0.28) [PROPOSED] **Step 7 under a held ring, and the residuals.** With step 3a, a ring outage no longer reaches step 7.
With site 1, an AEAD failure under a held ring answers like an unknown key. One step-7 case keeps its 503: a record
sealed under a `key_id` the held ring lacks. Three causes produce it:
- **Retirement.** A member left the ring while records sealed under it remain. SEAM-13 §3.19's purpose table keeps a
  member `VerifyOnly` until the re-seal job finishes. The SEAM-13 0.33 draft's D1 lets a member leave only after every
  record sealed under it has been re-sealed. It has not landed yet.
- **Generation skew across storage members.** This is a named residual of 0.28, not claimed closed. Generation G+1
  adds a new `Active` member. A credential created on a storage member already at G+1 is sealed under the new `key_id`.
  A second storage member still at G holds a non-empty ring but not that `key_id`. It answers that fresh key 503 at
  step 7 while it answers an unknown key 403. Step 3a does not see this, because a ring is held. The residual is
  bounded to keys created during a delivery-skew window. §13 asks SEAM-13 for a "deliver before seal" rule: a new
  member is used to seal only after every `storage/q/cp-019` recipient has installed its generation.
- **A corrupt `key_id` in one record.** A record whose stored `key_id` is damaged or tampered to a value the held ring
  lacks also answers 503 at step 7. This is a fault confined to one record, but step 7 cannot tell it from the skew
  above, because both name a member the ring lacks. It is part of the same named residual. Once both SEAM-13 rules
  hold, a `key_id` the held ring lacks can only be this case, and step 7 can then answer it as an integrity fault.

Only with both SEAM-13 rules is a step-7 failure after a held ring always an integrity fault and never an outage. 0.28
does not claim the skew half closed. Scope matters too: today one cluster ring seals every record
(`RingSecretOpener::holds_ring` ignores the scope). Once a namespace's policy requires a `Namespace` ring, an opener
answers per scope, so a member holding the cluster ring but not namespace N's answers N's keys 503 alike at step 3a.
The two "No recency oracle" residuals (above) are separate from this and stay named, not closed: the hit-against-refetch
timing of a first probe, and the ≤ 1 s reuse of a successful refetch (nv-stx-lb `signing.rs` `REFETCH_REUSE_NS`).
OD-AUZ-29's row records what remains.

(0.27) [PROPOSED] **Check 6, the restriction.** `restriction = None` is the only unrestricted credential. `Some(r)`
narrows, and a request passes check 6 only if every bucket it touches is in `r.buckets` and every §3.10 action it is
evaluated for is in `r.actions`:
- `CopyObject` and `UploadPartCopy` need the source bucket with `s3:GetObject` and the destination bucket with
  `s3:PutObject` (§3.10, evaluated separately). A key restricted to bucket A never copies from bucket B into A.
- (0.28) Check 6 needs the source bucket's answered `BucketId`, and SEAM-03 `ReadPolicyState` answers one bucket
  (SEAM-03 §3.16, `bucket: Option<Vec<u8>>`). Until SEAM-03 also answers a COPY's source bucket (§13 asks for a
  `source_bucket`), every `CopyObject` and `UploadPartCopy` under any `Some(r)` fails check 6, which fails closed. A
  `None` restriction is unaffected. The stated functional cost: until `source_bucket` lands, a key restricted to
  bucket A does not copy A into A either.
- A request the action map evaluates for more than one action (a versioned read, retention or legal-hold headers,
  a governance bypass) needs every one of them in `r.actions`.
- An empty list matches nothing on its axis, which fails closed. v1 cannot say "any" on one axis: an issuer lists
  the buckets or actions (at most 64 each, §3.8 `S3CredentialRecord`).
- An operation with no answered bucket (`ListBuckets`, `CreateBucket`) fails check 6 for every `Some(r)`, so a
  restricted credential never lists or creates buckets. A `CreateBucket` fails even when the name it would create is
  in `r.buckets`, whatever `ReadPolicyState` answers. `s3:ListBuckets` and `s3:CreateBucket` in `r.actions` are
  accepted by the type and never take effect in v1. Filtering `ListBuckets` candidates by `r.buckets` before
  §3.11.1 rule 3's per-candidate evaluation would be a widening, which needs its own version.
- **Order and rendering.** nv-stx-lb applies check 6 after `ReadPolicyState` answers the bucket and before it calls
  the evaluator. An absent or foreign bucket is answered as absent first (SEAM-07). The refusal is `AUZ_DENIED`,
  rendered exactly as the evaluator's deny apart from the request ID, so check 6 reveals nothing the evaluator's deny
  for a non-owner member would not (SEAM-07 OD-S3-22).
- **Source.** The restriction comes only from the verified grant (SEAM-07 `SigningKeyGrant.restriction`), never
  from a request field.
- **Applied by nv-stx-lb, before any evaluator.** Whichever evaluator a namespace selects, a provider or
  `OwnerOnlyEvaluator`, never sees a request outside the restriction, so no evaluator can widen it. Check 6 is a
  binding check, not a second authorization engine (INV-AUZ-53) [PROPOSED; basis: the kernel's "identity binding,
  capability ceilings" (ADMIN §1 L17)].
- **Tests (owed).** The code and its unit and pipeline tests are owed with #701 (nv-stx8, P5-3d-2 fix round 3, under
  SEAM-07 CT-S3-50). At #701's head `151398f3` neither the check nor a test of it exists. Owed: a DENY for another
  bucket, another action, a no-bucket operation and (0.28) every `CopyObject`/`UploadPartCopy` under `Some(r)`, its
  source inside or outside `r.buckets`; and a PRESERVE for the key's own bucket and action reaching the evaluator, and
  (0.28) a COPY under `None` reaching the evaluator. The PRESERVE with real bytes is owed with P5-3d-3b. The
  pipeline-level `ListBuckets` and COPY DENYs are owed with the slices that serve those operations (#701's pipeline
  already routes `CopyObject`, `pipeline/tests.rs` L664 at `151398f3`, with no check 6 yet).

(0.27) [PROPOSED] **The principal's kind and home.** The SEAM-02 `PrincipalContext` that nv-stx-lb builds for an S3
request (P5-3d-3's request-context mint) takes `kind` and `home` only from the SEAM-03 `CredentialAnswer`, never
from the lb's own reading of the principal, and never as a default.
- An S3 credential's principal is not always home to the endpoint's tenant: a system-home principal may hold
  memberships in several tenants (§3.3). Its credential still binds to one namespace, and check 4 still requires
  its active `NamespaceMembership` there.
- `CredentialAnswer` does not carry the two fields yet (requested of SEAM-03 in §13). Until it does, nv-stx-lb
  builds no `RequestContext` and mints nothing. The request stays refused with `503 DEP_NOT_READY`, so this fails
  closed. The 503 is answered only after the signature verifies, never on the `LookupCredential` answer alone. A
  known key's 503 before the signature would tell it from an unknown key's `InvalidAccessKeyId` (INV-AUZ-41). A bad
  signature on such a key gets the same answer as on any key. Once nv-stx-lb reports readiness (SEAM-12 §3.11.1
  `lb.readiness`), it reports not ready for as long as this interim holds. The per-role readiness model is
  SEAM-19 §3.11's and the lb's endpoint is SEAM-12 §3.11.1's, and §13 asks their owners for this case. (0.28) The
  not-ready condition is SEAM-19 §3.11 `DataReady` false plus SEAM-12 `lb.readiness` `AuthorityInvalid`. SEAM-11
  declares no readiness type (OD-TOP-25 is only the types' crate home) and its §3.9 already takes a not-ready
  role out of selection, so it stays a reader. Kernel acceptance of a decision may still run on the sealed S3
  input, but no capability is issued without the authority the context carries.
- A `home` of another tenant than the endpoint's is refused with `AUZ_NAMESPACE_MISMATCH` → `AccessDenied`, no
  detail, only after the signature verifies, like checks 4 and 6 (the placement rule above: the answer depends on the
  key). A `System` home with an active membership is accepted.
- (0.29) [PROPOSED] **Membership state.** Once SEAM-03 0.32 (nv-stx, pending) carries the principal's membership state
  in `CredentialAnswer`, check 4 reads it from there: `Inactive` is refused with `AUZ_PRINCIPAL_INACTIVE` →
  `AccessDenied`, only after the signature verifies, like the rest of check 4; an absent value or the code 0 is refused
  at decode, never read as `Active` (the shape nv-stx gives 0.32). A principal for whom the namespace mirror holds no
  facts (no kind, home or membership state) gets the unknown key's answer, byte for byte, as the record faults do:
  SEAM-03 0.32 answers it as an unknown key, and it is never an `AUZ_PRINCIPAL_INACTIVE` that would tell a known
  key apart. The DENY (an `Inactive` membership refused after the signature, and a bad signature on an `Inactive`
  member answered `SignatureDoesNotMatch`, never the inactive answer) and the PRESERVE (an `Active` one accepted)
  are nv-stx-lb's `seam14_check4_an_inactive_member_is_403_after_the_signature_and_an_active_one_is_authorized`
  (`services/nv-stx-lb/src/pipeline/tests.rs`). The lb binds the `PrincipalMirror(p)` pair at exactly field 10's
  generation, so facts read as `Active` are never bound after the mirror moved (`AUZ_POLICY_CHANGED`; DENY and
  PRESERVE in `seam03_032_a_moved_principal_mirror_is_policy_changed_and_the_read_generation_is_authorized`).

(0.26) [PROPOSED] **K-AUTH: the kernel's S3 input** (WP-D0-16 P5-3d-3a, lane nv-stx8; the SEAM-14 owner nv-stx7's
rulings of 5 November 2026).
- **One way in.** `S3AuthorityInput::bind(evidence, credential answer, policy view)` is the only way to the kernel's S3
  input. It refuses, with nothing bound:
  - `NamespaceMismatch` when the evidence's tenant or namespace, the credential answer's namespace or the checked policy
    view's scope is not the endpoint's, or when a served tenant home is another tenant's. A `System` home binds on any
    tenant's endpoint.
  - `CredentialMismatch` when the answer's credential or principal is not the evidence's.
  - `CredentialGenerationMismatch` when the answer's generation is not the evidence's `CredentialGeneration`.
- **One way out, after acceptance.** `AuthenticatedNamespaceAuthority::from_s3(&S3AuthorityInput, &AcceptedDecision)`
  is the only product constructor of the authority. It exists only with the kernel feature `capabilities`, which
  SEAM-01 `[kernel-features]` grants to nv-stx-lb alone, so no other kernel-linking crate (agent, kms, storage,
  object-io) can build an authority from the public facts structs. It takes the kernel's acceptance of the request's
  decision (§3.11), so the type enforces bind → `accept_decision` → `from_s3`. It refuses, in this order, with nothing
  built:
  - `DecisionMismatch` when the acceptance's principal or namespace scope is not the input's: another request's
    acceptance never authorizes this one. nv-stx-lb accepts the request it bound, so the lb renders this as
    `ERR_INTERNAL` and logs it at error level.
  - `PrincipalFactsMissing` (below).

  (The SEC MED-1 fix of the P5-3d-3a security gate, 6 November 2026. Before it, `from_s3(&S3AuthorityInput)` was in
  the kernel's default feature set, and "accepted before authority" rested on the lb's call order.)
- **Principal facts are never defaulted.** The answer's `principal_kind` and `principal_home` are `Option`. Unserved,
  `bind` logs it and binds (the process's first occurrence at `tracing::warn!`, later ones at `debug!`, so the interim
  warns once rather than once per request), and `from_s3` refuses `PrincipalFactsMissing`, so no authority and no
  `RequestContext` exist and nothing is minted. Kind and home come only
  from SEAM-03's `CredentialAnswer`, filled from the namespace mirror, which is owed to lane nv-stx's next SEAM-03
  version (§3.16 `CredentialAnswer` `principal_kind`/`principal_home` and the CP-019 fill; §13). Every request that
  reaches `from_s3` is then answered as "The principal's kind and home" (0.27, above) states: 503 `DEP_NOT_READY`,
  only after the signature (`verify` runs first, so a wrong signature is still 403; INV-AUZ-41).
- **A foreign tenant home** is refused as "The principal's kind and home" (0.27, above) states: `AUZ_NAMESPACE_MISMATCH`
  → `AccessDenied`, no detail, after the signature, because `bind` runs after `verify`. In 3a the lb fills `None`, so
  the kernel's `bind` test carries the DENY. The pipeline-level rendering test is owed with the SEAM-03 fill, never
  faked by an lb-side fill.
- **Check 6 is the lb's**, as "Check 6, the restriction" (0.27, above) states; the `nv_stx_auth::decision` module doc
  says so.
- **Check 4 (membership) is the lb's, from SEAM-03 0.32** (the SEAM-14 owner's ruling). `CredentialAnswer` carries the
  principal's kind, home, membership and mirror generation (fields 7-10). nv-stx-lb keeps them beside the grant,
  refuses an `Inactive` membership in authentication after the signature verifies (`AUZ_PRINCIPAL_INACTIVE`), feeds
  the kind and home to the kernel's `CredentialFacts`, and binds the `PrincipalMirror(p)` pair at field 10's
  generation; the DENY and PRESERVE are the "Membership state" tests above. A generation bump at G2 cannot stand in:
  it catches only a change between the decision and G2, and cannot refuse a membership already inactive at decision
  time. The kernel PRESERVE `preserve_a_system_home_binds_on_any_tenants_endpoint` and the foreign-home DENY stay as
  they are.
- **K1 residual (stated).** The kernel takes the evidence facts as plain values, so that they are `verify`'s output
  rests on nv-stx-lb's code. Mutant M10a (a principal that is not the evidence's) is killed. M10b (the evidence built
  from the verified grant and endpoint instead of `verify`'s output) survives as an equivalent mutant, because after a
  successful `verify` those values are equal. A sealed evidence-to-facts constructor with a SEAM-01 call-site rule
  would close it (§13 request, optional).

[PROPOSED] `nv-stx-lb` obtains guard values and bucket context through one `ReadPolicyState` request of the
CP-019 LB adapter (SEAM-03 §3.16, OD-MD-23, default (a), which this seam shares): at most 32 §3.12 guard keys plus
the bucket's catalog entry and record, scoped by the endpoint's namespace, at one read timestamp; it is a
fixed-shape point read, not a query interface, so the LB still has no raw database/PD credential or arbitrary query
path [ARCH] (MVP §12 L880). SEAM-08 carries it as C2 method 8 (feature bit 15 `meta.policy-state`), and the guard
keys cross as `PolicyGuardKey` values named through `nv-stx-types` (SEAM-03 OD-MD-25 (a)). The storage kernel's
re-read (§3.15 step 6) and publication recheck remain the authoritative checks. (0.26) Until SEAM-03 serves a
one-call stripe read (§13), nv-stx-lb issues two such requests: #1 names the bucket only, so the lb can compute the
stripe, and #2 names exactly the five keys. The decision is made on #2's one read timestamp (§3.11 "Kernel acceptance
as built"). [PROPOSED] (1.0, D37 item C) A PutObject whose bucket ID nv-stx-lb already holds issues #2 alone. The ID is
a hint, kept per (endpoint, endpoint generation, credential, credential generation, bucket name) from an earlier #1
answer, and it is never authority: #2's answer decides only when it names that same bucket, which makes it exactly #2
of an attempt whose #1 answered the hint, at one read timestamp. Any other outcome (another bucket, no bucket, or any
failure, since CP-019 may refuse a stale hint's `BucketPolicy` key) drops the hint and runs #1 and #2 once, as the
request's one retry: at most three reads, within the bound of four. Other operations keep the two requests.

(0.26) The diagram below follows the 0.26 order (§3.11 "Kernel acceptance as built"): `verify`, `ReadPolicyState` #1
and #2, the `Credential(c)` generation check, check 6, `bind`, evaluate, `accept_decision`, then `from_s3` and the
`RequestContext` mint. In 3a, `from_s3` answers 503 `DEP_NOT_READY` until SEAM-03 serves the principal facts (§3.8
K-AUTH), and no capability is issued before P5-3d-3b.

```mermaid
sequenceDiagram
    autonumber
    participant C as S3 client
    participant L as nv-stx-lb (CP-021, kernel, CP-018)
    participant A as CredentialAuthority (nv-stx-storage, OD-AUZ-01)
    participant M as CP-019 adapter (MD)
    participant S as nv-stx-storage worker (kernel, CP-018)
    C->>L: TLS, signed request (host = namespace endpoint)
    L->>L: endpoint resolution (SEAM-07): tenant, namespace, endpoint generation
    L->>L: SigningKeyProvider cache lookup (namespace, akid, date, region)
    alt miss or stale credential generation
        L->>A: C2 LookupCredential(endpoint, endpoint_generation, akid, date, region) (SEAM-03 §3.16; storage.rpc.local or storage.rpc)
        A->>M: read sealed S3 credential under (tenant, namespace, akid)
        A-->>L: CredentialAnswer (k_signing, CredentialRef, not_after_ms), mapped to SigningKeyGrant
    end
    L->>L: CP-021 verifies signature over original bytes -> VerifiedRequestEvidence (verify)
    L->>M: C2 ReadPolicyState #1 (method 8): bucket ID and bucket context (OD-MD-23)
    L->>L: stripe = h(bucket_id ‖ key) mod K (SEAM-03 §3.8)
    L->>M: C2 ReadPolicyState #2: exactly the five guard keys (credential, principal mirror, tenant mirror, policy stripe, bucket policy)
    L->>L: (0.26) bucket ID or authority view changed: one retry of both reads, then AUZ_POLICY_CHANGED
    L->>L: check 3's generation half: Credential(c) generation equals the evidence's, else AUZ_POLICY_CHANGED
    L->>L: credential binding check 6 (restriction), then kernel S3AuthorityInput::bind (§3.8 K-AUTH; check 4's membership half was answered in authentication, after the signature, SEAM-03 0.32) (0.27 placement rule: checks 1 and 5 and check 3's state and expiry were answered before the signature; 0.28: check 2 is applied to the LookupCredential answer and renders as the unknown key)
    L->>L: evaluate -> AuthzDecision with DecisionBinding.guards
    L->>L: kernel accept_decision -> AcceptedDecision (§3.11)
    L->>L: kernel from_s3 -> AuthenticatedNamespaceAuthority, then kernel mints RequestContext
    L->>L: hooks may add denials (put.admit/get.admit, SEAM-16)
    L->>S: Dispatch with ContextClaim + ScopedCapability + policy_guards (SEAM-08 0.14 field 13, issuer from P5-3d-3b)
    S->>S: verify capability (§3.15), step 6 compares the guard-set digest, then re-reads the set in one snapshot
    S->>M: publication txn re-checks guard set under the G2 guard (SEAM-05)
```

### 3.9 Actions, roles, role bindings and delegation

[ARCH] Authorization is action-scoped RBAC with resource conditions and explicit namespace membership; role and
policy updates carry generations; current effective permission is rechecked on every request and before a deferred
mutation commits; a job cannot retain revoked authority indefinitely (ADMIN §2 L89). Narrower read-only, billing,
security and automation roles exist beside the three presets (ADMIN §2 L89). A delegated administrator or service
account holds its grants intersected with parent policy, capability ceilings and the named resource scope (ADMIN §2
L83). An administrator may grant only actions and scopes within its delegable authority; self-escalation, unknown
role fields, forged ownership, cross-tenant nested IDs and capability increases above parent policy are rejected
(ADMIN §2 L91). Platform, tenant, namespace, security/retention and data-access roles are separate (MVP §6 L452).
Storage and key administrators are separate roles (MVP §18 L1321). Every surface uses the least-privileged
interface that serves the function: a management API for a function (for example EC) does not let a tenant
perform its privileged internals (for example overwrite parity) (COV §1 L25). The action/resource matrix is frozen in M0 (ADMIN §8 L245); the architecture does not enumerate the
catalogue or condition grammar (OD-AUZ-09).

[PROPOSED] `ActionId` grammar: `<plane>:<Name>`. Planes: `s3` (data plane; AWS-style names used as a familiar
vocabulary, not an IAM compatibility claim; basis: the API is not a claim to implement AWS IAM (ADMIN §1 L15)),
`nvstx` (nv-stx data-plane extensions), `mgmt`, `console`, `dev`. Derivation rule for management actions (one
rule, OD-AUZ-09): `ActionId = "mgmt:" + OperationName` for every route of the SEAM-17 route registry at node or
cluster authority, including `Builtin`, `LocalOnly` and `Recovery` routes (SEAM-17 §3.2 `OperationName`, the
OpenAPI operationId, and `ActionSelector::Fixed`, which SEAM-17 generates and never hand-writes); multi-word
segments keep SEAM-17's underscores (`mgmt:system.plugin_installations.create`, `mgmt:system.users.create`).
Node-scoped roles bind the same `mgmt:` IDs with `ScopeKind::Node`; the first draft's separate `node:` and
`recovery:` planes are **Retired** before any ID was issued under them. Console routes use `ActionId = "console:"
+ console operation name` (SEAM-23, for example `console:devices.approve`). Consumers spell actions only in these
forms: SEAM-17 (`RouteSpec.action`), SEAM-23 (`console:`), SEAM-24 (backup and restore `mgmt:` IDs), SEAM-25 (billing
`mgmt:` IDs) and SEAM-13 (separately authorized evidence reads as `mgmt:` IDs); a bare `billing.invoice.finalize` or
`attestation.evidence.read` is not an `ActionId`.

[PROPOSED] (0.5) The text bounds, enforced by the type for every action (SEAM-02 §3.13c, INV-AUZ-61, CT-AUZ-60):
- exactly one `:`, and a plane from the five above;
- a name of 1..=120 bytes of `[A-Za-z0-9._]`, which neither starts nor ends with `.` and contains no `..`;
- at most 128 bytes in total.

The type is `nv_stx_types::action::ActionId`, declared in `nv-stx-types` because SEAM-03's `nv-stx-metadata` carries
action identifiers (`CredentialAnswer.restriction`) and has no edge to this crate (the same reason as SEAM-03
OD-MD-25 (a)); `nv-stx-auth::action` re-exports it. The type checks the grammar only: whether an action exists is
the registry's question, below.

Registry entry (`actions.v1.json`, append-only, `mgmt:` rows written by SEAM-17's `xtask codegen`):

```rust
// crates/nv-stx-auth/src/action.rs
pub struct ActionDescriptor {
    pub id: ActionId,                    // e.g. "mgmt:tenants.create", "s3:GetObject"
    pub plane: Plane,                    // S3 | NvStx | Mgmt | Console | Dev (Node, Recovery: Retired)
    pub scope_kind: ScopeKind,           // System | Tenant | Namespace | Bucket | Prefix | Object | Node | Console
    pub system_only: bool,               // only System-home principals may hold it
    pub requires_reason: bool,           // super-admin cross-tenant actions (ADMIN §2 L85)
    pub min_assurance: u8,               // AAL required at use (step-up when lower)
    pub separation_of_duties: bool,      // approver must differ from requester (MVP §18 L1323)
    pub data_access: bool,               // true ⇒ never implied by any management role
    pub audit_class: AuditClass,
}
```

Built-in roles (`roles-builtin.v1.json`; custom roles may only narrow these action sets) [PROPOSED; preset scopes
ARCH (ADMIN §2 L80-L83; MVP §15 L1041-L1043)]:

| Role | Scope | Actions (summary) | Data rights |
|---|---|---|---|
| `system.super-admin` | System | tenant lifecycle, platform users/service accounts, tenant admins, billing, system packages/providers, limits, nodes/racks/pools/ingress, trust, upgrades, recovery | none [ARCH] (ADMIN §2 L87) |
| `system.security-admin` | System | trust, certificates, admission policies/reference sets, system identity providers, system roles/bindings | none |
| `system.infrastructure-admin` | System | nodes, racks, pools, ingress, upgrades, NVIDIA adapters | none |
| `system.billing-admin` | System | plans, rate versions, invoices, credits, reconciliations | none |
| `system.read-only` | System | `*.get`, `*.list` (excluding secret references, raw evidence) | none |
| `system.kms-admin` | System | KMS fleet operations through `KmsAdmin` (SEAM-22 §3.19): member add/remove request, leadership transfer, KMS backups, state-key rotation, fleet and member status | none; never combined with storage administration roles in presets [ARCH] storage and key administrators separate (MVP §18 L1321); role name and set [PROPOSED] (OD-AUZ-27) |
| `tenant.admin` | Tenant | tenant config, namespaces, users/groups/service accounts/roles/bindings/memberships, tenant installations, user limits, tenant usage and billing read, billing contacts | none |
| `tenant.security-admin` | Tenant | tenant identity providers, tenant roles/bindings | none |
| `tenant.billing-viewer`, `tenant.read-only` | Tenant | billing read and contacts; get/list | none |
| `namespace.admin` | Namespace | namespace config, memberships, endpoints, member S3 credentials, bucket administration, plugin policy | none |
| `namespace.security-admin` | Namespace | security descriptors (`nvstx:WriteSecurityDescriptor`), identity mappings, folder security, propagation jobs; restore promotion and DR fence-evidence approval (`mgmt:namespaces.restores.promote`, `mgmt:namespaces.restores.fence_evidence`, both with `separation_of_duties = true`; SEAM-24 §3.18.1) | none |
| `namespace.key-admin` | Namespace | key policies and key actions when keys are selected; list/get never returns root material [ARCH] (ADMIN §4 L150) | none; never combined with `namespace.admin` in presets |
| `namespace.retention-admin` | Namespace | `s3:PutObjectLegalHold`, `s3:BypassGovernanceRetention`, Object Lock configuration | none |
| `namespace.backup-admin` | Namespace | backup policies (`mgmt:namespaces.backup_policies.*`, including `pause` of a `required` policy), checkpoints, verify and export (`mgmt:namespaces.backups.*`); restore `mgmt:namespaces.restores.{create,validate,start,abort}` (SEAM-17 operation names, mirrored by SEAM-24 §3.18.1); never `mgmt:namespaces.restores.promote` or `mgmt:namespaces.restores.fence_evidence`, which `namespace.security-admin` holds as descriptors with `separation_of_duties = true` (approver is not the requester) | none; no bucket role holds any backup or restore action. [ARCH] scoped backup/restore administrator and explicit recovery authority (COV §4 L105; COV §2 L53-L54); approver ≠ requester [ARCH] (MVP §18 L1323); split [PROPOSED] |
| `namespace.member` | Namespace | create buckets, list buckets visible to the member, manage own S3 credentials | none by itself |
| `bucket.owner` | Bucket | bucket config, policy, bindings, limits, delegation, ownership transfer | via explicit data binding (below) |
| `bucket.admin` | Bucket | owner actions except ownership transfer | via explicit data binding |
| `data.reader` / `data.writer` / `data.full` | Namespace, Bucket or Prefix | read+list / write+delete+tag / both + multipart | yes; never retention bypass, legal hold or `WRITE_DAC` |
| `automation.*` | any | narrow sets for service accounts | as bound |
| `node.admin`, `node.operator`, `node.read-only`, `node.recovery`, `node.console-delegate`, `node.kms-officer`, `dev.session` | Node | §3.19 | none |
| `console.admin`, `console.read-only` (#1330, lands with it) | Console | §3.19 "Console administrator roles" | none |

[PROPOSED] A user who creates a bucket receives an explicit, audited, revocable `data.full` binding on that bucket
in the same transaction, unless the namespace profile disables it (OD-AUZ-26). Ownership never implies data rights
by itself, and the binding acts only at L2: in a Windows-mode namespace the L3 descriptor check still decides
[basis: management of a bucket never turns a management token into an S3 read credential and explicit data-role
grants follow the audited namespace authority (ADMIN §2 L87); bucket ownership does not automatically confer every
Windows object-read right (MKT §4 L139)].

Role binding (`role-binding.v1.json`):

| Field | Type | Notes |
|---|---|---|
| `binding_id` | `RoleBindingId` | |
| `subject` | `Principal(PrincipalId)` \| `Group(GroupId)` | |
| `role` | `RoleId` + `RoleGeneration` | |
| `scope` | `ResourceScope` = `System` \| `Tenant(T)` \| `Namespace(T,N)` \| `Bucket(T,N,B)` \| `Prefix(T,N,B,FolderPrefix)` \| `Node(NodeId)` | `Prefix` only for data roles |
| `conditions` | `Vec<Condition>` ≤ 8 | M1: `NotBefore(ms)`, `NotAfter(ms)`, `MinAssurance(u8)`, `RequireReason` |
| `delegable` | bool | grant option |
| `granted_by` | `PrincipalId` + session `CredentialId` | |
| `generation`, `state` | u64, `Active` \| `Revoked` | |

```rust
// crates/nv-stx-auth/src/rbac.rs  (pure; inputs come from a PolicySnapshot read by the kernel)
pub fn effective_permission(p: &PrincipalView, action: &ActionDescriptor, target: &VerifiedTarget,
                            snap: &PolicySnapshot) -> Effect {
    // SEAM-14 INV-AUZ-15: the target chain was resolved from authority, not from the route or body
    if action.system_only && p.home != PrincipalHome::System { return Effect::Deny(NotPermitted) }
    if !p.state_active || target.any_ancestor_suspended() { return Effect::Deny(Inactive) }
    // SEAM-14 INV-AUZ-16: only bindings inside the target's own tenant chain (or System) count
    let subjects = p.subjects_within(target.tenant());          // principal + groups valid now in that tenant
    let allowed = snap.bindings(subjects).filter(|b| b.state_active() && b.scope.contains(target)
                        && b.conditions_hold(p, now) && snap.role(b.role).allows(action.id)).next().is_some();
    if !allowed { return Effect::Deny(NotPermitted) }
    if action.data_access && !snap.is_member(p.id, target.namespace()) { return Effect::Deny(NotMember) }
    if p.assurance.aal < action.min_assurance { return Effect::StepUp(action.min_assurance) }
    Effect::Allow
}

/// Delegation: every (action, scope) in the new binding must be covered by a delegable binding of the granter.
pub fn may_grant(granter: &PrincipalView, new: &RoleBindingSpec, snap: &PolicySnapshot) -> Result<(), AuthError>;
```

Delegation rules [PROPOSED; implements ADMIN §2 L91]: reject when `subject` is the granter, or a group whose
current members include the granter; reject an `System`-scope binding to a tenant-home principal; reject a role
whose action set or condition set is not a subset of a delegable binding the granter holds on a scope that contains
the new scope; reject unknown fields and nested IDs that do not resolve under the target's parent chain. A parent
security revocation fences descendants and child settings cannot undo it [ARCH] (MVP §15 L1053).

As built (#1545, `nv_stx_auth::rbac::may_grant`) [PROPOSED]: "condition set is not a subset" above reads inverted. The
implemented, safe direction is that every condition of the granter's covering binding must appear on the new binding
(`b.conditions.iter().all(|c| new.conditions.contains(c))`). The new binding may add conditions, but it may never drop
one. A delegable binding that covers the scope and the actions but whose conditions are not all carried over refuses
with `Escalation::ConditionsDropped`. Every refusal is `AUZ_ESCALATION_REJECTED` (HTTP 403) and is audited, and the
first refusal in rule order wins. The code numbers the rules 1-6 (`Escalation`): 1 an unknown field
(`RoleBindingSpec::check_fields`), 2 a self-grant or a group holding the granter, 3 a nested ID outside the chain, 4 a
tenant-home subject outside its tenant, 5 an unknown role, 6 the covering-binding check. Within rule 6 one refusal is
chosen by precedence, over all the granter's active bindings whose role covers the new role's actions:
`NonDelegableSource` (a binding covers scope and conditions, but none is delegable) > `WiderScope` (a delegable binding
holds the actions only on a narrower scope) > `ConditionsDropped` > `ActionsNotCovered` (none of these, so a
non-delegable binding on a narrower scope also answers it). Still owed (#1545 review M1): the role's bindable scope kind (`system_only`, or a
data role bindable only at `Prefix`). `may_grant` does not check it yet.

### 3.10 Data-plane decision composition and the S3 action map

[ARCH] CP-021 verifies the original request and CP-018 evaluates applicable access policy; the kernel validates
endpoint/namespace/principal binding (MVP §9 L592). Both product identity/bucket restrictions and the mapped
Windows access check apply; an allow in one must not bypass a deny in the other (MVP §13 L987). Tenant plugins
cannot substitute an allow (MVP §13 L977); a plugin `Continue` means no additional veto (MKT §9 L412). Security
findings may add a scoped denial but cannot supply grants (MVP §12 L876). Materialized outputs require current
source-dependency and destination authorization (MVP §9 L607; MKT §8 L269). A writer lock never authorizes
bypassing WORM retention, ACLs or namespace ownership (MVP §7 L568). Cached delete permission is insufficient for a
protected version (MVP §7 L550).

| Layer | Content | Evaluated by | Can allow | Can deny | Tag |
|---|---|---|---|---|---|
| L0 | Endpoint → namespace; credential binding checks 1, 2 and 5 (§3.8); service assignment | kernel | precondition | yes | [ARCH] (MVP §6 L448; §12 L866) |
| L1 | Credential, principal and membership state (credential binding checks 3 and 4, §3.8); tenant/namespace not suspended | kernel | precondition | yes | [ARCH] (MVP §6 L464; ADMIN §2 L91) |
| L2 | Product policy: role bindings, namespace data roles, bucket policy; and credential restriction (credential binding check 6, §3.8) | the namespace's authorization provider (CP-018); (0.14) with none selected, the core `OwnerOnlyEvaluator` (§3.11.1); (0.27) check 6 is applied by nv-stx-lb before either is called, so no evaluator applies or widens it | yes | yes (explicit deny wins inside L2) | [ARCH] CP-018 product policy (ADMIN §1 L17); deny-overrides inside L2 [PROPOSED]; owner-only with no provider [PROPOSED] (operator directive, 3 November 2026); check 6 in nv-stx-lb, outside every evaluator [PROPOSED] (0.27; the kernel's "identity binding, capability ceilings", ADMIN §1 L17) |
| L3 | Windows descriptor access check (namespaces in Windows mode) | the authorization provider (CP-018); with none, no ACL applies and L2's owner-only rule alone decides | required when applicable | yes (ordered evaluation, §3.14) | [ARCH] (MVP §13 L977-L987) |
| L4 | Source-dependency set of derived outputs: L2/L3 allow on every source version | kernel + CP-018 | required | yes | [ARCH] (MVP §9 L607; MKT §6 L242) |
| L5 | Object state: processing release/quarantine (SEAM-16/05), retention and legal hold, writer lock (SEAM-06) | kernel | no | yes | [ARCH] (MKT §7 L259; MVP §7 L550, L568) |
| L6 | Additional denials: `put.admit`/`get.admit`/`mutation.admit` hooks, `AdditionalDenial` from SEAM-26 adapters | kernel collects | no | yes | [ARCH] (MKT §6 L196; NVI §3 L129) |
| L7 | Quota and admission (SEAM-21) | kernel | no | yes | [ARCH] (MVP §7 L504) |

`final = L0 ∧ L1 ∧ allow(L2) ∧ (allow(L3) ∨ L3 not applicable) ∧ allow(L4) ∧ ¬deny(L5) ∧ ¬deny(L6) ∧ ¬deny(L7)`
[PROPOSED formula; each conjunct ARCH as cited]. Deny-overrides is used only inside L2; it is not the Windows rule
[ARCH] (MVP §13 L981).

Where the layers sit in the request sequences [ARCH]: a PUT first authenticates, binds namespace/bucket, enforces
base ACL/lock rules and selects the binding generation (MKT §6 L230); a GET first resolves an exact immutable
version and enforces current core authorization plus processing-release rules (MKT §6 L241). `object.commit-check`
is core code only, immediately before the metadata commit, re-verifying receipts, current policy, quota, ACL,
lock/fence and protection state, with no plugin RPC or arbitrary code inside the TiKV transaction (MKT §6 L201).
`object.acl-changed` hooks fire after authoritative committed changes; core permissions change immediately and
asynchronous indexes never authorize access (MKT §6 L208). Random range reads are a separately requested
capability (MKT §6 L224). Core framing/authentication, ciphertext manipulation, key handling, EC writes and TiKV
commits stay with product providers, never tenant callbacks (MKT §6 L226). Ordinary after-commit consumers cannot
read quarantined content without a separate inspection grant (MKT §10 L501).

S3 operation → action(s) → Windows rights (`s3-rights-map.v1.json`; rights constants in §3.14) [ARCH: publish an
operation-to-rights mapping including GET/read-data, HEAD/read-attributes, LIST/list-directory, PUT/create-or-replace,
DELETE/delete or parent delete-child, security/ownership changes (MVP §13 L987); rows PROPOSED]:

| S3 operation (SEAM-07 ID) | AUZ action(s) | Windows right(s) on target |
|---|---|---|
| ListBuckets (1) | `s3:ListBuckets` (namespace) | n/a; only buckets the caller may list are returned [ARCH] (MVP §6 L450) |
| CreateBucket (2) / DeleteBucket (3) | `s3:CreateBucket` / `s3:DeleteBucket` | bucket root descriptor: n/a / `DELETE` |
| HeadBucket (4), GetBucketLocation (5), GetBucketVersioning (6) | `s3:ListBucket` / `s3:GetBucketVersioning` | `FILE_READ_ATTRIBUTES` on bucket root |
| PutBucketVersioning (7) | `s3:PutBucketVersioning` | n/a (product policy only) |
| ListObjectsV2/V1 (10, 11), ListObjectVersions (12) | `s3:ListBucket` / `s3:ListBucketVersions` | `FILE_LIST_DIRECTORY` on the listed folder; per-entry visibility OD-AUZ-11 |
| PutObject (20), CompleteMultipartUpload (33) | `s3:PutObject` | new key: `FILE_ADD_FILE` on parent folder; existing key: `FILE_WRITE_DATA` on object |
| GetObject (21) | `s3:GetObject` (`s3:GetObjectVersion` with `versionId`) | `FILE_READ_DATA` |
| HeadObject (22) | `s3:GetObject` | `FILE_READ_ATTRIBUTES` |
| DeleteObject (23), DeleteObjects (24, per key) | `s3:DeleteObject` / `s3:DeleteObjectVersion` | `DELETE` on object or `FILE_DELETE_CHILD` on parent |
| CopyObject (25), UploadPartCopy (32) | source `s3:GetObject` + destination `s3:PutObject`, evaluated separately, same namespace only [ARCH] (MVP §7 L528) | source `FILE_READ_DATA`; destination as PutObject |
| Get/Put/DeleteObjectTagging (26-28) | `s3:GetObjectTagging` / `s3:PutObjectTagging` / `s3:DeleteObjectTagging` | `FILE_READ_EA` / `FILE_WRITE_EA` |
| CreateMultipartUpload (30), UploadPart (31), AbortMultipartUpload (34), ListParts (35), ListMultipartUploads (36) | `s3:PutObject`, `s3:AbortMultipartUpload`, `s3:ListMultipartUploadParts`, `s3:ListBucketMultipartUploads` | create rights on parent; `FILE_LIST_DIRECTORY` for listings |
| Put/GetObjectLockConfiguration (40, 41) | `s3:PutBucketObjectLockConfiguration` / `s3:GetBucketObjectLockConfiguration` | n/a |
| Put/GetObjectRetention (42, 43) | `s3:PutObjectRetention` (+ `s3:BypassGovernanceRetention` with the signed header for GOVERNANCE reduction) / `s3:GetObjectRetention` | `FILE_WRITE_ATTRIBUTES` / `FILE_READ_ATTRIBUTES` [ARCH: bypass needs operation permission, `s3:BypassGovernanceRetention` and explicit valid header] (MVP §7 L544) |
| Put/GetObjectLegalHold (44, 45) | `s3:PutObjectLegalHold` / `s3:GetObjectLegalHold` | n/a; removal needs specifically authorized legal-hold management [ARCH] (MVP §7 L546) |
| Put/Get/DeleteBucketLifecycle (50, 51, 52), Put/GetBucketNotificationConfiguration (53, 54) | `s3:PutLifecycleConfiguration` (also for 52, delete), `s3:GetLifecycleConfiguration`, `s3:PutBucketNotification`, `s3:GetBucketNotification` | n/a; activates only an already tenant-installed handler [ARCH] (MVP §7 L530) |
| Writer-lock extension header / routes | `nvstx:WriterLockAcquire`, `nvstx:WriterLockRelease`, `nvstx:WriterLockBreak` | `FILE_WRITE_DATA` (acquire) [PROPOSED] |
| Create/RevokeDestinationGrant (56, 57; #1682, pilot) | `nvstx:CreateDestinationGrant` / `nvstx:RevokeDestinationGrant` on the bucket target; both are on `OWNER_BUCKET_ACTIONS` and owner-pinned in CP-018, so a bucket policy's `nvstx:*` or exact allow never grants them to another principal (§3.16) [PROPOSED] | n/a |
| `POST /v1/search` | `nvstx:Search` + per-result read check | `FILE_READ_ATTRIBUTES` per result [ARCH] recheck before results, counts, facets (MVP §7 L524) |
| Security descriptor get/replace, owner change, SACL | `nvstx:ReadSecurityDescriptor`, `nvstx:WriteSecurityDescriptor`, `nvstx:TakeOwnership`, `nvstx:ReadSacl` | `READ_CONTROL`, `WRITE_DAC`, `WRITE_OWNER`, `ACCESS_SYSTEM_SECURITY` |

COMPLIANCE-mode protection cannot be removed, shortened or bypassed by any role, CLI, administrator or break-glass
action; authorized extension is allowed [ARCH] (MVP §7 L545). AUZ registers no action that could express such a
bypass [PROPOSED].

### 3.11 AuthorizationEvaluator contract and kernel acceptance

[ARCH] CP-018 is the trusted product policy provider. (0.14) It is no longer mandatory: with no authorization provider
selected, the core decides owner-only and fails closed (§3.11.1; MVP §13 L977 as amended in this change on the
operator directive of 3 November 2026). Its typed decision is bound to principal, action,
namespace/object identity, source-dependency set and policy generation, and the kernel validates those bindings and
revocation/fencing at use (MVP §13 L977). Kernel admission accepts results only from the configured evaluator with
matching scope/generation (CPD §4 L158). The kernel matches current policy/principal/object context and performs
final grant enforcement; it does not duplicate Windows ACE interpretation (MVP §20 L1440, L1468). Such evaluators
remain in the TCB and require qualification (MVP §20 L1440); provider receipts alone never prove correct ACL
evaluation, and tenant approval grants no shared-process or unrestricted device access (MKT §3 L82). The plugin
framework must not create a second metadata commit path, key authority or authorization engine (MKT §3 L125); tenant
bucket plugins can request permitted work or further restrict an operation but cannot replace these authorities
or grant access the product denied (MKT §1 L35). Effective-rights and access-evaluation diagnostics do not
authorize later operations or reveal inaccessible principals/objects (ADMIN §9.2 L289; COV §6 L181).
`ProtocolAdapter`/`AuthorizationEvaluator` are proposed greenfield contracts (CHECK L155-L156).

```rust
// crates/nv-stx-auth/src/decision.rs
pub const AUTHZ_EVALUATOR_API: (u16, u16) = (1, 0);

pub trait AuthorizationEvaluator: Send + Sync {
    fn identity(&self) -> EvaluatorIdentity;               // package digest + instance generation (EXT)
    /// Which guard keys the decision will depend on, so the kernel can read them in one batch.
    fn plan(&self, req: &AuthzRequest) -> Result<GuardKeyPlan, AuthzError>;
    /// Pure function of (request, snapshot). No I/O: PolicySnapshot was read by the kernel through CP-019,
    /// scoped to req.scope (SEAM-14 INV-AUZ-20).
    fn evaluate(&self, req: &AuthzRequest, snap: &PolicySnapshot) -> Result<AuthzDecision, AuthzError>;
    /// LIST/search: visibility for up to 1,000 candidates under one decision context.
    fn evaluate_visibility(&self, req: &AuthzBatchRequest, snap: &PolicySnapshot)
        -> Result<Vec<Visibility>, AuthzError>;
    /// ADMIN §9.2 L289 effective-rights inspection (current decision only, not simulation).
    fn effective_rights(&self, req: &AuthzRequest, snap: &PolicySnapshot) -> Result<EffectiveRights, AuthzError>;
}

pub struct AuthzRequest {
    pub scope: NamespaceScope,                  // or management target chain (VerifiedTarget) for mgmt actions
    pub principal: PrincipalView,               // PrincipalContext + groups valid now + SID token (Windows mode)
    pub action: ActionId,
    pub target: AuthzTarget,                    // Bucket | Object(ObjectVersionIdentity) | Prefix | Mgmt(VerifiedTarget)
    pub source_dependencies: Vec<ObjectVersionIdentity>,   // derived outputs (≤ 64; larger sets via lineage ref)
    pub request_facts: RequestFacts,            // signed headers present (bypass header), transport, assurance
    pub now: TrustedInstant,
}

pub struct AuthzDecision {
    pub effect: DecisionEffect,                 // Allow | Deny(DenyReason) | StepUp(u8) | Refresh(RefreshReason)
    pub binding: DecisionBinding,
    pub obligations: Vec<Obligation>,           // AuditSuccess | AuditFailure (SACL) | RangeLimit(ByteRange)
}

pub struct DecisionBinding {
    pub evaluator: EvaluatorIdentity,
    pub principal: PrincipalId,
    pub action: ActionId,
    pub target_digest: [u8; 32],                // SHA-256 of DM-CBE(target)
    pub source_dependency_digest: [u8; 32],     // SHA-256 of DM-CBE(sorted source set); zero set ⇒ fixed constant
    pub policy_generation: PolicyGeneration,    // namespace root (DM)
    pub guards: PolicyGuardSet,                 // (key, generation) pairs read, sorted
}
```

Kernel acceptance (`nv-stx-kernel::authority::accept`) [PROPOSED; each step implements an ARCH rule above]:

1. `binding.evaluator` equals the evaluator configured by the namespace's product-provider profile at its current
   generation (MVP §6 key layout "Product-provider profile").
2. `principal`, `action`, `target_digest`, `source_dependency_digest` equal the kernel's own request values.
3. Every `(key, generation)` in `guards` equals the value read at the request's read timestamp; at publication the
   same set is re-checked inside the commit under the G2 guard (SEAM-05 OD-IO-05).
   (0.14) `binding.policy_generation` equals the namespace's current `PolicyGeneration` at the read timestamp. This
   fences a provider swap (§3.11.2) even for a first-code binding that carries no guard set.
4. `effect == Allow` and all obligations are executable (audit sink available when `AuditSuccess` is mandatory).
5. Layers L0, L1, L5, L6, L7 evaluated by the kernel itself.

[PROPOSED] `Refresh` means the evaluator needs a fresher descriptor generation (§3.14); the kernel re-reads and re-evaluates
once, then fails with retryable `AUZ_POLICY_CHANGED`.

[PROPOSED] (0.14) **The trait is the authorization-provider contract** (operator directive, 3 November 2026: "object
and bucket policies are plugins too, every plugin can be swapped in and out, and core runs with zero plugins";
earlier the same day: "object ACL's are a plugin as well").
- `AuthorizationEvaluator` is SEAM-16 family `nv-stx.authz.v1`. It evaluates L2 (role bindings, namespace data
  roles, bucket policy) and L3 (descriptors and ACLs). (0.27) The credential restriction is not the evaluator's:
  credential binding check 6 is applied before it is called (§3.8).
- It is implemented by a provider package admitted through SEAM-16, never by core. CP-018 is the product's provider.
- Core implements only the zero-provider evaluator of §3.11.1, and parses no bucket policy, ACL or descriptor.
- First code (`crates/nv-stx-auth/src/decision.rs`): `identity` and `evaluate` are required. `plan`,
  `evaluate_visibility` and `effective_rights` are added at their stages as default methods that refuse with
  `AuthzError::Unsupported`. `evaluate` is synchronous and pure.
- `AuthzRequest` and `PolicySnapshot` start with the fields the S3 data path reads at nv-stx-lb:
  - `AuthzRequest`: scope, principal, action, target;
  - `PolicySnapshot`: the scope and bucket it was read for, the policy generation, the bucket owner (SEAM-03 0.18
    `PolicyStateAnswer.bucket_owner`), the bucket-policy document as opaque bytes with its generation, and the
    principal's namespace membership;
  - the other fields above are added with their consumers.
- nv-stx-lb calls it after SigV4 and `ReadPolicyState`, and before it mints the capability and dispatches
  (SEAM-08 INV-RPC-29).
- Kernel acceptance step 1 reads "the provider the namespace's product-provider profile selects at its current
  generation, or, when it selects none, the `OwnerOnlyEvaluator` identity `core.owner-only/1`".

(0.26) [PROPOSED] **Kernel acceptance as built** (WP-D0-16 P5-3d-3a, lane nv-stx8; nv-stx7's rulings of 5 November
2026; code `nv-stx-kernel::authority::accept`).
- **The guard set exists in code.** `PolicySnapshot.guards` and `DecisionBinding.guards` exist. The owner-only
  evaluator (§3.11.1) binds exactly the pairs it consumed: `NsPolicy{stripe}`, `PrincipalMirror(p)`, `TenantMirror`,
  and `BucketPolicy(b)` for a bucketed target.
- **`accept_decision(&S3AuthorityInput, snapshot guards, target, action, decision)`** runs steps 2-4 above in order,
  and the first failure refuses with nothing accepted:
  - `NotAllowed`, the evaluator's deny, rendered `AUZ_DENIED`;
  - `PrincipalMismatch`, `PolicyGenerationMismatch`, `TargetMismatch` (the digest is recomputed from the input's scope
    and the target, never taken from the binding; or another action), `GuardNotRead` (a bound pair not in the snapshot
    at that generation) and `CredentialGenerationMismatch` (the snapshot's `Credential(c)` at another generation than
    the verified one, in either direction), all rendered `AUZ_POLICY_CHANGED`;
  - `Malformed`, rendered `ERR_INTERNAL`.

  It takes the bound input (§3.8 K-AUTH), never an authority: a test authority holds no credential (a `compile_fail`
  doctest).
- **What it binds.** It then binds `decision.binding.guards ∪ {Credential(c) at the verified generation}`, encodes the
  set as DM-CBE and computes `guard_digest` (§3.12) once.
- **`AcceptedDecision` is sealed:** private fields, no `Clone` and no product constructor (`compile_fail` doctests),
  accessors only. Among them is `guard_bytes()`, the exact bytes `guard_digest` hashed. The dev-only
  `AcceptedDecision::for_test` is sealed behind `nv-stx-kernel/test-doubles` (SEAM-01 0.78 §3.5).
- **The issuer takes the acceptance.** `capability::issue()` (§3.15 "Issuer") takes an `IssueRequest` that holds the
  `AcceptedDecision` and the `AuthenticatedNamespaceAuthority` the context was minted from; it cannot be built without
  the authority. It takes the set and the digest only from the acceptance. Before K1-K8 it refuses
  `AUZ_CAPABILITY_INVALID`, with nothing minted, when the acceptance's principal is not the authority's, its principal
  or namespace is not the context's, or its target digest differs from the one recomputed from the context's bucket
  and key. Owed to P5-3d-3b, where the issuer first runs: that check does not compare the policy generation, because
  `AcceptedDecision` carries none; 3b carries it and compares it, or states why the authority's own generation
  (which `accept_decision` already matched) suffices.
- **The authority takes the acceptance** (§3.8 K-AUTH "One way out"). `from_s3(&S3AuthorityInput, &AcceptedDecision)`
  exists only with the kernel feature `capabilities` and refuses `DecisionMismatch` unless the acceptance's principal
  and namespace scope are the input's, so no authority exists without the kernel's acceptance of the same request.
- **nv-stx-lb's order:**
  1. `verify`;
  2. `ReadPolicyState` #1 (the bucket ID only), then the stripe, then #2 naming exactly the five keys. A bucket ID or
     namespace authority view that changed between them is `AUZ_POLICY_CHANGED`, with one retry in total redoing both
     reads (at most 4 calls, 2 on the happy path);
  3. the `Credential(c)` generation equals the evidence's, else `AUZ_POLICY_CHANGED`;
  4. credential binding check 6 (§3.8);
  5. `bind`;
  6. the snapshot of #2's `Present` pairs;
  7. evaluate;
  8. `accept_decision`;
  9. `from_s3` with the bound input and that acceptance.

  3a calls no issuer (SEAM-07 0.7's pipeline note); P5-3d-3b wires it.

#### 3.11.1 Zero-provider owner-only evaluator (0.14)

[PROPOSED] (operator directive D38, 3 November 2026; XO ruling D38.1 (14:2x) under it; INV-AUZ-62, CT-AUZ-64). When a namespace's product-provider profile selects no authorization
provider, the kernel and nv-stx-lb use `OwnerOnlyEvaluator`. It is the core's only evaluator. It is private by
default and fails closed.

1. **Snapshot binding.** The snapshot must be the one read for this request.
   - Its scope must equal the request's.
   - Its membership fact must name the request's principal (`namespace_member: Option<PrincipalId>`).
   - For a bucket or object target, its bucket must equal the target's bucket.

   Otherwise deny. A snapshot read for another bucket never lends its owner, and one read for another principal
   never lends its membership.
2. **Bucket and object actions.** An action on a bucket or object target is allowed iff all three hold:
   - the principal is a namespace member (rule 1);
   - the action is on the closed owner list for that target kind: `OWNER_BUCKET_ACTIONS` (the bucket rows of the
     §3.10 S3 action map, plus `s3:ListBuckets` per candidate) on a `Bucket` target, or `OWNER_OBJECT_ACTIONS`
     (the object rows) on an `Object` target;
   - the principal equals the bucket owner in the snapshot.

   A bucket action on an object target, an object action on a bucket target, and an absent owner all deny. Some
   actions are on neither list, so only a provider can grant them: `s3:BypassGovernanceRetention`, the writer-lock
   actions, the security-descriptor actions and any unregistered action.

   **Object Lock** (`OBJECT_LOCK_ACTIONS`: put/get object retention, put/get object legal hold, put/get bucket
   Object Lock configuration) belongs to the versioning/lock provider (operator answer 13:3x, 3 November 2026; the
   XO's whole-set reading). With no such provider:
   - the request pipeline answers those APIs, Object Lock request headers and a lock-enabled `CreateBucket` with 501
     `ERR_FEATURE_NOT_INSTALLED`, before authorization (SEAM-07's rendering; its text follows in SEAM-07);
   - `OwnerOnlyEvaluator` never allows them, and denies them if asked.
3. **Namespace actions** (OD-AUZ-30, closed by XO ruling D38.1 under operator directive D38).
   - `s3:ListBuckets` is evaluated per candidate bucket (target `Bucket`) and allows only the caller's own buckets.
     The caller returns only allowed entries; the evaluator never lists.
   - At namespace scope only the namespace owner may act: its tenant root principal, `PolicySnapshot.namespace_owner`.
     It is allowed `s3:CreateBucket` (target `Namespace`) and becomes the bucket's owner. An absent namespace owner
     denies.
   - Every other namespace action, and every other principal, is denied.
4. **Everything else denies:** management actions (decided by the management path, §3.20) and unknown actions.
5. **Nothing else grants.** The bucket-policy document, role bindings, namespace data roles and ACLs in the
   snapshot grant nothing: core never parses them. With zero providers, administrators keep their management rights
   but reach no other principal's bucket data.
6. **Concealment.** The evaluator's `DenyReason`s (`NotOwner`, `OwnerUnknown`, `SnapshotMismatch`, `NotMember`,
   `ActionNotPermitted`) are diagnostics, never shown to the caller. The request pipeline renders every deny, and
   for S3 that follows SEAM-07 OD-S3-22 (its default: an absent bucket answers 404, an existing one 403). The
   evaluator adds no distinction OD-S3-22 does not already make.
7. **Not an allow-all** (INV-AUZ-48 holds), and **one engine per namespace**: the selected provider, or else this
   evaluator, never both (INV-AUZ-53).
8. **Only an explicit none selects it; a selected provider never falls back to it** (`decision::choose_evaluator`,
   `resolve_evaluator`).
   - Owner-only applies only when the namespace's product-provider profile persists an explicit `Selection::None`
     for the authorization provider (SEAM-02 INV-DM-14, explicit `none`).
   - A missing selection field denies with `AUZ_EVALUATOR_UNAVAILABLE` (503). An undecodable one denies with its
     DM refusal. Neither is read as "no provider".
   - A selected provider that is missing, failed or not admitted on the host, or that answers
     `AuthzError::Unavailable`, denies with `AUZ_EVALUATOR_UNAVAILABLE` (503). The request is never retried
     through `OwnerOnlyEvaluator`.
   - An lb decision cache keyed by evaluator identity never serves an owner-only decision to a namespace whose
     profile names a provider.
9. **Inputs and outputs** (nv-stx8's review of #539).
   - nv-stx-lb sets `PolicySnapshot.namespace_member` to the request's principal only when the C2
     `CredentialAnswer`'s namespace check against the endpoint's namespace passed (§3.8 credential binding). It
     takes `bucket_owner` from SEAM-03 0.18 `PolicyStateAnswer.bucket_owner`, and `namespace_owner` from SEAM-03 0.18
     `PolicyStateAnswer.namespace_owner` (field 5): the tenant root (§3.3) as mirrored into the namespace, cached
     under `TenantMirror(ns)`. Until it is served, `CreateBucket` denies.
   - Node authority never reaches this evaluator. Node-maintenance, bootstrap and recovery sessions carry their own
     audiences and are refused at L0/L1 before any data-plane evaluation (INV-AUZ-13). The evaluator's own
     membership check (rule 1) is a second fence, not the first.
   - The evaluator only decides. Whether a missing bucket is answered `NoSuchBucket` or `AccessDenied` is SEAM-07's
     rendering choice, made by the request pipeline, not here.
10. **(0.27) No restriction of its own.** `OwnerOnlyEvaluator` applies no credential restriction. Credential binding
    check 6 (§3.8) has already refused every request outside it, so the owner rules above only narrow further.

**Read decision cache (1.0, #1032)** [PROPOSED]. nv-stx-lb may decide GetObject and HeadObject from a cached
ReadPolicyState answer. TTL 2 s; at most 1,024 slots, keyed on endpoint id and generation, credential id and
generation, and bucket name; one answer per policy stripe. This is sound because their ResolveRead rechecks the
decision's policy generation and every guard pair in the snapshot it resolves from (SEAM-03 §3.16 item (f),
AUZ_POLICY_CHANGED, fail closed). On AUZ_POLICY_CHANGED, or on any refusal decided from a cached answer, the lb drops
the slot and runs authz once more, uncached; only that fresh decision may refuse. No other operation reads the cache.
INV-AUZ-29.

[PROPOSED] (1.0, D37 item C (b) step 2) PutObject also reads the cache. That is sound because storage step 6 rereads the
PUT `Dispatch`'s carried guard pairs and compares its policy generation, in the snapshot it admits the `Dispatch` from
(§3.15 "Holder step 6, in order" items 2-4; nv-stx-storage since #1159). A moved pair or generation is
`AUZ_STALE_GENERATION` (`STALE_GENERATION`), before `Accepted`, so no body byte has been read and no `100 Continue` sent.
- On that refusal of a PUT decided from a cached answer, the lb drops the bucket's slots and runs authz once more,
  uncached. A cache miss still takes §3.12's hinted #2.
- The lb relays the PUT again only if that fresh decision allows, and only once. A second stale refusal is the answer.
- A stale refusal after `Accepted` (the publication re-run) is never re-decided.
- Freshness never rests on the lb's cache, so the same holds for two lbs and across an lb restart: storage checks every
  PUT's guards against TiKV.
- A revoke landing after step 6, mid-body, is caught only by G2 at publication (SEAM-05; CP-019's `PolicyGuards`
  guard is owed), as before this cache.

#### 3.11.2 Swapping providers (0.14)

[PROPOSED] (INV-AUZ-63, CT-AUZ-65).
- A change to a namespace's product-provider profile that selects another authorization provider, or none,
  advances the namespace's `PolicyGeneration` in the same transaction.
- Every decision, cache entry and scoped capability bound to the old generation is then refused, at kernel
  acceptance step 3 and storage's capability re-check, with no wire change.
- An lb decision cache keys on the whole `DecisionBinding`: evaluator identity, principal, action, target digest
  and policy generation, plus the guard set once decisions carry one. A key without the principal would serve one
  principal's allow to another.
- The profile record and its writer are SEAM-03's and SEAM-16's (DEV-1). Until the writer exists, this rule has no
  enforcement point, and CT-AUZ-65 is staged for DEV-1.

### 3.12 Policy generations and guard keys

[ARCH] Authorization and conditional-write validation participate in a shared locking or compare-and-swap guard with
concurrent policy/head updates; a generation read in a snapshot-isolated transaction is insufficient; coordination
is scoped narrowly, accounts for inherited policy changes and is benchmarked rather than serializing every write on
one key; revocation-versus-publication races are tested (MVP §6 L498). The database is authoritative for
authorization state; stale authorization is never served from an unvalidated cache; on quorum loss, reads requiring
fresh authorization fail unless validity holds under an explicit lease policy (MVP §6 L500).

[PROPOSED] Guard key kinds (logical; MD encodes bytes and supplies the conflict mechanism from the TiKV facilities
qualified in M0; this seam assumes no specific TiKV lock API). A SEAM-03 transaction carries exactly one scope, and
administrative-domain and namespace-domain writes are never atomic together [ARCH] (SEAM-03 §3.3, citing
FUTURE-AI-DATA-CENTER-PLAN §6 L91; MVP §6 L387). Every guard used by a data-plane decision or a namespace
publication is therefore namespace-local; the administrative-domain kinds are read only by management requests
evaluated inside administrative-domain transactions, and reach data decisions through a namespace mirror:

| Guard kind | Logical key | SEAM-03 key | Bumped by | Read by |
|---|---|---|---|---|
| `NsPolicy(ns, stripe)` | `stripe ∈ 0..K`, K = S = 16 (OD-MD-07) | namespace `0x05` PolicyStripe, `scope_kind` `0x01` | namespace role bindings, namespace data roles, memberships, namespace identity mappings, namespace realm settings. One change writes all K stripes with the same new generation | every data request; publication reads stripe `h(bucket_id ‖ key) mod K` (SEAM-03 §3.8 stripe function) |
| `BucketPolicy(ns, bucket)` | one logical generation per bucket | namespace `0x05` PolicyStripe, `scope_kind` `0x02`, `scope_id` = `bucket_id`, in S physical stripes | bucket policy, bucket/prefix bindings, bucket root descriptor; (0.26) a bucket owner change, so the owner-only decision on an owner is current at G2 (§13 request to SEAM-03 and CP-023) | bucket-scoped requests |
| `Folder(ns, bucket, prefix)` | one per explicit folder security record | namespace `0x40` FolderSecurity record of that exact prefix | folder descriptor change (and its inheritance generation) | requests under that prefix (Windows mode) |
| `ObjectSecurity` | the version record's descriptor reference | the `0x10`/`0x11` head and version records, covered by the head guard | object descriptor change | object requests (already read with the head) |
| `Credential(c)` | `CredentialGeneration` | namespace `0x08` S3Credential record | disable, revoke, expiry change (an administrative change of the configured expiry; (0.25) recording `Expired` because the configured expiry passed is not one, while namespace deletion's move to `Expired` (§3.23) is a withdrawal and advances it, §3.8) | requests using `c`; (0.25) bound at the generation the request's evidence carries, and re-read by SEAM-05 G2 at publication (§3.8) |
| `PrincipalMirror(ns, p)` | mirror of `PrincipalStateGeneration` in `ns` | namespace `0x05` PolicyStripe, `scope_kind` `0x03`, `scope_id` = `principal_id` (SEAM-03 OD-MD-24 (a)) | step 2 of a principal suspend, delete or reactivate, in every namespace where `p` holds a membership | data requests and publications by `p` in `ns` |
| `TenantMirror(ns)` | mirror of the tenant policy generation in `ns` | namespace `0x05` PolicyStripe, `scope_kind` `0x04` (OD-MD-24 (a)) | step 2 of a tenant suspension or reactivation, or (0.14) of a tenant-root change (§3.3 tenant root), in every namespace of the tenant | every data request and publication in `ns` |
| `SystemMirror(ns)` | mirror of the system policy generation in `ns` | namespace `0x05` PolicyStripe, `scope_kind` `0x05` (OD-MD-24 (a)) | reserved: no v1 system-scope change affects a data decision, because system roles carry no data rights (§3.9) | - |
| `Principal(p)` | `PrincipalStateGeneration` | administrative `0x04` Principal record | suspend, delete, reactivate (step 1) | management requests by `p`, in administrative-domain transactions |
| `Tenant(t)` | tenant policy generation | administrative, tenant scope (SEAM-03 OD-MD-24) | tenant bindings, tenant suspension (step 1) | management requests in `t` |
| `System` | system policy generation | administrative, system scope (SEAM-03 OD-MD-24) | system bindings | management requests at system scope |

[PROPOSED] Cross-domain changes use the SEAM-03 §3.13 two-step fenced pattern (SEAM-03 OD-MD-24 (a), whose default
this seam shares): step 1 commits the administrative change and its `Principal`/`Tenant` generation together with a
fenced pending-propagation state (as the `Issued` state of SEAM-03 §3.13); step 2 writes the new generation into
the mirror of each affected namespace, one fenced namespace transaction per namespace, and the administrative record
leaves the pending state only after every namespace commit is observed. The change takes effect in a namespace when its mirror commits, so a
publication that committed earlier in that namespace stands, and one that commits later conflicts on the mirror
key (INV-AUZ-28). The management operation that suspended or deleted the principal or tenant reports success only
after every mirror has committed, within the revocation deadline of §3.18; a longer fan-out runs as a SEAM-17
operation with progress; management sessions of a suspended principal already fail at step 1, because token use
checks the administrative principal state (§3.7).

[PROPOSED] `PolicyGeneration` (DM) in the `RequestContext` is the `NsPolicy` generation value (all stripes carry it).
`PolicyGuardSet` digest = first 16 bytes of SHA-256(DM-CBE(sorted guard pairs)); it travels in capabilities (§3.15).
[PROPOSED] (0.4) The two types and their DM-CBE bytes are SEAM-02 §3.13b's, declared in `nv-stx-types` and
re-exported by `nv-stx-auth::guard` (SEAM-03 OD-MD-25 (a), closed): one `PolicyGuardKey` variant code per kind of the
table above (`NsPolicy` `0x0001` … `System` `0x000A`), with no namespace in the key (the decision or transaction
carries the scope) and no code for `ObjectSecurity`, which the head guard covers; a set holds one generation per key.
The digest above is computed over `PolicyGuardSet`'s DM-CBE bytes.
Inherited changes: a folder change bumps `Folder(prefix)` only; descendants depend on it because their decisions
list every explicit ancestor folder guard they used (§3.14). K (= SEAM-03's S), stripe hashing and lock mode are
SEAM-03 OD-MD-07 (S = 16, benchmarked with CP-019), which owns the decision OD-AUZ-06 depends on; the
administrative-domain mirrors are SEAM-03 OD-MD-24.

[PROPOSED] (0.6) Absent guard keys are **OD-AUZ-28**: SEAM-03 §3.16 `ReadPolicyState` answers `GuardRead::Absent` for a
requested key that has no record, and a decision must not let the later creation of that record slip past an
in-flight publication (MVP §6 L498). Under the recommended default (b), no guard is ever bound absent.
- Every non-folder kind a data decision binds exists by construction. A mirror is created at its current administrative
  generation, never at 1, so `Absent` on those kinds is a failed read and the request is denied.
- Creating or deleting a `Folder` record bumps the guard of its nearest explicit ancestor folder, or `BucketPolicy`
  when there is none, so every decision under it conflicts. `Absent` on a `Folder` key only means "no record at that
  prefix". It is not bound and is never folded into a `PolicyGuardSet`, whose generations stay non-zero
  (SEAM-02 §3.13b).

(0.26) [PROPOSED] **Owner-only coverage and the set's namespace** (WP-D0-16 P5-3d-3a; nv-stx7's rulings of 5 November
2026).
- **Coverage.** An S3 data decision under the owner-only evaluator (§3.11.1) is accepted on the five pairs
  `NsPolicy{stripe}`, `PrincipalMirror(p)`, `TenantMirror` and, for a bucketed target, `BucketPolicy(b)`, which the
  evaluator binds, plus `Credential(c)` at the verified generation, which the kernel's acceptance adds (§3.11 "Kernel
  acceptance as built").
- **The guard set carries no namespace.** It is read only in the decision's namespace, so a key of another namespace
  reads `Absent` there.
  - At the lb's decision read, an `Absent` non-folder guard is a failed read and denies (OD-AUZ-28 (b)).
  - At the holder's step-6 re-check (§3.15 "Guard-set carriage"), a key with no record in the envelope's namespace is
    "not current" instead.

### 3.13 Bucket policy (`B/policy`)

[ARCH] Users configure bucket policies (ADMIN §2 L82); management `B/policy` is the bucket policy resource (ADMIN §4
L147). A future feature adds standard S3 bucket policy APIs and supported S3 policy conditions for attribute-based
governance (FF-010: COV §6 L172; FUTURE-FEATURES FF-010 L112-L114). [PROPOSED in SEAM-07 §3.8] In the MVP, S3
`?policy` is answered `501 NotImplemented` and management is canonical. [PROPOSED] Grammar v1
(`bucket-policy.v1.json`), designed so that an FF-010 S3-policy adapter can translate its supported subset into
these statements without changing evaluation (OD-AUZ-08):

```json
{
  "version": "nv-stx-bucket-policy/1",
  "statements": [
    { "sid": "team-read", "effect": "allow",
      "principals": [{"principal": "pr_0d6x3k9qv1n4h8t2r7m5w0yb6c"}, {"group": "gr_07a1..."}],
      "actions": ["s3:GetObject", "s3:ListBucket"],
      "resources": [{"prefix": "reports/"}, {"key": "index.html"}],
      "conditions": {"not_after": "1798761600000"} }
  ]
}
```

| Rule | Value |
|---|---|
| Principals | `principal` or `group` IDs resolving inside the namespace's tenant; members only; no `*`, no anonymous (SEAM-07 OD-S3-07) |
| Actions | `s3:*` and `nvstx:*` data actions from the registry; management actions are rejected |
| Resources | exact `key` or `prefix` within this bucket (byte-exact, DM rules); no wildcards beyond prefix |
| Conditions | `not_before`, `not_after` (decimal ms strings, DM generation/number rules) |
| Limits | ≤ 100 statements, ≤ 20 KiB canonical JSON, ≤ 64 principals and ≤ 64 resources per statement |
| Evaluation | inside L2: any matching `deny` ⇒ deny; else any matching `allow` ⇒ allow; else no effect (role bindings may still allow) |
| Unknown field / unknown action | reject the whole document |
| Change | bumps `BucketPolicy(ns, bucket)`; PATCH requires `If-Match` revision (ADMIN §3 L100) |
| Who evaluates (0.14) | the namespace's authorization provider (§3.11; CP-018 is the product's) using this grammar as its input format. The document is metadata that SEAM-03 stores and `ReadPolicyState` carries as opaque bytes. With no provider, the core neither parses nor evaluates it, and it grants nothing (§3.11.1). Full grammar validation is the provider's; core checks only the size bound and media type on write [PROPOSED] (operator directive, 3 November 2026) |

### 3.14 CP-018 security-descriptor, SID-mapping and inheritance schema

[ARCH] CP-018 owns descriptor interpretation, inheritance and SID/identity mapping (MVP §13 L977). A
namespace-private descriptor service separate from S3 grant ACLs and XFS permissions stores owner and group SIDs,
ordered DACLs and SACLs, access masks, inheritance/protection flags, descriptor versions and a lossless
serialization, with SDDL import/export and a native API (MVP §13 L979). The approved identity provider maps S3
principals to SID/group tokens within the namespace's identity realm with explicit validity periods; no grant or
inheritance crosses a namespace (MVP §13 L979; MVP §6 L452). Access checking is ordered, preserves explicit and
inherited ACE order and the null-versus-empty DACL distinction (MVP §13 L981). Object/container inheritance,
inherit-only, no-propagate, protected inheritance, generic mapping and creator-owner substitution are supported;
inheritance materializes entries in the child; traversal, delete-child, ownership and security modification are
distinct; audit inheritance applies (MVP §13 L983). Folder security records are explicit; `a`, `a/` and `a/b` are
distinct; the folder descriptor is a separate entity (MVP §13 L985). Large inherited changes use descriptor
generations and durable propagation jobs; a stale cached allow never survives because a job has not reached the
object (MVP §13 L989). Unsupported forms are rejected losslessly, never stripped (MVP §13 L991). Folder record key:
`(tenant-id, namespace-id, bucket-id, exact-prefix)` and scoped descriptor ID → SID/ACE data, inheritance state and
policy generation (MVP §6 L479). [PROPOSED; seam-programme ownership split, OD-AUZ-17] AUZ owns the CP-018
descriptor, folder-record and SID-mapping logical schemas; MD owns the record family's key bytes and storage.

[PROPOSED] Canonical lossless form: the MS-DTYP self-relative `SECURITY_DESCRIPTOR` (revision 1, `SE_SELF_RELATIVE`
set) byte string; the parsed structure is an index over it. SDDL (MS-DTYP §2.5.1) is an import/export text form;
round-trips that would change bytes are reported, never applied silently.

```rust
// crates/nv-stx-auth/src/windows/  (types and codecs; evaluation lives in providers/cp-018-authz)
// (0.23) Fields are private and read through accessors, so no value disagrees with the bytes it came from.
pub struct Sid { revision: u8 /* =1 */, authority: [u8; 6], sub: [u32; 15], sub_count: u8 /* 0..=15 */ }
pub struct Ace { ace_type: u8, flags: u8, mask: u32, sid: Sid }  // types 0x00-0x02 only: the body is the mask and SID
pub struct Acl { revision: u8 /* 2 */, aces: Vec<Ace> }                    // order preserved exactly
pub struct SecurityDescriptor {
    control: u16,
    owner: Option<Sid>, group: Option<Sid>,
    dacl: Option<Acl>,   // None = null DACL; Some(empty) = empty DACL (only the owner's implicit rights, 0.23)
    sacl: Option<Acl>,
    canonical: Box<[u8]>,                        // the accepted self-relative bytes, ≤ 64 KiB
}
pub struct DescriptorRecord {                    // security-descriptor.v1.json
    pub descriptor_id: DescriptorId, pub owner: NamespaceScope, pub generation: DescriptorGeneration,
    pub sd: SecurityDescriptor, pub digest: [u8; 32] /* SHA-256(canonical), namespace-private dedup index */,
}
pub struct FolderSecurityRecord {                // folder-security.v1.json, key (tenant, ns, bucket, exact prefix)
    pub prefix: FolderPrefix, pub descriptor: DescriptorId, pub descriptor_generation: DescriptorGeneration,
    pub nearest_explicit_ancestor: Option<FolderPrefix>,
    pub inherited_from: Vec<(FolderPrefix, DescriptorGeneration)>, pub guard_generation: u64,
}
pub struct ObjectSecurityRef {                   // stored with the version record (MD)
    pub descriptor: DescriptorId, pub protected: bool,
    pub materialized_from: Vec<(FolderPrefix, DescriptorGeneration)>,
}
pub struct IdentityMapping {                     // identity-mapping.v1.json, namespace SID realm; key (tenant, ns, subject_kind, subject_id), SID lookup row (0xFF, sid): SEAM-03 §3.4.4 0x07
    pub subject: MappingSubject,                 // Principal(PrincipalId) | Group(GroupId)
    pub sid: Sid, pub valid_from_ms: u64, pub valid_until_ms: Option<u64>,
    pub provenance: MappingProvenance,           // Admin(PrincipalId) | ClaimRule(rule) | Directory(provider instance)
    pub generation: u64,
}
```

Binary form (0.23) [PROPOSED; following MS-DTYP §2.4 as read, qualify against the reference Windows environment,
DEV-3 §9 Q10]. `SecurityDescriptor::from_self_relative(bytes)` accepts a descriptor only when every rule below holds,
and otherwise fails `AUZ_DESCRIPTOR_UNSUPPORTED` with a typed reason. It constructs nothing and leaves the caller's
bytes untouched. One code covers malformed bytes too (§6):
- **Header (20 bytes):** `Revision` 1, `Sbz1` 0, `Control` with `SE_SELF_RELATIVE` set and no bit outside the seven of
  the control-bit row below. The four offsets follow, in the order owner, group, SACL, DACL. The total is ≤ 65,536
  bytes.
- **Present flags:** `SE_DACL_PRESENT` clear with a non-zero DACL offset is refused, and so is `SE_DACL_PROTECTED` or
  `SE_DACL_AUTO_INHERITED` set without `SE_DACL_PRESENT`. The same holds for the SACL bits.
- **Null versus empty DACL:** `SE_DACL_PRESENT` set with offset 0, and `SE_DACL_PRESENT` clear, are both a null DACL
  (`dacl == None`). A present ACL with no ACEs is an empty DACL. The canonical bytes keep which encoding was used.
  The owner and group may be absent (offset 0).
- **Layout:** each present component starts at a 4-byte-aligned offset ≥ 20. No two components overlap, and with the
  header they cover the buffer exactly: no gap and no trailing byte. Any component order is accepted.
- **ACL:** `AclRevision` 2 (revision 4, which exists for object ACEs, is refused), `Sbz1` 0, `Sbz2` 0, and `AclSize` =
  8 + the sum of the ACE sizes (no slack), holding exactly `AceCount` ACEs.
- **ACE:** `AceSize` = 8 + the SID's size. `AceFlags` has no bit outside the seven of the ACE-flags row. A DACL holds
  only types 0x00 and 0x01, and a SACL only type 0x02. Every other placement or type is refused (rows below).
- **SID:** `Revision` 1, `SubAuthorityCount` ≤ 15, a 6-byte big-endian authority, then little-endian sub-authorities.
- **Canonical bytes:** `canonical` is the accepted input byte for byte, and the parsed fields are an index over it.

`SecurityDescriptor::encode(control, owner, group, sacl, dacl)` builds a descriptor in one layout: header, SACL, DACL,
owner, group, each immediately after the previous one. That is the order the open-source impacket 0.12.0
`SR_SECURITY_DESCRIPTOR.getData` writes; nothing here is a statement about Windows. `encode` refuses anything
`from_self_relative` would refuse, and its output re-parses. A descriptor accepted in another component order keeps its
own bytes. Re-encoding its parts gives different bytes, and SDDL import reports that, never applies it silently.

Constants supported (Microsoft MS-DTYP values; support matrix [PROPOSED]):

| Item | Value | M1 subset | M2 full |
|---|---|---|---|
| `ACCESS_ALLOWED_ACE_TYPE`, `ACCESS_DENIED_ACE_TYPE` | 0x00, 0x01 | evaluate | evaluate |
| `SYSTEM_AUDIT_ACE_TYPE` | 0x02 | store and inherit; audit emission | full SACL auditing [ARCH] (MVP §13 L991) |
| Object ACE types 0x05-0x08 | - | reject `AUZ_DESCRIPTOR_UNSUPPORTED` | reject unless qualified |
| Callback (conditional) ACEs 0x09-0x10 | - | reject | applicable conditional ACEs qualified [ARCH] (MVP §13 L991) |
| `SYSTEM_MANDATORY_LABEL_ACE_TYPE` 0x11 (integrity) | - | reject | qualified [ARCH] (MVP §13 L991) |
| Any other ACE type (0x03, 0x04, 0x12, 0x13, ≥ 0x14) | - | reject `AUZ_DESCRIPTOR_UNSUPPORTED` | reject unless qualified [ARCH lossless rejection] (MVP §13 L991) |
| ACE flags | `OBJECT_INHERIT` 0x01, `CONTAINER_INHERIT` 0x02, `NO_PROPAGATE_INHERIT` 0x04, `INHERIT_ONLY` 0x08, `INHERITED` 0x10, `SUCCESSFUL_ACCESS` 0x40, `FAILED_ACCESS` 0x80 | all | all |
| Control bits | `SE_DACL_PRESENT` 0x0004, `SE_SACL_PRESENT` 0x0010, `SE_DACL_AUTO_INHERITED` 0x0400, `SE_SACL_AUTO_INHERITED` 0x0800, `SE_DACL_PROTECTED` 0x1000, `SE_SACL_PROTECTED` 0x2000, `SE_SELF_RELATIVE` 0x8000 | all | all |
| File rights | `FILE_READ_DATA`/`LIST_DIRECTORY` 0x1, `FILE_WRITE_DATA`/`ADD_FILE` 0x2, `FILE_APPEND_DATA`/`ADD_SUBDIRECTORY` 0x4, `FILE_READ_EA` 0x8, `FILE_WRITE_EA` 0x10, `FILE_EXECUTE`/`TRAVERSE` 0x20, `FILE_DELETE_CHILD` 0x40, `FILE_READ_ATTRIBUTES` 0x80, `FILE_WRITE_ATTRIBUTES` 0x100, `DELETE` 0x10000, `READ_CONTROL` 0x20000, `WRITE_DAC` 0x40000, `WRITE_OWNER` 0x80000, `SYNCHRONIZE` 0x100000, `ACCESS_SYSTEM_SECURITY` 0x1000000 | all | all |
| Generic mapping | `GENERIC_READ` → 0x120089, `GENERIC_WRITE` → 0x120116, `GENERIC_EXECUTE` → 0x1200A0, `GENERIC_ALL` → 0x1F01FF | all | all |
| Well-known SIDs | `S-1-1-0` Everyone, `S-1-3-0` Creator Owner, `S-1-3-1` Creator Group, `S-1-3-4` Owner Rights (0.23, "Access check details"), `S-1-5-11` Authenticated Users | all | all |
| Privileges (take ownership, backup/restore, security) | - | none granted; traverse bypass per OD-AUZ-12 | qualified with integrity/privilege behaviour and identity lifecycle [ARCH] (MVP §13 L991) |

Access check (CP-018, ordered; [ARCH] ordering rules as cited, algorithm [PROPOSED] following MS-DTYP):
`dacl == None ⇒ grant requested`; (0.23) `dacl == Some([])` ⇒ nothing beyond the owner's implicit rights; otherwise
walk ACEs in stored order, skip `INHERIT_ONLY`, match ACE SID against the caller's SID token (principal SID + valid
group SIDs + well-known), a deny ACE intersecting still-ungranted requested bits ⇒ deny, an allow ACE grants its
bits; all requested bits granted ⇒ allow; end of list ⇒ deny. The owner implicitly holds `READ_CONTROL | WRITE_DAC`
unless an `OWNER RIGHTS` ACE is present.

Access check details (0.23) [PROPOSED; following MS-DTYP §2.5.3.2 as read; each item is a qualification item for the
reference Windows environment, DEV-3 §9 Q10, and nothing here is a Windows fact]. The code is
`nv_stx_cp_018_authz::access::access_check(sd, token, requested)`:
- **Request.** `requested` is mapped through the generic mapping first. A request of 0, one holding
  `MAXIMUM_ALLOWED` (0x02000000), or one holding a bit outside the matrix's file rights and generic rights is a caller
  error (`InvalidInput`) and is never evaluated.
- **No privilege.** `ACCESS_SYSTEM_SECURITY` is never granted in M1, because no privilege is (the matrix's privileges
  row), whatever the ACEs say. `access_check` also grants no traverse bypass and never adds `FILE_TRAVERSE`. OD-AUZ-12's
  default belongs to the path walk, not to this check.
- **Generic bits in ACEs.** ACE masks are mapped through the generic mapping at evaluation (qualify, Q10).
- **Owner implicit rights.** When the descriptor has an owner, the token's `user` or one of its `groups` equals the
  owner SID, and no ACE of the DACL names `OWNER RIGHTS` `S-1-3-4` (inherit-only ACEs included, the fail-closed
  reading), then `READ_CONTROL | WRITE_DAC` are granted **before** the walk.
  - A later deny ACE does not revoke them.
  - An owner SID matched only through an implicit well-known SID (Everyone, Authenticated Users) confers nothing.
  - Which owner a write may assign is a write-path check (SDDL import, the evaluator).
- **Well-known SIDs.**
  - `OWNER RIGHTS` matches in an effective ACE when the token holds the owner SID.
  - `CREATOR OWNER` `S-1-3-0` and `CREATOR GROUP` `S-1-3-1` are inheritance placeholders and match no caller in an
    effective ACE.
  - Everyone `S-1-1-0` and Authenticated Users `S-1-5-11` match every token, because every nv-stx caller is
    authenticated (§3.13; there is no anonymous S3 principal).
- **Null DACL.** A null DACL grants every requested bit except `ACCESS_SYSTEM_SECURITY` at this layer. That is never a
  standalone allow: product policy still applies (INV-AUZ-23, §3.10).
- **Token construction** (principal SID, valid group SIDs, realm, OD-AUZ-10) is the SID resolver's job, not this
  check's.

Inheritance and freshness [PROPOSED]: on creation, the child descriptor is computed from the nearest explicit
ancestor chain (folder separator `/`, explicit records only, walk bounded by `nearest_explicit_ancestor`, ≤ 64
explicit ancestors) with creator-owner substitution, and stored with `materialized_from`. A folder change commits
the new `DescriptorGeneration`, bumps `Folder(prefix)` and starts a durable propagation job (`propagation-job.v1.json`:
`{job_id, folder, from_generation, to_generation, cursor, state}`, job leases from SEAM-16). On access, if any
`materialized_from` generation is older than the folder's current generation, CP-018 computes the descriptor for the
current generation on the fly (or returns `Refresh`); the stale stored descriptor is never used [ARCH] (MVP §13
L989).

SID realm [PROPOSED; OD-AUZ-10]: each namespace has a namespace SID realm `S-1-5-21-a-b-c` (three random 32-bit
sub-authorities generated at namespace creation); principals and groups receive RIDs ≥ 1000 through
`IdentityMapping`. A directory-backed provider may instead supply domain SIDs through admin-approved mappings.
Matching SID strings from an unrelated realm never confer access [ARCH] (MVP §6 L452).

Mapping keys, lookups and SID lifecycle [PROPOSED; byte form SEAM-03 §3.4.4 `0x07`]: an `IdentityMapping` is keyed by
its `subject` (`subject_kind`, `subject_id`), and each mapped SID has a SID lookup row naming its subject. CP-018
builds a caller's SID token by subject (one point read). It resolves a SID back to its subject by SID (the SID row,
then the subject row at the same snapshot). Every mapping create, change or delete writes the subject row, the
affected SID rows and the `NsPolicy` guard bump (§3.12) in one namespace transaction. Within a namespace a SID names
at most one subject: a write whose SID row already names a different subject, `Active` or `Retired`, fails
`AUZ_SID_IN_USE`. When a mapping is deleted or moves to another SID, the old SID row stays with state `Retired`. It
is never deleted or pointed at another subject while the namespace exists, and it may return to `Active` only for
the subject it names. An ACE naming a former subject's SID therefore never matches a new subject, following the rule
that a new identity inherits nothing from an old one (ADMIN §3.1 L116). `IdentityMapping` carries no issuer or
subject strings: a principal's external identity is bound only by `AccountMapping` (administrative `0x0C`,
`ExternalIdentityKey`, §3.3).

### 3.15 Scoped capabilities

[ARCH] Internal requests carry short-lived capabilities scoped to tenant, namespace, bucket, exact object key,
immutable internal generation, byte range, operation, worker identity, writer fencing counter where relevant
(that is, for any operation performed under a SEAM-06 global writer lock),
binding/provider profile and policy generation; public aliases are resolved first; only the corresponding namespace
worker and device context may use them; possessing a chunk location or RDMA token does not authorize disclosure
(MVP §9 L613). Capabilities are revalidated at each trust boundary (MVP §4 L333). Both control transports carry
them, including validated identity and immutable version (MVP §12 L874). Key revocation invalidates active
capabilities within a documented deadline (MVP §10 L645). Long-running capabilities are revalidated at bounded
intervals (MVP §13 L989). An opaque handle grants only its specified operation, scope and lifetime (MKT §5 L184).
Capabilities are revoked before registrations or service identity are destroyed on drain (MVP §12 L860). No
credentials, keys or capabilities are issued before admission (MVP §18 L1323).

[PROPOSED] Two forms, for kernel-to-kernel hops only (SEAM-08 C1/C4, SEAM-09 leases, SEAM-04 `StoreScope`, SEAM-21 `budget.extend`): inside
one process a capability is an unforgeable Rust value (private constructor in `nv-stx-kernel`, no `Clone` into
other scopes); across a process boundary between admitted kernels it is the MACed token below. Each hop re-issues
an attenuated child; nothing forwards a received token verbatim to another process. Untrusted plugin workers and
provider processes never receive capability bytes: the broker that holds the capability gives a worker only SEAM-16
§3.14.3 session-local handles derived from it (§3.16), and a provider process acts only through the host methods
and tickets its family declares (SEAM-16 §3.19.5) [ARCH] an opaque handle grants only its operation, scope and
lifetime; the broker is the enforcement point inside an admitted trusted service (MKT §5 L184; MKT §14 L673; MKT §3
L116).

```rust
// crates/nv-stx-auth/src/capability.rs   (wire schema: schemas/rpc/auz/capability.v1.json)
pub const CAPABILITY_VERSION: u8 = 1;
pub struct ScopedCapability { pub header: CapHeader, pub body: CapBody, pub tag: [u8; 32] }

pub struct CapHeader {
    pub version: u8,                          // 1; unknown ⇒ reject
    pub kind: CapKind,                        // u8, table below
    pub flags: u16,                           // bit0 attenuated, bit1 renewable; other bits must be 0
    pub capability_id: ScopedCapabilityId,    // 16 B CSPRNG (OD-AUZ-25: not DM's feature `CapabilityId`)
    pub parent: Option<ScopedCapabilityId>,   // set when attenuated; chain depth ≤ 3
    pub issuer: InstanceRef,                  // (0.12) SEAM-11 InstanceId + InstanceGeneration of the issuing kernel
    pub holder: HolderBinding,                // (0.12) holder instance + device context digest
    pub session_key_id: u32,                  // = SEAM-08 HELLO_ACK `cap_key_id` of the carrying session (§3.15.1)
    pub issued_at_ms: u64,                    // issuer TrustedClock, or 0 when untrusted (OD-AUZ-05)
    pub ttl_ms: u32,                          // default 30_000, max 300_000
}
pub struct CapBody {
    pub binding: CapabilityBinding,           // DM: ObjectVersionIdentity, range, operation, worker, fence,
                                              //     provider_profile, binding, policy (PolicyGeneration)
    pub principal: PrincipalId,               // validated identity (MVP §12 L874)
    pub guard_digest: [u8; 16],               // PolicyGuardSet digest (§3.12)
    pub admission: AdmissionRef,              // holder's current admission (SEAM-13)
    pub ops: CapOps,                          // u32 bitset, narrowing only
    pub io: Option<BoundedBytes<1024>>,       // SEAM-05 operation-specific fields (commit_id, record_ids, ...)
    pub ext: ExtensionContext,                // DM: unknown critical ⇒ reject
}
// tag = HMAC-SHA256(session_cap_key[session_key_id], "NXCAP1" ‖ DM-CBE(header) ‖ DM-CBE(body))
// DM-CBE struct codes (SEAM-02 §3.16a, SEAM-14 block 0x14xx): 0x1401 `CapHeader v1`, 0x1402 `CapBody v1`;
// each struct is encoded as 2-byte struct code + 2-byte schema version (1) + fields in declared order.

pub struct HolderBinding {                          // (0.12)
    pub instance: InstanceRef,                       // SEAM-11 InstanceId + InstanceGeneration: +1 on every process
                                                     //   start, re-admission or role re-authorization
    pub device_context_digest: [u8; 16],             // below; never all zero
}
// The encoded token (header + body + tag) is at most 4,096 bytes, at the encoder and at the decoder (step 1), which is
// SEAM-08 `Dispatch.capability`'s bound (0.12).
```

[PROPOSED] (0.12, D36 D4b) **Holder.** The holder is named by SEAM-11 `InstanceRef`, as SEAM-08 `ExecutionRef` names
it, which settles OD-TOP-24 for capabilities; the issuer likewise. The execution binding is not in the token: the
SEAM-08 stream binds the `ExecutionRef`, and SEAM-08 §3.8 check 3 compares it there. **Device context digest:**
`device_context_digest = SHA-256("nvstx-cap-device-v1" ‖ node_id (16) ‖ device_decision.admission_id (16) ‖
service_key_spki_sha256 (32))[..16]`, over three fields of the holder's current SEAM-13 `ServiceAdmissionDecision`
(keys 7, 30 and 33, §3.10 there). The issuer computes it from the holder's verified HELLO `admission_result`; the
holder computes it from its own decision, so no new HELLO field is needed. It names the card, the admitted device
lineage (stable across renewals; admission currency is step 6, so the generation is not hashed) and the holder's
service key (non-transferable). An all-zero digest is refused at mint and at step 3a. A later device-context term
(for example the SEAM-09/SEAM-26 RDMA device ownership) is a new label `nvstx-cap-device-v2`, never a silent change.

[PROPOSED] (0.12; XO ruling, 3 November 2026) **Issuance.** For a `Dispatch`, nv-stx-lb issues the token when it
authorizes, before the `Dispatch` (SEAM-08 INV-RPC-29): its kernel draws the `ScopedCapabilityId` (SEAM-02 0x00D6)
through the kernel's `mint-ids` minter (`nv-stx-kernel::ids::mint`), builds the `CapabilityBinding` and mints the token
under the capability key of the storage session that carries the `Dispatch` (§3.15.1; on a Unix-domain session derived
from that session's `cap_key_share`). nv-stx-storage only verifies it (steps 1-7); it never mints a `Dispatch` token.
SEAM-02 0.23 §3.2 names the kernel as the issuer of 0x00D6 and `nv-stx-kernel::ids::mint` draws it (#510; this
version merges after it).

[PROPOSED] (0.16; XO ruling X7 (a), 4 November 2026; INV-AUZ-64) **The PUT generation.** For a PUT, the same kernel
also draws the PUT's `InternalGenerationId` (SEAM-02 0x0004) through `nv-stx-kernel::ids::mint` when it mints the PUT
token, after worker selection and before the `Dispatch`. The rules:
- **Source.** A CSPRNG, at least 128 bits (16 bytes, never all zero, SEAM-02 INV-DM-24), never taken from the
  client: the PUT's `ContextClaim` target is unresolved `{key, selector}` and names no generation.
- **One per token.** One generation per minted PUT token, so an alternate worker, or the single re-issue after
  `AUZ_CAPABILITY_INVALID`, draws a new one.
- **Same bytes twice.** The `CapabilityBinding` and SEAM-08 `PutTarget.generation` carry the same bytes. The storage
  kernel adopts them at W1 (SEAM-05 §3.5) and never mints its own for a PUT.
- **Token format unchanged.** The generation was already inside the binding the MAC covers, so `CAPABILITY_VERSION`
  and the `NXCAP1` domain stay 1, and `capability-token-v1.txt` is unchanged.
- **Residual risk** (XO ruling, 4 November 2026). nv-stx-storage detects only a generation that already names a
  committed version (SEAM-05 `IO_GENERATION_EXISTS`). An abandoned attempt's generation uniqueness rests on this
  ≥ 128-bit aws-lc-rs CSPRNG mint plus the PUT token's binding and expiry. Storage-side detection of abandoned-attempt
  reuse is SEAM-03 OD-MD-34.
- **The minter** (0.17, with SEAM-01 0.53 and SEAM-02 0.29). The lb draws it as
  `nv-stx-kernel::ids::mint::<Lb, InternalGenerationKind>`, always compiled, with its own `IdEntropy` over the OS
  CSPRNG; the `Lb` issuer set holds 0x0004, 0x0016 and 0x00D6, and `check-layers` `[mint.kernel-kinds]` grants the lb
  exactly those. The agent and kms markers do not admit 0x0004 (a compile error, SEAM-01 CT-WS-65). nv-stx8's call
  site and CT-AUZ-66 build on it.

[PROPOSED] (0.18, K-CAP; XO rulings of 4 and 5 November 2026; INV-AUZ-68, CT-AUZ-68) **Issuer (kernel
`authority::capability::issue`).** The lb kernel issues every lb → storage token through one function,
`nv-stx-kernel::authority::capability::issue(req, capability_id, key)`. It sits behind the kernel feature
`capabilities`, the only product edge that enables `nv-stx-auth/mint`. SEAM-01 `[kernel-features]` grants that feature
to nv-stx-lb only. The gate is SEAM-01 INV-WS-40 and INV-WS-09; the reason is least privilege (INV-AUZ-34): the kms,
agent and verifier builds never link the minting half of nv-stx-auth. `issue` turns one kernel-minted `RequestContext`
that the decision path allowed into one token for the chosen storage worker, over `nv_stx_auth::capability::mint`.
- **No binding leaves the kernel.** The SEAM-02 `CapabilityBinding` is built and dropped inside `issue`. The result,
  `IssuedCapability`, holds only the id and the token bytes. Its `Debug` prints the id and the token length only
  (INV-AUZ-42).
- **Refusals.** Each rule below is checked before anything is minted. A refusal is `AUZ_CAPABILITY_INVALID` with
  nothing minted, and one `tracing::warn!` that names the rule and the request ID, never token, key or guard bytes.
  A refusal is an lb bug, because the decision path has already allowed the request.

The rules:
- **K1. The object and version come only from the context.** The context must name an object.
  - **A resolved kind** (`ObjectRead`, `MetadataRead`, `ObjectDelete`) needs a context bound by
    `RequestContext::with_resolved`, which checks the version's namespace, bucket and exact key (SEAM-02 INV-DM-18).
    The token names that version, and `write_generation` must be `None`. So the caller cannot pick the version a read
    or delete token names; a noncurrent version needs its own authorization.
  - [PROPOSED] (#1099, B3; lane nv-stx7, owner text) **An unresolved `Current` read.** `ObjectRead` (GET_OBJECT) may be
    issued from an unresolved `Current` context with no `read_generation`. Its `ObjectVersionIdentity.generation` is
    `None`, meaning "current at the holder's resolve" (in code `BoundGeneration::UnresolvedCurrent`, SEAM-02 §3.13's
    one sentinel). Verify step 5 compares the
    generation only when the binding has one; for an unbound one, the holder pins the generation it resolves in its
    step-6 snapshot. The token is still single-use per execution. The token binds the range [0, u64::MAX), never the
    request's `range_spec` (as merged, `relay.rs`; SEAM-02 §3.13 condition 4): the served range is reported in
    `HeadConfirm.served`. K8 still applies. The lb's policy-cache rule: a GET decided from a cached answer is decided again uncached when
    the worker answers `STALE_GENERATION` (as with ResolveRead's `AUZ_POLICY_CHANGED`).
  - (0.20, OD-AUZ-34 (a)) **An `ObjectDelete` needs a request that named its version.** The context's selector
    (SEAM-02 0.33 `RequestContext::selector()`, the request's own, kept on the resolved target) must be `Id(_)` or
    `Null`: a version DELETE, which SEAM-05 §3.19 (L1004, "DELETE key + versionId | Any | Permanent version
    deletion") makes a permanent deletion in every versioning state, never a marker. A DELETE without a `versionId`
    (`Current`) is refused even when resolved: on a versioning-enabled or suspended bucket it creates a delete marker
    (and on suspended it also supersedes the null version), on an unversioned one it removes the null version, and the
    kernel cannot see the bucket's versioning state. SEAM-02 0.33 also makes `with_resolved` refuse a version its
    selector does not name, so the version the token binds is the one the request named.
  - **A write kind** (`ObjectStage`) needs an unresolved `{key, selector}` context and the caller's `write_generation`.
    The kernel builds the `ObjectVersionIdentity` from the context's tenant, namespace, bucket and key and that
    generation.
- **K2. The kind, ops and operation are exactly one row of the table below.** Any other kind or ops are refused,
  `ObjectPublish` included. The operation codes are SEAM-07 §3.9's. The kernel has no nv-stx-s3 edge, so CT-AUZ-68
  compares the four constants with `S3OperationId::code()` through a dev-dependency (an independent oracle).
- **K3. The holder is one admitted storage worker.** `HolderFacts` come from the lb's verified `nvrpc/1` session to the
  chosen worker: the HELLO_ACK instance and `admission_ref`, and the `device_context_digest` over the worker's verified
  SEAM-13 decision (keys 7, 30 and 33). `issue` requires `service == admission.service`, `service.role == Storage` and
  a digest that is not all zero. The holder's step 3 checks the instance. SEAM-11 OD-TOP-24 (c), closed in draft on
  1 November 2026, gives each `(NodeId, ServiceRole)` one `InstanceId`. But neither SEAM-02 type, `InstanceRef` or
  `ServiceInstanceRef`, carries the other's fields, and the issuer cannot look the SEAM-11 `Instance` record up, so
  `issue` cannot join them.
- **K4. Lifetime.** `ttl_ms` is 1..=300,000, and the default is 30,000. `issued_at_ms` is the caller's SEAM-06 trusted
  time, else 0 (OD-AUZ-05). It is passed through unchanged, and `issue` reads no clock. A bed or system clock is never
  passed as trusted time. A wrong value can move only the holder's optional trusted-time bound; the first-sight bound of
  step 4 still caps the token at `ttl_ms`.
- **K5. Identifier.** The caller draws the `ScopedCapabilityId` with `ids::mint::<Lb, ScopedCapabilityKind>` and
  passes it. The kernel funnel (SEAM-01 CT-WS-65) admits no draw inside `issue`. Residual: the caller chooses the id's
  bytes. A reused id only shortens a token's life (the holder's `SeenTable` keeps the first sight) and widens a
  revocation, so it grants nothing.
- **K6. Policy, principal and operation come from the context.** The token takes `ctx.policy_generation()`,
  `ctx.principal().principal` and `ctx.operation()`, the digest of the decision's guard set, the holder's service as the
  worker, and `renewable = false` (renewal and attenuation are not in this version).
- **K7. Hygiene.** The token never goes to a log. The issuer keeps no state: revocation is the holder's (above), and
  drain revokes through session end (SEAM-08 §3.6).
- **K8. Range, fence, access class and issuer come from the context.**
  - The range lies within `ctx.authorized_range()` when that is set: the `narrowed` rule (SEAM-02 INV-DM-09).
  - The fence is the fencing counter of `ctx.fencing().writer`. There is no caller fence field, so a writer-locked
    context always yields a fenced token.
  - `ctx.access()` is the row's access class.
  - `ctx.issuer().role` is `Lb`: this is how `issue` checks that an lb kernel minted the context. SEAM-11 OD-TOP-24 (c)
    already relates the two instance types in meaning, but the issuer cannot reach the `Instance` record that links
    them (K3). So the role check stays until SEAM-02 gives `RequestContext` the issuing lb's `InstanceRef`. That
    follow-up is owed, homed in SEAM-14, and gets an XO-allocated decision number when it is drafted.
  - Residual (nv-stx3's SEAM-11 review of #648, A1): `IssueRequest.issuer`, the `InstanceRef` written into the token
    header with its `InstanceGeneration`, comes from the caller. Nothing binds it to `ctx.issuer()` or to the lb's
    `LocalService`, so the header's issuer generation is not a fencing input (SEAM-11 §3.10, INV-TOP-41). The same
    follow-up closes it: the kernel then takes the issuer from the context.

| Kind | Operation (SEAM-07 §3.9 code) | Ops, exactly | Access class | Context |
|---|---|---|---|---|
| `ObjectRead` 1 | `GetObject` 21 | `READ` | `Read` | resolved |
| `MetadataRead` 4 | `HeadObject` 22 (an object, never a LIST page) | `HEAD` | `Read` | resolved |
| `ObjectStage` 2 | `PutObject` 20, single shot | `STAGE \| PUBLISH` | `Write` | unresolved, with `write_generation` |
| `ObjectDelete` 5 | `DeleteObject` 23, a version delete | `DELETE` | `Delete` | resolved, from a `versionId` (selector `Id` or `Null`; 0.20) |
| `ObjectPublish` 3 | none in v1: a single-shot PUT is `ObjectStage`, and multipart comes later (R9) | - | - | refused |
| `MetadataRead` with `LIST`, or a `List` context | none in v1 (OD-AUZ-33) | - | - | refused |

The caller's inputs, and where each comes from:
- **`provider_profile`.** SEAM-03 0.25 `PolicyStateAnswer.namespace_authority` (field 6), field 9
  `storage_provider_profile_generation`: the namespace's ProviderProfile generation for `ServiceRole::Storage`, the role
  that executes every kind of this table.
  - It is read in the same snapshot as the guard set, so `provider_profile` and the guard digest describe one moment.
  - It is at least 1 by type (`ProviderProfileGeneration` is a `NonZeroU64` generation), and the lb's decoder refuses a
    zero or missing field 9.
  - Until family 0x09 has a body, the value is the sealed stand-in of SEAM-03 OD-MD-36, and product builds fail
    closed.
  - The holder's step 6 checks its currency.
- **`plugin_binding`.** `None` in the zero-plugin core (DEV-0). The token binds no plugin, and a holder whose bucket has
  a binding refuses it at step 6.
- **`guards`.** The one `ReadPolicyState` answer the decision was made on, never re-read.
- **`write_generation`** (R10). INV-AUZ-64's freshness ("one per minted token, never client-supplied") is the caller's.
  `issue` binds the generation unchanged and cannot tell whether it is fresh, as for the id (K5). CT-AUZ-66 proves it
  at nv-stx8's call site.

Residuals, stated:
- **Delete markers (OD-AUZ-34; closed in the kernel by 0.20).** Until 0.20, `with_resolved` kept no selector and
  `BucketContext` carries no versioning state, so on a versioned bucket a context resolved to the current version for
  "delete it, creating a marker" and one for a version DELETE bound the same version and gave identical tokens (in
  0.18-0.19 `issue` minted one for a resolved `Current` DELETE; CT-AUZ-68's 0.20 DENY was red on it).
  - Since 0.20 (OD-AUZ-34 (a), with SEAM-02 0.33) the refusal is the kernel's: K1 refuses every `ObjectDelete` whose
    request named no version, resolved or not, so it no longer rests on the lb. The versioning state is still not
    visible to `issue` (OD-AUZ-34 (b) not taken), which is why the unversioned bucket's plain DELETE is refused too.
  - nv-stx-storage still has no DELETE dispatch or marker path, so no `ObjectDelete` token is usable until SEAM-05's
    DELETE lands; the over-refusal costs nothing until then. nv-stx-lb must not wire a DELETE without a `versionId`
    (P5-3d-4) before the follow-up below.
  - That DELETE lands with the X7/SEAM-05 owner's three conditions (nv-stx, 4 November 2026): at commit the current
    version still equals the bound one; a key with no current version is bound as "no current version" and compared
    the same way; and a marker generation is never reused (SEAM-05 INV-IO-03, SEAM-02 INV-DM-06). Storage mints the
    marker's generation at candidate creation (SEAM-02 §3.2 0x0004). A follow-up then admits a resolved current-version
    `ObjectDelete` (selector `Current`) on a versioned bucket, and its test is a PRESERVE: the marker token binds the
    current version and verifies at the holder. That follow-up also owes the token's own marker/version distinction
    (a `CapOps` bit or a kind), because the holder must know which of the two it is executing.
- **The guard set's namespace** (R8). `PolicyGuardKey` carries no namespace (SEAM-02 §3.13b), so `issue` cannot check
  that the guard set belongs to the context's namespace. The holder's step-6 guard-digest currency is the backstop; a
  kernel-side check is owed until the key type can name its namespace.
- **Reconcile.** SEAM-08 method 4 carries no capability. Whether `fence_if_unpublished = true` should need one is a
  question for the SEAM-05 owner. It is recorded here and does not block the issuer.

[PROPOSED] (0.12) **`CapOps` bits** (u32; append-only; an unknown bit is refused at step 1; attenuation only clears
bits): 0 `READ`, 1 `STAGE`, 2 `PUBLISH`, 3 `RECONSTRUCT`, 4 `DECODE`, 5 `DELETE`, 6 `LIST`, 7 `HEAD`. A token's ops
must be non-empty and allowed for its kind (table below).

[ARCH] Removed or replaced instances are fenced and writes under old epochs are rejected (MVP §12 L973); SEAM-11
advances `InstanceGeneration` on every process start and rejects messages carrying an old one. [PROPOSED]
`HolderBinding` therefore carries the holder's `InstanceGeneration` as SEAM-08 `ExecutionRef` does, so a capability
minted for one process start is useless to a restarted worker with the same `(NodeId, ServiceRole)`. SEAM-08 and
SEAM-11 name the worker by SEAM-11 `InstanceId`; reconciling that with SEAM-02 `ServiceInstanceRef` is OD-TOP-24.

| `CapKind` | Code | Issuer → holder | Typical ops |
|---|---|---|---|
| `ObjectRead` | 1 | lb kernel → storage worker | read range, reconstruct, decode |
| `ObjectStage` | 2 | lb kernel → storage worker | stage PUT / part bytes; (0.12) a single-shot PUT `Dispatch` carries one `ObjectStage` token whose ops are `STAGE` and `PUBLISH`, because a `Dispatch` carries one capability. That grants nothing a permit does not also gate: the worker publishes only after its own permit match on the same `ExecutionRef` (SEAM-08 INV-RPC-06, SEAM-09 INV-TR-12), and step 5 re-runs at publication. (0.13) The worker presents `STAGE` when it stages the bytes and `PUBLISH` at the step-5 re-run at publication. (0.16) The binding's generation is the one the lb kernel minted for this PUT, the same bytes as SEAM-08 `PutTarget.generation` (INV-AUZ-64) |
| `ObjectPublish` | 3 | lb kernel → storage worker | publish under G1-G13 (SEAM-05) |
| `MetadataRead` | 4 | lb kernel → storage worker | HEAD, LIST page, search page |
| `ObjectDelete` | 5 | lb kernel → storage worker | delete marker / version delete |
| `ReplicaWrite` | 6 | storage kernel → peer storage | replica/fragment write (no S3 key) |
| `PeerFetch` | 7 | storage kernel → peer storage | encoded record fetch for offload |
| `TransferLease` | 8 | storage kernel → transport broker (SEAM-09) | window leases |
| `StoreScope` | 9 | storage kernel → CP-014 (in-process value form) | SEAM-04 `StoreScope`; the system operator manages shared physical storage and the core issues namespace capabilities to CP-014 [ARCH] (COV §4 L114) |
| `PluginInvocation` | 10 | storage or lb kernel → extension broker (value form, held inside nv-stx-storage or nv-stx-lb) on behalf of one worker session; never sent to the worker | handle-scoped reads/outputs (§3.16) |
| `Maintenance` | 11 | storage kernel → CP-016/017 executors | relocate, repair, reclaim under exact generations |
| `BudgetExtend` | 12 | storage kernel → its in-process CP-019 broker `InfraCatalog` (value form, as for `StoreScope`; never leaves nv-stx-storage) | extend one SEAM-21 `BudgetGrant` within the current envelope (single op "extend this grant"), bound to tenant, namespace, `grant_id`, `grant_generation` and `fence`; minted only for a namespace the instance is assigned to under its SEAM-13 admitted storage role; the infrastructure transaction still checks `Σ grants ≤ envelope` [ARCH] (MVP §6 L458); CP-019 scope comes from the kernel-issued capability [ARCH] (MVP §6 L387); kind [PROPOSED] (SEAM-21 OD-ADM-09 (b1); marked Retired, never reused, if OD-ADM-09 closes on (a) or (b2)) |
| 13-255 | - | reserved | - |

Verification at the holder (order fixed; first failure rejects with no partial execution) [PROPOSED]. This table
and its code mapping are authoritative; SEAM-08 §3.8 checks 2-5 adopt this order and map each `AUZ_*` code to its
`RpcStatus`, and retry follows §6 for the code:

| Step | Check | Failure code | `RpcStatus` (SEAM-08 §3.8) |
|---|---|---|---|
| 1 | Decode with DM-CBE/1 bounds (≤ 4 KiB); unknown version, kind, flag bit, struct code or critical extension ⇒ reject | `AUZ_CAPABILITY_INVALID` | `CAPABILITY_INVALID` |
| 2 | MAC under the receiving session's key for `session_key_id` (§3.15.1), constant-time | `AUZ_CAPABILITY_INVALID` | `CAPABILITY_INVALID` |
| 3a | `holder.instance.id` and `holder.device_context_digest` equal this worker's `InstanceId` and its device context digest (0.12): a mismatch is a security event, audited, and the same token is never presented again | `AUZ_CAPABILITY_INVALID` | `CAPABILITY_INVALID` |
| 3b | `holder.instance.generation` equals this worker's current instance generation from the session HELLO: a stale value means the holder restarted (reselect). (0.12) The execution generation is the SEAM-08 stream's `ExecutionRef` check, not a token field (SEAM-08 0.6 §3.8 check 3) | `AUZ_STALE_GENERATION` | `STALE_GENERATION` |
| 4 | Lifetime: `now_local - first_seen_local ≤ ttl_ms` on the holder's monotonic clock, and, when both issuer and holder have trusted time, `issued_at_ms + ttl_ms ≥ trusted_now` | `AUZ_CAPABILITY_INVALID` | `CAPABILITY_INVALID` |
| 5 | Request fields (tenant, namespace, bucket, key, generation, range, operation) ⊆ body. (0.16) For a PUT the request's generation is SEAM-08 `PutTarget.generation`, never the token's own; a `Dispatch` lacking a valid one never reaches step 1 (SEAM-08 §3.28 `BadId`), and the `PUBLISH` re-run at publication compares the same adopted value | `AUZ_CAPABILITY_INVALID` | `CAPABILITY_INVALID` |
| 6 | `admission` current for the holder (SEAM-13), `policy` and `guard_digest` current or refreshable by re-reading the guard set; writer fence current where present. (0.26) Before any re-read, the carried guard set's digest is compared with `guard_digest`: a mismatch is `AUZ_CAPABILITY_INVALID` (`CAPABILITY_INVALID`). A failed snapshot read is `AUZ_DEPENDENCY_UNAVAILABLE` (`AUTHORITY_UNAVAILABLE` (12)), except metadata quorum loss, which stays `MD_QUORUM_UNAVAILABLE` per §6; both are `AUTHORITY_UNAVAILABLE` (12) on the wire and both retryable (SEAM-14 owner ruling, 6 November 2026, correcting the B6/#712 wording); "Guard-set carriage" below | `AUZ_STALE_GENERATION` | `STALE_GENERATION` |
| 7 | Not on the session's revocation list (bounded list of `capability_id`; (0.25) an entry is kept for the rest of the session's lifetime and never evicted. A revocation that does not fit tears the session down: atomically with the failed insert, and before the holder handles anything else under that key (a re-run included), the session fails step 2 for every token under its key. Fails closed. (0.25 r2, nv-stx's answer as SEAM-08 owner, #704, owed to SEAM-08's next version) The session sends `SESSION_ERROR` `RESOURCE_EXHAUSTED` and closes at once, never a `GOAWAY` drain. The list size is a SEAM-08 tunable, and a session nearing it rotates its key with a `CAP_KEY_ROTATION` `GOAWAY`) | `AUZ_CAPABILITY_INVALID` | `CAPABILITY_INVALID` |

[PROPOSED] (#1099) SEAM-14 §3.15 step 6 and SEAM-03 §3.16 item (f), both for an unresolved Current GET: the lb skips ResolveRead, and so skips ResolveRead's guard screen. Storage therefore re-reads every carried `Dispatch.policy_guards` pair in the same held snapshot it resolves the version in, using CP-019 `HeldSnapshot::guards_current`. That call uses the same rounds as `check_context`: NsPolicy stripe 0 plus `read_guard` per pair.
- A moved generation, or an unknown named guard (MD_GUARD_KEY_UNKNOWN), is not current, and step 6 refuses it as AUZ_STALE_GENERATION. The lb then evicts its cached decision.
- A failed read refuses as AUZ_DEPENDENCY_UNAVAILABLE.
- An NsPolicy stripe that differs from stripe 0 is MD_VALUE_MALFORMED, as in ResolveRead.
- The resolved paths (versionId GET, multi-tag If-Match, copy source) are unchanged. They still go through ResolveRead's screen.

(0.25) [PROPOSED] **The `PUBLISH` re-run** (nv-stx7's D9-3 Q4 ruling, 5 November 2026). A single-shot PUT's
`ObjectStage` token carries `STAGE | PUBLISH`, and the holder presents `PUBLISH` again at publication.
1. Step 4 (both halves: the monotonic first-sight bound and the trusted-time bound) runs once, at first sight, when
   `STAGE` begins.
2. The re-run is the holder's own presentation at publication for the execution whose `STAGE` passed step 4: the same
   session, the same SEAM-08 `ExecutionRef` and the same `capability_id`. No received frame triggers it. It runs
   steps 1, 2, 3a, 3b, 5, 6 and 7 again, current at publication: the MAC under the same session key; the holder and
   its generation; the adopted `PutTarget.generation`; admission, policy and `guard_digest`, re-read; the revocation
   list. So each of these still refuses publication:
   - a revoked credential (once `Credential(c)` is in the token's guard set: that binding is owed with nv-stx8's C2
     line, P5-3d-3: (0.26) the kernel's acceptance, which precedes the request-context mint, binds it, §3.8, §3.11; until then neither the re-run nor G2 catches a mid-body revocation,
     because nothing binds `Credential(c)`);
   - a changed policy;
   - a revoked holder admission;
   - an explicit Revoke;
   - a session teardown (the MAC key dies with the session).

   The re-run can come after `ttl_ms` has passed, so step 7's list keeps a revoked `capability_id` for the rest of
   the session's lifetime, not only until the token's lifetime ends. Dropping the entry at expiry would let a revoked
   token's re-run publish. It is kept even after every execution under it has ended: once both the `SeenTable`
   entry (point 3) and the revocation entry were gone, a revoked token presented again would start a new first sight
   and pass step 7.
3. A `PUBLISH`, or the same token, presented on any other `Dispatch` or execution is not the re-run. It runs every
   step, step 4 included, against the `SeenTable`'s recorded first sight of that `capability_id`. It starts a new first
   sight only when the holder has none recorded, so a replay does not restart the token's `ttl_ms` while its entry is
   held. A holder restart that lost the table fails step 3b instead. Residual, as `nv_stx_auth::capability::SeenTable` documents (`crates/nv-stx-auth/src/capability.rs`): an expired
   entry may be reclaimed when the table needs room, and a token presented after that starts a new first-sight
   window. Only the session peer, which is the issuer and could mint a fresh token, can MAC one. With trusted time on
   both sides, step 4's `issued_at_ms + ttl_ms` bound still refuses it.

   **The first-seen table's bound** [PROPOSED] (#1105, 7 November 2026). Each holder session keeps at most `SEEN_ENTRIES` = 16,384 first-sight entries (`nv-stx-storage` `exec::SEEN_ENTRIES`; it was 2,048). An entry lives its token's `ttl_ms` from first sight, so a session admits at most `SEEN_ENTRIES` ÷ `ttl_ms` new tokens per second. Expired entries are reclaimed only when the table is full: one walk per fill, not one per new token. With room in the table nothing is reclaimed, so a token re-presented past its `ttl_ms` keeps its recorded first sight and step 4 refuses it. A full table of live entries refuses a new token with `AUZ_CAPABILITY_INVALID` and evicts nothing (INV-AUZ-32), and each held token still answers its own first sight. Issuance: nv-stx-lb mints every object token through `issue_object`, its one object issuance site (the relay's `Dispatch` tokens and both sides of CopyObject), with `ttl_ms` = `DATA_TOKEN_TTL_MS` = 5,000 (`services/nv-stx-lb/src/pipeline/relay.rs`), because each is dispatched as soon as it is minted. The K4 default of 30,000 stays the ceiling for every other kind, and a compile-time check holds 0 < 5,000 ≤ 30,000. Together these admit about 3,200 new tokens per second per session. The old bound, 2,048 entries at the 30 s default, capped a session at about 68 per second and an lb's 32 sessions at about 2,200 per second, which stalled 64 KiB PUTs on `AUZ_CAPABILITY_INVALID` (b1, 7 November 2026).
4. The token does not bound the upload's duration, and nothing else bounds its total: SEAM-20's
   `ProgressDeadline` sets no total-duration limit for streams, SEAM-05 renews the `StagingLease` while the upload
   progresses (every 30 s), and SEAM-07's body-progress deadline refuses only 60 s without a new byte. So a trickled body keeps its
   token's publication open, and a credential that expires naturally during it still publishes. Authority at
   publication rests on steps 5-7 and SEAM-05 G2 (withdrawal, §3.8), never on elapsed time. A total-duration cap
   would be SEAM-07's or SEAM-21's to set; this version sets none, and asks SEAM-07 (the owner of the body-progress
   deadline) whether to set one (§13).
5. (0.29) [PROPOSED] **The re-run's API.** The code is nv-stx6's D9-3b (pending, `PR/d9-3b-permit-publish`; the
   names are its plan's final names, §21.2 at `385d59a4d`). If the merged code's names differ, the text follows the
   code.
   - **One core, two doors.** `nv_stx_auth::capability::verify` (the head) and `reverify_publish` (the re-run) call
     one private core with `Phase::{Head, PublishRerun}`. `verify` has no flag, so no head path can skip step 4.
   - **The proof value.** `StagePass { capability_id, session_key_id, execution: ExecutionGeneration }`, where
     `execution` is the SEAM-02 `ExecutionGeneration`, never SEAM-08's prost `ExecutionRef`: `nv-stx-auth` has no
     `nv-stx-rpc` edge, and the `ExecutionRef`'s worker and instance generation are already steps 3a and 3b. It is
     opaque: not `Clone` or `Copy`, no public constructor and no serde. `VerifiedCapability` (itself not `Clone`) has
     a private `stage_pass: Option<StagePass>`, recorded only by a head verify (`Phase::Head`, after all of steps
     1-7) whose request ops carry `STAGE` (nv-stx-storage's `admit` presents `CapOps::STAGE` for a PUT).
     `Phase::PublishRerun` records none.
   - **Where the execution enters.** Neither `verify`, its `HolderContext` nor the token carries an execution (step
     3b), so the pass is bound when it is taken:
     `pub fn take_stage_pass(&mut self, execution: ExecutionGeneration) -> Option<StagePass>` on
     `VerifiedCapability`. nv-stx-storage calls it with the generation it draws for a new execution: after the
     SEAM-08 §3.8 checks and the §3.9 dedupe, atomically with inserting the execution, and before `Accepted` (the
     SEAM-08 owner ruling below). A refused `Dispatch` or a duplicate draws nothing, and a duplicate's pass is
     dropped. The execution that passed step 4 holds the pass. It moves out once: a second take gives `None`, and
     so does a take on a head without `STAGE` or on a re-run's `VerifiedCapability`.
   - **The re-run.** `pub fn reverify_publish(token: &[u8], pass: StagePass, presenting: ExecutionGeneration,
     holder: &HolderContext<'_>, request: &RequestFacts, currency: &impl CurrencyCheck) -> Result<VerifiedCapability,
     Refusal>`, with the presenting execution an explicit input. It consumes the pass and runs in this order:
     1. Unless the token's `capability_id`, its session key (`session_key_id`) and `presenting` all equal the pass's,
        it refuses `AUZ_CAPABILITY_INVALID` with `security_event` set, audited like step 3a: a pass presented by an
        execution, with a token or on a session that does not own it is a holder-internal fault (the coordinator's
        ruling, 6 November 2026). The token is the holder's own copy of the bytes its head verify authenticated, and
        step 2 still runs on them below, so a compare that passes on altered bytes still fails the MAC.
     2. The request's ops must be exactly `PUBLISH`; any other ops, `STAGE` included, are refused
        `AUZ_CAPABILITY_INVALID`, so a pass can never re-open staging after `ttl_ms`.
     3. Steps 1, 2, 3a, 3b, 5, 6 and 7 against the current state, with no step 4 (neither half) and no `SeenTable`.

     Any refusal consumes the pass and is final: the publication fails closed, a retryable step-6 refusal included,
     and the client retries the PUT. Further:
     - step 7 is a `CurrencyCheck::is_revoked` read of the session's live revocation list at the re-run instant,
       never a copy taken at the head. A publication task that cannot borrow the session shares the list (for
       example through an `Arc`), never snapshots it: a check over a head-time copy satisfies the trait yet misses a
       Revoke during the body;
     - it never takes or reads a `SeenTable`, so neither a first-sight entry reclaimed under point 3's residual nor a
       table full of live entries can fail a slow upload's publication.
   - **Not the re-run.** A replay on another `Dispatch` or execution holds no pass. It goes through `verify`, step 4
     against the `SeenTable` included (point 3, unchanged).
   - **Duplicates; the `ExecutionRef` rules are SEAM-08's (nv-stx).** This seam defines none of them and cites them.
     SEAM-08 states that the worker assigns `ExecutionRef` at `Accepted`, that `execution_generation` strictly
     increases per worker instance (SEAM-08 §3.5), and that a duplicate `Dispatch` (the same `request_id` and
     `route_attempt`) attaches to the existing execution (§3.9's `Dispatch` row and §3.19's dedupe, CT-RPC-16). The
     draw is the SEAM-08 owner ruling of 6 November 2026, owed to SEAM-08's next version:
     1. The SEAM-08 §3.8 dispatch checks 1-7 run in full first (its checks 2-5 carry this seam's steps 1-7; its
        check 8 runs at publication). A `Dispatch` that fails any of them creates no execution, draws no generation,
        touches no dedupe entry and returns no `Accepted`.
     2. The §3.9 dedupe on (`request_id`, `route_attempt`) runs against the verified request only. A duplicate
        attaches to the existing execution and its existing `ExecutionRef`, draws nothing, and the `StagePass` its own
        head verify yielded is dropped, never taken or bound. A duplicate whose token fails `verify` is refused and
        never attaches. Its head verify runs step 4 against the `SeenTable` like any presentation.
     3. Only a new execution draws the `ExecutionGeneration`, atomically with inserting the execution and before
        `Accepted`. Generations strictly increase per worker instance, and a gap is allowed when a later failure
        comes before `Accepted`. The `PUBLISH` re-run binds to that `ExecutionRef`: `take_stage_pass(execution)` runs
        after the draw, so the first admission's execution keeps its one `ExecutionRef` and its one pass.
   - **Revocation's reach.** The per-capability revoke frame (`CapRevoke`) is owed to SEAM-08 (nv-stx). Until it
     exists, the only revoke paths are session teardown, `GOAWAY` `REVOKED` (SEAM-08 reason 4) and the in-process
     `ExecSession::revoke` (D9-3b, pending). The residual is `ttl_ms` plus those: a capability its issuer revokes
     stays usable at a head presentation until its `ttl_ms` ends, and at the re-run (which skips step 4) until one of
     those paths reaches the session. `GOAWAY` `REVOKED` is session-level and has no drain (the SEAM-08 owner's ruling
     of 6 November 2026, owed to SEAM-08's next version): its drain budget is 0, and the receiver enforces 0 whatever
     the frame carries; both sides wipe the session key, and the streams open on it are reconciled under their
     fences. An in-flight `PUBLISH` re-run is the next revalidation of INV-AUZ-30, so after a `GOAWAY` `REVOKED` it
     fails closed and never publishes inside a budget. A `GOAWAY` `DRAIN` keeps its budget (SEAM-08 §3.6 rule 11): a
     re-run inside that budget still passes, and one after the session closes is refused at step 2.

Why: a single-shot PUT can carry up to 5 GiB, while `ttl_ms` is at most 300 s (K4). Re-running step 4 would therefore
fail every slow upload: a functional defect, with no safety gain. Withdrawal during the body is the job of step 6 and
SEAM-05 G2 (§3.8 "Expiry is checked at the head"). The code is D9-3b's (nv-stx6).

(0.26) [PROPOSED] **Guard-set carriage** (SEAM-08 0.14 `Dispatch.policy_guards`, field 13; nv-stx7's rulings and
nv-stx6's SEAM-08 0.14 ruling of 5 November 2026).
- **The set travels with the token.** The sorted guard set is carried in `guard_digest`'s one encoding (§3.12): kinds
  `0x0001`-`0x0006`, 1 to 32 pairs (at most the SEAM-03 §3.16 `ReadPolicyState` `guard_keys` cap; never empty, because
  `accept_decision` always binds the `Credential(c)` pair; SEAM-08 0.14 `Dispatch.policy_guards`), and no `Absent` entry
  (OD-AUZ-28 (b)). The capability's `guard_digest` binds the SHA-256 prefix (the first 16 bytes) of exactly these
  `PolicyGuardSet` DM-CBE bytes (§3.12), so the carried bytes are the bytes the digest hashes.
  - P5-3d-3b's lb fills field 13 with exactly `AcceptedDecision::guard_bytes()` (§3.11 "Kernel acceptance as built").
  - A missing or empty field is refused as `Length`.
  - Storage never derives the set, and SEAM-05 G2 uses the same set.
  - SEAM-08 §5 holds P5-3d behind SEAM-08 0.14; there is no feature bit.
  - Owed to P5-3d-3b (the lb's exec client): a decision can bind more than 32 pairs, because SEAM-03 OD-MD-27 (a)
    binds `Present` folder answers. The lb refuses such a `Dispatch` before sending it, as `ERR_LIMIT_EXCEEDED`, and
    never lets storage's `Length` refusal close the pooled session (SEAM-08 0.14 rev 3 LOW-1).
- **Holder step 6, in order.**
  1. After steps 1-5 (so after the MAC) and before any re-read, `guard_digest(set) ≠ token.guard_digest` is
     `AUZ_CAPABILITY_INVALID`. It is not refreshable and never reads as stale, and it never drives a metadata read.
  2. Each key is then re-read in the one snapshot storage admits the `Dispatch` from: one snapshot per `Dispatch`,
     never a second read.
  3. A key with no record in the envelope's namespace (a foreign `BucketId`, a deleted record, a bound folder now
     `Absent`) is not current: `AUZ_STALE_GENERATION`, byte for byte the answer to a changed generation, because
     storage cannot tell a foreign key before the read (§3.12).
  4. A failed snapshot read (a timeout, an unavailable store) is `AUZ_DEPENDENCY_UNAVAILABLE` → `RpcStatus`
     `AUTHORITY_UNAVAILABLE` (12), retryable under §6. Metadata quorum loss is the exception: it stays
     `MD_QUORUM_UNAVAILABLE` (kind `quorum_unavailable`, also `RpcStatus` 12, SEAM-08 §3.8), per §6's [ARCH]
     "Metadata quorum loss" row, so recovery tests still tell no quorum apart (COV §3 L91). Both codes are
     `RpcStatus` `AUTHORITY_UNAVAILABLE` (12) on the wire, and both are retryable (`backoff`) (SEAM-14 owner ruling,
     6 November 2026, correcting the B6/#712 wording).
- **Consumer change named.** #699's storage `currency.rs` treats a digest mismatch as stale; it must refuse it
  `AUZ_CAPABILITY_INVALID`.

Attenuation: a holder may issue a child with `ops ⊆ parent.ops`, range ⊆ parent range, identical object/generation,
`ttl ≤ parent remaining`, `parent = Some(parent.id)`, MACed under the next session's key [PROPOSED].

Revocation triggers [PROPOSED]: `NsPolicy`/bucket/folder/principal-mirror/credential guard change (detected at step 6
or by the next ≤ 5 s revalidation, §3.18); namespace epoch advance (SEAM-06); holder admission revoked (SEAM-13); key
revocation affecting the namespace key domain (SEAM-15 event); session teardown (all capabilities MACed under that
session key die, §3.15.1); explicit `Revoke(capability_id)` message over the session ((0.25 r2) SEAM-08 has no such message yet. A stream `CANCEL` carries no capability ID and adds nothing to the step-7 list, and the lb never revokes a capability because of a client action: nv-stx's answer as SEAM-08 owner, #704); drain before
identity destruction [ARCH] (MVP §12 L860).

#### 3.15.1 Capability MAC keys

[PROPOSED] This seam owns the session capability key; SEAM-08 carries its inputs in HELLO/HELLO_ACK (`cap_key_id`,
`cap_key_share`, SEAM-08 §3.6) and SEAM-13 binds them to the peer identities (§3.14 there). The decision is
OD-AUZ-04, still open with this as its default. [ARCH] basis: local transport validates scoped capabilities and
authenticates the peer service identity (MVP §12 L934); capabilities are revalidated at each trust boundary (MVP §4
L333).

| Item | Rule |
|---|---|
| Key per session | Exactly one 32-byte `session_cap_key` per SEAM-08 session, derived independently by both ends after HELLO_ACK; never sent in a frame, never logged, held only in memory and zeroised at session close |
| mTLS sessions | `session_cap_key = TLS-Exporter(label "EXPORTER-nv-stx-capability-v1", context = initiator_nonce ‖ acceptor_nonce, length 32)` (RFC 8446 §7.5); no `cap_key_share` |
| Unix-domain sessions | Each side sends an ephemeral X25519 public key as `cap_key_share` (P-256 if the pinned crypto provider's qualified profile requires it; qualify in M0, SEAM-01 §3.14); the shares are covered by the SEAM-13 §3.14 `channel_binding_proof` (requested addition to `transcript_v1`); `session_cap_key = HKDF-SHA256(IKM = ECDH shared secret, salt = initiator_nonce ‖ acceptor_nonce, info = "nv-stx/cap-mac/v1" ‖ u32 BE cap_key_id, L = 32)`; ephemeral private keys are destroyed after derivation |
| `session_key_id` | Equals the HELLO_ACK `cap_key_id`, chosen by the acceptor and unique per acceptor instance generation; a verifier rejects any other value on that session (step 2) |
| Rotation | None within a session: a new key means a new session (new HELLO, new `cap_key_id`), and the old session drains with `GOAWAY`; every capability MACed under the old key stops verifying when that session ends (SEAM-08 §3.6 rule 5; revocation on session teardown, §3.15) |
| Scope | MACs only `ScopedCapability` tokens; never used for management tokens (opaque, OD-AUZ-14) or for any other purpose |

[PROPOSED] (0.13, D36 D4c) **Code home and refusals.** `nv_stx_auth::capability` derives the key; the SEAM-08 session
code supplies the inputs and holds the result:
- Unix-domain: `CapKeyShare::generate()` (X25519 from the system CSPRNG; `public_share()` is the 32-byte
  `cap_key_share`), then `SessionCapKey::derive_uds(share, peer_share, initiator_nonce, acceptor_nonce, cap_key_id)`,
  which consumes the share, so its private key is destroyed after the one agreement. The raw shared secret goes
  straight into HKDF and is never held elsewhere.
- mTLS: the session code runs the exporter with `TLS_EXPORTER_LABEL` and `tls_exporter_context(initiator,
  acceptor)` and passes the 32 bytes to `SessionCapKey::from_tls_exporter`; nv-stx-auth gets no TLS edge.
- A peer share that is not 32 bytes or a small-order peer point (an all-zero shared secret, which X25519 refuses) is
  `AUZ_CAPABILITY_INVALID`, and the session is not established.
- The nonces are SEAM-08's fixed 32-byte HELLO nonces, typed `[u8; 32]`, so `initiator_nonce ‖ acceptor_nonce` (the
  salt and the exporter context) splits one way only.
- A share is only ever generated fresh: building one from fixed private-key bytes exists only in nv-stx-auth's own
  test build (the RFC 7748 vectors), so no production path can pin the ephemeral key.
- Open, not claimed here: on Unix-domain sessions the shares are authenticated by the SEAM-13 §3.14
  `channel_binding_proof` only once its `transcript_v1` covers them (the requested addition above).

### 3.16 Plugin invocation grants and destination grants

[ARCH] Effective processing rights are the intersection of tenant package approval, namespace security profile,
bucket binding, invoking or explicitly delegated service principal, current object ACLs, destination grants,
retention rules and resource budgets (MKT §4 L155). Writing another bucket in the same namespace needs a separate
bounded destination grant from that destination's owner/policy authority (MKT §4 L151; MKT §8 L269). The broker is
the enforcement point; declarations only request; signed tenant approval, current binding, actual ACLs and
destination grants authorize (MKT §14 L673). An invocation never contains SigV4 secrets, root KMS credentials, raw
database connections or unrestricted URLs (MKT §9 L392). Before effects the kernel rechecks source/destination
authority, locks and retention (MVP §20 L1494). Credential references resolve to a specific approved destination;
broad tenant secrets never reach plugin code (MKT §14 L673). External model/vector destinations require explicit
grants (MVP §20 L1548).

```rust
// crates/nv-stx-auth/src/grant.rs
pub struct InvocationGrant {                     // computed per invocation by the extension broker
    pub capability: ScopedCapability,            // CapKind::PluginInvocation, value form held by the ProcessingBroker;
                                                 // holder binding names the worker session; the worker sees only the
                                                 // SEAM-16 §3.14.3 handles derived from it, never these bytes
    pub source: Option<ObjectVersionIdentity>,   // exact source version; None for metadata-only hooks
    pub reads: Option<ByteRange>,                // metadata hooks get no body handle (MKT §9 L412)
    pub outputs: Vec<DestinationGrantRef>,       // each output target needs a grant
    pub principal: PrincipalId,                  // invoking or explicitly delegated service principal
}
pub struct DestinationGrant {                    // destination-grant.v1.json
    pub grant_id: DestinationGrantId, pub scope: NamespaceScope,
    pub source_binding: (BindingId, BindingGeneration),
    pub destination: (BucketId, Option<FolderPrefix>),
    pub actions: Vec<ActionId>,                  // e.g. nvstx:derived.create, s3:PutObject
    pub granted_by: PrincipalId,                 // destination owner / policy authority
    pub expires_at_ms: Option<u64>, pub generation: u64, pub state: GrantState,
}
```

`rights(invocation) = package_ceiling ∩ namespace_profile ∩ binding_grant ∩ principal_rights ∩ current_object_acl ∩
destination_grants ∩ retention_permits ∩ budget` [PROPOSED formula of the ARCH rule].

[PROPOSED] Handles and tickets never outlive the authority behind them: a handle the broker derives from an
`InvocationGrant` expires no later than the capability's TTL and its revalidation deadline (§3.18), and dies when
the capability is revoked. For SEAM-24 provider processes over `nvpv/1`, `CheckpointTicket`, `StageLease` and
`ImportLease` are broker- and kernel-held authority bound to the admitted provider session and ticket (SEAM-24 §3.6;
SEAM-16 §3.19.5), not `ScopedCapability` bytes; the kernel-side capabilities granted per ticket stay in the kernel. Cross-namespace data sharing
is prohibited [ARCH] (MVP §20 L1511); a destination grant naming a different namespace is therefore rejected at
creation [PROPOSED].

DestinationGrant as built (WP-D2-05 task 2 PR-1, #1669) [PROPOSED]: the record body is SEAM-03 §3.6.11 family `0x44`,
pilot `schema_id` `0x0321` (`schemas/records/md/destination-grant.v1.proto`, `nv-stx-metadata::records::destination_grant`).
Until PluginBinding lands it names the extension `release_digest` and carries `binding_id`/`binding_generation` empty
and 0; `folder_prefix` is a reserved field for a later slice. `DestinationGrant::covers(bucket, release_digest, now_ms)`
is read under the output's own namespace scope and fails closed, refusing with the first that applies, in this order:
`Revoked` (any state but active), `Expired`, `OtherBucket`, `OtherRelease`, `NoAction` (no `nvstx:derived.create`); an
unknown state code never decodes (`MD_VALUE_MALFORMED`).

DestinationGrant writes as built (WP-D2-05 task 2 PR-2, #1682) [PROPOSED]: SEAM-07 56 `CreateDestinationGrant` and 57
`RevokeDestinationGrant` are the bucket owner's alone (XO ruling (A)). `OwnerOnlyEvaluator` refuses a member who does not
own the bucket (`NotOwner`), the namespace owner who does not own it, an unread owner (`OwnerUnknown`) and either action
on a namespace or object target (`ActionNotPermitted`), and CP-018 pins both to the bucket owner. A create writes one
`0x44` grant for the bucket of the kernel-minted context, never a bucket the request names: `Active`, generation 1,
action `nvstx:derived.create`, no expiry or binding, `granted_by` the scope's principal, with the storage-minted ID. A
revoke sets `Revoked` and `revoked_ms` and advances the generation. A grant that is absent or of another bucket of the
namespace is concealed as absent, and a grant already revoked is left as it is with nothing written (INV-AUZ-36).

Further plugin-authority rules [ARCH unless marked]:

| Rule | Source |
|---|---|
| Bucket plugins (notifications, inventory, bulk-job plans, lifecycle, validators, enrichments, derived outputs) hold scoped grants only; a tenant administrator installs a pinned package, a bucket owner enables/configures/disables the binding, and the code runs as a restricted native ARM64 Rust worker through public capability APIs | MKT §3 L78; MVP §20 L1444; MKT §1 L21 |
| The plugin broker is Rust capability enforcement inside an admitted trusted service that derives and checks the namespace context for every operation | MKT §3 L116; MKT §3 L84 |
| Manifest requests are not permissions; the tenant ceiling and bucket binding may narrow the manifest, never expand past platform/namespace policy | MKT §9 L493 |
| Capability-ceiling vocabulary is EXT's (illustrative names `source.read`, `derived.create`, `state.private`); a binding names its output destination grant (`output.destination_grant`); AUZ resolves both into `InvocationGrant` fields | MKT §9 L354, L377; mapping [PROPOSED] |
| Framework APIs provide scoped object readers, staged output writers, stable enumeration cursors and mutation APIs that recheck current authority; only the core commits a staged output after rechecking authority, policy, quotas, fencing, content validation and durability | CPD §2 L72; MKT §9 L412 |
| External AI/scanning/vendor services are reached only through an admitted Rust connector with scoped credentials, egress and a scoped destination grant | DIST §1 L15; MKT §1 L21 |
| Worker claim/heartbeat/checkpoint/result RPC is service-authorized and separate from owner job control | MKT §10 L507 |
| Later OCR/vector/model packages use the same SDK; the kernel keeps private source access, destination grants, current authorization and immutable output publication | MVP §20 L1481 |
| Plugins receive only the capabilities their step needs: a retriever gets no raw metadata access, a model adapter does not inherit tenant-wide object-read permission | FPC §3 L50 |
| A namespace-level query/cache profile cannot activate ingestion, bypass a disabled bucket binding or read every tenant bucket; dispatch first resolves installed package, admitted provider, current enabled source bindings and caller grants | FPC §2 L30; MKT §9 L471 |
| Sensitive catalog queries, transforms and policy checks stay behind `MetadataAuthority`, `TransformProvider`, `KeyProvider` and export-admission contracts; new consumers declare plaintext exposure and destination authorization | AI-DATA-FACTORY-FEATURE-GAPS §5 L282 |

Derived data, retrieval and context caches (AUZ rules; mechanisms in SEAM-16 and the FP contracts):

| Rule | Source |
|---|---|
| Every read or use of a derived object, representation or lineage rechecks source and destination/current lineage authorization, even when the caller already knows the object/representation ID; explicit export is a separate audited grant; unsupported range modes fail visibly | MKT §9 L335, L344 [ARCH] |
| CP-008 source permission changes cannot be bypassed through the derived object; inventory export cannot leak names or counts through stale authorization | CPD §3 L141, L105 [ARCH] |
| Candidate IDs from an index are untrusted until the authority resolves exact source version, current ACL, deletion state, source binding and derived-output grant, before content fetch or disclosure; filtered results never reveal forbidden hit counts | FPC §4.2 L72; COV §6 L174; CPD §7 L288 [ARCH] |
| Async ACL/delete propagation is reconciliation only, never permission to serve stale entries; current candidate authority is rechecked before content reaches rerankers, models or results | MKT §9 L471; MVP §20 L1548 [ARCH] |
| Cached embeddings, query results, generated answers and source-derived KV state retain the complete restrictive source lineage and are rechecked before reuse or release | FPC §4.2 L74; MVP §20 L1548 [ARCH] |
| External text/embedding/reranking/generation calls are disclosures to admitted destinations; object-read permission alone does not authorize egress | FPC §4.2 L76; MVP §20 L1548 [ARCH] |
| Context-cache entry identity binds namespace, compatibility descriptor, generation and private session/principal or explicitly authorized shared scope, with TTL and bounded leases; namespace membership alone never grants another user's context | FPC §5 L90; MVP §20 L1550 [ARCH] |
| Platform-derived cache entries carry broker-issued provenance a caller cannot strip or convert into a direct-entry grant; opaque external tensors default to private session scope | FPC §5 L92 [ARCH] |
| Dataset pins are retention references, not preserved ACLs; each read/preparation step enforces current rights; source references never cross namespaces | FPC §6 L106 [ARCH] |

#### 3.16.1 Outbox scan grant (storage-internal, no principal)

[PROPOSED] (S6.25 (F) rulings 1-3 of the SEAM-14 owner, nv-stx7, 9-10 November 2026; on main through #1745 at
ab7a80547, row text nv-stx7's)

- `OutboxScanGrant` is a sealed type in `nv_stx_types::context`, built only with the kernel seal (the
  `RequestContext::mint` pattern) and re-exported as `nv_stx_kernel::authority::OutboxScanGrant`. It is never a
  `RequestContext` and never a `PrincipalKind`, so no authorization, capability, KMS or data path takes it. Its fields
  are private; it has no public constructor, is not `Clone` and not serialisable; its `Debug` prints the namespace and
  epoch only.
- It is minted only under the kernel feature `outbox-scan-mint`, whose only enabler is nv-stx-storage (SEAM-01
  `[kernel-features]`); on main storage enables it only through `bed-config-source`, whose committed feed is its one
  caller. The mint reads the live view: the instance must be an admitted storage instance now, its admission service
  the issuer, and the namespace `Active`. Otherwise the refusal is `ScopeMismatch` (concealed), or `StaleGeneration`
  for a stale admission.
- It is revalidated before every page: the namespace epoch and policy generation must be unchanged and the namespace
  still `Active`. Otherwise the namespace's scan stops and the grant is dropped; it is never widened.
- It stamps no principal. Logs and audit name the storage service instance (`minted_by`) as the actor.
- Two metadata purposes come from the one grant (SEAM-03 owns the scope type and the family gate,
  `crates/nv-stx-metadata/src/scope_gate.rs`):
  - `ScopePurpose::OutboxScan` (`MetadataScope::for_outbox_scan`), read-only: the grant namespace's outbox partitions
    (`0x70`) and every feed consumer's cursor row (`0x72`) in that namespace.
  - `ScopePurpose::FeedDelivery` (`MetadataScope::for_feed_delivery`), built per page only after that page's
    revalidation and never stored. It admits those reads; get and put of Job `0x82` and `JobIdempotencyIndex` `0x86`;
    `JobQueueIndex` `0x83` as a job row, delete included; compare-and-set of the feed's own consumer cursor rows,
    forward only from the value read on the same page; reads (never writes or deletes) of `BucketRecord` `0x03` and
    `ObjectVersion` `0x11` (ruling 2, so a grant delivery builds the same event as a live one); and `PublicationMarker`
    `0x16` only as the commit's own marker in a transaction that also wrote an admitted row. It also admits get and
    range reads (never writes) of `PluginBinding` `0x80` (#1359, WP-D1-07 task 3 part 2), so a grant delivery
    follows the same binding plan as a live one. The gate cannot narrow by bucket, so it admits every `0x80` row of
    the grant's namespace, not only the event bucket's; delivery reads only the event bucket's binding head and rows
    (SEAM-03 §3.3, "The outbox-grant purposes as built").
  - Under either purpose every other family, any outbox write or delete, lock-ahead, guards, fenced reads, `resolve`
    and read snapshots are `MD_SCOPE_VIOLATION`, checked at the one typed-op choke point before the store is asked.
  - `MetadataScope::principal()` returns `Option`; a caller that needs a principal (CP-019 `bucket_admin`) refuses a
    grant scope.
- A job enqueued under a grant equals one enqueued on the live path field by field (no principal, nothing set from
  the grant). The index feed (`0x50`/`0x51` writes) stays commit-driven, outside both purposes; its idle-gap latency is
  a named residual.
- Residual (#1745 review M4, kept MED by the owner's ruling of 10 November 2026): in the bed,
  `RecoveryLive::admission` returns the local admission, so the mint's "admitted now" check cannot fail there (main's
  `mint_recovery_context` has the same gap). The epoch and policy-generation checks still bind the grant. The product
  exec path (P3) must read the live admission view, so a revoked or expired storage admission refuses the mint.
- Tests (CT rows when numbered): the ruling's (a)-(j), the job-equality test, and the family × purpose × op table test
  against a hand-written allow-list; `bucket_admin` refuses a grant scope (deny) while a principal scope still works
  (allow).

### 3.17 Additional denials and step-up from security signals

[ARCH] `SecuritySignalSource`, `RuntimePolicyAdvisor` and `EnforcementProposal` give scoped observations and
additional-denial/containment only; they cannot create roles, mint credentials, expand ACLs, release keys or rewrite
authorization (MVP §20 L1540; NVI §3 L128-L130; ADMIN §9.7 L364). Observations are not principals or grants; a
security event is never a login (MKT §9 L448; NVI §2 L23). Neither telemetry ingestion nor an external policy engine
can mint an authentication result or override `AuthenticationProvider`, CP-018 or the broker (MKT §9 L454). A
profile requiring fresh security approval stops affected operations when freshness expires (NVI §4 L148). These
contracts never issue identities, roles, namespace grants or key releases (CPD §4 L178); an external decision may
add a denial but never grants object access or replaces CP-018 (NVI §2 L29). Only system administrators or
explicitly delegated infrastructure roles admit or configure the adapters, and no adapter infers hardware
authority from a bucket binding or tenant installation (ADMIN §9.7 L362; NVI §3 L136); a tenant sees only filtered
coverage/status for its own service (NVI §3 L136).

```rust
pub struct AdditionalDenial {                    // consumed by the kernel at L6
    pub scope: DenialScope,                      // Namespace | Bucket | Object | Principal | ServiceInstance
    pub actions: Option<Vec<ActionId>>,          // None = all actions in scope
    pub reason: BoundedString<256>, pub source: AdapterIdentity,
    pub generation: u64, pub expires_at_ms: u64, // expired denial no longer applies; never becomes an allow
}
pub enum Advice { Deny(AdditionalDenial), StepUp { min_aal: u8, scope: DenialScope, expires_at_ms: u64 } }
```

### 3.18 Caches, validation and revocation propagation

[ARCH] Authentication and response caches are namespace-keyed (MVP §6 L440); no authentication-result reuse across
namespaces (MVP §6 L420); qualified session/credential caches avoid an identity-provider round trip per chunk or RDMA
transfer while enforcing current generations and expiry (ADMIN §3.1 L128); stale authorization is never served from
an unvalidated cache (MVP §6 L500); a routing cache hit never substitutes for authorization (MVP §12 L882); a cached
delete permission is insufficient for protected versions (MVP §7 L550); cached choices do not grant (MKT §9 L318).
Shared service and metadata pools keep cache entries private to a namespace-bound context (CONF §1.2 L52), and
derived-view caches never mix entries across principals or policy generations (MKT §8 L271).

[PROPOSED] Validity modes for every AUZ cache entry (signing-key grants, session state, principal/credential state,
decisions):

| Mode | Entry usable when | Used for |
|---|---|---|
| `ReadAtRequest` | the guard values were read at this request's read timestamp | default on every data request (the batch read rides with bucket context/head resolution) |
| `Subscribed` | the member's outbox invalidation subscription for the scope is gap-free and its lag ≤ 1 s | session/token state, signing-key grants |
| `TimeBounded` | validated ≤ 1 s ago | fallback when the subscription is unhealthy |

| Parameter | Default | Tag |
|---|---|---|
| Revocation deadline for new requests, cluster-wide | ≤ 5 s | [PROPOSED] (documented deadline [ARCH] MVP §10 L645; §16 L1181) |
| Revalidation interval for in-flight transfers and streams | ≤ 5 s, and at every credit grant (SEAM-09) and manifest-page boundary (SEAM-05) | [PROPOSED] (OD-AUZ-07) |
| Decision cache key | `(namespace, principal, action, target digest, guard digest, evaluator identity)` | [PROPOSED] |
| Decision cache size per member | 262,144 entries, namespace-accounted | [PROPOSED] |

```mermaid
sequenceDiagram
    autonumber
    participant Adm as Administrator (nv-stxctl)
    participant H as nv-stx-agent router → CP-023 process
    participant Z as CP-018 (nv-stx-storage)
    participant M as CP-019 / TiKV
    participant L as nv-stx-lb members
    participant S as nv-stx-storage workers
    Adm->>H: DELETE role binding (If-Match)
    H->>Z: SCC ProductDispatch(Authorization) internal.auz.evaluate: effective_permission + may_grant checks
    Z-->>H: Allow + PolicyGuardSet
    H->>M: txn: binding Revoked, NsPolicy stripes gen+1, outbox invalidation, audit
    M-->>H: committed
    H-->>Adm: 200 (effective after ≤ revocation deadline)
    M-->>L: outbox invalidation (scope, guard kind, new gen)
    M-->>S: outbox invalidation
    L->>L: drop decisions with older guard digest
    S->>S: in-flight GET: next revalidation sees new gen -> stop new windows, fence, fail request
    S->>M: in-flight PUT: publication G2 re-check fails -> AUZ_POLICY_CHANGED, nothing published
```

### 3.19 Node scope: node-local accounts, bootstrap, recovery, console delegate and development grants

[ARCH] With zero plugins the host authenticates an authorized node administrator through the enrollment/claim flow
plus `/v1/auth/sessions`, session revocation and `/v1/me`, a built-in restricted node-admin evaluator, management TLS,
pinned identity and no default shared password (ADMIN §1.1 L21-L25). Unique identity/claim material is generated on
activation (MVP §3 L185). Bootstrap/claim credentials permit only declared enrollment and node-management actions;
ordinary tenant identities cannot authenticate through the node recovery role (ADMIN §1.1 L34). Fingerprint/claim
validation grants a restricted host-maintenance session, not production attestation; production credentials,
namespace grants and data keys wait for independent admission (ADMIN §1.1 L46). Local recovery rights permit
installing/restoring provider artifacts and node configuration, not altering tenant state, claiming global roles,
bypassing revocation/retention or substituting for quorum (MKT §9 L283; CPD §1 L49; CPD §2 L87). Node recovery
cannot choose another tenant issuer, create cluster roles or reactivate a revoked cluster provider (CPD §2 L87). The
first cluster super administrator is bootstrapped through admitted product authority with no shared default
password (ADMIN §3 L97). `/v1/recovery` uses an independently provisioned recovery identity/policy and serves
independently authenticated recovery when the normal control quorum is unavailable (ADMIN §1.1 L32; §9.4 L320;
COV §9 L228). Bootstrap credentials authorize host installation work only, never customer access, and the
built-in TLS/local authentication works with zero CP-018/019/021/022/023 (PDE §2 L29; COV §3 L79). Registration
grants only explicitly delegated management actions and no tenant/object authority (ADMIN §1.3 L68; CPD §2 L74;
DIST §5 L129); a card has one logical console owner, rebinding is an explicit authorized action, and no local
credential is shared with the console (COV §5 L144). Development grants
are distinct from production execution authorization and bind node identity, console binding, principal, mode
epoch, target and expiry (PDE §3 L60; ADMIN §9.5 L336); remote APIs cannot enable development mode (MVP §3 L250;
ADMIN §9.5 L332). TLS and local authentication stay mandatory in both production and development modes (CPD §1
L37); attaching to, pausing or changing a process needs that process's specific development grant (ADMIN §9.5
L338), and full source/core debugging uses scoped grants (COV §5 L136).

[PROPOSED] Node roles evaluated by the built-in `NodeAdminEvaluator` (no CP-018 dependency):

| Role | Actions | Obtained by |
|---|---|---|
| `node.admin` | node config, package upload/import/install/configure/enable/disable/revoke/remove, core upgrades, enrollment claims, console bindings, node users and sessions, diagnostics, node audit | node-local account bound by an existing `node.admin`, the bootstrap below, or the built-in `node-root` principal (a uid-0 peer on `agent.mgmt.local`, SEAM-12 0x0002, mapped to `node-root`; node authority only, never cluster, tenant or `/v1/recovery`; SEAM-17 §3.10.4, OD-MGT-13 default (a)) |
| `node.operator` | read, service restart/drain, diagnostics | node-local account |
| `node.read-only` | read-only node endpoints | node-local account |
| `node.recovery` | the declared `/v1/recovery` operation set only (SEAM-17) | recovery credential (below) |
| `node.console-delegate` | the action set recorded in the console binding at approval (subset of `node.admin`) | console channel request under a current binding generation |
| `dev.session` | `/dev/v1` operations for the bound target | development session while the mode is enabled; dies on epoch change |
| `node.kms-officer` | on a KMS card only: receive and submit recovery and unseal shares, run recovery tests (SEAM-22 §3.14, §3.19 member-local operations) | node-local account named in the KMS unseal manifest, bound by a `node.admin` with audit; held at node authority so officers can act while TiKV or CP-023 are down (OD-AUZ-27, shared with SEAM-22 OD-KMS-15) |

| Flow | Rule |
|---|---|
| Node bootstrap, remote | the operator verifies the card fingerprint (pinned management TLS identity) and presents the activation claim (SEAM-17 `EnrollmentClaimId` resource, §3.10.3 and §3.17.1 there) over management TLS; the result is a `NodeMgmt` session restricted to enrollment and host-maintenance actions [ARCH] (ADMIN §1.1 L25, L46; ADMIN §3 L97) |
| Node bootstrap, local | `sudo nv-stxctl node claim --admin <username>` (command and local route owned by SEAM-17 §3.10.3) calls `POST /local/v1/node/claim` on `agent.mgmt.local` (SEAM-12 0x0002) as a uid-0 peer (verified by `SO_PEERCRED`) mapped to `node-root` (SEAM-17 §3.10.4, OD-MGT-13 default (a)), through the same claim path; this is a local transport for the ARCH claim flow, not a second bootstrap authority; a stricter socket, if wanted, is decided under SEAM-17 OD-MGT-13 [PROPOSED] |
| First node administrator | created atomically by the claim consume itself (`--admin <username>` with an operator-chosen password or public key), which then issues the restricted `NodeMgmt` session (SEAM-17 §3.10.3); allowed only while the node realm has no `node.admin`; the claim is consumed permanently and audited, and never reset (INV-AUZ-65); no default shared password exists [ARCH] (ADMIN §1.1 L25); mechanism [PROPOSED]; (0.15) the claim secret's text form carries a kind prefix that secret scanners can match, spelled by SEAM-17 (OD-AUZ-31) |
| Recovery identity | an Ed25519 (or qualified PQ) public key provisioned at enablement or enrollment into the host journal; challenge-response login to `Recovery(NodeId)` audience; session default 10 min, bound ≤ 60 min, no refresh (§3.7) [PROPOSED] (OD-AUZ-23) |
| Break-glass on `nv-stxctl` | explicit node-realm selection with SEAM-17's `--local --authority node` (§3.24.1 there); same validation and audit; cannot bypass retention, admission or quorum [ARCH] (MVP §15 L1071, L1073) |
| First cluster super administrator | single-use operation while the system realm has no `system.super-admin` binding; requires a `node.admin` session on an admitted cluster member plus the cluster bootstrap secret created at cluster formation and shown once locally; creates a platform principal with an operator-chosen credential; then closed for the cluster lifetime [PROPOSED] |
| Console channel | the card authorizes each request against the binding's delegated action set and binding generation; the console administrator's identity is recorded as `on_behalf_of` for audit only [PROPOSED] (DIST §4 L115) |

[PROPOSED] (#1330, lane nv-stx4, lands with it; WP-D1-01 T3, the XO's narrowed shape and the SEAM-14 (nv-stx7) and
SEAM-23 (nv-stx3) owners' conditions of 8 November 2026) **Console administrator roles.** The console's own broker
(§2) gives each console administrator one role, and one action gate in nv-stx-console's router decides every route
before any handler, from SEAM-23 §11's action per route:

| Role | Holds |
|---|---|
| `console.admin` | every console action |
| `console.read-only` | only the routes whose row is marked `read` |

| Condition | Rule |
|---|---|
| 1. The role on every write | the role is a code byte on the console store's `0xC002` admin record, written on every write of that record (the first administrator `init` creates is `console.admin`). Only a legacy record without the byte reads as `console.admin`, so an upgrade locks nobody out; an unknown code decodes as unknown and holds no console action (never admin), with a deny test |
| 2. Explicit read flags | `ROUTE_ACTIONS` has one row per served console route, with its action and an explicit `read` flag, never derived from the HTTP method. Reads: the pending-authorizations list, the registered-devices list, the `/dev/v1` sessions, os-actions, builds and artifacts listings. Not reads: the `user_code` lookup (a live-code oracle), one authorization, the grants, one device, artifact items, bundles, core-bootstraps and every write. An unlisted route needs `console.admin` (deny by default); `/v1/me` and `/v1/auth/` act on the caller's own account |
| 3. The live role | the gate reads the role from the store on every request, so a demotion applies to the caller's next request with no session change; a refusal is `AUZ_DENIED` (403). `GET /v1/me` reports the stored role. The test demotes and re-promotes one live session |
| 4. Lockout and audit, owed | no route changes a role yet. The route that adds it also adds the last-`console.admin` lockout check and a `con.*` audit kind for the change (SEAM-23/SEAM-18, for example `con.admin.role_changed`); until then neither is owed |

Rollback: an older nv-stx-console cannot open a store whose `0xC002` record carries the role byte. It reads the record
as damaged and fails closed, never as admin. Going back past #1330 therefore needs the store
from before the upgrade, or the newer binary.

[PROPOSED] Node-scope persistence. The node realm lives in the SEAM-19 §3.20 host installation journal (bounded,
crash-safe, holding trust and node credentials and consumed claims [ARCH] (ADMIN §1.1 L36)); SEAM-19 owns the file
layout, frame and record-type registry and AUZ is the payload owner of these records, matching SEAM-17 §3.13.1:

| SEAM-19 record | Critical | AUZ payload (deterministic CBOR, integer keys, `payload_version = 1`) |
|---|---|---|
| `0x8060` `LocalAccountVerifier` | yes | (0.15) node-local account, payload `local-account-verifier` in `host-journal-auz.v1.cddl`: `credential_id`, `principal_id`, `realm` (always the node realm), username (`LoginName`), qualified KDF verifier (`PhcString`, §3.4), `CredentialGeneration`, `must_change`, state (`active`/`disabled`/`revoked`), node roles as text names from a closed set, the rows of the §3.19 node-role table (the table after "Node roles evaluated by the built-in `NodeAdminEvaluator`") whose "Obtained by" cell begins with `node-local account`: `node.admin`, `node.kms-officer`, `node.operator`, `node.read-only` (0 to 4, sorted strictly ascending bytewise, so unique; that table stays the registry, and the S4b codec test checks that the CDDL list equals its node-local-account rows); login 1..=64 bytes (§3.3 grammar checked on decode); verifier 1..=128 bytes with the §3.4 verify rules applied on decode (the ceiling's longest is 99 bytes). Any other role text, or a field outside these rules, is a damaged record: refused on decode, fail closed, never skipped. A credential's latest record wins. `principal_id`, `realm` and the login never change for one `credential_id`, the generation never decreases, `revoked` is final, and one login maps to one credential. (0.18, owed from the #613 review) **The fold rule:** a record that changes anything but the verifier (the state, `must_change` or the roles) advances the generation; only a record that differs from its predecessor in the verifier alone (a rehash, §3.4 step 6) may keep it. The S4b fold checks only that the generation never decreases; the stricter check is owed with WP-D0-05 S4c (nv-stx3). (0.25, nv-stx's t3c-2 review) A rehash keeps the generation, which is §3.7's `session_generation`: advancing it would revoke the principal's live sessions at every parameter upgrade. Instead, at an equal generation the successor's verifier is never below its predecessor's in §3.4's order: its Argon2id `m`, `t` and `p` are each at least the predecessor's (the order `needs_rehash` uses, §3.4 step 2), and at least one is strictly greater. An older verifier at an equal generation is therefore a damaged record, and so is a new verifier with the same `m`, `t` and `p`: `needs_rehash` never produces one, and it is what a password change without a generation advance would look like (live sessions surviving a reset). The order cannot tell a reset that also raises a parameter from a rehash, so in that case the writer's own rule is the only guard: a password reset advances the generation (§3.7 `session_generation`). S4c's strict check enforces this too. (0.25 r2, nv-stx's #704 MED-2) The strict order binds only records with `payload_version` 2, which S4c's writer writes. An equal-generation pair whose earlier frame is version 1 (written before S4c) is ordered by its journal sequence, the later winning, as before 0.25, so every journal written so far still opens. A version 1 frame after a version 2 frame of the same credential at an equal generation is a damaged record: S4c's writer writes only version 2, and a binary from before S4c refuses a version 2 payload (its store latches damaged on any `payload_version` but 1), so it never appends after one; no legitimate writer produces that order, and accepting it would reopen the password change without a generation advance. Its writer half (0.25 r2, nv-stx's #704 MED-1 and LOW-1). (a) The rehash target is the componentwise maximum of the current policy and the stored verifier on `m`, `t` and `p`, so a policy that raises `m` but lowers `t` still gives a monotone successor; a target equal to the stored parameters is no rehash (nothing is computed or written, and the login stands). (b) The monotone check runs at write time, inside the store's `record_verified` compare-and-set, against the verifier stored at that moment, never against the one the login read at lookup; the compare-and-set covers the generation and the stored verifier together. (c) A rehash that is not a strict monotone successor of the stored verifier is skipped: nothing is written, the login stands and the stored verifier is kept. `record_verified` answers `Recorded::Current` for a skipped rehash, never `Stale`. Only a generation mismatch (`Recorded::Stale`, a credential change) still fails the login as §3.4 says. (d) Two logins that rehash concurrently to the same parameters therefore write one frame: the second finds the first's verifier stored, is not strictly greater, and skips. That is at most one equal-generation frame per policy raise, within SEAM-19 t3c-2's bound of at most `HASH_PERMITS` per (generation, policy change). The node never writes a record its own check refuses, so a race cannot damage the account store or lock out break-glass login. Today's `LocalAccountAuthenticator` does not follow this yet. It rehashes with the current policy as it is (`crates/nv-stx-auth/src/local/mod.rs`, the `record_verified` rehash call), and the store checks the state and the generation but never the stored verifier. It is latent, because no product code builds the authenticator yet. S4c brings both the writer and the store to this rule before the node login path is wired. Once S4c writes `payload_version` 2, a binary from before S4c latches the account store as damaged on that journal, so a manual downgrade below S4c loses node login. This fails closed; there is no automatic revert (SEAM-19 OD-DEP-03), and S4c's own text states it. Compaction (SEAM-19 0.44, WP-D0-04 t3c-2, in flight) folds a superseded `0x8060` frame only when its `CredentialGeneration` is strictly below the credential's last frame. Equal-generation frames are kept: they may be folded only once S4c's check exists, and then only a frame whose equal-generation successor passed it (a version 1 pair never did, so it is kept). A journal that breaks any of these is damaged, never "latest wins" (INV-ID-12; ADMIN §1.1 L36). The verifier is replaced, never logged |
| `0x0061` `SessionRevocation` | no | node-scope sessions and their revocations: token hashes, `principal_id`, issuer, audience (`NodeMgmt` or `Recovery`), idle and absolute expiries, `boot_id`, session generation, revocation reason. (0.25, nv-stx's t3c-2 review; replaces "expired entries are compacted") The fold rule, registered with the `0x0061` codec when that codec is defined (WP-D0-05 S4c, lane nv-stx3). A session is over only when §3.7 can never accept it again. That is when its `boot_id` is not the current boot, since §3.7 rejects every previous-boot session and its expiries are monotonic times of that boot alone. On its own boot it is over once its absolute expiry has passed on that boot's monotonic clock. Trusted time plays no part. A revocation folds only together with its session's entry, never on its own and never before it: with both gone the token has no record, so it fails the lookup (`AUZ_TOKEN_INVALID`) and nothing is reactivated. Nothing folds while its session can still be accepted, or while the current boot identity or the boot's monotonic clock cannot be read; then every entry and revocation is kept. Whether folding an over session's entry together with its revocation satisfies SEAM-19 §3.20's compaction row ("revocations … are never dropped", [ARCH] MVP §3 L206: "State compaction cannot discard required security records") is SEAM-19's to state, and needs the operator's acceptance of that reading: t3c-2 (SEAM-19 0.44) keeps `0x0061` whole, and the fold is a later SEAM-19 version implemented against this rule. Until it does, compaction drops no `0x0061` revocation: only an unrevoked over session's entry folds. (0.25 r2) nv-stx answered as SEAM-19 owner (#704 review). The fold is accepted in that later version, after the operator's acceptance, on four conditions: an entry and its revocation fold together in one pass; compaction refuses to keep an entry while dropping its revocation; nothing folds while the boot identity or the monotonic clock cannot be read; and the revocation floors are untouched. Criticality: `0x0061` stays non-critical, provided node sessions and their revocations stay one record type with one codec, nothing else persists node sessions, and a reader that meets an unknown `payload_version` refuses every node session. The hazard a split would create, a reader that decodes sessions but not their revocations, then cannot arise. A binary below the codec skips sessions and revocations together and so accepts no node session: it fails closed |
| `0x8012` `RecoveryPolicy` | yes | co-owned with SEAM-17 §3.19: AUZ owns the recovery public keys (Ed25519 or qualified PQ, OD-AUZ-23) and their generation; SEAM-17 owns the allowed operation set and policy generation |

The CDDL is `schemas/records/auz/host-journal-auz.v1.cddl` (SEAM-19 §3.20 requires payload owners to publish CDDL);
the JSON Schemas `local-credential.v1.json` and `session.v1.json` describe the logical records shared with the
product realm and are not journal encodings. (0.15) The CDDL defines `0x8060` only: integer keys 1-9,
`payload_version` 1, one `nvstx-dcbor-v1` item (SEAM-02 §3.16b), and an unknown key or version is refused (a new field
is `payload_version` 2). `0x0061` and the AUZ fields of `0x8012` are not defined yet. The codec, its golden vectors and
their independent reference generator arrive with WP-D0-05 S4b.

[PROPOSED] (0.15) The node realm is persisted. The node realm's `RealmId` is written once, with the activation claim,
and reused at every start; it is never minted again. It is carried in the SEAM-17 record `0x8023`, kind 4
`node_activation` body, key 7 `realm` (SEAM-17 0.15 §3.13.1, pending), whose bytes SEAM-17 alone defines. nv-stx-agent issues the `RealmId` (0x00D0) with the claim (#593, open). The host-journal store holds the node realm
only. It refuses to commit a first administrator whose record names any other realm, and writes nothing; it answers a
lookup for any other realm with no account (INV-AUZ-04). (WP-D0-05 S4b, gate S4-7)

[PROPOSED] (0.15) Rules for the bootstrap route and its host-journal store (gates S4-1 to S4-7 of the S3d review, and since 0.19 S4-8 and S4-14 of the S4 plan; code:
WP-D0-05 S4 and S4b):
- **S4-1. The local proof is unforgeable.** Only the `agent.mgmt.local` listener, after its `SO_PEERCRED` check of a
  uid-0 peer, can build the `node-root` claim proof (`ClaimProof::LocalRoot`); no other code path or request field can.
  (0.19; nv-stx's ruling P3 and nv-stx7's condition, 4 November 2026) The proof is planned as
  `ClaimProof::LocalRoot(LocalRootProof)`, added by WP-D0-05 S4c-2:
  - `LocalRootProof` has private fields and one constructor, `LocalRootProof::from_peer`. That constructor takes the
    sealed peer credential that only nv-stx-net's `agent.mgmt.local` accept builds (SEAM-12, S4c-2), and it refuses
    every uid except 0.
  - `nv-stx-auth` gains no `nv-stx-net` edge (SEAM-01 §3.3): S4c-2 puts the sealed credential type in a new
    lower-layer crate, `nv-stx-peer-seal`, owned by SEAM-12 (nv-stx's ruling Q-B, 5 November 2026); that crate's
    contract text lands with it.
  - The renewal (`POST /local/v1/node/claim-info`, SEAM-17 §3.10.5) takes the same `LocalRootProof` as the consume.
    No other path renews.
  - `LocalRootProof` itself never gains a second constructor, not even for tests. Tests build a `LocalRootProof`
    through `from_peer` from a test peer credential: S4c-2 adds `PeerCred::for_test` in `nv-stx-peer-seal`, behind a
    `[mint.dev-only]` feature granted only to the `[dev-dependencies]` of nv-stx-auth and nv-stx-agent (SEAM-01).
- **S4-2. Audit in the same batch.** The consume and its audit record (`mgt.session.bootstrap_consumed`), or a renew
  and its record (SEAM-17's `mgt.claim.renewed`, SEAM-18 0x00070002; 0.19) (§3.21), are written in one journal batch, `fdatasync`ed before
  success is reported. Neither is ever acknowledged without its audit (SEAM-20 INV-ERR-25). Failures follow §6
  "Outcome unknown":
  - a refusal before the first write is the explicit rejection (`MGT_LOCAL_PERSIST_FAILED` where the host can
    attribute it to the journal, effect `none`);
  - a failed `write()` or `fdatasync()` is `ERR_OUTCOME_UNKNOWN`, and the restart refold decides it.
- **S4-3. The bootstrap hash takes a permit.** The first administrator's Argon2id runs under one of the 2 per-host
  hash permits of §3.4, like a login, and a refused attempt computes no hash.
- **S4-4. No session from an expired claim.** The claim's lifetime is SEAM-17's: the `0x8023` field "expiry"
  (§3.17.1 there [ARCH], MVP §18 L1340). The AUZ effect is only this: a claim past its expiry is refused like a
  consumed one (`AUZ_BOOTSTRAP_CLOSED`), and no session is issued from it. An expired claim that was never consumed
  stays renewable by the local renew (`POST /local/v1/node/claim-info`, SEAM-17 §3.10.5 owns it since SEAM-17 0.16; a `LocalRoot` proof): the renewal issues a new
  secret, and SEAM-17 sets its new expiry. Otherwise a reboot before the first claim, under the recommended boot-bound
  lifetime, would leave the card unclaimable for good (INV-AUZ-65). The remote consume route waits until
  SEAM-17 settles the `node_activation` lifetime against the untrusted card clock (OD-AUZ-05); this seam sets none
  (OD-AUZ-32).
- **S4-5. No in-memory store in the agent.** The agent's `BootstrapStore` is the host-journal store; an in-memory
  store exists only in tests.
- **S4-6. The answer order holds at the revision limit.** At a claim revision of `u64::MAX`, a wrong secret or another
  claim ID still answers `AUZ_BOOTSTRAP_CLOSED`, and only a caller who passed every check sees the overflow's
  `AUZ_DEPENDENCY_UNAVAILABLE`; a test pins it.
- **S4-7. The node realm is pinned** (the paragraph above).
- **S4-8. The restricted session is minted at the committed generation** (0.19; nv-stx7, 4 November 2026).
  - `issue_restricted` mints the claim-consume session at the credential generation the consume batch wrote,
    `CredentialGeneration::FIRST`, never at a generation read afresh afterwards (the §3.7 equality).
  - The session carries `restriction = HostMaintenance` from issue. It survives refresh and is never widened
    (CT-AUZ-67).
  - If the issue fails after the consume is durable, the consume stands and no session exists. SEAM-17 answers 201
    with `session: null` and the warning `login_required` (§3.10.5 there). Nothing invites a retry, and the audit
    records the consume.
- **S4-14. What the restricted session may do** (0.19; nv-stx7's ruling P5; the action set is OD-AUZ-35 (a), its scope OD-AUZ-36). `NodeAdminEvaluator`
  evaluates a `HostMaintenance` session against this closed action set, fail-closed:
  1. self-service on its own principal: `/v1/me`, changing its own password, and logging out or revoking its own
     session;
  2. the `node.read-only` action set;
  3. stage and start signed, approved bootstrap, verifier or metadata providers needed for enrollment [ARCH] (ADMIN
     §1.1 L46). This row is owed while S4c has no package routes;
  4. everything else is denied, including every other `node.admin` action, even though the account holds
     `node.admin`.

  **The restriction is the claim session's, not the account's** (0.19; confirmed by nv-stx7 in the #651 review).
  `HostMaintenance` is not a boundary against the account holder, because a re-login is unrestricted; the
  guarantees rest on INV-AUZ-34, INV-AUZ-13 and INV-AUZ-47 below. ADMIN §1.1
  L46 restricts the session that claim validation grants. The guarantees that must outlast that session hold for
  every `NodeMgmt` session of the node realm, not through `HostMaintenance`:
  - no production service credential, namespace grant or data key is issued before the independently authorized
    admission succeeds (INV-AUZ-34);
  - a node session never acts at cluster or tenant scope (INV-AUZ-13);
  - installing a verifier cannot authorize the host to approve itself: no verifier requester approves its own
    admission (INV-AUZ-47; ADMIN §1.1 L46).

  A later password login of the first administrator, the `login_required` path of S4-8 included, therefore yields
  an ordinary `NodeMgmt` session with `restriction = None`, holding the account's `node.admin` actions at node
  scope. CT-AUZ-67's PRESERVE already uses such a session. The alternative, restricting every node-realm
  `NodeMgmt` session until production admission, is recorded under OD-AUZ-36 and not taken: on a node with no admission path,
  such as the single development card (D24), the administrator could never use the rest of `node.admin`.

### 3.20 Management request authorization

[ARCH] Administrative scope never follows an unverified route or header: the actor comes from the authenticated
management identity, the complete target parent chain is validated, and current authority is rechecked at commit
(MVP §15 L1045). IDs in bodies, filters, cursors and referenced destinations resolve under the same authorized parent
chain (ADMIN §4 L154). Super administrators cross tenants only through explicit scoped actions that name the target
and record actor, target and reason where required; a route ID, tenant header or field cannot confer the role (ADMIN
§2 L85). Search, counts, facets, errors and continuation tokens enforce the same scope; a tenant caller cannot
enumerate another tenant through existence checks (ADMIN §3 L99). `GET /v1/capabilities` is not permission (ADMIN §3
L95). Schema UI hints never grant authority; apply revalidates field rights and parent limits (MVP §15 L1059; PCFG §2
L36). Queued actions recheck authority when they execute (MKT §9 L302). Item IDs, referenced resources, cursors,
output destinations and actions resolve under the authenticated parent scope (COV §6 L157). Both the resource
scope and each field are authorized before configuration, defaults, choices or errors are returned and before
updates are accepted (MKT §9 L316); the broker merges a partial change with the complete server-held state, applies
field permissions and current ceilings and validates the whole candidate before any semantic validator runs (PCFG
§4 L91). Instance descriptors, options and configuration are privately scoped and never publicly cached across
tenants; tenant templates are scope-neutral and cannot carry one namespace's secret or customer-resource reference
into another, and tenant-level callbacks cannot enumerate namespace customer resources (ADMIN §5.1 L186, L192; MKT
§9 L320). Configuration authority by scope: node administrator for built-in local installation settings,
superadmin for installed-system settings, tenant administrator for tenant installations, namespace administrator
or delegate for namespace provider/product settings, bucket owner for bindings, each within field and parent
authority (COV §5 L141; PCFG §5 L109).

```text
handle(request):
  1. token  := validate(access token | API key | channel binding)          // §3.7, audience = this authority
  2. op     := OpenAPI operation id -> ActionDescriptor                     // SEAM-17 generates the mapping
  3. target := resolve parent chain from authority records (IDs only; names are aliases)
               every nested ID in path/body/filter/cursor must resolve under that chain, else AUZ_NOT_FOUND
  4. effect := effective_permission(principal, action, target)             // node evaluator (agent), or CP-018 in
                                                                           // nv-stx-storage via ProductDispatch(Authorization):
                                                                           // internal.auz.evaluate over the SCC (SEAM-17 §3.2.1)
               StepUp -> 401 with required assurance; Deny -> AUZ_DENIED rendered as not-found when the caller
               lacks list rights on the parent (no existence oracle)
  5. fields := per-field view/edit/reset rights (PCFG) for configuration resources
  6. execute; for deferred work persist (actor, action, target, guard set) with the job
  7. commit transaction re-checks the guard set; job steps re-run 3-4 before each effect
  8. audit (actor, target, effective permissions, idempotency/operation id, outcome) before acknowledgement
```

`GET /v1/me` returns identity, memberships and effective administrative scopes computed by the same function
[ARCH] (ADMIN §3 L96). Each operation resolves exactly one active target context; a user who administers one tenant
and is a member of another never has the two grants combined [ARCH] (ADMIN §2 L89). Create/update schemas whitelist
writable fields: server-owned billing totals, owners, effective permissions, metered usage and state-machine
outputs are never mass-assigned through a generic patch, and an unknown field rejects the request [ARCH] (ADMIN §3
L98; ADMIN §2 L91). Policy checks for administrative operations and export destinations are centralized [ARCH]
(MVP §4 L345); this `handle` path (steps 3-4) is that central check and no route adds its own allow logic
[PROPOSED].

[PROPOSED] At cluster authority, step 4 runs in CP-018 inside the cluster-authority card's nv-stx-storage, which
reads the `PolicySnapshot` through the local CP-019 broker (§3.11). It is reached as the SEAM-17 §3.2.1
host-internal dispatch operation `internal.auz.evaluate` over the SCC pair `ProductDispatch`/`ProductDispatchResult`
with `role = authorization`.

- Request body: `{authz: AuthzRequest (target Mgmt(VerifiedTarget)), grant: Option<RoleBindingSpec> (checked by
  may_grant), kms_op: Option<{op: u32 (SEAM-22 op code), op_digest, scope, approval_id?}>}`.
- Result body: `{decision: AuthzDecision, grant: Option<may_grant outcome: Ok or the AuthError code>,
  kms_admin_assertion: Option<COSE_Sign1 bytes>}`. `kms_admin_assertion` is present only when `kms_op` was sent and
  the decision is `Allow` (§3.20.1).
- Both bodies are JSON per `schemas/rpc/auz/authz-decision.v1.json`.
- Until SEAM-17 OD-MGT-19 settles cross-card reach, a card without a local nv-stx-storage cannot run this step and
  answers `provider_unavailable`.

#### 3.20.1 `KmsAdminAssertion`

[ARCH] Storage and key administrators are separate roles (MVP §18 L1321); a requester cannot approve itself (MVP §3
L274); no integration may approve its own identity or key release (NVI §2 NVI-12 L91). nv-stx-kms has no access to the
AUZ session store, and AUZ management tokens are opaque and checked server-side (OD-AUZ-14), so the KMS cannot verify
a session. [PROPOSED] (OD-AUZ-27, shared with SEAM-22 OD-KMS-15) After `handle` steps 1-4 allow a route that maps to
a `KmsAdmin` op (SEAM-22 §3.19), the authority that ran `effective_permission` mints a signed assertion, which travels
as `KmsAdminRequest.authorization_assertion`; the KMS verifies it itself and never accepts a role from the relay alone:

| Item | Rule |
|---|---|
| Form | COSE_Sign1 (RFC 9052), ES256, payload deterministic CBOR per `schemas/rpc/auz/kms-admin-assertion.v1.cddl`; protected header `{ alg: ES256, content type: "application/nvstx-kms-admin-assertion+cbor;v=1", x5chain (RFC 9360): [signer leaf DER, its `svc` issuing CA DER] }` (SEAM-13 §3.19.1) |
| Payload | `{principal_id, roles, session_id, authority: AuthorityScope, audience: Kms(KeyAuthorityId), op: u32 (SEAM-22 op code), op_digest: SHA-256(op_body), scope (fleet, member or namespace, as the request), approval_id?, issued_at_ms, ttl_ms ≤ 60 000, nonce: 16 B}` |
| Minted by | member-local ops at node authority: the `NodeAdminEvaluator` in the KMS card's own nv-stx-agent; cluster ops: CP-018 in the cluster-authority card's nv-stx-storage. It returns the assertion in the result of `internal.auz.evaluate` (`ProductDispatch(Authorization)` over the SCC, SEAM-17 §3.2.1; §3.20; cross-card reach SEAM-17 OD-MGT-19). The minter is never the CP-023 process or the relaying agent of another card |
| Signing key | the minter's current `svc` leaf key under the SEAM-13 §3.19.1 signing use `authz-assertion`: the `agent` leaf of the KMS card's own nv-stx-agent for `authority` = node, and the `storage` leaf of the nv-stx-storage process hosting CP-018 for `authority` = cluster; no separate key, ring or certificate exists for it; `issued_at_ms + ttl_ms` never exceeds the leaf's `notAfter`; never a management-token key, which does not exist (OD-AUZ-14) |
| Verification by nv-stx-kms | first the SEAM-13 §3.19.1 signer check: the `x5chain` leaf chains to a `svc` issuing CA of the KMS's current trust bundle; trust domain and cluster equal the KMS's own; serial, admission lineage and node are unrevoked at its feed generation; the role is `agent` with this KMS card's `node_id` when `authority` is node, or `storage` when `authority` is cluster; and the COSE signature verifies with that leaf key; `audience` equals this KMS authority's `KeyAuthorityId`; `op` and `op_digest` equal the request; unexpired on trusted time (else `AUZ_TIME_UNTRUSTED`); `nonce` unseen within the TTL; roles include the op's required role (SEAM-22 §3.19 table); approval rules (k officers, security-administrator approval, approver ≠ requester) stay SEAM-22's |
| Roles | `system.kms-admin` (§3.9) for fleet ops; `node.kms-officer` (§3.19) for share and recovery-test ops on a KMS card; `namespace.key-admin` for namespace key ops; `system.security-admin` for approvals |

### 3.21 Audit events

[ARCH] Successful/failed access according to policy, authentication, ACL changes, administrator actions and
privilege-escalation rejections are audited; credentials, assertion bodies and refresh secrets are redacted (MVP §16
L1091; ADMIN §3 L106; ADMIN §3.1 L126). [PROPOSED] SEAM-18 owns the kind registry: names follow
`<domain>.<entity>.<action>` with underscore-separated words, and AUZ contributes its kinds as rows of
`schemas/telemetry/audit-kinds.v1.toml` (no per-seam fragment file; SEAM-18 §3.6), defining only their `details`
in `schemas/telemetry/auz-audit-details.v1.proto`. The first draft's `auth.*`, `authz.*`, `rbac.*`, `credential.*`,
`windows.*`, `capability.*` and `grant.*` names are withdrawn before first use. AUZ events use these kinds:

| Event | Kind | Registry status |
|---|---|---|
| S3 or namespace authentication succeeded / failed (reason class only) | `auz.authn.succeeded`, `auz.authn.failed` | SEAM-18 §3.6 `0x0001xxxx` |
| Data access allowed / denied (per namespace audit policy and SACL obligations) | `s3.access.allowed`, `s3.access.denied` | SEAM-18 §3.6 `0x0001xxxx` |
| Security descriptor, folder security or object ACL change | `auz.acl.changed` | SEAM-18 §3.6 `0x0001xxxx` |
| Bucket policy change | `auz.policy.changed` | SEAM-18 §3.6 `0x0001xxxx` |
| Delegation, self-grant or ceiling violation (`AUZ_ESCALATION_REJECTED`) | `auz.privilege.escalation_rejected` | SEAM-18 §3.6 `0x0001xxxx` |
| Management login succeeded (including the restricted claim session and recovery login, told apart by `details.origin` per SEAM-17 §3.23) / failed (reason class, never the secret or whether the account exists) | `mgt.session.created`, `mgt.session.login_failed` | `mgt.session.*`, SEAM-18 §3.6 `0x0007xxxx`; names requested |
| Login-attempt throttle triggered: a key entered backoff, at most once per backoff period per key (§3.5.1; key digest only, never the login name in clear, the secret or whether the account exists) | `mgt.session.login_throttled` | `mgt.session.*`; name requested |
| Step-up, refresh, revoke, refresh-token reuse | `mgt.session.stepped_up`, `mgt.session.refreshed`, `mgt.session.revoked`, `mgt.session.refresh_reuse_detected` | `mgt.session.*`; names requested |
| Activation claim consumed (first node administrator) | `mgt.session.bootstrap_consumed` | SEAM-18 §3.6 `0x00070001` (SEAM-18 0.10); `details` `MgtBootstrapConsumed`, member 458753 (0.19, below) |
| (0.15) Activation claim renewed (`ClaimRenewed`: a new secret issued, the old one invalidated; never the secret or its hash) | SEAM-17's `mgt.claim.renewed` (0.19) | SEAM-18 §3.6 `0x00070002`, owner SEAM-17 (`MgtClaimRenewed`). The name `mgt.session.bootstrap_renewed` (0.15) is withdrawn before first use: SEAM-18 0.10 registered the event under SEAM-17's route |
| Credential issued, rotated, revoked | `mgt.credential.issued`, `mgt.credential.rotated`, `mgt.credential.revoked` | SEAM-18 §3.6 `0x0007xxxx` |
| Credential disabled, administrative reset | `mgt.credential.disabled`, `mgt.credential.reset` | new rows requested |
| Break-glass node-local use | `mgt.break_glass.used` | `mgt.break_glass.*`; name requested |
| Management authorization denial | the SEAM-17 §3.23 `mgt.*` record of the route with outcome `denied{reason}` and AUZ's `effective_permissions` | SEAM-17 |
| Role binding created / revoked | `auz.role_binding.created`, `auz.role_binding.revoked` | new rows requested |
| Identity (SID) mapping change | `auz.identity_mapping.changed` | new row requested |
| Propagation job progress | `auz.propagation.progressed` | new row requested |
| Authentication-provider lifecycle state change (§3.6) | `auz.provider.state_changed` | new row requested |
| Capability revoked (aggregated per session) | `auz.capability.revoked` | new row requested |
| Destination grant created / revoked | `auz.destination_grant.created`, `auz.destination_grant.revoked` | new rows requested |

Each carries actor, authority, audience, target scope, action, decision binding digest, request/operation ID and
outcome; codes, streams and requirement classes are assigned by SEAM-18.

(0.19) [PROPOSED] **`MgtBootstrapConsumed`** (member 458753; the `details` of `mgt.session.bootstrap_consumed`;
requested by SEAM-18 0.10 §13). AUZ defines its fields.

| Field | Type | Meaning |
|---|---|---|
| 1 `common` | SEAM-17 `MgtCommon` | origin (`local_socket` for the local consume), operation name, registry version, `accepted_async` |
| 2 `claim_id` | bytes (16) | the consumed `EnrollmentClaimId` |
| 3 `account_id` | bytes (16) | the first node administrator's `PrincipalId` |
| 4 `realm` | bytes (16) | the node realm's `RealmId` (§3.19, S4-7) |
| 5 `session_issued` | bool | `false` when the session issue failed after the durable consume (S4-8) |

- **What it never holds.** No password, verifier, claim secret, secret hash or token. A replay writes no second
  record.
- **The uid-0 actor.** The envelope's field 8 `actor` carries the `node-root` peer uid, gid and pid, the login uid,
  and the informational `SUDO_USER` (SEAM-17 §3.10.4).
- **Where the bytes live.** SEAM-18 holds slot 458753 in `audit-event.v1.proto`. WP-D0-05 S4c-2 creates
  `schemas/telemetry/auz-audit-details.v1.proto` with this message and its codec. That file replaces the `.json`
  file this section named before 0.19, which was never created.
- **The node login and logout kinds** [PROPOSED] (S1.11, #1015). `mgt.session.created` (0x00070004) and
  `mgt.session.revoked` (0x00070005) are registered code-first (SEAM-18 §3.6), and the agent writes them through the
  journal's audit-only door before the 201/204. A login whose record fails revokes the session and answers
  `AUZ_DEPENDENCY_UNAVAILABLE`; a logout whose record fails stays revoked and answers 503. (1.0, #1033)
  `login_failed` (0x00070006) and `login_throttled` (0x00070007) are registered and folded per source (SEAM-18 §3.7;
  §3.5.1).
- **The S3 access kinds.** `s3.access.allowed`/`s3.access.denied` are registered as 0x00010001/0x00010002 (SEAM-18
  0.10). Their `details` `S3AccessAllowed`/`S3AccessDenied` (members 65537/65538) are owed with nv-stx-lb's
  admission slice, with SEAM-07, before nv-stx-lb emits those events.

### 3.22 Identity and security administration routes and the authority each requires

Route spelling and OpenAPI shapes are SEAM-17's; this table fixes who may call each family and which AUZ rule
applies. Route families and authority split are [ARCH] as cited; the "AUZ action prefix" column is [PROPOSED]
(registry `actions.v1.json`, §3.9) and is written in SEAM-17 operation-name form (`mgmt:` + `OperationName`,
underscores inside multi-word segments); the generated route registry is final.

| Route family | Authority | Who may act | AUZ action prefix | Rule | Source |
|---|---|---|---|---|---|
| `/v1/system/identity-providers` (+ PCFG item routes) | node or cluster | super administrator / `system.security-admin` | `mgmt:system.identity_providers.*` | Admitting provider code is a system operation; list/detail, configure, schema/choices/validation, enable/disable/revoke/remove, secret-reference rotation, health and desired/effective generation | ADMIN §3.1 L112, L122; PCFG §3 L62; FPC §2 L34 |
| `/v1/tenants/{tenant_id}/identity-providers` | cluster | tenant administrator / `tenant.security-admin` | `mgmt:tenants.identity_providers.*` | Configure only already-admitted providers for the tenant's own realm; never a bucket binding | ADMIN §3.1 L112, L122; PCFG §3 L62; COV §3 L89 |
| `/v1/system/users`, `/v1/system/users/{user_id}`, `/v1/system/service-accounts`, identity `/credentials`, `/sessions`, `/credential-resets` | node (node-local users) or cluster (platform users) | super administrator; node scope `node.admin` | `mgmt:system.users.*` (node-local users: the same IDs bound with `ScopeKind::Node`) | Tenant administration cannot create system identities; local account verification stays built in | ADMIN §3.1 L124; ADMIN §4 L139 |
| `/v1/system/roles`, `/v1/system/role-bindings`, `/trust`, `/certificates`, `/admission`, `/upgrades`, `/recovery` | cluster (node for the node subset) | super administrator / security delegates | `mgmt:system.roles.*`, `mgmt:system.role_bindings.*` | No secret or root-key export | ADMIN §4 L140 |
| `/v1/tenants`, `/v1/tenants/{tenant_id}` | cluster | super administrator creates/lists all; tenant callers see only tenants they are admitted to | `mgmt:tenants.*` | Retention-aware deletion; no cross-tenant enumeration | ADMIN §4 L141; ADMIN §3 L99 |
| `/v1/tenants/{tenant_id}/users`, `/service-accounts`, `/groups`, `/roles`, `/role-bindings` | cluster | tenant administrator; super administrator may target them | `mgmt:tenants.users.*` etc. | Delegation rules of §3.9 | ADMIN §4 L143; ADMIN §2 L91 |
| `/v1/tenants/{tenant_id}/users/{user_id}/limits`, `/usage`, `/credentials`, `/sessions` | cluster | tenant administrator; the user for own read and own credentials/sessions | `mgmt:tenants.users.limits.*`, `mgmt:tenants.users.credentials.*`, `mgmt:tenants.users.sessions.*` | A user can inspect own limits/usage but never raise its own ceiling | ADMIN §4 L144 |
| `/v1/namespaces/{namespace_id}`, `/config`, `/memberships`, `/limits`, `/usage` | cluster | tenant administrator or delegate | `mgmt:namespaces.*` | Caller needs a matching tenant/namespace grant | ADMIN §4 L145 |
| Identity-scoped `/s3-credentials`: `/v1/tenants/{tenant_id}/users/{user_id}/s3-credentials` and `/v1/tenants/{tenant_id}/service-accounts/{service_account_id}/s3-credentials`, item `/{credential_id}`, `/rotate`, `/revoke` (expanded paths SEAM-17 §3.20); `N/endpoints` | cluster | tenant administrator, or `namespace.admin` of the credential's namespace; a member for own credentials | `mgmt:tenants.users.s3_credentials.*`, `mgmt:tenants.service_accounts.s3_credentials.*` | The namespace is a body field on create (`namespace_id`) and a list filter, checked against the caller's namespace grant and the identity's `NamespaceMembership`; create/list/rotate/revoke and effective-scope discovery; aliases never recycle old identity generations | [ARCH] scoped identity `/s3-credentials` (ADMIN §9.2 L282; COV §2 L36); expanded paths and namespace binding [PROPOSED] |
| Object `/security-descriptor`, `N/folder-security`, `N/identity-mappings`, propagation jobs | cluster | `namespace.security-admin` | `nvstx:*SecurityDescriptor`, `mgmt:namespaces.identity_mappings.*` | Current access check is authoritative; simulation is FF-019 | ADMIN §9.2 L280; COV §2 L44 |
| `N/secret-references`, separately authorized `S/secret-references` | cluster | `N`: `namespace.admin` or `namespace.security-admin`; `S`: super administrator or a delegated infrastructure role (ADMIN §9.7 L362) | `mgmt:namespaces.secret_references.*`, `mgmt:system.secret_references.*` | Write-only values; versions bound to scope, purpose and destination; namespace secrets never promoted to system credentials | ADMIN §9.2 L284 |
| `/v1/system/key-providers`, `N/key-policies`, `/keys` | cluster | super administrator admits custody adapters; `namespace.key-admin` for namespace key policy | `mgmt:system.key_providers.*`, `mgmt:namespaces.key_policies.*` | List/get never returns root material | ADMIN §4 L150 |
| `S/ingress-groups/.../routing-diagnostics` | cluster | `system.infrastructure-admin` | `mgmt:system.ingress_groups.*` | Opaque, scope-authorized object references; no affinity toggle or raw placement credentials | ADMIN §9.3 L301 |

### 3.23 Namespace, tenant and limit lifecycle effects on authority

[ARCH] rules (each cited); the "AUZ effect" column is [PROPOSED]:

| Event | Architecture rule | AUZ effect | Source |
|---|---|---|---|
| Namespace creation | Logical namespace, policy, credentials and scoped service assignments exist before the endpoint is published | The `NsPolicy` guard, first role bindings and service assignments commit before SEAM-12 publishes the endpoint generation; L0 fails closed for an unpublished endpoint | MVP §6 L464 |
| Namespace suspension | Denies new access and fences capabilities | `NsPolicy` and namespace state generation bump; new requests fail L1; capabilities fail step 6 | MVP §6 L464 |
| Namespace deletion | Also drains work, expires credentials and schedules retention-aware reclamation | All S3 credentials of the namespace move to `Expired`; sessions keep no namespace grant | MVP §6 L464 |
| Namespace restore | New access/fencing generation; old credentials and writer ownership are not reactivated | Restored credential records stay `Revoked`/`Expired` (INV-AUZ-46) | MVP §6 L466; MVP §18 L1300 |
| Admin rights over two namespaces | Create no data-sharing relationship | No action or grant spans two namespaces; COPY across them is rejected at L0 | MVP §6 L450; MVP §7 L528 |
| Tenant/namespace/user/bucket limits | Super administrators set tenant ceilings/reservations; tenant administrators assign namespace/user limits; bucket owners set bucket limits within parent and owner allocations; no one raises their own parent allocation | `may_grant`-style subset check on limits: a new limit is accepted only when it is ≤ the actor's delegable parent allocation | MVP §6 L456; ADMIN §6 L208; ADMIN §4 L144; MVP §15 L1053 |
| Capacity attribution | Capacity is never assigned from an unauthenticated tenant header; request/concurrency/egress/processing activity is charged to the authenticated actor where defined | SEAM-21 receives the `PrincipalId` from the accepted `RequestContext` only | MVP §7 L504; ADMIN §6 L212 |
| User suspension/deletion | Revokes access and fences work; buckets, retained objects and consumed capacity remain; ownership reassignment is explicit | INV-AUZ-50 | ADMIN §2 L91 |

### 3.24 Routing, worker and transport authority

[ARCH] rules for every component that selects, forwards to or serves from a worker (nv-stx-lb scheduler, CP-013
policy, nv-stx-storage workers, transports):

| Rule | Source |
|---|---|
| Routing candidates are restricted to currently authorized, healthy workers with the required bindings/provider versions and security/transport capabilities; the kernel validates the plan CP-013 selects | MVP §12 L818 |
| A namespace is never served from an unapproved rack; namespace boundaries and rack protection stay hard constraints even when a local route is faster | MVP §12 L822, L848 |
| Only trusted services and isolated workers currently authorized for the namespace inspect its requests, query its metadata, transform its bytes or own its RDMA capabilities; an idle worker outside its approved placement/security domain is never a candidate | MVP §12 L872 |
| A nonowner worker needs current device admission, authenticated namespace/role authorization, required namespace key leases and scratch memory before selection | MVP §12 L900 |
| Internal roles inherit device admission but keep independent service/namespace authorization | MVP §3 L280 |
| Immutable namespace context comes from the authenticated endpoint/credential contract for every request; SNI and HTTP authority are validated on every request including multiplexed ones; certificate coverage of several aliases is never authorization to another namespace | MVP §12 L866 |
| Placement hints may change performance but never the pinned version, authorization, retention or fencing outcome; fallback may skip locality work but never bypasses unavailable authorization/quorum or invents a placement | MVP §18 L1307; MVP §12 L886 |
| Authorization is applied at the data-serving worker before usable RDMA authority, including direct paths that bypass the LB payload relay; namespace checks precede RDMA authority; remote processing needs exact endpoint, namespace, range, transport and protected-path admission and gains no implicit trust from RDMA | MVP §20 L1522, L1524; COV §10 L242 |
| Only admitted NIXL backends with explicit scoped credentials are used; ambient host credentials are never inherited for a tenant; tenant bindings cannot load libraries into UROM, receive global host credentials or acquire unbounded DMA | NVI §2 L97, L113 |
| Platform controller access never authorizes customer object operations | NVI §4 L146 |
| Mixed placement in a BF4 cluster keeps the same discovery, authentication and scheduling contracts | MVP §3 L227 |

## 4 Invariants

| ID | Invariant | Tag and source | Test |
|---|---|---|---|
| INV-AUZ-01 | Authentication and authorization are separate steps: no authentication result, claim, provider output or successful login creates roles, namespace membership, grants or capabilities | [ARCH] (MVP §1 L18; ADMIN §3.1 L116, L118; CPD §2 L83, L85; MVP §20 L1491) | CT-AUZ-05, CT-AUZ-06 |
| INV-AUZ-02 | The broker, `LocalAccountAuthenticator` and node-local accounts work with zero installed plugins and without CP-018/019/021/022/023, TiKV, data disks or data-KMS | [ARCH] (MVP §20 L1424; ADMIN §1.1 L21; PCFG §1 L13; COV §3 L89; PDE §2 L29; MVP §18 L1354) | CT-AUZ-01 |
| INV-AUZ-03 | Product/tenant local accounts exist only in CP-019 records administered through CP-023; the host journal never holds or substitutes for them | [ARCH] (MVP §1 L18; CPD §1 L41; COV §3 L89; MKT §1 L33) | CT-AUZ-03 |
| INV-AUZ-04 | Missing or failed product metadata never redirects a tenant login to node-local accounts and never imports users into the journal; the login fails explicitly | [ARCH] (ADMIN §3.1 L110; CPD §6 L263; MKT §17 L770) | CT-AUZ-03 |
| INV-AUZ-05 | A failed, unavailable or rejecting provider fails its selected flow closed; nothing retries another provider or a same-named local account | [ARCH] (ADMIN §3.1 L118; CPD §2 L89; PCFG §3 L64; MKT §9 L436) | CT-AUZ-07 |
| INV-AUZ-06 | Identity is keyed by `(authority_scope, tenant_or_realm, provider_instance_id, issuer, subject)` plus explicit mappings; local and external users are never merged by email or username; a new provider with the same display name inherits nothing | [ARCH] (ADMIN §3.1 L116; MVP §20 L1428) | CT-AUZ-06 |
| INV-AUZ-07 | Realm and provider are pinned before any credential is accepted; credentials go only to the selected mechanism; no password chain | [ARCH] (ADMIN §3.1 L114; MKT §9 L436) | CT-AUZ-07 |
| INV-AUZ-08 | `AuthenticationResult` has no role, grant, namespace or session field; unknown wire fields are rejected | [PROPOSED] structural form of [ARCH] (CPD §2 L83) | CT-AUZ-06 |
| INV-AUZ-09 | An unsupported provider operation never reports success | [ARCH] (CPD §2 L83) | CT-AUZ-08 |
| INV-AUZ-10 | A partial or unsatisfied MFA challenge never creates a session | [ARCH] (ADMIN §3.1 L114; MVP §20 L1428) | CT-AUZ-07 |
| INV-AUZ-11 | Disabling, revoking or removing a provider bumps its generation, fences pending transactions, revokes its sessions and dependent temporary credentials and fences refresh without a healthy callback; node-local login remains available | [ARCH] (ADMIN §3.1 L118; PCFG §3 L64; MKT §9 L436; CPD §2 L89) | CT-AUZ-09 |
| INV-AUZ-12 | No plugin or provider registers or overrides `/v1/auth`, package-management or recovery routes | [ARCH] (ADMIN §1.1 L40; MKT §9 L285; PCFG §3 L62; CPD §2 L85) | CT-AUZ-10 |
| INV-AUZ-13 | Node-maintenance, bootstrap and recovery sessions have distinct audiences, never act as cluster/tenant credentials, and cannot alter tenant state, claim global roles, bypass revocation/retention or substitute for quorum | [ARCH] (ADMIN §3 L97; §3.1 L116; MKT §9 L283; CPD §1 L49; CPD §2 L87) | CT-AUZ-11, CT-AUZ-67 (0.15: the claim session's restriction) |
| INV-AUZ-14 | Management credentials and S3 credentials are distinct; a management or OIDC token is never an S3 credential; management roles never imply object-data rights | [ARCH] (ADMIN §3 L96; §3.1 L128; §2 L87; MVP §15 L1045; MVP §6 L452) | CT-AUZ-12 |
| INV-AUZ-15 | The management target chain is resolved from authority; every nested ID, cursor, filter and destination resolves under it; a route, header or field never confers scope or role | [ARCH] (MVP §15 L1045; ADMIN §2 L85; §4 L154; MKT §9 L281; COV §6 L157) | CT-AUZ-13 |
| INV-AUZ-16 | Effective permission uses only bindings inside the target's tenant chain or system scope; grants from different tenants are never combined | [ARCH] (ADMIN §2 L89) | CT-AUZ-14 |
| INV-AUZ-17 | A grant is within the granter's delegable authority; self-grants, unknown role fields, forged ownership, cross-tenant nested IDs and capability increases above parent policy are rejected; tenant-home principals never hold system roles | [ARCH] (ADMIN §2 L91) | CT-AUZ-15 |
| INV-AUZ-18 | S3 credential lookup is scoped to the endpoint's namespace; credential, endpoint and service identity agree; unsigned headers, URL rewrites, forwarded hosts and PROXY data never change the namespace; presigned URLs carry the same binding | [ARCH] (MVP §6 L448; §12 L828, L874); scoped lookup [PROPOSED] | CT-AUZ-16 |
| INV-AUZ-19 | No raw client secret key is distributed: `nv-stx-lb` receives only date-scoped signing keys, workers receive none | [ARCH] (MVP §12 L874); date-scoped mechanism [PROPOSED] | CT-AUZ-17 |
| INV-AUZ-20 | Evaluators read policy only through a kernel-provided, namespace-scoped snapshot; database scope comes from the kernel-verified principal, endpoint and capability; tenants, plugins and ordinary workers hold no raw TiKV/PD credential or caller-selected prefix | [ARCH] (MVP §6 L387; MKT §3 L84; CONF §5.3 L206; FUTURE-FEATURES Shared requirements L206); purity [PROPOSED] | CT-AUZ-18 |
| INV-AUZ-21 | The kernel accepts a decision only from the configured evaluator at its current generation with matching principal, action, target, source-dependency and guard bindings | [ARCH] (MVP §13 L977; CPD §4 L158; MKT §9 L424) | CT-AUZ-19 |
| INV-AUZ-22 | Plugin results, `Continue`, security signals, advisors and external policy engines only add denials; none grants | [ARCH] (MVP §13 L977; MKT §9 L412; MVP §12 L876; NVI §3 L129; NVI §2 L29; MVP §20 L1540; MKT §1 L35; CPD §3 L135) | CT-AUZ-20 |
| INV-AUZ-23 | Product policy and the Windows check both apply; an allow in one never bypasses a deny in the other | [ARCH] (MVP §13 L987) | CT-AUZ-21 |
| INV-AUZ-24 | The Windows check is ordered and preserves ACE order and the null-versus-empty DACL distinction; it is not blanket deny-overrides | [ARCH] (MVP §13 L981) | CT-AUZ-22 |
| INV-AUZ-25 | Unsupported descriptor forms are rejected losslessly, never stripped; stored canonical bytes round-trip exactly | [ARCH] (MVP §13 L991; §13 L979) | CT-AUZ-23 |
| INV-AUZ-26 | No ACL grant, inheritance, SID mapping or identity realm crosses a namespace; SID strings or names from unrelated realms confer nothing | [ARCH] (MVP §6 L452; §13 L979) | CT-AUZ-24 |
| INV-AUZ-27 | A materialized descriptor older than its folder's current generation is never used; the current one is computed or the request refreshes | [ARCH] (MVP §13 L989) | CT-AUZ-25 |
| INV-AUZ-28 | Publication re-checks the decision's guard set inside the shared conflict guard; a snapshot read alone is insufficient | [ARCH] (MVP §6 L498; §9 L596) | CT-AUZ-26 |
| INV-AUZ-29 | No stale authorization from an unvalidated cache; AUZ caches are namespace-keyed; authentication results are never reused across namespaces. **The lease rule (q40 B):** a storage-local version-head cache with lease invalidation; writers revoke in-commit; a cached guard decision never outlives a revocation. **As #1140 builds it:** storage answers from a cached view only under SEAM-03 INV-MD-62's read leases (`0x1A`), whose clauses (i)-(iv) govern the cache. The lease rule covers cached views of mutable records, every SEAM-03 leased family (operator ruling q52, 2026-11-08: "yes, it covers that wider cache") | [ARCH] (MVP §6 L420, L440, L500); the lease rule: [ARCH] amendment (operator ruling q40 B, 7 November 2026, 17:56 AEDT; its scope, operator ruling q52, 8 November 2026); the #1140 sentence: [PROPOSED] (#1140; SEAM-03 INV-MD-62 (i)-(iv)) | CT-AUZ-27 |
| INV-AUZ-30 | Revocation affects new requests within the revocation deadline and in-flight work at the next bounded revalidation; queued work rechecks at execution | [ARCH] (ADMIN §2 L89; MKT §9 L302; MVP §13 L989; MVP §10 L645); numbers [PROPOSED] | CT-AUZ-28 |
| INV-AUZ-31 | A capability binds tenant, namespace, bucket, exact key, internal generation, range, operation, holder worker with its instance and execution generations and device context, fence, provider/binding profile and policy generation, and is usable only by its holder; public aliases are resolved first | [ARCH] (MVP §9 L613; MVP §12 L973) | CT-AUZ-29 |
| INV-AUZ-32 | Capabilities are re-verified at every process boundary; each hop issues an attenuated child and never forwards a received token; attenuation only narrows | [ARCH] revalidate at each boundary (MVP §4 L333); mechanism [PROPOSED] | CT-AUZ-30 |
| INV-AUZ-33 | A chunk location, RDMA token, NIXL descriptor, routing hit or cache hit never authorizes disclosure | [ARCH] (MVP §9 L613; §12 L882; NVI §2 L107; NVI §5 L156) | CT-AUZ-31 |
| INV-AUZ-34 | No credential, key or capability is issued to a service before its admission; capabilities carry the holder's admission reference | [ARCH] (MVP §18 L1323; ADMIN §1.1 L46) | CT-AUZ-32 |
| INV-AUZ-35 | On drain, capabilities are revoked before registrations or service identity are destroyed | [ARCH] (MVP §12 L860) | CT-AUZ-33 |
| INV-AUZ-36 | Invocation rights are the AUZ intersection; output to another bucket needs a destination grant from that destination's authority; invocations carry no SigV4 secret, root KMS credential, raw database connection or unrestricted URL | [ARCH] (MKT §4 L151, L155; §9 L392; MKT §14 L673) | CT-AUZ-34 |
| INV-AUZ-37 | A bucket binding never controls login, admits privileged code or disables mandatory authorization, isolation or retention | [ARCH] (MKT §4 L133; MKT §3 L79; ADMIN §3.1 L112; PCFG §5 L109; MVP §1 L24; MKT §4 L165; MVP §7 L517) | CT-AUZ-35 |
| INV-AUZ-38 | Only super administrators admit `AuthenticationProvider` code; tenant administrators configure approved providers only for their own realm | [ARCH] (ADMIN §3.1 L112; CPD §2 L87; COV §3 L89; PCFG §3 L62) | CT-AUZ-35 |
| INV-AUZ-39 | No administrator or break-glass path bypasses Object Lock (COMPLIANCE absolutely), admission or revocation, or obtains raw cross-namespace database/device access or non-exportable keys | [ARCH] (MVP §7 L545; §15 L1045, L1071, L1073; ADMIN §2 L87; CONF §5.6 L243; FUTURE-AI-DATA-CENTER-PLAN §3 L48) | CT-AUZ-36 |
| INV-AUZ-40 | GOVERNANCE reduction needs the operation permission, `s3:BypassGovernanceRetention` and an explicit valid `x-amz-bypass-governance-retention: true` header; legal-hold removal needs legal-hold management; governance bypass never removes a legal hold | [ARCH] (MVP §7 L544, L546); requiring the bypass header to be among the SigV4 signed headers is [PROPOSED], by analogy with the signed lock-token rule (MVP §7 L564) | CT-AUZ-37 |
| INV-AUZ-41 | Pre-authentication discovery and errors reveal no tenant inventory or user existence; cross-scope denials disclose no foreign names, counts or metadata | [ARCH] (ADMIN §3.1 L126; §3 L99; MVP §18 L1298; ADMIN §9.2 L289) | CT-AUZ-38; CT-AUZ-61 (0.21, unit half for access keys: a revoked key renders as an unknown one, §6) |
| INV-AUZ-42 | Passwords, API and S3 secrets, refresh secrets and assertion bodies never appear in logs, traces, list/get, audit diffs or diagnostics; only verification material is stored; new API secrets are returned once | [ARCH] (ADMIN §3 L97; §3.1 L126; §9.2 L284) | CT-AUZ-39 |
| INV-AUZ-43 | Node-local passwords and recovery secrets are never sent to the console or to an external provider | [ARCH] (MVP §15 L1023; ADMIN §1.3 L58; §3.1 L114; DIST §3 L90) | CT-AUZ-40 |
| INV-AUZ-44 | Password hashing, TLS, authentication, authorization and audit are never weakened or disabled for footprint, benchmarks or development fit; single-node development keeps the same ACL, namespace and lock contracts | [ARCH] (MVP §1 L47; §3 L206, L230, L232; §18 L1358; CPD §6 L261; PDE §2 L25; CPD §1 L37) | CT-AUZ-41 |
| INV-AUZ-45 | Development grants bind node, console binding, principal, mode epoch, target and expiry, never act as production authorization and die on an epoch change; no remote API enables development mode | [ARCH] (PDE §3 L60; ADMIN §9.5 L332, L336; MVP §3 L250) | CT-AUZ-42 |
| INV-AUZ-46 | Restore or replay never reactivates old credentials, sessions or writer ownership | [ARCH] (MVP §6 L466; §18 L1300) | CT-AUZ-43 |
| INV-AUZ-47 | Storage and key administrators are separate roles; a verifier requester never approves itself; attestation reference/policy changes need security-administrator authority | [ARCH] (MVP §18 L1321, L1323; §15 L1073; §3 L274) | CT-AUZ-44 |
| INV-AUZ-48 | No allow-all evaluator and no authenticate-everything placeholder exists in any build, stage or mode | [ARCH] (CPD §5 L194; CPD §2 L91; PDE §3 L64) | CT-AUZ-45 |
| INV-AUZ-49 | Tokens, sessions and cursors are audience/authority bound (node scope carries `authority_scope=node` and `node_id`); every AUZ record carries immutable IDs and its tenant/namespace owner where applicable | [ARCH] (PCFG §3 L56; COV §3 L79; MVP §6 L413; ADMIN §1.3 L68) | CT-AUZ-46 |
| INV-AUZ-50 | Suspending or deleting a principal revokes access and fences work but never deletes buckets, retained objects or consumed charges | [ARCH] (ADMIN §2 L91) | CT-AUZ-47 |
| INV-AUZ-51 | LIST and search output is authorization-aware; continuation tokens are bound to principal and query and revalidated; restricted-ACL scans are budgeted without leaking names or counts | [ARCH] (MVP §13 L993; §7 L520, L524; CPD §3 L105) | CT-AUZ-48 |
| INV-AUZ-52 | Derived outputs require current source-dependency authorization on every read or use; a source ACL change invalidates derived access before index cleanup finishes | [ARCH] (MVP §9 L607; MKT §8 L269; MKT §14 L677; MKT §10 L503; MKT §9 L335, L344; CPD §3 L141) | CT-AUZ-49 |
| INV-AUZ-53 | There is exactly one authorization engine (the kernel accepting the configured CP-018 decision): the plugin framework creates no second authorization engine, metadata commit path or key authority; provider receipts never prove correct ACL evaluation; tenant approval never grants trusted-provider privileges | [ARCH] (MKT §3 L125; MKT §3 L82; MKT §14 L675; MVP §20 L1440); (0.14) the engine is the namespace's selected authorization provider, or with none the core `OwnerOnlyEvaluator` (§3.11.1), never both [PROPOSED] | CT-AUZ-19, CT-AUZ-45 |
| INV-AUZ-54 | Ordinary editable or owner-applied metadata, tags and labels never grant privileges; the same current policy applies to GET, LIST/search, datasets and exports | [ARCH] (FUTURE-FEATURES FF-010 L114; COV §6 L172) | CT-AUZ-53 |
| INV-AUZ-55 | Namespace boundaries, approved racks and admitted security class outrank locality and idle capacity; certificate coverage, SNI aliases, raw IPs, route hints, forwarded headers and PROXY metadata never select a namespace or grant access; a nonowner worker needs current admission, namespace/role authorization and required key leases before selection | [ARCH] (MVP §12 L822, L828, L848, L866, L872, L874, L900; MVP §3 L280) | CT-AUZ-52 |
| INV-AUZ-56 | Placement hints, routing diagnostics and routing fallback change performance only; they never change the pinned version, authorization, retention or fencing outcome and never bypass unavailable authorization or quorum | [ARCH] (MVP §18 L1307; MVP §12 L882, L886; ADMIN §9.3 L301) | CT-AUZ-52 |
| INV-AUZ-57 | Retrieval and context caches: index candidates are untrusted until the authority resolves them; cached derived content keeps complete restrictive lineage and is rechecked before release; external disclosure needs an explicit destination grant; context-cache entries are private to a session/principal unless an explicitly authorized shared scope exists | [ARCH] (FPC §4.2 L72-L76; FPC §5 L90-L92; MVP §20 L1548-L1550; COV §6 L174; CPD §7 L288) | CT-AUZ-54 |
| INV-AUZ-58 | Namespace credentials, policy and service assignments exist before its endpoint is published; suspension denies new access and fences capabilities; deletion expires credentials; administering two namespaces creates no data-sharing relationship | [ARCH] (MVP §6 L450, L464) | CT-AUZ-55 |
| INV-AUZ-59 | Limit authority is hierarchical: super administrators set tenant ceilings, tenant administrators namespace/user ceilings, bucket owners bucket limits within parent and owner allocations; no principal raises its own ceiling or parent allocation | [ARCH] (MVP §6 L456; ADMIN §6 L208; ADMIN §4 L144; MVP §1 L28) | CT-AUZ-56 |
| INV-AUZ-60 | Card registration, console residency, artifact distribution and tenant installation confer no tenant/object authority, no bucket activation and no hardware privilege | [ARCH] (CPD §2 L74; DIST §5 L129-L136; MKT §16 L712; MKT §17 L743) | CT-AUZ-35, CT-AUZ-57 |
| INV-AUZ-61 | Every `ActionId` passes the §3.9 text bounds when it is built or decoded: one of the five live planes, never the retired `node` or `recovery`, a name of 1..=120 bytes of `[A-Za-z0-9._]` without a leading, trailing or doubled `.`, and at most 128 bytes in all. No surface normalises an action's text | [PROPOSED] (0.5) | CT-AUZ-60 |
| INV-AUZ-62 | (0.14) With no authorization provider selected, the data-plane decision is owner-only and fails closed. A bucket or object action on the closed owner list for its target kind is allowed only to the bucket's owner who is also a namespace member, read in a snapshot bound to the request's namespace, bucket and principal. `s3:CreateBucket` is allowed only to the namespace owner, its tenant root (OD-AUZ-30). Everything else is denied. The core never parses or evaluates a bucket-policy document, role binding or ACL, and a deny never reveals whether the bucket exists. Only a persisted explicit `Selection::None` selects owner-only. A missing or undecodable selection, and a selected provider that is unavailable, deny (503 or the DM refusal) and never fall back to owner-only (§3.11.1) | [PROPOSED] (operator directive, 3 November 2026; operator directive D38; XO ruling D38.1 under it; MVP §13 L977 as amended) | CT-AUZ-64 |
| INV-AUZ-63 | (0.14) Changing which authorization provider a namespace selects, or selecting none, advances its `PolicyGeneration` in the same transaction. No decision, cache entry or capability from before the swap is accepted after it (§3.11.2) | [PROPOSED] (operator directive, 3 November 2026: providers are swappable) | CT-AUZ-65 |
| INV-AUZ-64 | (0.16) A PUT's `InternalGenerationId` is minted by the nv-stx-lb kernel when it mints the PUT token. It comes from a CSPRNG, has at least 128 bits, is drawn once per minted token and is never client-supplied. The PUT token binds it, and the holder checks a PUT against `PutTarget.generation` at step 5, never against the token's own value (§3.15 "The PUT generation") | [PROPOSED] (0.16; XO ruling X7 (a), 4 November 2026); fresh generation per publication [ARCH] (MVP §6 L494) | CT-AUZ-62, CT-AUZ-66 |
| INV-AUZ-65 | (0.15) The node activation claim is single use: one consume creates the first node administrator and closes the claim for good. A consumed claim is never reopened, renewed or re-created, whether by provider removal, a restart, or a corrupt or missing record; a store that lost the claim record fails closed and never answers "no claim". Renew replaces the secret of a claim not yet consumed, including one past its expiry, and never reopens a consumed claim (SEAM-17 renews a lost claim locally with `POST /local/v1/node/claim-info`, §3.10.5 there since 0.16, which replaced `--renew`; renewing an expired one is this seam's §3.19 gate S4-4, carried by SEAM-17 OD-MGT-37) | [ARCH] (ADMIN §1.1 L25, L36; SEAM-17 §3.10.3); the fail-closed store rule [PROPOSED] | CT-AUZ-02 |
| INV-AUZ-68 | (0.18) A capability is issued only by the kernel (`authority::capability::issue`), from a kernel-minted `RequestContext`. Its object, scope, operation, principal, policy generation and writer fence are taken from that context, never from a caller field. A read or delete token names only the version the context was resolved to, and a PUT token names the context's key at the caller's write generation. The range lies within the context's authorized range, the holder is one admitted storage worker, and no `CapabilityBinding` leaves the kernel. LIST and `ObjectPublish` are refused in v1 (§3.15 "Issuer") | [PROPOSED] (0.18; XO rulings of 4 and 5 November 2026); the bound scope [ARCH] (MVP §9 L613) | CT-AUZ-68 |

## 5 Versioning and compatibility

| Item | Rule | Tag |
|---|---|---|
| Seam version | `SEAM_VERSION = "0.1"` in `nv-stx-auth` and `cp-018-authz`; minor = additive optional fields, new actions, new roles; major = any new required field, changed evaluation rule or changed token/capability layout | [PROPOSED] |
| Record schemas | Every AUZ record carries `schema_version: u16`; a reader rejects an unknown major version or an unknown required field; optional unknown fields are preserved on rewrite, never stripped | [ARCH] reject unknown required (MVP §4 L333, L339); preservation [PROPOSED] |
| Tokens | Text prefix carries the format version (`nvx1a_`, `nvx1r_`, `nvx1s_`, `nvx1v_`, owned by SEAM-17 §3.10.2); a new format uses a new prefix; verifiers accept the previous format during a published overlap equal to the maximum token lifetime | [PROPOSED] |
| Capabilities | `version` byte and DM-CBE struct codes `0x1401`/`0x1402` with schema version; unknown version, kind, flag bit, struct code or critical extension ⇒ reject; nodes negotiate the capability version per session (SEAM-08 handshake) and a mixed-version cluster issues the lowest common version | [ARCH] reject unknown required capability (MVP §4 L333); negotiation [PROPOSED] |
| Provider APIs | `AUTHN_PROVIDER_API` and `AUTHZ_EVALUATOR_API` are `(major, minor)`; admission (SEAM-16) rejects a package whose major differs; minor additions are optional on both sides | [ARCH] runtime API/ABI admission (MVP §20 L1460); scheme [PROPOSED] |
| Action registry, built-in roles, `CapKind`, `CredentialKind`, error codes | Append-only; retired entries marked "Retired", never reused | [PROPOSED] |
| Windows descriptors | MS-DTYP revision 1 descriptors and revision 2 ACLs only; anything else rejected losslessly; extending the supported ACE set is a minor version gated by the conformance suite | [ARCH] lossless rejection (MVP §13 L991) |
| Plugin/provider changes | Informational warning only; no historical compatibility scans, migration or retention of old providers; session fencing on provider change is a current security requirement, not compatibility preservation | [ARCH] (ADMIN §3.1 L130; MVP §20 L1460) |
| Key rings (credential sealing `s3-credential-seal`), assertion signing (SEAM-13 §3.19.1 `authz-assertion`, the minter's `svc` leaf) and capability session keys | Rings rotate with overlap; `key_id` selects the member; retirement only after the longest dependent lifetime (sealed secrets: after the re-seal job). Assertion signing has no ring and follows the signer leaf's own renewal (SEAM-13 §3.12, §3.16 rule 4): each assertion carries its chain, so a renewal never invalidates an assertion within its 60 s TTL, and no assertion outlives its leaf. Management tokens are opaque and have no MAC key (OD-AUZ-14). Capability session keys never rotate within a session; a new key is a new SEAM-08 session (§3.15.1) | [PROPOSED] |
| Confidential profile | Owner-controlled authority above the administrative hierarchy is a reserved constraint [ARCH] (MVP §15 L1045; CONF §5.6 L243); older or baseline nodes reject unknown required profiles or capabilities and configuring a future confidential profile fails clearly until its gates pass [ARCH] (MVP §4 L333). Mechanism: an extension context field and an owner role class are reserved in AUZ records and capabilities [PROPOSED]. The next phase reuses the same ACL code (CONF §14 C1 L535), evaluates CP-018 inside the protected namespace authority (CONF §12 L423), authorizes inside the confidential LB (CONF §5.2 L191), binds the trust class to namespace identity and service grants (CONF §1.2 L46), keeps evidence verification, customer policy authorization and key custody separate (CONF §5.4 L223), never lets tenant installation or bucket activation override owner policy (CONF §14 C2 L547), admits plain S3 clients only under the declared authorized-client policy (CONF §5.8 L288), and requires strict readers to hold current witness-authorized state before serving a permission decision (CONF §8 L332; CONF §14 C4 L569) [ARCH] |

## 6 Failure semantics

AUZ error codes (registered with SEAM-20 in `schemas/errors/auz.v1.toml`; S3 rendering by SEAM-07,
management problem documents by SEAM-17) [PROPOSED; stable machine codes and distinct authentication/authorization/
unavailable classes ARCH (ADMIN §3 L102; ADMIN §1.1 L42)]:

| Code | Meaning | Retry | S3 rendering | Management rendering |
|---|---|---|---|---|
| `AUZ_LOGIN_FAILED` | Wrong credential, unknown account or unmapped identity (one code, no existence oracle); (0.15) also a match whose §3.4 step 6 standing check answers `Stale` or fails, or whose rehash write answers `Stale` | no (throttled) | n/a | 401 |
| `AUZ_ASSURANCE_INSUFFICIENT` | Step-up required | after step-up | n/a | 401 + required AAL |
| `AUZ_PROVIDER_UNAVAILABLE` | External provider failed or timed out | yes, same provider | n/a | 503 `provider_unavailable` |
| `AUZ_TXN_EXPIRED`, `AUZ_TXN_FENCED`, `AUZ_REPLAY` | Login transaction expired, fenced by provider change, or replayed | restart login | n/a | 401 |
| `AUZ_RATE_LIMITED` | Login-attempt throttle (§3.5.1): a per-account or per-(account, source) backoff is active; the same response for existing and unknown accounts; pre-authentication budgets raise SEAM-21 `ADM_PREAUTH_BUDGET` instead | after `Retry-After` (whole seconds until the backoff ends, §3.5.1) | n/a (S3 pre-authentication budgets are `ADM_PREAUTH_BUDGET`) | 429: kind `overloaded` with a per-code `http = 429` override, as SEAM-20 §3.6 registers for `ADM_PREAUTH_BUDGET` (registered: SEAM-20 0.16, AUZ ordinal 30, #488) |
| `AUZ_TOKEN_INVALID`, `AUZ_TOKEN_EXPIRED`, `AUZ_SESSION_REVOKED` | Token malformed, unknown, rotated away (an access token a refresh replaced; a previously rotated refresh token presented again revokes the session and is `AUZ_SESSION_REVOKED`, §3.7) or bound to another audience (tokens are opaque and carry no MAC, OD-AUZ-14; route authority is SEAM-17's 421, §3.7), expired, or session revoked | refresh or re-login | n/a | 401 |
| `AUZ_TIME_UNTRUSTED` | Trusted time unavailable for an expiry decision | yes | `503 ServiceUnavailable` | 503 |
| `AUZ_CREDENTIAL_UNKNOWN`, `AUZ_CREDENTIAL_REVOKED` | AKID not found in this namespace, or not active. (0.28) `AUZ_CREDENTIAL_UNKNOWN` is also the code of two `AuthError` variants, `CredentialUnknown` and `SealIntegrity` (a held ring did not open one record, §3.8 step 7), and the answer to every fault confined to one record (§3.8 placement rule): such a record must render exactly like an unknown key, and only the host's integrity alarm tells them apart | no | `403 InvalidAccessKeyId` | 401 |
| `AUZ_NAMESPACE_MISMATCH`, `AUZ_SERVICE_NOT_ASSIGNED`, `AUZ_PRINCIPAL_INACTIVE`, `AUZ_DENIED` | Binding or authorization denial | no | `403 AccessDenied` (no foreign detail) | 403, or 404 when the caller cannot list the parent |
| `AUZ_NOT_FOUND` | Nested ID does not resolve under the authorized parent chain | no | per SEAM-07 (`NoSuchBucket`/`NoSuchKey`) | 404 |
| `AUZ_ESCALATION_REJECTED` | Delegation/self-grant/ceiling violation (audited) | no | n/a | 403 |
| `AUZ_POLICY_CHANGED`, `AUZ_STALE_GENERATION` | Guard set changed between decision and use/commit, or the capability holder's instance/execution generation is stale (§3.15 steps 3b and 6) | yes (new decision; reselect for a stale holder) | `503 ServiceUnavailable` or retried internally once | 409 |
| `AUZ_CAPABILITY_INVALID` | Capability decode, MAC, holder worker or device context (audited security event), lifetime, scope or revocation-list check failed (§3.15 steps 1-2, 3a, 4, 5, 7) | the issuing kernel re-issues once and redispatches before execution (SEAM-08 §3.8); the same token is never presented again | internal retry, then `403 AccessDenied` | n/a |
| `AUZ_EVALUATOR_UNAVAILABLE`, `AUZ_DEPENDENCY_UNAVAILABLE` | CP-018, CP-019 or CP-023 missing/failed. Metadata quorum loss is not mapped here: it propagates `MD_QUORUM_UNAVAILABLE` (kind `quorum_unavailable`; management `code = dependency_unavailable` with `detail_code = MD_QUORUM_UNAVAILABLE`, SEAM-20 OD-ERR-18), so recovery tests can tell no quorum from an unavailable provider or dependency (COV §3 L91). (0.26) [PROPOSED] On the holder's §3.15 step-6 guard re-read, a failed snapshot read is `AUZ_DEPENDENCY_UNAVAILABLE` → `RpcStatus` `AUTHORITY_UNAVAILABLE` (12), except metadata quorum loss, which stays `MD_QUORUM_UNAVAILABLE` (kind `quorum_unavailable`, also `RpcStatus` 12, SEAM-08 §3.8) per the [ARCH] "Metadata quorum loss" row below (§3.15 "Guard-set carriage"). Both codes are `RpcStatus` `AUTHORITY_UNAVAILABLE` (12) on the wire, and both are retryable (`backoff`) (SEAM-14 owner ruling, 6 November 2026, correcting the B6/#712 wording) | yes | `503 ServiceUnavailable` | 503 `provider_unavailable` / `dependency_unavailable` |
| `AUZ_FEATURE_NOT_INSTALLED` | Product identity features without CP-023 | no | n/a | 501/404 `feature_not_installed` |
| `AUZ_DESCRIPTOR_UNSUPPORTED`, `AUZ_DESCRIPTOR_REFRESH` | Unsupported descriptor form; descriptor generation catching up | no / yes | `400 InvalidArgument` / internal retry | 422 / 409 |
| `AUZ_SECRET_ALREADY_DELIVERED` | Reserved: registered and raised nowhere. A replay of a create that returned a secret answers the recorded 2xx without the secret (§3.7) and never this code (OD-AUZ-37 (a), closed in draft); a later non-replay use needs its own §6 row and never reuses it for a replay | no | n/a | 409 |
| `AUZ_BOOTSTRAP_CLOSED` | Activation claim already consumed, past its expiry (§3.19 gate S4-4), or first-administrator bootstrap closed | no | n/a | 404 `not_found` (SEAM-17 §3.10.3: a second consume reveals nothing about claim state) |
| `AUZ_SID_IN_USE` | An identity-mapping write names a SID that this namespace maps, or once mapped, to a different subject (§3.14) | no | n/a | 409 `already_exists` |

[PROPOSED] (0.21) `AUZ_CREDENTIAL_UNKNOWN` and `AUZ_CREDENTIAL_REVOKED` share one S3 rendering and one message
template, so on S3 a revoked, disabled or expired key renders byte-identically to an unknown one: the same status, S3
code and `<Message>` (§3.8 checks 1 and 3; INV-AUZ-41; SEAM-20 §3.20 renders `<Message>` from the registry template). Their
`message_id`s stay distinct (SEAM-20 stable template IDs, never rendered on S3), so audit and telemetry still tell them
apart. Neither code may be listed for `x-nv-stx-error-code` or `<NvStxDetail>` (SEAM-07 §3.22, OD-S3-02), because a
listed name would tell them apart; the manifest check that refuses such a listing is owed to SEAM-07. A per-code S3
override (SEAM-20 §3.20, the fragment's `s3`, which the `InvalidAccessKeyId` this table promises needs) is set on both
codes or on neither: an override on one alone would tell them apart again, so CT-AUZ-61 compares the two overrides once
the registry carries them. Not covered:
response timing (a lookup hit against a miss), which stays with the real-card CT-AUZ-16. Both codes are S3-only; a
management problem document would differ in `detail_code` (SEAM-20 OD-ERR-19) if either were ever rendered there.

[PROPOSED] (0.9) Kind and retry class per code. With these, the codes become registrable in
`schemas/errors/auz.v1.toml`, domain `0x0E` (SEAM-20 §3.4, §3.6: an owner table must give both). Each kind is a
SEAM-20 §3.3 public code whose §3.21 management status equals the "Management rendering" column above. Each retry
is a SEAM-20 §3.10 `RetryClass` that stands for the free-text "Retry" column. The rows that SEAM-20 §3.6 seeds
(`AUZ_DENIED`, `AUZ_CREDENTIAL_UNKNOWN`, `AUZ_TOKEN_INVALID`, `AUZ_SESSION_REVOKED`, `AUZ_PROVIDER_UNAVAILABLE`,
`AUZ_ESCALATION_REJECTED`, `AUZ_CAPABILITY_INVALID`, `AUZ_RATE_LIMITED`) give the seed's kind and retry, so this
table supersedes those seeds. Effect is `none` for every code (the kind default; none of these is raised after
execution starts). The fragment registers the codes in this table's order. `AUZ_RATE_LIMITED` needs the SEAM-20
§3.21 approved `http = 429` override, which the registry generator cannot express yet. It is registered when the
generator gains that support, and takes the next free ordinal (SEAM-20 §3.6: "a code classified later takes the
next free ordinal").

| Code | Kind | Retry |
|---|---|---|
| `AUZ_LOGIN_FAILED` | `unauthenticated` | `no` |
| `AUZ_ASSURANCE_INSUFFICIENT` | `unauthenticated` | `after_change` |
| `AUZ_PROVIDER_UNAVAILABLE` | `provider_unavailable` | `backoff` |
| `AUZ_TXN_EXPIRED` | `unauthenticated` | `no` |
| `AUZ_TXN_FENCED` | `unauthenticated` | `no` |
| `AUZ_REPLAY` | `unauthenticated` | `no` |
| `AUZ_RATE_LIMITED` | `overloaded` (`http = 429`, SEAM-20 §3.21) | `backoff` |
| `AUZ_TOKEN_INVALID` | `unauthenticated` | `no` |
| `AUZ_TOKEN_EXPIRED` | `unauthenticated` | `no` |
| `AUZ_SESSION_REVOKED` | `unauthenticated` | `no` |
| `AUZ_TIME_UNTRUSTED` | `freshness_unavailable` | `backoff` |
| `AUZ_CREDENTIAL_UNKNOWN` | `unauthenticated` | `no` |
| `AUZ_CREDENTIAL_REVOKED` | `unauthenticated` | `no` |
| `AUZ_NAMESPACE_MISMATCH` | `permission_denied` | `no` |
| `AUZ_SERVICE_NOT_ASSIGNED` | `permission_denied` | `no` |
| `AUZ_PRINCIPAL_INACTIVE` | `permission_denied` | `no` |
| `AUZ_DENIED` | `permission_denied` | `no` |
| `AUZ_NOT_FOUND` | `not_found` | `no` |
| `AUZ_ESCALATION_REJECTED` | `permission_denied` | `no` |
| `AUZ_POLICY_CHANGED` | `stale_generation` | `refresh` |
| `AUZ_STALE_GENERATION` | `stale_generation` | `reselect` |
| `AUZ_CAPABILITY_INVALID` | `permission_denied` | `refresh` |
| `AUZ_EVALUATOR_UNAVAILABLE` | `provider_unavailable` | `backoff` |
| `AUZ_DEPENDENCY_UNAVAILABLE` | `dependency_unavailable` | `backoff` |
| `AUZ_FEATURE_NOT_INSTALLED` | `feature_not_installed` | `after_change` |
| `AUZ_DESCRIPTOR_UNSUPPORTED` | `validation_failed` | `no` |
| `AUZ_DESCRIPTOR_REFRESH` | `state_conflict` | `backoff` |
| `AUZ_SECRET_ALREADY_DELIVERED` | `already_exists` | `no` |
| `AUZ_BOOTSTRAP_CLOSED` | `not_found` | `no` |
| `AUZ_SID_IN_USE` | `already_exists` | `no` |

(0.27) [PROPOSED] **nv-stx-lb's one re-read of `ReadPolicyState`.** The retry column above governs what a client sees.
It does not cover one internal re-read that nv-stx-lb makes within what is left of the request deadline:
- On SEAM-03 `MD_GUARD_KEY_UNKNOWN`, the re-read is SEAM-03's rule (its §6 row: "the LB refreshes its view and
  retries once"; §3.16 item (d)). If the second answer is again `MD_GUARD_KEY_UNKNOWN`, the request fails closed
  with this seam's decision, `AUZ_DENIED` (`AccessDenied`). `MD_GUARD_KEY_UNKNOWN` never reaches the client.
- On `AUZ_SERVICE_NOT_ASSIGNED` (an assignment that moved, the XO's order of 3 November 2026), the lb re-reads once.
  If the second answer is the same, it renders as the code table says. The code's retry class stays `no`: a client
  never retries it.
- The re-read applies to `ReadPolicyState` only, which runs after the signature is verified. `LookupCredential`,
  which runs before it, is never re-read for either code; its only refetch is the one on a signature mismatch
  (§3.8 "No recency oracle"). A re-read there would double the storage calls an unauthenticated caller can cause.

| Condition | Behaviour | Tag |
|---|---|---|
| CP-018 (or another authorization provider) selected by the namespace's profile but absent, failed or not admitted | Data requests needing authorization fail 503 `AUZ_EVALUATOR_UNAVAILABLE`, never owner-only and never allow-all; cluster management fails `provider_unavailable`; node scope unaffected (§3.11.1 rule 8) | [ARCH] (CPD §5 L194; ADMIN §1.1 L42; MVP §12 L969); the no-fallback clause [PROPOSED] (0.14) |
| (0.14) No authorization provider selected (an explicit `Selection::None` in the profile) | The core `OwnerOnlyEvaluator` decides (§3.11.1). A missing or undecodable selection is not "none": it denies as in the row above, or with its DM refusal | [PROPOSED] (operator directive, 3 November 2026; MVP §13 L977 as amended) |
| Metadata quorum loss | Stop mutations; reads needing fresh authorization fail unless an explicit lease policy proves validity; product-realm logins fail; node login works; the error is `MD_QUORUM_UNAVAILABLE` (SEAM-20 OD-ERR-18), never an `AUZ_*` code | [ARCH] (MVP §6 L500; §12 L969; CPD §6 L253; COV §3 L91) |
| CP-023 or CP-019 removed after configuration | Node-local management stays available; no cluster roles granted, no local tenant writes, no quorum or security override | [ARCH] (CPD §6 L253; COV §3 L83) |
| External identity-provider outage | That flow returns an explicit authentication-service error; no local fallback; existing sessions continue only within their declared revalidation/claim-freshness bound | [ARCH] (ADMIN §3.1 L118; COV §6 L163) |
| Provider process crash | Its pending transactions fail; host login and package management continue | [ARCH] (CPD §6 L263; ADMIN §3.1 L126) |
| `CredentialAuthority` unreachable (nv-stx-storage or C2 `LookupCredential` down) | Cached signing-key grants remain usable until `not_after` while guard reads still apply revocation; new derivations fail 503 | [PROPOSED] (OD-AUZ-01) |
| Trusted time lost | Cluster-scope expiry decisions return `AUZ_TIME_UNTRUSTED`; node scope uses boot-bound monotonic lifetimes | [PROPOSED] (OD-AUZ-05) |
| Revocation during an in-flight read | At the next revalidation the worker stops issuing windows, fences DMA, fails the stream; bytes already delivered cannot be retracted | [ARCH] (FPC §3 L52; MVP §13 L989; MKT §6 L245) |
| Revocation during an in-flight write | G2 re-check fails at publication; staged data is abandoned and reclaimed by SEAM-05 recovery | [ARCH] (MVP §6 L498; §9 L596) |
| Crash during a role/credential/descriptor change | The change, its guard bump, outbox invalidation and audit commit in one transaction or not at all; propagation jobs resume from their cursor; access uses on-the-fly inheritance meanwhile | [ARCH] audit/outbox before acknowledgement (ADMIN §3 L100); job model [PROPOSED] |
| Refresh-token reuse | The whole session is revoked and audited | [PROPOSED] |
| Lost create response for a secret-bearing credential | Replay returns the recorded result without the secret (`secret: null`, `secret_status: "already_delivered"`, §3.7); the caller revokes and recreates. A replay never answers `AUZ_SECRET_ALREADY_DELIVERED` (OD-AUZ-37 (a), closed in draft) | [PROPOSED] (OD-AUZ-24, OD-AUZ-37) |
| Key revocation in the KMS | Dependent capabilities in that key domain are revoked within the documented deadline; new unwraps fail closed | [ARCH] (MVP §10 L645) |
| Host journal cannot persist an auth mutation or its audit | Reject the mutation explicitly; read-only diagnosis continues | [ARCH] (ADMIN §1.1 L36; MVP §3 L206) |

[PROPOSED] (0.15; code: WP-D0-05 S4b, stacked on this version) **Outcome unknown.** A host-journal write whose
`write()` or `fdatasync()` failed may or may not be durable. The store answers `StoreError::OutcomeUnknown`, and the
auth library passes it through as `AuthError::OutcomeUnknown`, never as `AUZ_DEPENDENCY_UNAVAILABLE`. It has no AUZ
code, like `AuthError::InvalidInput`, so it is neither a row of the code table nor of the kind-and-retry table: the
management host renders SEAM-20's `ERR_OUTCOME_UNKNOWN` (kind `outcome_unknown`, effect `unknown`, retry `reconcile`)
with a `ReconcileRef::Operation`, and the restart refold of the journal decides the outcome (SEAM-20 INV-ERR-13; nv-stx
ruling, 4 November 2026). This refines the [ARCH] row above and does not contradict it:
- A failure before the first write (a refused budget, a read-only or damaged journal, a failed open) is the explicit
  rejection that row requires. It is `StoreError::Unavailable`, which the library answers `AUZ_DEPENDENCY_UNAVAILABLE`
  (effect `none`). That library code also covers refusals that are not the journal's, such as a random-source failure,
  a poisoned lock, a revision overflow or a codec self-check. So the host renders `MGT_LOCAL_PERSIST_FAILED` only where
  it can attribute the refusal to the journal, and `AUZ_DEPENDENCY_UNAVAILABLE` otherwise; the effect is `none` either
  way.
  - (0.18, owed from the #613 review) **The realm-pin refusal cannot be attributed yet.** The store's refusal to commit
    a first administrator of another realm (§3.19 gate S4-7) is `StoreError::Unavailable` today, so the host cannot
    tell that caller error from a journal refusal. A distinct `StoreError` variant for it, with its mapping, is owed.
    It is a trait change, asked of nv-stx3 for WP-D0-05 S4c; this version changes no trait. Until it lands, the refusal
    writes nothing and fails closed with effect `none`.
- A write that may already be durable is never acknowledged ("do not acknowledge an undurable install", ADMIN §1.1
  L36). It answers `outcome_unknown`, and the restart refold decides it.
  - (0.18, owed from the #613 review) **A failed segment roll is outcome unknown.** The journal rolls to a new segment
    inside the append, before the batch's write; a failed roll is an I/O error and is answered `OutcomeUnknown`
    conservatively, never a false "not applied" (SEAM-19 0.28 §3.20).
- SEAM-17 is asked to align. Its §3.6 journal-append rule and its `MGT_LOCAL_PERSIST_FAILED` row ("I/O error") still
  map every failed append to `MGT_LOCAL_PERSIST_FAILED`. For an AUZ mutation, that code covers only a failure before
  the first write; a failed `write()` or `fdatasync()` is `ERR_OUTCOME_UNKNOWN` (nv-stx3's SEAM-17 change, pending).
  Answering `outcome_unknown` is this seam's reading of ADMIN §1.1 L36's "reject that mutation explicitly"; it is
  flagged to the XO.

`outcome_unknown` is rendered only for administrative mutations (claim consume and renew, account and credential
administration, session revocation). On the login path, `outcome_unknown` never reaches the client: a distinct answer
after a password match would confirm the password (§3.4 step 5, A2; step 6).
- A store failure of the standing check, `Unavailable` or `OutcomeUnknown`, is `AUZ_LOGIN_FAILED`.
- A store failure of the rehash write after a `Current` check is best effort: the login stands. After `Unavailable`
  the rehash is retried at the next login; after `OutcomeUnknown` the restart refold decides whether it landed.

Neither `StoreError::OutcomeUnknown` nor `AuthError::OutcomeUnknown` exists in the 0.14 code (`StoreError` has only
`Unavailable`); both arrive with S4b. (0.18) S4b (#613) added both, and the agent's host-journal store answers them.

## 7 Security and isolation

What must never cross this seam or leave its boundary:

| Never | Tag |
|---|---|
| A raw S3 secret to `nv-stx-lb` caches, workers, plugins, logs or the console | [ARCH] (MVP §12 L874; MKT §9 L392); LB scope [PROPOSED] |
| Platform controller access, card residency, console registration or tenant installation acting as customer-object, bucket-activation or hardware authority; a tenant administrator choosing hardware privileges through placement | [ARCH] (NVI §4 L146; MKT §16 L712; CPD §2 L74; DIST §5 L129-L136) |
| Ambient host credentials inherited for a tenant through NIXL or UROM; global host credentials or unbounded DMA for a tenant binding | [ARCH] (NVI §2 L97, L113) |
| A node-local password or recovery secret to the console or an external provider | [ARCH] (MVP §15 L1023; ADMIN §3.1 L114) |
| An authentication result, cache entry, session or capability from one namespace satisfying a request in another | [ARCH] (MVP §6 L420, L440) |
| A management session, OIDC token, node-maintenance token, console deployment credential, development grant or security observation acting as object-data authority | [ARCH] (ADMIN §3.1 L128; DIST §4 L121; PDE §3 L60; MKT §9 L448) |
| A role, grant or namespace selection derived from a header, route ID, display name, claim, cursor, choice list, schema hint, `Continue` or cache hit | [ARCH] (ADMIN §2 L85; MKT §9 L281, L318, L412; PCFG §5 L105; MVP §12 L882) |
| Tenant-visible namespace enumeration through catalog, discovery, errors, counts or timing | [ARCH] (MVP §6 L424; ADMIN §3 L99; §3.1 L126) |
| An administrator's raw TiKV/PD, block-device or cross-namespace access | [ARCH] (MVP §6 L424; CONF §5.6 L243) |
| Retention or legal-hold bypass by any role, CLI, administrator or break-glass path beyond the GOVERNANCE rule | [ARCH] (MVP §7 L544-L546; §15 L1071) |
| A tenant administrator granting system authority, editing another tenant, raising its own ceiling or prices, or admitting privileged native code; a bucket owner installing tenant packages or changing tenant/user limits | [ARCH] (ADMIN §2 L85; MKT §4 L137) |

Further rules:

- Baseline trust: authorized platform administrators remain trusted and are not cryptographically excluded; the
  future confidential profile adds owner authority a provider administrator cannot redefine while retaining the
  claim [ARCH] (ADMIN §2 L87; MVP §4 L345; CONF §15.1 L617). AUZ reserves the extension point only.
- Namespace isolation of SID realms, identity mappings, folder records and descriptors follows the namespace;
  `IdentityMapping` and `DescriptorRecord` carry `NamespaceScope` owners checked on every read [ARCH] (MVP §6 L413,
  L452).
- Capability MAC keys are per session; a stolen token is useless on another channel; tokens carry no key
  material, plaintext, ACL grant or RDMA descriptor [PROPOSED; basis: a routing hit never substitutes for
  authorization (MVP §12 L882) and no raw client secret is distributed (MVP §12 L874)].
- Telemetry subscriptions authorize per namespace, revalidate on refresh/expiry and terminate under the revocation
  deadline; no credentials in URLs; cursors are not authorization; when discovery validity or authorization
  expires, affected fast samples stop being applied; there is no unauthenticated raw-UDP feed, and UDP data never
  creates billing or authorization authority [ARCH] (MVP §16 L1145, L1151, L1157, L1175, L1181, L1189; MVP §22
  L1636; COV §9 L230).
- Raw attestation evidence and device identifiers need separate authorization; unknown-tenant security
  observations stay system-only [ARCH] (MVP §16 L1095, L1107).
- CORS, public-access-block and ownership controls (future) never replace authentication or namespace authorization
  [ARCH] (FUTURE-FEATURES FF-018 L164; COV §6 L180, L184).
- Transport TLS, authentication, signing and checksums, together with namespace isolation, stay required whatever
  encryption-at-rest or transform selection a bucket uses, in both the baseline and the confidential profile
  [ARCH] (MKT §17 L760; MVP §23 L1704; CONF §1 L17, L19). Logical isolation, current authority and runtime
  admission remain requirements in the shared-only backend (CHECK L9, L25), and the distribution plan leaves the
  isolation and authority rules in force (DIST preamble L5).
- Owner, security delegate, admitted workload and infrastructure administrator remain distinct scopes in the
  confidential profile [ARCH] (COV §9 L215).
- Disposable identities on development targets cannot reach production credentials or customer keys [ARCH] (PDE §3
  L58, L64; MKT §11 L551).

## 8 Performance and resource budgets

Stated by the architecture:

| Statement | Tag |
|---|---|
| No identity-provider round trip per object chunk or RDMA transfer; qualified session/credential caches and bound request contexts | [ARCH] (ADMIN §3.1 L128; MVP §20 L1428) |
| No hardware attestation or Internet request per S3 operation; registry lookup, attestation and plugin work never per transfer window | [ARCH] (MVP §3 L278; MVP §20 L1524) |
| Never remove authorization or durability to improve a benchmark; footprint targets never weaken hashing, TLS or audit | [ARCH] (MVP §1 L47; §3 L206) |
| The built-in TLS/local-authentication substrate is always available; bounded pre-authentication queues apply on every interface | [ARCH] (MVP §3 L185, L187) |
| Restricted-ACL and cold-cache LIST cases are measured and reported separately; namespace qualification uses ≥ 10 million records with mixed ACL visibility | [ARCH] (MVP §18 L1248, L1264; MVP §13 L993) |
| Contention of the authorization guard is benchmarked rather than serializing every write on one key | [ARCH] (MVP §6 L498) |

Proposed budgets, to be measured on the fsp01 BF3 (A78AE) and on a BF4 development card in M0 (MVP §21 L1570 requires
whole-stack budgets for both development targets); none is an achieved result. On fsp01 the card's pre-existing
resident software (kubelet with the DOCA telemetry pod, OVS, DMS, XLIO/VMA daemons; about 2.0 GB of 32 GB at idle,
brief §6) is measured and reported separately, never subtracted silently from the AUZ figures:

| Item | Proposed target | Note |
|---|---|---|
| Capability MAC verify (≤ 4 KiB) | ≤ 5 µs p99 | HMAC-SHA256 with Arm crypto extensions |
| Access-token validation, cache hit | ≤ 10 µs p99 | |
| CP-018 product-policy decision (cached snapshot) | ≤ 100 µs p99 | excludes I/O |
| Windows ordered check, ≤ 64 ACEs | ≤ 50 µs p99 | |
| Guard reads per data request | ≤ 1 extra metadata round trip, batched with bucket context or head resolution | (0.26) Not met by the P5-3d-3a interim: nv-stx-lb makes 2 `ReadPolicyState` reads on the happy path, up to 4 with the one retry, until SEAM-03 serves a one-call stripe read (§13 request; decide by the first P5-3d performance measurement) |
| Local password login (Argon2id at default parameters) | ≤ 1 s p99 at 2 concurrent | parameters fixed by measurement, never below the floor |
| Built-in auth substrate idle memory | ≤ 8 MiB RSS | session table, caches, key rings |
| Revocation deadline | ≤ 5 s | §3.18 |

## 9 Stage applicability

The fsp01 card (BlueField-3 B3220, 16 × A78AE, 32 GB, DOCA 3.5.0098, Ubuntu 24.04.4, glibc 2.39; operator decision, 1 November 2026 (D26)) can
prove single-card logical behaviour of this seam, including combined `nv-stx-lb`/`nv-stx-storage` over local IPC.
Its limits, stated so that no result is over-claimed:

- One card only and no BF4: remote capability transport, cross-member revocation timing, HA, multi-rack and every
  BF4 claim need more hardware [ARCH] (MVP §21 L1564; PDE §7 L149). M0 exit itself needs the whole-stack budgets
  on both BF3 and BF4 development targets (MVP §21 L1570), so a BF4 development card is an M0 prerequisite.
- The data disk (`/mnt/kingston1tb`) is the fsp01 host's NVMe exported to the card over NVMe-oF/RDMA. It does not
  meet MVP §1 constraint 3 ("A BlueField must actually own or access the disks without a host storage service")
  [ARCH] (MVP §1 L48). Object scenarios on it are development evidence for AUZ logic only; they never count toward
  the M0 stop/go disk-access check (MVP §21 L1582) or toward M1 storage qualification, and reports label them so
  [PROPOSED].
- No time sync: the card clock is more than a year behind after reboot (brief §6). Tests either set the clock from
  the host first or exercise the untrusted-time paths (`AUZ_TIME_UNTRUSTED`, boot-bound node sessions)
  deliberately [PROPOSED].
- Single-node development keeps the same ACL, namespace, lock and authentication contracts as production [ARCH]
  (MVP §3 L230, L232); the first MVP must not be represented as satisfying the whole production specification, and
  the M1 Windows declared subset must never be labelled full Windows ACL support (MVP §1 L42; MVP §13 L991).

| Stage | Frozen, built or qualified for SEAM-14 | Provable on the single fsp01 BF3 | Needs more hardware |
|---|---|---|---|
| M0 | Freeze: action registry v1, built-in roles, condition grammar, role/binding/group/membership/principal/realm/mapping/session/token/API-key/S3-credential/bucket-policy/guard/destination-grant schemas v1; `AuthenticationProvider` API 1.0; `AuthorizationEvaluator` API 1.0 and `DecisionBinding`; capability format v1 (MAC and time base); CP-018 descriptor/SID schema v1 and the M1 supported subset; S3 operation→rights map; the §3.5.1 login-attempt throttle (M0 plan F38, operator decision, 31 October 2026 (D22)); error codes; audit payloads; decide the M0 open decisions of §12 [ARCH: role/limit/API schemas and provider contracts frozen in M0 (CPD §6 L248); action/resource matrix frozen (ADMIN §8 L245); zero-plugin host proven (CPD §6 L248); Section 4 contracts and initial versioned record/RPC/profile schemas with reviewed interface/schema ownership (MVP §21 L1570)] | Argon2id parameter measurement on A78AE; HMAC/SHA-256 throughput; zero-plugin host login prototype (bootstrap, `/v1/auth/sessions`, `/v1/me`) on the real card; capability verify over local IPC | The same measurements on a BF4 development card (M0 exit needs budgets for both development targets, MVP §21 L1570); nothing else for the schema freeze |
| DEV-0 | Real core with zero plugins: node bootstrap, node-local accounts, `NodeAdminEvaluator`, claim session, the §3.5.1 login-attempt throttle (CT-AUZ-59 real-card part); local-only `sudo nv-stxctl development enable` with a fresh development epoch (remote enable rejected); PDK console registration and the card's delegated `node.console-delegate` grant; then real CP-018 product-policy slice, CP-019 principal/credential records, CP-023 tenant/user/S3-credential administration, CP-021 SigV4 through `SigningKeyProvider`, capabilities on raw object operations; no allow-all [ARCH] (MVP §21 L1560; PDE §7 L145; CPD §5 L187, L194; MKT §11 L592) | All of the row on one card with combined lb+storage; removal of CP-023/CP-019 leaves node login and package management; product-metadata loss blocks product login without journal import; two tenants × two namespaces with same-named buckets and wrong credential/endpoint pairs (dev-labelled NVMe-oF disk, not qualification evidence) | Remote LB→storage capability over mTLS (second card) |
| DEV-1 | `nv-stxctl` login and token storage, break-glass node-local selection, PDK development sessions and `dev.session` grants bound to the epoch (per-process grants for attach/pause, ADMIN §9.5 L338), console channel/API/CLI/MCP use of the DEV-0 delegate grant, presigned/streaming SigV4 scenarios, causal traces with redaction, disposable identities [ARCH] (MVP §21 L1561; PDE §7 L146; MKT §11 L551) | Yes, end to end on one card with the console backend off card | HA console replicas sharing one logical identity |
| DEV-2 | CP-007/CP-008 through the public SDK: invocation-grant intersection, metadata hooks without body handles, destination grants, `Continue` is not a grant, source-dependency authorization on derived outputs [ARCH] (MVP §21 L1562; PDE §7 L147) | Yes | - |
| DEV-3 | `authn-reference` provider with a real challenge exchange; tenant/system realm configuration; CP-018 Windows declared subset with SID mapping, folder records, propagation jobs; bucket policy; authorization-aware LIST/search; retention-admin and key-admin separation with LK and (colocated, development-only) KMS [ARCH] (CPD §2 L91; COV §2 L44; PDE §7 L148) | Yes, single card; KMS colocation reported as a different boundary | Dedicated KMS cards for production key-admin topology; an external IdP test service for any OIDC/SAML adapter (FF-021) |
| DEV-4 | Cross-member revocation within the deadline, remote capability attenuation chains, guard contention under concurrent publication, 10-million-record mixed-ACL LIST, session/refresh load at scale [ARCH] (MVP §21 L1564; MVP §18 L1248) | Local-IPC half only; single-member TiKV guard races | ≥ 2 cards for remote transport; 3-4 node BF4 for quorum and 1+N ingress; 64-node load for session/telemetry budgets |
| M1 | Exit: built-in local users, provider contract/broker and one real reference integration on a physical card (CPD §2 L91; ADMIN §3.1 L130); super/tenant/bucket role hierarchy, hierarchical limits and full OpenAPI/CLI administration with every-role positive/negative tables (MVP §21 L1571; ADMIN §8 L249-L251); multi-tenancy with scoped endpoints/credentials is mandatory (MVP §22 L1625); TLS/SigV4 and local-capability validation (MVP §21 L1571); MVP §18 tests 2, 9, 24, 26, 35, 40, 41 for M1 features; CP-018 initial enforcement and Windows declared subset, never labelled full Windows support (CPD §4 L158; COV §2 L44; MVP §1 L42) | Single-node combined development profile parts of every item on BF3 only; storage-backed results on the NVMe-oF disk are development evidence, not M1 qualification | Combined single-node BF4 development card; 3-4-node BF4 replicated storage with DPU-owned disks and 1+N ingress behind HAProxy for cross-member parity and revocation; separate-role deployment |
| M2 | Full CP-018 Windows conformance against a Windows reference implementation (conditional ACEs, integrity/privileges, SACL auditing, identity lifecycle, nested inheritance, protected children, null/empty DACLs, concurrent changes); source-dependent output ACLs; multipart/COPY/direct-path parity; authorization at the data-serving worker on direct cuObject paths; hardened retention operations and full CP-018 Windows integration as production security additions, with kernel enforcement independent of bucket plugin activation [ARCH] (MVP §13 L991; §7 L517; §21 L1572; CPD §6 L250; MKT §16 L720) | Evaluator logic and its fixtures; direct-path checks only for paths the card supports | Windows reference host for differential tests; GPU/cuObject clients; multi-node RDMA |
| M3 | Scale qualification of sessions, caches, revocation deadline and guard contention at 8-64 nodes; rolling upgrades with mixed AUZ minors; supported provider compatibility matrix [ARCH] (MVP §21 L1573) | - | 8-64 BF4 nodes, multiple racks |
| FF-001 / FF-021 (own gates) | Temporary S3 credentials (STS) with parent-session revocation; production OIDC/SAML/AD/MFA adapters on the same family [ARCH] (FUTURE-FEATURES FF-001 L60; COV §6 L163, L183; MKT §9 L438) | Adapter logic against a test IdP | Qualified external IdPs and selected S3 clients |
| Confidential C0-C8 (next phase) | Owner-controlled authority above the admin hierarchy using the reserved extension; CP-018 inside the protected namespace authority [ARCH] (CONF §5.6 L243; CONF §12 L423) | - | Confidential runtime hardware |

## 10 Conformance tests

Every denial test is paired with a permitted control on the same fixture, and every expiry/revocation test with a
valid credential or lease [ARCH] (MVP §18 L1291; PDE §6 L133; MKT §17 L761).

| ID | What | Level |
|---|---|---|
| CT-AUZ-01 | Physically empty plugin directory, no TiKV/disks/KMS/RDMA: bootstrap first node admin locally, log in over TLS, `/v1/me`, revoke session, restart, log in again; no hidden provider loaded (MVP §18 L1354; MKT §16 L727). (0.25; unit part owed with WP-D0-05 S4c, lane nv-stx3, the slice that defines the `0x0061` codec) The fold rule of §3.19's `0x0061` row. DENY: a live session's entry or revocation (same boot, before its absolute expiry on the monotonic clock) is never folded, and its revoked token stays refused after a refold; a revocation is never folded while its entry remains; until a SEAM-19 version states the fold (0.44 does not), no revocation is folded at all; while the current boot identity or the monotonic clock cannot be read, nothing is folded; a previous-boot session's token is refused whether or not trusted time is established (§3.7). PRESERVE: an unrevoked over session's entry (another boot, or past its absolute expiry on its boot's monotonic clock) folds; once SEAM-19 states it, a revoked over session's entry and revocation fold together and its token is then refused `AUZ_TOKEN_INVALID`. Falsification: a mutant that folds a same-boot session before its monotonic absolute expiry turns the first DENY red, and one that folds a revocation without its entry turns the second DENY red | real-card; unit (0.25) |
| CT-AUZ-02 | Bootstrap closes after first use; a second `sudo nv-stxctl node claim` (SEAM-17 §3.10.3) fails `AUZ_BOOTSTRAP_CLOSED`, rendered `not_found`; no default password exists in the artifact. (0.15) Proves INV-AUZ-65; the unit part is `crates/nv-stx-auth/tests/ct_auz_02_bootstrap.rs` (S3d). (0.15; code and test: WP-D0-05 S4 and S4b) An expired, never-consumed claim refuses consume (`AUZ_BOOTSTRAP_CLOSED`, no session) and is renewed by `LocalRoot`, after which the new secret consumes once; a consumed claim is never renewed. The node realm is pinned (§3.19 gate S4-7): a first administrator in another realm is refused and a lookup for another realm answers no account, paired with the node realm's first administrator, who is created and logs in. (0.18, owed from the #613 review) The S4-7 store tests live in `services/nv-stx-agent/src/bootstrap_store.rs` `bootstrap_store::tests`: `commit_consume_refuses_an_admin_of_another_realm_and_the_node_realm_commits` (at the commit), `opening_with_another_node_realm_than_the_claims_latches_every_method` (at open) and `an_account_of_another_realm_latches_every_method_and_a_node_realm_account_folds` (on the folded accounts) | real-card + unit |
| CT-AUZ-03 | Product realm configured, then CP-019 stopped: tenant login fails `dependency_unavailable`, journal unchanged (no user import), node-local login works; restore CP-019 and login works (CPD §6 L263) | real-card |
| CT-AUZ-04 | Argon2id PHC round trip, rehash on stale parameters, floor enforced, dummy-verifier timing for unknown users within noise bound. Unit part (0.11, `crates/nv-stx-auth/tests/ct_auz_04_local_password.rs`): the pinned argon2 reproduces the RFC 9106 §5.3 Argon2id vector; PHC round trip; a floor-parameter verifier verifies and is rehashed to the policy; a policy below the floor is refused; an unknown login, a wrong password and a disabled or other-realm credential each give `AUZ_LOGIN_FAILED` after exactly one Argon2id computation (counted), with `record_verified` called only on success; (0.15; code and test: WP-D0-05 S4b) a reset (a new generation) or a disable (no longer `Active`) while the hash runs makes `record_verified` answer `Stale`, and the login fails `AUZ_LOGIN_FAILED` with no session issued and nothing written, paired with a login at the unchanged generation that succeeds and rehashes; the computations are counted (`ct_auz_04_a_refused_match_costs_what_a_wrong_password_costs`): one each for a wrong password, a `Stale` standing check and a failing standing check, all `AUZ_LOGIN_FAILED`; two for a reset between the check and the rehash write, refused; two for a failed rehash write, where the login stands; (0.15; code and test: WP-D0-05 S4) a disable that lands during the rehash, followed by a failed rehash write, yields a session that is refused `AUZ_SESSION_REVOKED` at its first use, paired with the same failed write and no disable, where the session stands; stored verifiers with an 8-, 15-, 17- or 32-byte salt, or a floor verifier with `keyid=` or `data=` added, are `Malformed` and never computed (the login costs the one dummy computation), paired with the 16-byte-salt, `m`/`t`/`p`-only forms of the same verifiers, which match; at most 2 computations in flight; unknown-vs-wrong timing within a ratio of 2. The A78AE timing stays real-card (OD-AUZ-03). (0.25; owed with WP-D0-05 S4c, lane nv-stx3) The `0x8060` equal-generation order (§3.19). DENY: an equal-generation record whose verifier is below its predecessor's on `m`, on `t` or on `p` is a damaged record, and so is an equal-generation record with a new verifier at the same `m`, `t` and `p` (a password change that kept the generation), and an equal-generation record that changes the state, `must_change` or the roles. These DENYs bind `payload_version` 2 pairs; so does a version 1 frame after a version 2 frame at an equal generation, which is damaged. PRESERVE (0.25 r2): an equal-generation pair whose earlier frame is version 1 folds by journal sequence, and a journal written before S4c, holding an equal-parameter pair and a mixed-policy pair, opens and the account logs in. DENY (the writer): the store's `record_verified` writes no rehash that is not a strict monotone successor of the verifier stored at write time. PRESERVE: an equal-generation rehash to the current policy is accepted. PRESERVE: under a policy that raises `m` and lowers `t`, the login stands, writes the componentwise maximum, and a restart refold succeeds. A second login under the same policy computes and writes nothing. Race (0.25 r2, a barrier test): two logins hold a matched verifier and are released together into the rehash. Both logins stand, exactly one frame is written, and the journal refolds. Falsification: replacing the order check with S4b's generation-only comparison turns the first DENY red, and comparing against the lookup-time verifier instead of the stored one turns the race test red (two frames, the second refused on refold) | unit + real-card |
| CT-AUZ-05 | Malicious provider returns role/grant/namespace fields or forged assurance: decode rejects; session gets no role; access denied with paired allowed control (MVP §18 L1356) | unit + real-card |
| CT-AUZ-06 | Same username in local and external realms, same subject at two issuers, same display name on a new provider instance: three distinct principals, no shared grants | real-card |
| CT-AUZ-07 | Wrong realm/issuer/subject/audience, nonce/CSRF mismatch, replayed challenge, cross-client completion, expired transaction, incomplete MFA: each fails; no fallback to local or another provider (CPD §6 L263). (0.15; code and test owed with the first factor requirement) An unassigned `FactorSet` bit (§3.6; bits 4-15) set on an `AuthenticationResult` never satisfies a factor requirement: a realm requiring `password` and `public_key` refuses a result carrying bits 0 and 4, paired with the same result carrying bits 0 and 1, which is accepted | unit + real-card |
| CT-AUZ-08 | Provider answers `Unsupported` for refresh/revoke: broker reports unsupported, never success; local revoke reports `remote_revocation_confirmed=false` | unit |
| CT-AUZ-09 | Disable/revoke/remove a provider during challenge, completion, refresh and an active session: pending fenced, sessions and dependent temporary credentials revoked, refresh fails, node-local login works, provider callback not required | real-card |
| CT-AUZ-10 | A package declaring `/v1/auth/*`, `/v1/recovery/*` or package-management routes is rejected at admission; provider crash leaves host login and package management | real-card |
| CT-AUZ-11 | Node-maintenance, claim and recovery sessions presented to cluster endpoints and tenant routes: rejected; recovery session limited to the declared operation set | real-card |
| CT-AUZ-12 | Management token used as S3 credential and vice versa; super administrator without data binding reads an object: all denied, paired with an explicitly granted reader | real-card |
| CT-AUZ-13 | Every management route with foreign nested IDs at every level, forged tenant headers, body-field escalation, mass-assignment of server-owned fields and foreign cursors/filters/destinations: denied without disclosure, for super administrator, tenant administrator, user/owner, delegate and service account (ADMIN §8 L251; ADMIN §3 L98; MVP §18 L1344) | golden-fixture + real-card |
| CT-AUZ-14 | System-home principal admin in tenant A and member in tenant B: B operations never use A bindings | unit + real-card |
| CT-AUZ-15 | Delegation table: self-grant, group containing granter, non-delegable source, wider scope, tenant user given system role, unknown role field: all `AUZ_ESCALATION_REJECTED` and audited | unit + golden-fixture |
| CT-AUZ-16 | Wrong credential/endpoint combinations, modified signed host, forged scope header, `X-Forwarded-Host`, PROXY metadata, an inspection proxy's workload context without a valid client signature, replayed presigned URL on another namespace endpoint: all fail without disclosure; reusable presigned URL, streaming signatures, duplicate slashes and encoded keys work on their own endpoint; early-data defences keep ordinary full and resumed handshakes working (MVP §18 L1298, L1305; NVI §5 L152). (0.27) Check 6, the restriction (§3.8), and the placement rule have no SEAM-14 test of their own (XO ruling, 5 November 2026: no new CT). nv-stx-lb is a consumer site, and its code homes are SEAM-07 CT-S3-50 for check 6 and CT-S3-49 for the placement. CT-S3-49 already covers an expired key answered exactly like an unknown one before the signature. Owed in CT-S3-50, with #701, is the list in §3.8's check-6 "Tests (owed)": a DENY for another bucket, another action, a no-bucket operation and (0.28) every `CopyObject`/`UploadPartCopy` under `Some(r)`, its source inside or outside `r.buckets` (until SEAM-03 answers a COPY's source bucket), and a PRESERVE for the key's own bucket and action reaching the evaluator and (0.28) a COPY under `None` reaching the evaluator. The PRESERVE with real bytes is owed with P5-3d-3b, and the pipeline-level `ListBuckets` and COPY DENYs with the slices that serve those operations. None of these exists at #701's head `151398f3` | real-card; (0.27) unit and integration at the consumer site nv-stx-lb, under SEAM-07 CT-S3-49/50 |
| CT-AUZ-17 | Memory and log inspection of `nv-stx-lb` and workers after SigV4 traffic: no raw S3 secret present; only date-scoped keys in LB caches | real-card |
| CT-AUZ-18 | Evaluator snapshot API cannot read another namespace (compile-time scope type + runtime ownership check) | unit |
| CT-AUZ-19 | Kernel rejects decisions from a non-configured evaluator, stale evaluator generation, mismatched target/source digests or guard values. (0.26) Kernel acceptance as built (§3.11), in `authority::accept::tests`: PRESERVE `ct_auz_19_preserve_the_accepted_set_and_digest_equal_the_oracle` (oracle: SHA-256 over hand-encoded DM-CBE pairs, an `aws-lc-rs` dev edge, never `PolicyGuardSet`'s encoder or `guard_digest`), `ct_auz_19_preserve_a_bucket_policy_generation_change_alone_changes_the_digest`, `ct_auz_19_preserve_the_guard_bytes_are_the_encoding_the_digest_is_of`; DENY `ct_auz_19_deny_not_allowed`, `ct_auz_19_deny_principal_mismatch`, `ct_auz_19_deny_policy_generation_mismatch`, `ct_auz_19_deny_target_mismatch`, `ct_auz_19_deny_guard_not_read`, `ct_auz_19_deny_credential_generation_mismatch`, `ct_auz_19_deny_malformed`, and (the SEC MED-1 fix) `preserve_from_s3_takes_the_real_acceptance_of_the_same_request` (the real acceptance builds the authority; with another request's bound input it is `DecisionMismatch`). K-AUTH (§3.8), in `authority::s3_input_tests` (the `from_s3` tests with the feature `capabilities`): `deny_from_s3_with_the_acceptance_of_another_request` (another principal, namespace or tenant: `DecisionMismatch`; the drop-the-cross-check mutant turns it red), `preserve_the_authority_and_its_context_are_the_evidences`, `unserved_principal_facts_warn_once_per_process`, the `compile_fail` doctest on `from_s3` (no authority without an acceptance), `deny_from_s3_without_principal_kind_or_home` (the kind-default mutant M01 turns it red), `preserve_a_system_home_binds_on_any_tenants_endpoint`, `deny_a_foreign_namespace_from_each_source`, `deny_a_credential_answer_that_is_not_the_evidences`, `deny_a_policy_view_that_does_not_check`, `preserve_principal_and_namespace_are_the_evidences`, `preserve_the_test_authority_has_no_credential`. The lb pipeline around them (`services/nv-stx-lb/src/pipeline/tests.rs`): `ct_s3_50_an_owner_get_reaching_from_s3_is_503_not_ready_with_no_context_minted` (no `mint_request_context` reached), `inv_auz_41_the_not_ready_503_comes_only_after_verify_accepts_the_signature`, `g3_a_policy_change_between_the_reads_is_decided_on_the_second_read`, `g3_a_bucket_id_or_view_changed_once_is_served_and_twice_refused`, `g3_a_missing_bucket_answers_identically_whichever_read_finds_it`, `ct_s3_50_an_absent_non_folder_guard_is_refused_at_decode`, `present_pairs_never_default_an_absent_guard`, `root_trace_is_the_request_id_with_namespace_scope_no_parent_no_flags`, `p5_3d_3a_the_lb_calls_no_capability_issuer_before_3b`, and credential binding check 6's `binding_check_6_no_answered_bucket_is_outside_a_restriction` (#701 fix 3). Owed (§3.8): the inactive-membership DENY and active-only PRESERVE of check 4, with SEAM-03 0.32 | unit |
| CT-AUZ-20 | Plugin `Continue` and a signal advisor `Allow`-like payload on a request CP-018 denied: request stays denied; a plugin denial on an allowed request denies; forged/stale observations, unknown tenant mappings and policy timeout produce no role grant, cross-namespace event or key release (CPD §3 L135; NVI §6 L174) | unit + real-card |
| CT-AUZ-21 | Product policy allows + Windows denies, and the reverse: both denied | unit + golden-fixture |
| CT-AUZ-22 | Ordered evaluation fixtures: allow-before-deny ordering, null DACL, empty DACL, inherit-only skipping, owner implicit rights. (0.23) Code `providers/cp-018-authz/tests/ct_auz_22_ordered_eval.rs`, vectors `tests/vectors/windows-access-v1.txt` from `tools/fixture-ref/windows_sd_ref.py`. It proves the code equals the 0.23 text, not that the text equals Windows (§9 Q10) | golden-fixture |
| CT-AUZ-23 | Unsupported ACE types, conditional ACEs (M1), object ACEs: rejected with descriptor unchanged; supported descriptors round-trip byte-exact through SDDL and binary. (0.23) Binary half: `crates/nv-stx-auth/tests/ct_auz_23_descriptor_binary.rs`, vectors `tests/vectors/windows-sd-v1.txt` from `windows_sd_ref.py`, whose two packers come from two open-source layout sources and must agree. The SDDL half follows with the SDDL codec | golden-fixture |
| CT-AUZ-24 | Same SID string and same group name in two namespaces' realms: no cross access; inheritance stops at namespace root. Within one namespace, lookup by subject and lookup by SID return the same mapping; a mapping naming a SID that another subject holds, or held before its mapping was deleted, fails `AUZ_SID_IN_USE`; a deleted mapping's SID row stays `Retired` and an ACE naming it grants nothing to a newly mapped subject | real-card |
| CT-AUZ-25 | Folder ACL change on a prefix with many descendants: before the propagation job reaches a child, access uses the new generation (revoked access denied immediately) | real-card |
| CT-AUZ-26 | Race revocation against publication and conditional overwrite under concurrent writers; no publication commits after a revocation that committed first (MVP §6 L498). (0.25) The S3 credential at publication (§3.8 "Expiry is checked at the head"). DENY: a credential revoked, disabled, or with its configured expiry changed while the body streams is refused at publication by SEAM-05 G2, and nothing becomes visible. PRESERVE: a body that outlives `not_after_ms`, with the credential unchanged (recording `Expired` included), publishes. Recording `Expired` by namespace deletion (§3.23) is a withdrawal: DENY, refused at publication. Owed in three parts: the decision's binding of `Credential(c)` with nv-stx8's C2 line (P5-3d-3; (0.26) the kernel's acceptance, which precedes the request-context mint, binds it), G2's re-read at publication with the PUT publication slice, and the unit halves with SEAM-07's C2 (#673). Falsification: binding `Credential(c)` at the generation read at publication, instead of the one the evidence carries, turns the revoke DENY red. (0.26) The lb site (`services/nv-stx-lb/src/pipeline/tests.rs`): `ct_auz_26_lb_credential_read_ahead_or_behind_is_policy_changed` (a `Credential(c)` read one generation ahead of, and one behind, the evidence's is refused `AUZ_POLICY_CHANGED`; an equal one passes to the 503 of §3.8 K-AUTH) and `ct_auz_26_lb_the_accepted_set_is_exactly_the_five_pairs_at_the_oracle_stripe` (the stripe from `schemas/records/md/fixtures/policy-stripe/v1/stripes.tsv`). The owner-change G2 DENY row (§3.12 `BucketPolicy`) is owed with P5-3d-4 | real-card (single member), multi-card (DEV-4); unit (0.25) |
| CT-AUZ-27 | Cache validity modes: unhealthy subscription forces `ReadAtRequest`; cross-namespace cache key collision attempt fails | unit + real-card |
| CT-AUZ-28 | Measure revocation deadline: role binding revoked during streaming GET and queued job; GET stops at next revalidation, job step rechecks before effect (ADMIN §8 L251) | real-card, multi-card |
| CT-AUZ-29 | Capability field substitution (key, generation, range, op, holder, holder instance generation, device, fence, policy): each rejected, including a capability presented to a restarted worker with the same role | unit + golden-fixture |
| CT-AUZ-30 | Forwarding a received capability verbatim to a peer fails MAC; attenuation that widens ops/range/ttl fails; chain depth > 3 fails | unit |
| CT-AUZ-31 | Chunk location, RDMA token or routing-cache hit without capability: no data released | real-card |
| CT-AUZ-32 | Service without current admission requests capability, S3 grant or credential: refused; existing leases bounded after admission failure (MVP §18 L1323) | real-card |
| CT-AUZ-33 | Drain: capabilities revoked before service identity destroyed; late requests fail | real-card |
| CT-AUZ-34 | Plugin writes to a second bucket without destination grant: denied; with grant: allowed; invocation payload contains no secrets/raw DB/unrestricted URL | real-card |
| CT-AUZ-35 | Bucket owner tries to enable a login provider or admit code through a binding; tenant admin admits provider code; tenant installation executes on a bucket with no binding: all rejected; an authorised owner enables and then disables a binding with defined drain/cancel (MKT §17 L743, L761, L770; MVP §18 L1327) | real-card |
| CT-AUZ-36 | Super administrator, break-glass and recovery sessions attempt COMPLIANCE removal/shortening, raw TiKV range, foreign namespace access: all rejected | real-card |
| CT-AUZ-37 | GOVERNANCE reduction without permission, without header, with unsigned header; legal-hold removal with governance bypass only: all rejected; correct combination allowed | real-card |
| CT-AUZ-38 | Login discovery and failures for existing vs non-existing users/realms indistinguishable (body, status, timing within bound) | real-card |
| CT-AUZ-39 | Secret scanner over logs, traces, audit, diagnostics bundles and list/get responses after credential lifecycle runs: no secret material | real-card |
| CT-AUZ-40 | Console enrollment and console login flows: no node-local password on the wire to the console (traffic and console store inspection) | real-card |
| CT-AUZ-41 | Footprint run with all security enabled; build has no flag that disables authentication, hashing or audit | real-card + unit |
| CT-AUZ-42 | Development grants used after `development disable` or epoch change; remote attempt to enable development mode: rejected | real-card |
| CT-AUZ-43 | Restore a namespace: old S3 credentials, sessions and writer ownership inactive; new generation required (MVP §18 L1300) | real-card |
| CT-AUZ-44 | Storage admin performing key actions and key admin performing storage admin actions; verifier requester approving own admission: rejected | real-card |
| CT-AUZ-45 | Build-time and runtime scan: no allow-all evaluator or authenticate-everything provider symbol in release and development builds | unit |
| CT-AUZ-46 | Node token presented to another node, cluster token to console, console token to card: rejected by audience | unit + real-card |
| CT-AUZ-47 | Suspend and delete a user owning buckets: access fenced, buckets and retained objects intact, charges preserved | real-card |
| CT-AUZ-48 | LIST/search with restricted ACLs: no hidden names or counts in entries, tokens, markers or errors; continuation token replay by another principal fails; ≥ 10 M records measured separately (M1/M2 scale) | real-card |
| CT-AUZ-49 | Derived output read after source ACL revocation: denied immediately, before index cleanup | real-card |
| CT-AUZ-50 | Token, capability, record and decision golden bytes identical on x86_64 build host and aarch64 card | golden-fixture + real-card |
| CT-AUZ-51 | Core ACLs, quarantine and binding revocation hold for ordinary HTTPS, direct endpoints, every accelerated read/write path, exports and derived processing (MKT §17 L747; MVP §20 L1524) | real-card (HTTPS, local IPC), multi-card (direct RDMA, M2) |
| CT-AUZ-52 | Routing authority: a worker outside the approved rack/security domain is never selected; a certificate covering two namespaces' aliases plus SNI/Host mismatch, including on HTTP/2 multiplexed streams, is rejected; a placement-hint or fallback change never changes an authorization, version, retention or fencing outcome (MVP §12 L822, L866, L872, L886; MVP §18 L1307) | real-card (single member), multi-card (DEV-4) |
| CT-AUZ-53 | Object tags and user metadata carrying role-like, group-like or grant-like values change no decision for GET, LIST/search or export (COV §6 L172; FUTURE-FEATURES FF-010 L114) | unit + real-card |
| CT-AUZ-54 | Retrieval/context: index candidates for a revoked source are dropped before snippet, score or model; a context-cache entry is not readable by another member of the namespace without an explicit shared scope; stripping provenance from a brokered handle is rejected (FPC §4.2 L72-L76; FPC §5 L90-L92; MVP §20 L1550) | unit + real-card (DEV-3 and FF scope) |
| CT-AUZ-55 | Namespace lifecycle: endpoint not resolvable before credentials and policy exist; suspended namespace denies new requests and fences capabilities; deleted namespace credentials expire; an administrator of two namespaces cannot COPY or reference across them (MVP §6 L450, L464; MVP §7 L528) | real-card |
| CT-AUZ-56 | Limits: user raising own ceiling, tenant administrator raising tenant ceiling, bucket owner exceeding owner allocation: rejected; paired with an allowed lowering and an allowed in-ceiling change (ADMIN §4 L144; ADMIN §6 L208) | real-card |
| CT-AUZ-57 | Configuration authority: system/tenant/namespace/bucket view/edit/reset grants, option pagination/search, foreign IDs, policy revocation and scoped cache reuse; a formerly valid preview is revalidated after a permission, quota or choice change; a tenant template cannot reuse a namespace's secret handle elsewhere; card registration grants no tenant/object authority (PCFG §7 L209; MVP §18 L1348; CPD §2 L74) | golden-fixture + real-card |
| CT-AUZ-58 | Telemetry authorization: cross-namespace subscription, forged cursor and unauthorized physical-counter access rejected; revocation terminates both channels within the deadline; baseline publisher failure preserves valid fresh contributions only until control/authorization validity expires (MVP §18 L1313, L1315; MVP §16 L1151) | real-card (one card, one rack) |
| CT-AUZ-59 | Login-attempt throttle (§3.5.1). Unit part, on a simulated monotonic clock: after 5 failures for (account A, source S) the next attempt fails `AUZ_RATE_LIMITED` with `Retry-After` equal to the remaining backoff, takes no hash permit and never reaches the verifier; the backoff doubles per further failure and caps at 900 s; 21 failures for A spread over distinct sources trigger the per-account backoff; an unknown login name gets the same body, status and timing as an existing one; the first backoff emits one `mgt.session.login_throttled` with no login name in clear. Paired permitted controls on the same fixture: account B logs in from S during A's backoff, and A logs in from S with the correct password once the backoff ends; while A's per-account backoff is active, a login of A over `agent.mgmt.local` and a recovery challenge-response login both succeed. Real-card part (DEV-0, against nv-stx-agent): repeated failed `POST /v1/auth/sessions` over management TLS return HTTP 429 with `Retry-After`, paired with a successful login of another account during the backoff and of the same account after it, and a successful local-socket login during the backoff | unit + real-card (DEV-0) |
| CT-AUZ-60 | `ActionId` text bounds (INV-AUZ-61), run by SEAM-02 CT-DM-29 through `nv_stx_auth::action::ActionId`. **PRESERVE:** `s3:GetObject`, `mgmt:system.plugin_installations.create`, `console:devices.approve`, `nvstx:derived.create`, `dev:x` and a 128-byte identifier. **DENY:** `node:x`, `recovery:x`, an unknown plane, an empty name, a missing or second `:`, a leading, trailing or doubled `.`, a space, `*` or `-`, and 129 bytes | unit |
| CT-AUZ-61 | `CredentialAuthority::derive` at unit level (§3.8 0.8; INV-AUZ-18, INV-AUZ-19; (0.21) INV-AUZ-41). The oracle is the independent `tools/fixture-ref/sigv4_key_ref.py`, self-checked against the published AWS SigV4 IAM example and the S3 chunked-upload seed signature. **PRESERVE:** an `Lb` caller in the key's own namespace gets the oracle's kSigning, its binding (credential and generation, principal, namespace) and `not_after_ms` = min(expiry, end of the scope date + 7 days + 15 min). The key also comes back end to end through a sealed record. Expiry 1 ms after now and the last valid millisecond of the scope both derive. **DENY:** the same key under another namespace or tenant gives exactly the unknown-key error, and no secret is opened; a store that ignores its scope is still refused; storage, plugin-worker, agent and KMS callers are refused before any lookup; disabled, revoked, expired and temporary records are refused; untrusted time, an unopenable secret, a past scope, malformed dates and regions are refused; malformed access key IDs give the unknown-key error; (0.21, §6) a revoked key's registered rendering equals the unknown key's (message template, kind and so the S3 status, retry, effect, management HTTP override) and the shared template names no credential state, while the two code names and `message_id`s stay distinct (`ct_auz_61_a_revoked_key_renders_as_an_unknown_one`); a sealed secret fails under another namespace, tenant, credential, key ID, ring member or a flipped tag. Falsified by the label `s4`, by a removed record-scope check, by a removed caller check and by a removed AAD tenant. (0.28, step 3a, OD-AUZ-29 (r2)) `ct_auz_61_no_ring_answers_every_key_alike_before_lookup`: **DENY:** with no ring held, an active, a revoked, an unknown, another namespace's and two malformed key IDs each answer exactly `DependencyUnavailable`, with no lookup and nothing opened; with no trusted time too, every key answers `TimeUntrusted` (step 3 first). **PRESERVE:** with the ring held on the same fixture, the active key derives the oracle kSigning, the revoked key answers `CredentialRevoked` and the others `CredentialUnknown`. (0.28, step 7) A held ring lacking the record's member stays `DependencyUnavailable` (the `broken` double, `held: true`, proven to reach step 7); a held member whose AEAD fails answers `SealIntegrity`, whose code and text equal the unknown key's (a `Corrupt` double through `derive`). Under nv-stx's option (i), five sealed-secret assertions moved from `DependencyUnavailable` to `SealIntegrity` (another namespace, tenant and credential, the wrong member, the flipped tag); an absent key ID stays `DependencyUnavailable`. The wire halves (the host gate before any read, the corrupt record and the malformed or foreign-owned record answered as an unknown key, the alarm once per record, (0.29) and reason, with per-reason counters, the `record_fingerprint` of a record that did not decode, an Active key deriving beside a faulty record, and one outage warn per transition) are CP-019's adapter tests (SEAM-03 CT-MD-60's unit half). Falsified by step 3a moved after the lookup (m1), `RingSecretOpener::holds_ring` answering `true` (m2), the host gate removed (m3), a 503 for the corrupt record (m4) and the `SealIntegrity` arm removed from CP-019's mapping (m5). The real-card rows CT-AUZ-16 and CT-AUZ-17 stay owed | unit |
| CT-AUZ-62 | (0.12) The scoped-capability token (§3.15; INV-AUZ-31, INV-AUZ-32, INV-AUZ-34), in `crates/nv-stx-kernel/tests/ct_auz_62_capability_token.rs` because only the kernel builds the SEAM-02 `CapabilityBinding` and enables `nv-stx-auth/mint`. **PRESERVE:** a kernel-minted single-shot PUT token (`ObjectStage`, `STAGE`+`PUBLISH`) verifies at its holder for a request inside it; a token lives exactly to its ttl from first sight; an `ObjectRead` token with `READ` mints. **DENY, one per step:** (1) every truncation, more than 4,096 bytes; (2) a flipped tag bit, another session's key, another `cap_key_id`; (3a) another device digest, flagged as a security event; (3b) the holder's next instance generation; (4) 1 ns past the ttl from first sight, and a full first-seen table refuses a newcomer rather than evicting; (#1105) DENY: with room in the table, a token re-presented past its `ttl_ms` keeps its first sight and is refused at step 4 (pruning only when full never restarts a held token's lifetime). PRESERVE: at a 5 s `ttl_ms` and 16,384 entries, 3,200 new tokens per second for 60 s are all admitted (`crates/nv-stx-auth/src/capability.rs` `seen_table` tests; `nv-stx-storage` `exec::put_tests`: a PUT whose token lives 5 s publishes when its permit arrives 5 s + 1 ms after first sight, through the re-run); (5) another namespace, a wider range, another operation, an op the token lacks; (6) stale authority, and a failed read refuses with its own error; (7) revoked, and a failed read refuses; at mint, ops outside the kind and an all-zero device digest. **Oracle:** the independent `tools/fixture-ref/capability_token_ref.py` (its own writer and HMAC from this section) writes `crates/nv-stx-kernel/tests/vectors/capability-token-v1.txt`; the kernel-minted PUT and GET tokens, the device context digest and the guard digests (empty and two-key sets) equal it byte for byte, and the reference token verifies. **Falsification:** skipping the MAC, comparing the generation with `>` and dropping the object comparison each fail their step's test; a wrong MAC domain passes every self-consistent test and fails only against the reference. **(0.16) Step 5, the PUT generation (INV-AUZ-64):** DENY a PUT token binding generation g verified for a request naming another generation (as `PutTarget.generation` would carry it) is `AUZ_CAPABILITY_INVALID`; PRESERVE the same token for g verifies; deleting the generation comparison turns only this DENY red (the other step-5 tests stay green). (0.25; owed with D9-3b, lane nv-stx6) The `PUBLISH` re-run (§3.15). DENY: a re-run is refused after a policy change, a credential revocation (with a fixture guard set holding `Credential(c)`; the product binding is P5-3d-3's, CT-AUZ-26), a holder-admission revocation and an explicit Revoke, including a Revoke followed by a re-run after `ttl_ms` (the revocation entry outlives the token's lifetime); a `PUBLISH` replayed on a new execution after its `ttl_ms` is refused at step 4, against the recorded first sight while its entry is held; a re-run after the session is torn down fails step 2, and one after the holder restarted fails step 3b; a revocation that does not fit the full step-7 list tears the session down, so the re-run is refused and no entry is evicted. PRESERVE: a body that streams longer than `ttl_ms` publishes. Falsification: a mutant that re-applies step 4 at the re-run turns the PRESERVE red, and one that drops a revocation entry at the token's expiry turns the Revoke-after-`ttl_ms` DENY red. (0.29; owed with D9-3b, lane nv-stx6) The re-run's API (§3.15 "The `PUBLISH` re-run", point 5). The cases are D9-3b's (nv-stx6, pending, plan §21.2 at `385d59a4d`). PRESERVE: a re-run after `ttl_ms` publishes (i) with the first-sight entry still held, (ii) with the entry reclaimed and the table then refilled to its `max` with live entries, so any new first sight would be refused, and (iii) with `trusted_now_ms` past `issued_at_ms + ttl_ms`; `take_stage_pass` gives `Some` once for a `STAGE` head, and `None` on a second take, on a head without `STAGE` and on a re-run's `VerifiedCapability`. DENY, each `AUZ_CAPABILITY_INVALID`: a pass taken for execution A presented by execution B; a pass for token X presented with token Y; a pass taken under another session key (a token MACed under K2 on the K2 session with a pass taken under K1 for the same `capability_id`, so step 2 passes and only the pass comparison refuses); the three mismatches also set `security_event`, and each is paired with the matching (`capability_id`, session key, execution) triple publishing; a re-run whose request ops are `STAGE`; a second re-run after a refused one (the refusal consumed the pass). In nv-stx-storage, a revoke through the session's in-process revoke path between `admit` and the re-run refuses the re-run; PRESERVE: a revoke of another `capability_id` in the same sequence does not. `GOAWAY` `REVOKED`: an in-flight re-run is refused and nothing publishes, even when the frame carries a non-zero drain budget (the receiver enforces 0). PRESERVE, `GOAWAY` `DRAIN`: a re-run inside the drain budget publishes, and one after the session closes is refused at step 2. Falsification (labels local to CT-AUZ-62, D9-3b's numbering; evidence manifests reuse M-numbers): M16 re-applies step 4 at the re-run (PRESERVE red); M18 drops a revocation entry at the token's expiry (the Revoke-after-`ttl_ms` DENY red); M21 ignores `presenting` (the execution-B DENY red); M22 sends the publication path through `verify` instead of `reverify_publish` (PRESERVE (ii) red); M22b runs only step 4's trusted-time half at the re-run (PRESERVE (iii) red); M23 evicts the oldest revocation entry instead of tearing the session down (the overflow DENY red); M23b runs step 7 over a head-time copy of the revocation list (the storage-level revoke DENY red); M24 drops step 7 from the re-run (both revoke DENYs, inside and after `ttl_ms`, red); M26 lets the re-run skip the teardown check (the re-run-after-teardown DENY red). M27 lets the re-run ignore the pass's `session_key_id` (the other-session-key DENY red); M28 lets it ignore the pass's `capability_id` (the token X/Y DENY red) (nv-stx6's numbering, 6 November 2026, added to D9-3b's plan). A mutant that fails to compile is NO DATA, not "detected" | unit |
| CT-AUZ-63 | (0.13) The §3.15.1 session capability key, as unit tests in `nv_stx_auth::capability` (the key bytes are private). Oracle: the independent `tools/fixture-ref/session_cap_key_ref.py` (X25519 through Python `cryptography` on the RFC 7748 §6.1 keys, which it asserts first; HKDF written there from RFC 5869), vectors `crates/nv-stx-auth/tests/vectors/session-cap-key-v1.txt`. **PRESERVE:** the RFC public shares; initiator and acceptor derive the reference key for `cap_key_id` 77; two fresh shares agree; the exporter path passes its 32 bytes through under the seam's label and context. **DENY:** `cap_key_id` 78 and swapped nonces give their own reference keys, different from 77's; another session's share gives a different key; a 31- or 33-byte share and an all-zero (small-order) share are refused; a nonce of another length cannot be passed (`[u8; 32]`), and the fixed-key share constructor does not exist outside the crate's tests (a compile-fail doctest); `Debug` shows no key. **Falsification:** dropping `cap_key_id` from the info and moving the nonces out of the salt each fail the reference | unit |
| CT-AUZ-64 | (0.14) `OwnerOnlyEvaluator` (§3.11.1, INV-AUZ-62), as unit tests in `nv_stx_auth::decision`.<br>**PRESERVE:**<br>- the owner is allowed `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject` and `s3:ListBucket` on their bucket;<br>- the namespace owner (tenant root) is allowed `s3:CreateBucket`;<br>- `s3:ListBuckets` on the caller's own bucket is allowed;<br>- every binding names `core.owner-only/1`, the request's principal and action, the snapshot's policy generation and the target digest.<br>**DENY** (all `AUZ_DENIED`):<br>- a non-owner in the same namespace;<br>- an absent owner;<br>- a bucket-policy document in the snapshot that would allow the non-owner (core ignores it);<br>- a snapshot read for another bucket, and one read for another namespace;<br>- `CreateBucket` by a member who is not the namespace owner, by a non-member, and with no namespace owner served;<br>- a membership fact read for another principal, and a bucket owner who is not a member;<br>- a bucket action on an object target and an object action on a bucket target;<br>- each Object Lock action for the owner, on either target kind (501 is the pipeline's; the evaluator never allows);<br>- `s3:ListBuckets` on another's bucket;<br>- a management action, an unknown action, and a bucket action on a namespace target;<br>- for the owner: actions off the closed list (`s3:BypassGovernanceRetention`, `nvstx:WriterLockBreak`, `nvstx:WriteSecurityDescriptor`, `s3:CreateBucket` on a bucket, an unregistered `s3:` action).<br>Every listed action is allowed for the owner and denied for a non-owner.<br>Deny reasons are diagnostics; rendering is the pipeline's (rule 6).<br>**Falsification:**<br>- inverting the owner comparison fails the DENY cases;<br>- treating an absent owner as a match fails `OwnerUnknown`;<br>- dropping the bucket check of the snapshot binding fails the other-bucket case.<br>**Choice of evaluator (rule 8):**<br>- PRESERVE: an explicit `Selection::None` chooses owner-only without consulting the provider table, and a selected, admitted provider is the one used;<br>- DENY: an absent field (`SelectionMissing`); an unknown variant, a truncated provider, trailing bytes or empty bytes (`SelectionInvalid`); a selected provider with no admitted instance (`ProviderUnavailable`). None of them yields owner-only | unit | DEV-0 |
| CT-AUZ-65 | (0.14) A provider swap fences old decisions (§3.11.2, INV-AUZ-63). A profile change that selects another provider, or none, advances `PolicyGeneration` in the same transaction. A capability and an lb cache entry minted before it are refused (`AUZ_STALE_GENERATION`), and ones minted after it are accepted. DENY half of rule 8 end to end: a namespace whose profile selects a provider that is then made unavailable gets 503 `AUZ_EVALUATOR_UNAVAILABLE` with no Dispatch, never an owner-only allow; the PRESERVE half is an explicit `none` profile getting owner-only. Needs the product-provider profile writer (SEAM-03/16) | integration | DEV-1 |
| CT-AUZ-66 | (0.16) The lb's PUT generation mint (§3.15 "The PUT generation", INV-AUZ-64), at nv-stx8's call site through `ids::mint::<Lb, InternalGenerationKind>` (0.17; the minter's own two-sided test is SEAM-01 CT-WS-65). **PRESERVE:** two identical PUTs get distinct non-zero generations; the token's binding and `PutTarget.generation` carry the same bytes. **DENY:** an alternate worker or the re-issue after `AUZ_CAPABILITY_INVALID` draws a new generation, never the old one; a zero or failing entropy source dispatches nothing; a client header naming a generation has no effect. **Falsification (M8):** a counter or all-zero source, reuse across tokens, or an honoured client header each turn a case red | unit |
| CT-AUZ-67 | (0.15; code and test owed with WP-D0-05 S4) The claim-consume session's `restriction = HostMaintenance` (§3.7, §3.19; INV-AUZ-13). **DENY:** the restricted `NodeMgmt` session is refused a node-scope action outside the enrollment and host-maintenance set (for example binding a role to another node user), and is refused the same action after a refresh, which keeps the restriction. **PRESERVE:** on the same fixture the same session is allowed an enrollment or host-maintenance action, and an unrestricted `node.admin` session is allowed the action the restricted one was refused | unit + real-card |
| CT-AUZ-68 | (0.18) The lb kernel's issuer (§3.15 "Issuer", INV-AUZ-68), in `crates/nv-stx-kernel/tests/ct_auz_68_issuer.rs` (features `capabilities` and `test-doubles`). Every context is minted by the kernel's `mint_request_context`, and a resolved one is bound by `with_resolved`, as the lb does. Every DENY is `AUZ_CAPABILITY_INVALID` with nothing minted, and every PRESERVE token is verified at its holder through `verify` steps 1-7.<br>**DENY:**<br>- a context without an object;<br>- (K1) a read kind from an unresolved context, with or without a write generation; a read kind with a write generation on a resolved context; a write kind from a resolved context, and one with no write generation;<br>- (OD-AUZ-34) an unresolved `ObjectDelete` (selector `Current`, the marker-creating form);<br>- (OD-AUZ-33) a LIST context with `MetadataRead` and `LIST`, and `LIST` asked on a HEAD context;<br>- `ObjectPublish`;<br>- (K2) ops outside the kind, ops the kind allows but its row does not, and an operation that is not the kind's;<br>- (K8) a range outside the authorized range, an access class that is not the kind's, and a context minted by a storage kernel;<br>- (K3) an admission of another service, a holder that is not a storage worker, an all-zero device digest;<br>- (K4) ttl 0 and 300,001; `io` over 1,024 bytes.<br>**PRESERVE:**<br>- a resolved GET's token binds exactly the context's tenant, namespace, bucket, key and resolved generation, the range, operation, principal, policy generation, the holder and the guard digest; another session's key fails step 2 and the holder's next instance generation fails step 3b;<br>- a single-shot PUT's `ObjectStage` token (`STAGE \| PUBLISH`) binds the caller's write generation byte for byte and verifies for `STAGE` and `PUBLISH`, and is refused for another generation (step 5);<br>- a version DELETE (resolved) verifies at the holder and binds exactly that version; a HEAD `MetadataRead` and a single-object `ObjectRead` issue;<br>- a range inside the authorized range is bound exactly; a writer-fenced context binds its fencing counter, and one without a fence binds none; ttl 1, 300,000 and the 30,000 default; `io` of 1,024 bytes.<br>**Isolation, both halves:** two namespaces holding the same bucket ID and key each issue GET and PUT tokens naming their own namespace, and a token of one presented with the other's request facts is refused at step 5.<br>**K2 oracle:** the issuer's four operation codes equal SEAM-07's `S3OperationId::code()` (a kernel dev-dependency on nv-stx-s3), and its table has no `ObjectPublish` or LIST row.<br>**Byte oracle:** a fenced PUT and a ranged GET issued from kernel-minted contexts equal the vectors `token-kcap-put-stage-fenced` and `token-kcap-get-read-ranged` of the independent `tools/fixture-ref/capability_token_ref.py`.<br>**Falsification:** taking the namespace from a cached value instead of the context, dropping the operation check, the admission-service check or the range check, binding no fence, or accepting a write generation on an unresolved read each turn one case red.<br>**0.20 (OD-AUZ-34 (a)):** DENY `ct_auz_68_a_delete_without_a_version_id_is_refused`: a resolved `ObjectDelete` whose request named no version (selector `Current`), with and without a writer fence, is refused (red before 0.20: a 362-byte token was minted). PRESERVE `ct_auz_68_a_delete_marker_is_refused_and_a_version_delete_verifies`: the version DELETE comes from selector `Id(t)` resolved to `Versioned(t)` and from `Null` resolved to `Null`, issues and verifies at the holder, binding exactly that version, with the selector kept on the context; the existing resolved GET and HEAD from `Current` still issue. The fixture derives the version's public id from the request's selector, as a correct resolver does. Falsification: disabling K1's selector check turns the DENY red.<br>**0.26 (the issuer takes an `AcceptedDecision`, §3.11 "Kernel acceptance as built"):** the existing CT-AUZ-68 tests now take an `AcceptedDecision`. DENY `ct_auz_68_issue_refuses_an_acceptance_for_another_principal_scope_or_target` and `ct_auz_68_issue_refuses_an_acceptance_with_another_authority`: each is `AUZ_CAPABILITY_INVALID` with nothing minted | unit |
| CT-AUZ-69 | (0.19; code and test owed with WP-D0-05 S4c-2; CT-AUZ-68 is K-CAP's, 0.18) The local root proof and the restricted session (§3.19 S4-1, S4-8, S4-14).<br>**DENY:**<br>- a `compile_fail` doctest proves that a `LocalRootProof` cannot be built by struct literal, `Default` or a public constructor outside `from_peer`, and that `from_peer` takes only the sealed peer credential, never `nv_stx_transport::local_ipc::peer::PeerCred` (whose fields are public);<br>- `from_peer` refuses a peer credential with uid 1000;<br>- `check-layers` refuses a normal (non-dev) edge that enables the test-only constructor's feature, and its S4c-2 call-site rule (SEAM-01, nv-stx's ruling P3) refuses a construction of the sealed credential outside nv-stx-net;<br>- the restricted session is refused a `node.admin` action outside OD-AUZ-35's set;<br>- a session issued at a generation other than the committed one fails the §3.7 equality.<br>**PRESERVE:**<br>- a uid-0 peer credential builds the proof, and both the consume and the renew accept it;<br>- the restricted session is allowed `/v1/me` and a `node.read-only` action;<br>- after a durable consume whose session issue failed, the account exists and a login with the new password succeeds.<br>**The later login (S4-14, "The restriction is the claim session's"):**<br>- DENY: on the same fixture, before admission, that password-login session obtains no production service credential, namespace grant or data key (INV-AUZ-34), is refused a cluster- or tenant-scope action (INV-AUZ-13), and cannot approve its own admission through a verifier it installed (INV-AUZ-47);<br>- PRESERVE: it carries `restriction = None` and is allowed the `node.admin` action that the restricted session was refused (the scope is OD-AUZ-36) | unit |

## 11 Related seams

| Seam | Relationship | Shared types and rules |
|---|---|---|
| SEAM-01 workspace-crates (WS) | Crate placement, crypto crate pins, `forbid(unsafe_code)`; providers own no seam; no provider in nv-stx-agent (§3.3) | `nv-stx-auth`, `cp-018-authz` (`seams-owned = []`), `kernel::authority` and `kernel::authority::capability` |
| SEAM-02 domain-model (DM) | Supplies identity types; AUZ defines their semantics; SEAM-02 §3.2 allocates AUZ the range `0x00D0-0x00DF` and records its rows (§3.2, OD-AUZ-25, OD-DM-20) and an `AuthorityScope::Console` variant (OD-AUZ-18); DM's `CapabilityId` (feature capabilities) is distinct from AUZ's `ScopedCapabilityId`; SEAM-02 §3.16a reserves struct-code block `0x14xx`, in which AUZ assigns `0x1401` `CapHeader v1` and `0x1402` `CapBody v1` (§3.15, added to `struct-codes.v1.json` in the same change); SEAM-02 §3.8 records the AUZ generation aliases (§3.3); under SEAM-03 OD-MD-25 (a) SEAM-02 declares `PolicyGuardKey` and `PolicyGuardSet` in `nv-stx-types` with their DM-CBE encoding, while kinds, stripe function, digest and semantics stay here (§3.12) and `src/guard.rs` re-exports them | `PrincipalId`, `CredentialId`, `PrincipalContext`, `ExternalIdentityKey`, `PolicyGeneration`, `CredentialGeneration`, `PrincipalStateGeneration`, `RealmGeneration`, `ProviderGeneration`, `RoleGeneration`, `DescriptorGeneration`, `KeyAuthorityId`, `EnrollmentClaimId`, `CapabilityBinding`, DM-CBE/1, `PolicyGuardKey`, `PolicyGuardSet` (OD-MD-25 (a)); (0.16) `InternalGenerationId` 0x0004, which the nv-stx-lb kernel issues for a PUT (SEAM-02 0.28 §3.2) |
| SEAM-03 metadata-store (MD) | Stores AUZ record families (§3.3 placement table: administrative `0x03`-`0x06`, `0x0C`, `0x0E`, `0x0F`, `0x23`-`0x2A`; namespace `0x05`-`0x08`, `0x40`-`0x44`), encodes keys, supplies the guard mechanism (OD-MD-07, S = K = 16), the namespace mirrors of `Principal`/`Tenant`/`System` (OD-MD-24 (a)) and outbox invalidations; owns the LB adapter operations `LookupCredential` (OD-MD-12) and `ReadPolicyState` (OD-MD-23) that AUZ semantics fill, and the `nv-stx-metadata` home of the guard-key types (OD-MD-25, default (a): `nv-stx-types`) | record schemas §3.3-§3.14, guard kinds §3.12, `DerivedSigningKey` (copied into SEAM-03 `CredentialAnswer`), `PolicyGuardKey`; (0.14) the owner-only evaluator reads `PolicyStateAnswer.bucket_owner` (SEAM-03 0.18, field 4). An owner change bumps `BucketPolicy(bucket)`, and the bucket-policy document is opaque metadata to core (§3.11.1, §3.13) |
| SEAM-04 persistence-format (PF) | `StoreScope.capability` and receipt `scope_capability` | `ScopedCapabilityId`, `CapKind::StoreScope` |
| SEAM-05 object-io-protocol (IO) | G2 re-check, capability IO fields, revalidation at page boundaries; (0.16) storage adopts at W1 the PUT generation this seam's issuer mints and the token binds (SEAM-05 0.5 INV-IO-54) | `PolicyGuardSet`, `ScopedCapability`, OD-IO-05/06, `IO_GENERATION_EXISTS` |
| SEAM-06 locking-fencing (LK) | Retention/legal-hold authority, writer-lock actions, `TrustedClock` | `s3:BypassGovernanceRetention`, `s3:PutObjectLegalHold`, `nvstx:WriterLock*` |
| SEAM-07 s3-api (S3) | SigV4 call contract, error rendering, endpoint resolution, ACL/policy APIs `501`; its `SigningKeyProvider` is implemented in `services/nv-stx-lb` over C2 `LookupCredential`, not in `nv-stx-auth` (§3.8; SEAM-01 §3.3) | `SigningKeyProvider`, `SigningKeyGrant` (built 1:1 from the SEAM-03 `CredentialAnswer` that nv-stx-storage fills from AUZ `DerivedSigningKey`), `CredentialRef`, `CredentialRestriction` (mirrored by SEAM-07 `CredentialRestrictionView`), S3 action map |
| SEAM-08 lb-storage-rpc (RPC) | Carries capabilities and adopts the §3.15 verification order and `AUZ_*` → `RpcStatus` mapping in its §3.8 checks 2-5; HELLO `cap_key_id`/`cap_key_share` feed the §3.15.1 key derivation; revoke messages; C2 method 4 carries SEAM-03 `LookupCredential { endpoint, endpoint_generation, access_key_id, date, region }` (OD-MD-12, OD-AUZ-01) and C2 method 8 carries `ReadPolicyState` (SEAM-03 §3.16, OD-MD-23) | `session_key_id` = `cap_key_id`, `ExecutionRef` generations in `HolderBinding`, OD-RPC-07/09; (0.16) `PutTarget.generation` (SEAM-08 0.10, INV-RPC-37), the request generation of step 5 for a PUT |
| SEAM-09 data-transport (TR) | Leases under capabilities; revalidation at credit grants | `CapKind::TransferLease`, OD-TR-14 |
| SEAM-11 cluster-topology (TOP) | Eligible workers must hold current authorization; instance generations fence restarted holders | admission + namespace assignment, `InstanceGeneration` in `HolderBinding`, OD-TOP-24 |
| SEAM-12 network-topology (NET) | Endpoint registry and listener scope used by L0 | `EndpointBindingRef` |
| SEAM-13 service-identity (ID) | Service identities, admission refs, custody of the credential-sealing ring, the `authz-assertion` signing use of the minter's `svc` leaf and the signer check nv-stx-kms runs (§3.19.1 there), identity fields of claims (§3.6 there); `cap_key_share` covered by the §3.14 `channel_binding_proof` (requested, §3.15.1); nv-stx-agent `svc` identity authorizes nothing on the data path (§3.20); separately authorized evidence reads are `mgmt:` `ActionId`s (§3.9) | `AdmissionRef`, key rings, ring purpose `s3-credential-seal` (requested, OD-AUZ-01), signing use `authz-assertion` (SEAM-13 §3.19.1, OD-AUZ-27), OD-DM-08 |
| SEAM-15 key-provider (KEY) | Key revocation events revoke capabilities; LB key-purpose limits | key-domain revocation event |
| SEAM-16 plugin-extension (EXT) | Provider admission, worker framing and session-local handles (workers never receive capability bytes, §3.15), invocation grants, hooks that add denials; hosts `AuthenticationProvider` as `nvpv/1` family `nv-stx.authn.v1` with the registry facts of §3.6 (SEAM-16 fills the §3.19.2 row) | `InvocationGrant`, `DestinationGrant` (`DestinationGrantId` AUZ 0x00D8 `gt`; EXT's egress grant is the different `EgressGrantId` 0x0049 `xg`), `nv-stx.authn.v1` (`protobuf`, methods 1-7, no host methods); (0.14) `nv-stx.authz.v1` is the authorization-provider family (`AuthorizationEvaluator`; CP-018 optional in SEAM-16 0.18 §3.19.3). A namespace with none selected uses the core `OwnerOnlyEvaluator`, and a provider swap advances `PolicyGeneration` (§3.11.1, §3.11.2) |
| SEAM-17 management-api (MGT) | Routes, OpenAPI action requirements, `ProductDispatch(Authorization)` to CP-018 in nv-stx-storage over the SCC pair `ProductDispatch`/`ProductDispatchResult`, including the host-internal operation `internal.auz.evaluate` (§3.2.1, §3.21.1; cross-card reach OD-MGT-19), `/v1/auth`, `/v1/me`, `/v1/recovery`, `/dev/v1`; owns the token wire shape (§3.10.2), the first-node-administrator claim sequence and `POST /local/v1/node/claim` on `agent.mgmt.local` (§3.10.3), the `node-root` local principal (§3.10.4, OD-MGT-13), the CLI grammar (`--local --authority node`, groups `login`/`logout`/`me`/`user`/`role`/`identity`, §3.24) and the expanded identity `/s3-credentials` paths (§3.20); AUZ owns the session semantics and lifetimes behind them (OD-AUZ-14); every `RouteSpec.action` is `mgmt:` + `OperationName` (§3.9, OD-AUZ-09); `Audience` text forms include `Kms` and drop the retired `Dev` (OD-AUZ-18) | `ActionDescriptor`, error rendering, `LoginTransactionId` = `challenge_id`, `nvx1*_` token prefixes, `EnrollmentClaimId` |
| SEAM-18 telemetry-audit (TEL) | Audit envelope and ordering, redaction, the kind registry `audit-kinds.v1.toml` to which AUZ contributes rows (§3.21) | `auz.*`, `s3.access.*`, `mgt.session.*`, `mgt.credential.*`, `mgt.break_glass.*` kinds; `auz-audit-details.v1.proto` |
| SEAM-19 deployment-runtime (DEP) | Host-journal layout and record registry; AUZ is payload owner of `0x8060` `LocalAccountVerifier` and `0x0061` `SessionRevocation` and co-owner of `0x8012` `RecoveryPolicy` (§3.19) | `host-journal-auz.v1.cddl` |
| SEAM-20 errors-retries (ERR) | Code registration and mapping; `AUZ_RATE_LIMITED` carries the `http = 429` override (registered in SEAM-20 0.16, AUZ 30); metadata quorum loss stays `MD_QUORUM_UNAVAILABLE` (OD-ERR-18), (0.26) on the §3.15 step-6 guard re-read too, where any other failed snapshot read is `AUZ_DEPENDENCY_UNAVAILABLE`; both are `RpcStatus` `AUTHORITY_UNAVAILABLE` (12) on the wire and both retryable (§6; SEAM-14 owner ruling, 6 November 2026, correcting the B6/#712 wording) | `AUZ_*` codes |
| SEAM-21 admission-quotas (ADM) | Actor attribution after identity is established; pre-authentication budgets (`ADM_PREAUTH_BUDGET`, §6), checked before the §3.5.1 login-attempt throttle, which keys its source window on the encoded SEAM-21 `SourceKey` (OD-ADM-16) without a crate edge; `budget.extend` is `CapKind::BudgetExtend` (12, §3.15), which the storage kernel mints for its in-process CP-019 `InfraCatalog` under SEAM-21 OD-ADM-09 (b1) | `PrincipalId` in reservations; `CapKind::BudgetExtend` (12), OD-ADM-09 |
| SEAM-22 kms-service (KMS) | Key-administrator role separation; nv-stx-kms never sees AUZ sessions or tokens: every `KmsAdminRequest` carries a `KmsAdminAssertion` that the KMS verifies itself (§3.20.1; OD-AUZ-27 shared with OD-KMS-15) | `namespace.key-admin`, `system.kms-admin`, `node.kms-officer`, `Audience::Kms(KeyAuthorityId)` |
| SEAM-23 console-distribution (CON) | Console authority, device grants (`console:` + console operation name, §3.9), delegated node grant, console enrollment claims (`EnrollmentClaimId`, §3.2) | `node.console-delegate`, `ConsoleMgmt` audience |
| SEAM-24 backup-recovery (BAK) | Restore never reactivates credentials or ownership; backup and restore `mgmt:` actions and roles (`namespace.backup-admin`; promote and fence-evidence approval with `namespace.security-admin`, §3.9); provider tickets over `nvpv/1` are not capability bytes (§3.16). Backup destinations are SEAM-12/SEAM-16 `EgressGrant`s, not AUZ `DestinationGrant`s | INV-AUZ-46 |
| SEAM-25 billing-metering (BIL) | Billing roles and their limits; billing actions are `mgmt:` + SEAM-17 operation names (§3.9) | `system.billing-admin`, `tenant.billing-viewer` |
| SEAM-26 nvidia-platform (NVP) | Security signals and enforcement proposals add denials only | `AdditionalDenial`, `Advice` |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-AUZ-01 | Where SigV4 secrets are unsealed | (a) inside each `nv-stx-lb`; (b) a `CredentialAuthority` role in the cluster management host (`nv-stx-agent` with CP-019 access) returning date-scoped keys over mTLS; (c) a separate service in the shared management pool; (d) a `CredentialAuthority` in `nv-stx-storage` beside the CP-019 broker | Interim (M0 freeze, 6 November 2026): (d) `CredentialAuthority` runs in nv-stx-storage beside the CP-019 broker, which alone reads sealed credential records (SEAM-03); it receives the credential sealing key as a SEAM-13 §3.19 secret-ring purpose `s3-credential-seal` delivered only to `storage/q/cp-019`; nv-stx-lb reaches `derive` only through the SEAM-03 §3.16 adapter operation `LookupCredential` (OD-MD-12) on SEAM-08 C2 method 4 (`storage.rpc.local`/`storage.rpc`), and implements SEAM-07's `SigningKeyProvider` in `services/nv-stx-lb`, so no new listener or crate edge exists and nv-stx-agent stays off the S3 data path (SEAM-13 §3.20). Only date-scoped keys reach LB members, consistent with "no raw client secret key is distributed" (MVP §12 L874); LB caches per (namespace, akid, date, region). (b) is rejected: the agent has no CP-019 or TiKV access (SEAM-03 §3.2; SEAM-01 INV-WS-09), its `svc` identity authorizes nothing on the data path (SEAM-13 §3.20) and SEAM-12 has no lb → agent listener or egress for it; (a) puts openable secrets in every LB; (c) adds a service and a listener. The `s3-credential-seal` purpose is added to SEAM-13 through its change protocol | M0 with SEAM-13, SEAM-07, SEAM-08, SEAM-03 |
| OD-AUZ-02 | Custody and AEAD for the credential sealing key (management tokens are opaque and need no MAC key, OD-AUZ-14) | (a) cluster key ring over the admitted service-identity channel; (b) data KMS | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**, aligned with SEAM-02 OD-DM-08 (d) (closed, SEAM-02 0.6); the ring's custody stays SEAM-13 OD-ID-21 (open). The recorded default: (a): identity must work without data KMS (ADMIN §3 L97); align with OD-DM-08; the credential sealing key is the SEAM-13 ring purpose `s3-credential-seal`, delivered only to `storage/q/cp-019` (OD-AUZ-01) | M0 with SEAM-13 |
| OD-AUZ-03 | Password hash | (a) Argon2id (m 64 MiB, t 3, p 1; floor m 19 MiB, t 2); (b) PBKDF2-HMAC-SHA256 ≥ 600,000 iterations as a FIPS-aligned policy | **Closed (1 November 2026, WP-M0-10 Gate A input; A78AE measurement recorded 7 November 2026, closed at M0 by WP-M0-10 evidence): (a)**, with (b) a selectable named policy, at the default parameters (m 64 MiB, t 3, p 1; floor m 19 MiB, t 2), which the measurement leaves unchanged. The provider qualification is done: `aws-lc-rs` 1.18.2 offers no Argon2 (WP-M0-10 fact A9), so Argon2id comes from the pinned pure-Rust `argon2` 0.6.0 under SEAM-01 (`dependency-policy.toml`). On the fsp01 BF3 A78AE, after the RFC 9106 known answer passed on the card, one hash takes 236.9 ms at the default (process peak RSS 87.7 MiB) and 29.5 ms at the floor (25.6 MiB), and two concurrent default hashes, the two hash permits, finish in 243.2 ms (151.7 MiB; medians of 3 repetitions, the slowest 243.2 ms): inside the §8 budget of ≤ 1 s p99 at 2 concurrent, so m and t stay at the default. A later change may move them only between the default and the floor against that budget, never below the floor (INV-AUZ-44) and never the algorithm; it is compatible, because the verifier is a PHC string carrying its parameters and stale parameters are rehashed on the next successful login (§3.4). CT-AUZ-04's dummy-verifier timing is a separate test (WP-M0-07). The recorded default: (a) default with (b) as a selectable named policy; FIPS certification is not a product requirement (MVP §10 L663). Single-card development evidence (D24). | M0 after A78AE measurement (closed at the default, 0.3; measured 7 November 2026) |
| OD-AUZ-04 | Capability authentication | (a) HMAC-SHA256 under per-session keys (TLS exporter for remote, ephemeral ECDH in the SEAM-08 HELLO for local IPC; derivation §3.15.1); (b) Ed25519 signatures by the issuer's service key | Interim (M0 freeze, 6 November 2026; A78AE measurement 7 November 2026 by WP-M0-10, for WP-M0-07 to record): (a), defined in §3.15.1 and carried by SEAM-08 HELLO `cap_key_id`/`cap_key_share`: channel-bound. On the fsp01 BF3 A78AE (medians, single-card development evidence) HMAC-SHA256 over 64 bytes takes 356 ns against 88.7 µs for an Ed25519 verify, about 250 times cheaper (ECDSA P-256 verify 85.6 µs), and the X25519 agreement for the Unix-domain key share takes 52.2 µs once per session. The worst-case 4 KiB token MAC was not measured (SHA-256 over 4 KiB is 3.13 µs), so WP-M0-07 checks the §8 target of ≤ 5 µs p99 and records the closure with SEAM-08 and SEAM-13; (b) only if a multi-hop third-party verifier appears. | M0 with SEAM-08, SEAM-13 |
| OD-AUZ-05 | Expiry time base on cards with unreliable clocks | (a) trusted time only; (b) holder-relative TTL from first sight, plus trusted-time check when available; node tokens boot-bound | Interim (M0 freeze, 6 November 2026): (b), aligning OD-RPC-09 | M0 with SEAM-06, SEAM-08 |
| OD-AUZ-06 | Guard granularity | stripe count K; conflict mechanism (lock the read guard keys vs write the guard keys in the publishing transaction); how cross-domain kinds reach a namespace publication | Interim (M0 freeze, 6 November 2026): Owned by SEAM-03 OD-MD-07 (stripes, S = K = 16, benchmarked in M1 with CP-019; OD-IO-05) and OD-MD-24 ((a) namespace mirrors written by the two-step fenced protocol, §3.12); this row only records AUZ's dependency, same defaults; this seam assumes no specific TiKV API | M0 with SEAM-03 (S benchmark M1) |
| OD-AUZ-07 | When ACL changes affect in-flight transfers (MVP §13 L989 leaves this open) | per window; fixed interval; per page | Interim (M0 freeze, 6 November 2026): ≤ 5 s and at every credit grant and manifest-page boundary; supersedes the 10 s figure in OD-IO-06 and matches OD-TR-14 | M0 with SEAM-05, SEAM-09 |
| OD-AUZ-08 | Bucket policy grammar | (a) nv-stx grant list (§3.13); (b) AWS policy JSON subset | Interim (M0 freeze, 6 November 2026): (a): avoids implying IAM compatibility (ADMIN §1 L15); S3 `?policy` stays `501` in the MVP. FF-010 later adds standard S3 bucket policy APIs and supported policy conditions (COV §6 L172; FUTURE-FEATURES FF-010 L112); (a) must therefore keep a statement model that an FF-010 adapter can translate into without a second evaluator | M0 |
| OD-AUZ-09 | Role catalogue, action names and condition grammar (ADMIN §2 L89 does not enumerate them), and how a management `ActionId` is derived from its route | §3.9 presets vs larger catalogue; actions named by hand per seam vs derived from the route registry | Interim (M0 freeze, 6 November 2026): §3.9 as v1; custom roles narrow only; `ActionId = "mgmt:" + SEAM-17 OperationName` for every node- or cluster-authority route and `"console:"` + console operation name for console routes, with the `node:` and `recovery:` planes retired (§3.9); multi-word segments keep SEAM-17's underscores (SEAM-17 §3.2), and SEAM-17 codegen generates every `mgmt:` ID from a route-registry row, never by hand, so a consumer's privilege split is a SEAM-17 route or `ActionSelector` change, never an extra action; consumers SEAM-17 (`RouteSpec.action`), SEAM-23, SEAM-24, SEAM-25 and SEAM-13 spell actions only in these forms | M0 freeze of the action/resource matrix (ADMIN §8 L245), with SEAM-17, SEAM-23, SEAM-24, SEAM-25, SEAM-13 |
| OD-AUZ-10 | Identity/SID source (MVP §23 L1682) | (a) nv-stx namespace SID realm; (b) directory SIDs via an admitted provider; (c) both | (c): (a) by default, (b) per namespace through admin-approved mappings | M1 planning; confirm with product owner |
| OD-AUZ-11 | LIST entry visibility in Windows mode | (a) `FILE_LIST_DIRECTORY` on the folder only (Windows semantics); (b) also `FILE_READ_ATTRIBUTES` per entry | (b): matches "no unauthorized name disclosure" (MVP §18 L1266); report scan cost separately | M1 |
| OD-AUZ-12 | Traverse checking | (a) bypass-traverse granted to all; (b) enforced | (a) default, (b) per namespace profile | M2 |
| OD-AUZ-13 | M1 reference `AuthenticationProvider` mechanism | (a) Ed25519 key-pair challenge-response; (b) TOTP second factor over local password; (c) OIDC against a test IdP | Interim (M0 freeze, 6 November 2026): (a): real exchange, no external dependency, runs on the card; (b) later for MFA flow tests | M0 |
| OD-AUZ-14 | Token form, spelling and lifetime table (conflict with SEAM-17 §3.10.2) | (a) MACed self-contained tokens (`nvat1.` etc., first draft of this seam); (b) opaque random tokens stored as SHA-256 server-side (`nvx1a_` etc., SEAM-17) | Interim (M0 freeze, 6 November 2026): (b): every use already checks session state (ADMIN §3.1 L118), so a MAC adds no revocation benefit, and SEAM-17 owns the wire shape. AUZ stays the owner of session semantics and of one lifetime table: node-maintenance idle 30 min / absolute 8 h (SEAM-17's 12 h / 24 h node refresh values are to be aligned), recovery 10 min without refresh. Both documents change together | M0 with SEAM-17 |
| OD-AUZ-15 | Cluster-scope login transaction storage without sticky sessions | (a) CP-019 records with TTL; (b) sealed client-held state | (b) for single-step, (a) for multi-step callbacks | M1 |
| OD-AUZ-16 | How a namespace selects Windows ACL mode | (a) creation-time profile attribute; (b) toggle | (a): an authorization-model change is a migration, never a toggle | M1 with SEAM-02 |
| OD-AUZ-17 | Value-schema ownership split with MD for AUZ record families | AUZ logical schema + MD bytes | Interim (M0 freeze, 6 November 2026): AUZ owns logical schemas and descriptor/SID-mapping schema; MD owns key bytes and storage (reader decision) — confirm | M0 with SEAM-03 |
| OD-AUZ-18 | Card versus console authority on the shared `/v1/system/` prefix (DIST §6 L147) | audiences and a DM `AuthorityScope::Console` variant | **Closed (1 November 2026, WP-M0-07 Gate A): as recommended**; SEAM-02 §3.6 has `AuthorityScope::Console` (SEAM-17 OD-MGT-12). The recorded default: Every token is audience-bound (`NodeMgmt`, `ClusterMgmt`, `ConsoleMgmt`, `Recovery`); each process serves only its own authority; add the DM variant. `Audience::Dev` is retired (no route issues it; development authority is the SEAM-17 §3.18.4 `DevBinding` under `node.console-delegate` and `dev.session`), and `Audience::Kms(KeyAuthorityId)` is added for assertions only (§3.20.1); SEAM-17 owns the text forms | M0 with SEAM-02, SEAM-17, SEAM-23 |
| OD-AUZ-19 | Behaviour when the authorization provider a namespace selects (CP-018 or another) is absent but CP-021 is installed. (0.14) This no longer covers "no provider selected": with an explicit `Selection::None` the core's owner-only evaluator serves (§3.11.1) | fail closed 503; refuse S3 readiness | Interim (M0 freeze, 6 November 2026): For a namespace whose profile selects a provider: refuse S3 readiness until that provider is admitted, and requests 503 `AUZ_EVALUATOR_UNAVAILABLE`, never owner-only (§3.11.1 rule 8). A namespace with an explicit none is served by owner-only | M0 |
| OD-AUZ-20 | First login of an unmapped external identity | (a) reject; (b) just-in-time pending account requiring admin approval | (a) default; (b) per realm, off by default, never auto-active | M1 |
| OD-AUZ-21 | Signing-key grant lifetime for long presigned URLs | `not_after` = date end + 7 days + skew vs shorter | Interim (M0 freeze, 6 November 2026): as §3.8, with credential guard read per request | M0 with SEAM-07 |
| OD-AUZ-22 | Future confidential owner trust/key policy | reserve only | reserved constraint and extension field; policy defined by the confidential phase (CONF) | Confidential C0 |
| OD-AUZ-23 | Node recovery credential form | (a) public-key challenge; (b) password + OS root | **Closed (1 November 2026, WP-M0-07 Gate A): (a).** The recorded default: (a), provisioned at enablement/enrollment, held offline | M0 with SEAM-17 |
| OD-AUZ-24 | Secret delivery versus idempotent replay of credential creation | (a) never re-deliver; (b) re-deliver within a window | **Closed (1 November 2026, WP-M0-07 Gate A): (a).** The recorded default: (a): honours "returned once" (ADMIN §3 L97) | M0 with SEAM-20 |
| OD-AUZ-25 | ID kind codes, prefixes and the scoped-capability type name | (a) the first draft's `0x00A0-0x00BF` with `rl`/`ds`/`dg` and `CapabilityId` (collides with TEL, ADM, SEAM-16 `ReleaseId`, SEAM-17 OD-MGT-18 and DM's feature `CapabilityId`); (b) `0x00D0-0x00DF` with `rm`/`sx`/`gt`/`sk` and `ScopedCapabilityId` (§3.2; `sk` because `cp` is the TEL kind `CaptureId`, SEAM-18) | Interim (M0 freeze, 6 November 2026): (b); SEAM-02 §3.2 has recorded the range and the prefixes, including `sk` (OD-DM-20), and SEAM-04 renames its `StoreScope.capability` / receipt `scope_capability` type in the same change | M0 with SEAM-02, SEAM-04, SEAM-17 |
| OD-AUZ-26 | Whether bucket creation gives the creator a data binding | (a) explicit, audited, revocable `data.full` binding created with the bucket (§3.9); (b) no data rights until an administrator grants them; (c) namespace-profile setting choosing (a) or (b) | Interim (M0 freeze, 6 November 2026): (c) with default (a) for ordinary namespaces and (b) for Windows-mode namespaces, where the creator-owner ACEs of the inherited descriptor decide. Tension: management of a bucket never implies data rights (ADMIN §2 L87) and ownership does not confer every Windows read right (MKT §4 L139), against ordinary S3 expectations that a creator can use the bucket; confirm with the product owner | M0 |
| OD-AUZ-27 | How nv-stx-kms learns that a `KmsAdmin` request is authorized, and the KMS administration role names (shared with SEAM-22 OD-KMS-15) | (a) a signed `KmsAdminAssertion` (§3.20.1) minted by the authority that evaluated the route, with `system.kms-admin` (System) and `node.kms-officer` (Node, KMS cards, host journal); (b) the KMS trusts the relaying agent's `PrincipalContext` (rejected: SEAM-22 §3.19 never accepts a role from the relay alone); (c) the KMS validates AUZ sessions itself (rejected: it has no access to the session store and tokens are opaque, OD-AUZ-14); (d) reuse `system.security-admin` for both roles | **Closed in draft (2 November 2026, WP-M0-19 S1, with SEAM-22 OD-KMS-15): (a).** The contract is on main: §3.20.1 `KmsAdminAssertion`, the roles, SEAM-13 §3.19.1 signing use `authz-assertion` (INV-ID-49), and SEAM-17's `KmsAdmin` relay over the KMS card's agent. The co-deciders SEAM-22 (nv-stx7) and SEAM-17 (nv-stx) agree, and SEAM-17 needs no change. The KMS signer check ships in code only with CT-ID-52 proving both halves: an `agent` leaf of another card, a `storage` leaf with node authority, or another signer is refused, and the KMS card's own `agent` leaf (node) and a `storage` leaf (cluster) are accepted (WP-M0-19 task 4). (a). The officer role is named `node.kms-officer`, not SEAM-22's `system.kms-officer`, because it is held at node authority on the KMS card so officers can act while TiKV or CP-023 are down; the signing key is the minter's `svc` leaf under the SEAM-13 §3.19.1 signing use `authz-assertion` (`agent` of the KMS card for node authority, `storage` hosting CP-018 for cluster authority; chain in the COSE `x5chain` header; no separate key purpose or ring); `Audience::Kms` text form from SEAM-17 | M0 with SEAM-22, SEAM-17, SEAM-13 |
| OD-AUZ-28 | Guarding absence: how a decision binds a §3.12 guard key that has no record (SEAM-03 §3.16 `GuardRead::Absent`), so that creating the record conflicts with an in-flight decision or publication that read it as absent (write skew on creation, MVP §6 L498) | (a) an explicit `Absent` state in `PolicyGuardSet` (a DM-CBE tag, never generation 0), locked in the publication write set like a present key; (b) no guard is ever bound absent: (b1) every non-folder kind a data decision binds exists by construction, and (b2) creating or deleting a folder record bumps the nearest explicit ancestor's guard; (c) a per-bucket folder-catalog generation bound by every Windows-mode decision | Interim (M0 freeze, 6 November 2026): (b), with these rules. **(1) Creation:** `NsPolicy` stripes are created with the namespace, `BucketPolicy` with the bucket and `Credential` with the credential, each at generation 1 (their keys carry fresh, never-reused IDs). `TenantMirror` is created with the namespace and `PrincipalMirror` with the principal's first membership in the namespace, each at the **current** administrative generation (`PrincipalStateGeneration`, the tenant policy generation), never at 1. Otherwise a delete and re-create would return the mirror to a value a live capability bound (ABA). **(2) Fencing against a pending propagation:** administrative and namespace writes are never atomic together (SEAM-03 §3.3), so creating a mirror is itself a SEAM-03 §3.13 two-step. Step 1 writes the principal's or tenant's administrative record, which serialises it with step 1 of every suspend, delete or reactivate, and records the pending namespace. Step 2 creates the mirror at the generation step 1 read. A propagation's namespace enumeration includes pending creations, and every mirror write strictly advances the stored generation (a facts change writes stored + 1, a step 2 writes max(stored + 1, the administrative generation step 1 read); SEAM-03 §3.8 (b1), 6 November 2026, nv-stx7's finding, since max(stored, new) lets a suspend after a membership change leave the mirror unmoved), so the two step-2 writes may land in either order. **(3) Absent reads:** `GuardRead::Absent` for kinds `0x0001`, `0x0002`, `0x0004`, `0x0005` and `0x0006` is malformed state: the read fails and the request is denied, as SEAM-03's missing-key rule already requires. A mirror deleted with the last membership therefore denies, as §3.11's membership check does. **(4) Folders:** creating or deleting a FolderSecurity record bumps, in the same transaction, the `guard_generation` (§3.14 `FolderSecurityRecord`; SEAM-03 §3.6 names it `policy_generation`) of the nearest explicit ancestor's FolderSecurity record as read in that transaction, or `BucketPolicy(bucket)` on all S stripes when there is none (16 writes, inside the 256-mutation budget). Every decision for a key under the prefix already binds that guard, so an in-flight publication conflicts. `Absent` on a `Folder` key means "no record at that prefix": it is not bound and never folded into a `PolicyGuardSet`. **(5) Not this OD:** nv-stx-lb still spends `ReadPolicyState` keys on discovering explicit ancestors, and a key about 26 folders deep overflows its 32-key cap next to the six fixed kinds. That discovery bound is a SEAM-03 decision. Why not (a): it needs one absent guard per ancestor prefix (unbounded in key depth), and it changes SEAM-02 §3.13b's bytes and the §3.15 capability digest. Why not (c): it serialises every folder change against every bucket write. The race is CT-AUZ-26 and SEAM-03 CT-MD-13, extended when this closes | M0 with SEAM-03 (write-set rules in §3.8, the §3.16 `Absent` rule, the ancestor-discovery bound) and SEAM-02 (no change under (b)) |
| OD-AUZ-29 | (0.10, D35.2 addendum §4) Ring availability: nv-stx-storage holds the `s3-credential-seal` members only in memory (§3.8), so a storage restart while the ring holder (verifier and agent relay, SEAM-13 §3.19) is unreachable stops new S3 requests until re-delivery. (0.27) **Open residual, disclosed (XO ruling, 5 November 2026):** while the ring is unavailable, `derive` step 7's 503 tells an `Active` key from an unknown or revoked one before the signature (§3.8, the placement rule). Its owner is nv-stx7 (SEAM-14), and it must be decided before D9-4 or the first external-facing bed, whichever comes first. Closing it is SEAM-14's design choice, and it goes to the operator only if it needs spend or a scope change. (0.28) **The residual is decided at (r2) for the not-held case** (nv-stx7 under that XO ruling, 5 November 2026; §3.8 step 3a and CP-019's host gate): no ring held for the endpoint's scope answers every key 503 before the lookup. **What remains open of it:** the generation-skew window across storage members (a fresh key sealed under a new member answers 503 on a member that has not installed that generation; bounded to keys created during a delivery-skew window), which closes with SEAM-13's "deliver before seal" rule (§13). The availability half stays open for the operator | **Availability:** (a) accept it: no local persistence, the strictest against a stolen disk; (b) a TPM-sealed local ring cache (sealed to PCRs and the node's `MK`, a SEAM-19 state-directory entry, valid only while its generation is current; **qualify in M0** NitroTPM policy); (c) several ring holders (verifier HA, SEAM-13 OD-ID-03), orthogonal to (a) and (b). **(0.27) The residual:** (r1) accept it as disclosed; (r2) a key-independent outage answer. While the ring is not delivered in full (any member of the current ring generation is missing, `VerifyOnly` members included), `derive` answers `AUZ_DEPENDENCY_UNAVAILABLE` before the lookup for every key, as step 3 does for trusted time. The condition is about the whole ring, never the member a record's `key_id` selects, because that is known only after the lookup. An unknown key then also gets 503 during an outage, and the "No recency oracle" refetch keeps a cached key alike. Its cost: unknown-key callers see 503, not 403, during an outage. A rotation that is missing only an old `VerifyOnly` member also stops every key, not just the keys sealed under it. Storage must know the ring's delivery state before it looks up. There is no spend. (0.28) **(r2) as decided, narrowed to the ring's real shape:** the condition is that storage does not hold the delivered `s3-credential-seal` ring(s) that seal the endpoint namespace's records (today the cluster ring; a namespace's own ring where its policy requires one), never "any member missing": one ring arrives whole as one envelope (SEAM-13 §3.19), so a rotation missing only an old `VerifyOnly` member no longer stops every key. **The skew residual:** (s1) accept it as named; (s2) SEAM-13's "deliver before seal" rule | **Availability:** (a) with (c); (b) is the fallback if M0 shows the verifier's availability target cannot be met. This trades availability against at-rest exposure, so the operator decides. **The residual:** (0.28) decided at (r2) for the not-held case; the skew window: (s1) holds as the interim, (s2) is recommended | **Availability:** M1 (operator). **The residual:** (0.28) the not-held case decided by nv-stx7 (SEAM-14); the skew window with SEAM-13's rule (nv-stx7, SEAM-13 0.33), before D9-4 or the first external-facing bed, whichever comes first (XO ruling, 5 November 2026) |
| OD-AUZ-30 | (0.14) What may a principal do at namespace scope when no authorization provider is selected (§3.11.1)? | (a) `s3:CreateBucket` for any namespace member, who becomes the owner; `s3:ListBuckets` filtered to owned buckets; everything else denied; (b) no bucket creation without a provider (S3 creation goes only through the management API); (c) also let namespace data roles act on every bucket | **Closed (0.14): XO ruling D38.1 (2026-11-03 14:2x), under operator directive D38 (13:1x), `PLANS/implementation/OPERATOR-DECISIONS.md`.** It is the XO's ruling, not the operator's words. With an explicit none, only the namespace owner (tenant root) may act at namespace level: `s3:CreateBucket`, becoming the bucket's owner. `s3:ListBuckets` is filtered per bucket to the caller's own buckets, and everything else is denied. This is a narrower (a): an ordinary member may not create buckets. (c) is refused, because it would make the core evaluate role bindings | M0 (operator) |
| OD-AUZ-31 | (0.15) The activation-claim secret's text form (§3.19; S3d review F1). Today `token::issue_claim_secret` gives 43 base64url characters with no prefix, so a leaked claim secret is invisible to secret scanners, while every SEAM-17 §3.10.2 token has an `nvx1*_` kind prefix | (a) a kind prefix in the `nvx1` family, spelled by SEAM-17 §3.10.2 or §3.10.3 (owner nv-stx), with the parser, the vectors and the DENY test for an unprefixed form changed in the code PR after SEAM-17's; (b) keep the bare form | (a): SEAM-14 records only the requirement, a kind prefix that secret scanners can match; SEAM-17 assigns the spelling before the S4 remote consume route ships. The code is unchanged until then. (0.19) SEAM-17 0.16 §3.10.5 spells it `nvx1c_` + base64url(32 bytes). WP-D0-05 S4c-2 changes `token::issue_claim_secret`, its parser, the vectors and the DENY test for the bare form together, because the local `claim-info` already returns the secret | DEV-0, before the WP-D0-05 S4 remote consume route ships (with SEAM-17) |
| OD-AUZ-32 | (0.15) The `node_activation` claim's lifetime (§3.19 gate S4-4). SEAM-17 owns it (the `0x8023` field "expiry", §3.17.1 there [ARCH], MVP §18 L1340) but has not set one for kind 4, and any wall-clock expiry stored in the journal meets the untrusted card clock (OD-AUZ-05) | (a) no expiry for `node_activation`, with local renew as the recovery from a leaked or lost secret; (b) a lifetime bound to the boot, measured on the monotonic clock; (c) a wall-clock expiry checked only under trusted time | Recommended to SEAM-17: (b), a boot-bound lifetime on the monotonic clock: it keeps the expiry off the untrusted wall clock and satisfies MVP §18 L1340's expired-code check. (a) is not recommended: with no expiry a leaked secret stays valid until a local renew, against that check. SEAM-17 decides the value (owner nv-stx), and SEAM-14 sets no lifetime. AUZ's effect is fixed either way: an expired claim is refused like a consumed one (`AUZ_BOOTSTRAP_CLOSED`), no session is issued from it, and the remote consume route waits for SEAM-17's answer. (0.19) SEAM-17 0.16 carries the decision as OD-MGT-37, default (b), and notes that the local consume uses no secret, so the lifetime binds only the remote consume | DEV-0, before the WP-D0-05 S4 remote consume route ships (with SEAM-17) |
| OD-AUZ-33 | (0.18) How does a LIST or search page get a capability, given that `CapabilityBinding` binds one object version and has no prefix target (§3.15 "Issuer")? | (a) no capability for LIST: pages stay on SEAM-08 C2 META `PageWindow` (§3.17 there; SEAM-03 §3.16), whose adapter derives the scope from verified authority (SEAM-03 INV-MD-02), and the issuer refuses LIST; (b) a prefix-bound binding (a new SEAM-02 target form and binding version) for `MetadataRead` with `LIST`; (c) one token per listed object | (a): v1 refuses LIST, fail closed (`AUZ_CAPABILITY_INVALID`, nothing minted; CT-AUZ-68; XO ruling, 4 November 2026). nv-stx8 confirmed that ListObjectsV2 pages use C2 `PageWindow` with no EXEC capability; (b) only if a LIST or search page is ever dispatched under an EXEC capability | M1, or earlier if a LIST page is dispatched under an EXEC capability (with SEAM-02, SEAM-08) |
| OD-AUZ-34 | (0.18) How does the issuer tell a marker-creating DELETE (a versioned bucket, no `versionId`) from a version DELETE, given that `with_resolved` drops the selector and `BucketContext` has no versioning state (§3.15 "Issuer", residuals)? Owner SEAM-14, co-owner SEAM-02 | (a) SEAM-02 keeps the selector in `ObjectTarget::Resolved` (or adds a `marker_intent` bit), so `issue` refuses or admits a marker DELETE by rule; (b) `BucketContext` gains the bucket's versioning state; (c) the lb alone decides, with no kernel check | Closed in draft (0.20) at (a), with SEAM-02 0.33 (nv-stx's rulings of 5 November 2026): the resolved target keeps the request's selector (`RequestContext::selector()`), `with_resolved` refuses a version the selector does not name, and K1 issues an `ObjectDelete` only for `Id`/`Null`, refusing every DELETE without a `versionId` in the kernel (CT-AUZ-68). (b) is not taken, so an unversioned bucket's plain DELETE is refused too until the SEAM-05 DELETE follow-up (§3.15 residuals). Before 0.20: XO ruling, 5 November 2026 | DEV-0, before the P5-3d-4 DELETE wiring or SEAM-05's DELETE conditions 1-3 land (with SEAM-02) |
| OD-AUZ-35 | (0.18; owed from the #607 review) Which actions may the claim-consume session (`NodeMgmt` with `restriction = HostMaintenance`, §3.7, §3.19) perform? ADMIN §1.1 L46 grants "a restricted host-maintenance session" that may stage and start the providers enrollment needs, and names no other set | (a) self-service (`/v1/me*`), the `node.read-only` action set and the ADMIN §1.1 L46 enrollment packages (staging and starting the signed, approved bootstrap, verifier and metadata providers); everything else denied; (b) (a) plus node-local account administration; (c) the full `node.admin` set for a bounded time | (a): the narrowest set the [ARCH] text needs; production credentials, namespace grants and data keys stay unavailable (ADMIN §1.1 L46). CT-AUZ-67 tests it | DEV-0, before the WP-D0-05 S4 restricted session is wired (with SEAM-17) |
| OD-AUZ-36 | (0.19) The scope of the `HostMaintenance` restriction (§3.19 S4-14; nv-stx7's ruling P5, 4 November 2026). The action set itself is OD-AUZ-35 | (a) the claim-consume session only; (d) every node-realm `NodeMgmt` session until production admission, not only the claim session | (a), the claim session only (not (d)). (d) is not needed for ADMIN §1.1 L46: its lasting guarantees (no production credentials, namespace grants or data keys before admission) are INV-AUZ-34, INV-AUZ-13 and INV-AUZ-47 on every session. It would also bar a node with no admission path (D24's single card) from the rest of `node.admin`. A later password login is therefore unrestricted at node scope (S4-14, CT-AUZ-69) | DEV-0, with WP-D0-05 S4c-2 |
| OD-AUZ-37 | (0.22) What does `AUZ_SECRET_ALREADY_DELIVERED` (§6: 409, "Replay of a create that returned a secret") answer, when a replay answers SEAM-20 §3.16's recorded result ([ARCH] same result, ADMIN §3 L100) and §3.7 renders that result without the secret? The code is registered (`auz.v1.toml` ordinal 27) and raised nowhere. Owners: SEAM-14 with SEAM-20 (nv-stx decides as SEAM-20 co-owner) | (a) a replay never raises it: it answers the recorded 2xx without the secret (§3.7's two renderings), and the code is kept for a later request that asks for an already-delivered secret again, or retired with SEAM-20; (b) a replay of a secret-bearing create answers 409 with this code instead of the recorded result: this contradicts SEAM-20 §3.16's [ARCH] "same result" and so needs an operator-approved architecture change, not only a SEAM-20 exception. Neither option re-delivers a secret, so both stay inside closed OD-AUZ-24 (a) | **Closed in draft (5 November 2026, nv-stx's ruling as SEAM-20 co-owner): (a).** A replay answers the recorded 2xx with the secret withheld and never raises the code; the code stays registered as reserved, raised nowhere, and a later non-replay use needs its own §6 row; (b) is closed unless the operator changes the [ARCH] text. It keeps the [ARCH] replay rule (SEAM-20 §3.16, §3.7, OD-AUZ-24) | DEV-0, before the first secret-bearing create route (API key or S3 credential) or the WP-D0-05 S4 claim-route replay ships (with SEAM-20) |

## 13 Change protocol

A change to this seam is complete only when all of the following change together in one commit series (see the
router skill `nv-stx-seams` and `.claude/skills/nv-stx-seam-authn-authz/SKILL.md`):

1. This document (`PLANS/architecture/seams/SEAM-14-authn-authz.md`): version bump, changelog row, updated
   invariants, tests, open decisions and source trace.
2. `crates/nv-stx-auth/` sources and its `SEAM_VERSION` constant; `providers/cp-018-authz/` sources (an
   implementing provider, `seams-owned = []`, SEAM-01 §3.8); the kernel modules
   `crates/nv-stx-kernel/src/authority.rs` and `authority/capability.rs`; `providers/authn-reference/` when the
   provider API changes.
3. Machine-readable schemas under `schemas/records/auz/` (including `host-journal-auz.v1.cddl`), `schemas/rpc/auz/`
   (including `authn-provider.v1.proto` and `kms-admin-assertion.v1.cddl`), `schemas/openapi/components/auz.v1.json`,
   `schemas/errors/auz.v1.toml`, the AUZ rows of SEAM-18's `schemas/telemetry/audit-kinds.v1.toml` with
   `schemas/telemetry/auz-audit-details.v1.proto`, the AUZ struct codes in SEAM-02's `struct-codes.v1.json`, and the
   golden fixtures (regenerated, reviewed byte diffs).
4. Every enforcement point found by `grep -rn "SEAM-14 INV-AUZ-"` whose invariant changed.
5. Consumer seams whose shared items changed (§11), in particular SEAM-02 (new ID rows, `AuthorityScope::Console`,
   struct codes `0x1401`/`0x1402`, the AUZ §3.8 generation aliases, `PolicyGuardKey`/`PolicyGuardSet` declarations
   under SEAM-03 OD-MD-25 (a)), SEAM-03 (record families of the §3.3 placement table, the `IdentityMapping` `0x07`
   subject key and `0xFF` SID lookup row, guard keys and namespace mirrors under OD-MD-07/OD-MD-24, the LB adapter
   operations `LookupCredential` (OD-MD-12) and `ReadPolicyState` (OD-MD-23), and the guard-key type home
   (OD-MD-25)), SEAM-04 (`ScopedCapabilityId` in `StoreScope` and receipts), SEAM-05 (G2 and capability fields),
   SEAM-07 (`SigningKeyProvider` implemented in nv-stx-lb), SEAM-08 (capability carriage, the §3.15 step order and
   code mapping, HELLO `cap_key_id`/`cap_key_share`, `ExecutionRef` generations, C2 method 4 `LookupCredential` and
   method 8 `ReadPolicyState`), SEAM-11 (`InstanceGeneration`), SEAM-13 (key custody, ring purpose
   `s3-credential-seal`, the `svc`-leaf signing use `authz-assertion` (§3.19.1 there), `cap_key_share` in
   `transcript_v1`), SEAM-16 (`nv-stx.authn.v1` registry row, handles instead of capability bytes, invocation
   grants), SEAM-17 (routes, `mgmt:` + `OperationName` actions, `Audience` text forms, token wire shape, claim
   bootstrap, session lifetime table), SEAM-18 (AUZ audit-kind rows), SEAM-19 (host-journal payloads `0x8060`,
   `0x0061`, `0x8012`), SEAM-20 (codes, `AUZ_RATE_LIMITED` 429 override), SEAM-21 (`CapKind::BudgetExtend` 12,
   OD-ADM-09; the `SourceKey` encoding the §3.5.1 throttle keys on), SEAM-22 (`KmsAdminAssertion`, KMS roles, OD-KMS-15), SEAM-23, SEAM-24 and SEAM-25 (`ActionId`
   spellings, backup roles). (0.25) Open requests from this version:
   - SEAM-19 (nv-stx; t3c-2, SEAM-19 0.44, keeps `0x0061` whole, so in a later version, with the operator's
     acceptance of the MVP §3 L206 reading): whether folding an over node session's `0x0061` entry together
     with its revocation satisfies §3.20's compaction row, and whether `0x0061` should be critical (§3.19).
     (0.25 r2) Answered in the #704 review. The fold is accepted in that later version on four conditions: one
     pass, never an entry kept without its revocation, nothing folded when boot or clock are unreadable, and floors
     untouched. `0x0061` stays non-critical with one record type and one codec, and an unknown `payload_version`
     refuses every node session (§3.19 row). The `0x8060` `payload_version` 2 that the strict equal-generation order
     binds is this seam's payload (`host-journal-auz.v1.cddl`), written by S4c (nv-stx3) with its codec.
   - SEAM-07: whether a single-shot PUT gets a total-duration cap. None is set, so a trickled body keeps its
     token's publication open (§3.15 "The `PUBLISH` re-run", point 4).
   - SEAM-08 (answered by nv-stx as owner, #704; owed to SEAM-08's next version): a step-7 overflow sends
     `SESSION_ERROR` `RESOURCE_EXHAUSTED` and closes the session at once, never a `GOAWAY`. The list size becomes a
     SEAM-08 tunable, with a `CAP_KEY_ROTATION` `GOAWAY` as the list nears it. A stream `CANCEL` adds nothing to the
     list, and the lb never revokes because of a client action, so no client can fill a shared lb ↔ storage session's
     list. The list keeps every revocation for the session's lifetime, so a full list costs a teardown: availability,
     never safety.
   - nv-stx8 (P5-3d-3): `Credential(c)` at the evidence's `CredentialGeneration`; (0.26) the kernel's acceptance,
     which precedes the request-context mint, binds it (§3.8, §3.11, CT-AUZ-26).

   (0.26) Open requests from this version:
   - nv-stx (SEAM-03): a one-call stripe read, so that nv-stx-lb need not read `ReadPolicyState` twice (§3.11 "Kernel
     acceptance as built"). Decide by: before the first P5-3d performance measurement. Until then the §15 target "Guard
     reads per data request" is not met (2 reads on the happy path, up to 4).
   - nv-stx and nv-stx5 (SEAM-03, CP-019): the membership's active state in the `PrincipalMirror` facts (SEAM-03 0.32),
     which owes credential binding check 4's DENY and PRESERVE (§3.8 K-AUTH); `CredentialAnswer` `principal_kind` and
     `principal_home` from the namespace mirror are the (0.27) request below. Delivered: SEAM-03 0.32 (#719) and
     nv-stx-lb's consumer side (§3.8 "Membership state").
   - SEAM-03 and CP-023: the `BucketPolicy` bump on a bucket owner change (§3.12).
   - nv-stx (SEAM-01, optional): a sealed evidence-to-facts constructor with a call-site rule, closing the K1 residual
     (§3.8 K-AUTH).
   - #699 (nv-stx-storage's `currency.rs`, a consumer change): it refuses a guard-digest mismatch `AUZ_CAPABILITY_INVALID`, never stale
     (§3.15 "Guard-set carriage").

   (0.27) Open requests from this version:
   - SEAM-03 (nv-stx, nv-stx5): `CredentialAnswer` gains `principal_kind` (SEAM-02 `PrincipalKind`) and
     `principal_home` (`PrincipalHome`), read from the principal's namespace mirror (SEAM-03 OD-MD-24), the mirror
     credential binding check 4 reads, at the answer's read timestamp (§3.8 "The principal's kind and home"). Also,
     SEAM-03 §3.16 item (d)'s "like the stale-endpoint rule of item (c)" points at a rule item (c) does not state;
     this seam states the lb's `AUZ_SERVICE_NOT_ASSIGNED` re-read itself (§6).
   - SEAM-19 §3.11 (the per-role readiness model; nv-stx, nv-stx3) and SEAM-12 §3.11.1 (`lb.readiness`; nv-stx8,
     nv-stx): while the principal kind-and-home interim holds (§3.8), nv-stx-lb is not ready for S3 work. Record it
     as an lb not-ready condition: (0.28) SEAM-19 §3.11 `DataReady` false plus SEAM-12 `lb.readiness`
     `AuthorityInvalid`. nv-stx carries both in its SEAM-19 and SEAM-12 follow-ups. SEAM-11 (nv-stx5, nv-stx3) stays
     a reader: it declares no readiness type, OD-TOP-25 is only the crate home of those types, and its §3.9 already
     takes a not-ready role out of selection (nv-stx5, #710 review).

   (0.28) Open requests from this version (owners from `tools/build-train/seam-owners.toml`):
   - SEAM-13 (nv-stx7): (a) a "deliver before seal" rule: a new `s3-credential-seal` member is used to seal only
     after every `storage/q/cp-019` recipient has installed its generation, which closes the generation-skew residual
     (§3.8 "Step 7 under a held ring"); (b) §3.19 rule 5: an envelope whose generation equals the installed
     (persisted) one re-installs the members after a restart, rather than "changes nothing". Both are D1 and D2 of
     the SEAM-13 0.33 plan; keep the two plans in step.
   - SEAM-07 (nv-stx8): INV-S3-03 ("else `403` without detail") and the body validator's "another namespace is
     `AUZ_NAMESPACE_MISMATCH` (binding check 2)" follow §3.8's check 2: a `LookupCredential` answer for another
     namespace is the unknown-key answer, never cached and never a binding answer (site 3 of the placement rule).
     #701 3b moves the lb code (`signing.rs` `AUZ_NAMESPACE_MISMATCH`) and its test. MVP §6 L448 requires agreement
     only, so no [ARCH] statement moves.
   - SEAM-03 (nv-stx5, nv-stx): (a) a `source_bucket` in `ReadPolicyState`, so check 6 can admit a COPY whose source
     is inside `r.buckets` (§3.8 check 6); (b) cp-019's storage-side refusal of an answer for another namespace
     (`lookup_credential`'s `check_namespace` guard, today `AUZ_SERVICE_NOT_ASSIGNED`): whether it becomes the
     unknown-key answer too, so both halves of that fault render alike; not changed here without that answer;
     (c) answered in this change: SEAM-03 0.31 (number registered by the XO; nv-stx5 and nv-stx approve as owners)
     writes CP-019's host gate as `LookupCredential` step 5, a refusal for a ring not held before any read, and the
     unknown-key answer plus alarm for a malformed or foreign-owned `0x08` (was `AUZ_DEPENDENCY_UNAVAILABLE`) into
     SEAM-03 §3.16 and CT-MD-60. Both follow the principle nv-stx agreed as SEAM-03 owner, and the cp-019 lines are
     in this change for nv-stx's review.
   - SEAM-18 (nv-stx3): the audit kind `auz.credential.seal_integrity_failed` (code `0x00010003`, stream
     `infrastructure`, requirement A1, `owner_seam = "SEAM-14"`) with the counter
     `nvstx_auth_credential_integrity_faults_total{reason}`, and, for the lb's check-2 fault (site 3, #701), the kind
     `auz.peer.namespace_mismatch` (`0x00010004`) with the counter `nvstx_auth_peer_namespace_mismatch_total{path}`
     (subsystem token `auth`). Accepted by nv-stx3 as SEAM-18 owner on 5 November 2026 and owed in a later SEAM-18
     version whose number the XO assigns. Until it lands, the interim of §3.8 "The integrity alarm" holds, and no code
     uses either counter's name.

   (0.29) Open requests from this version (owners from `tools/build-train/seam-owners.toml`):
   - SEAM-18 (nv-stx3), for the kind and counter of the 0.28 request; accepted by nv-stx3 as SEAM-18 owner on
     6 November 2026 for SEAM-18 0.16 (pending): (i) kind 1 (`auz.credential.seal_integrity_failed`) gets a
     per-window bound like kind 2's: 64 events per reason per 60 s window, then one overflow event per (reason,
     window) carrying `overflow_count`, so at most (64 + 1) × 3 = 195 kind-1 events per 60 s per node with today's
     three reasons, whatever the store holds; (ii) `reason` is in the dedupe key, and the reason set is open: registered in
     the row, append-only, with 0 refused and an unknown code malformed; (iii) admission never gates or changes the
     answer, so a storage audit reserve-full refusal reachable only by a faulty record is never a key-specific 503
     (the §3.9 exemption, recorded in the row); (iv) the operator-only locator of a record that did not decode is
     0.16's `record_fingerprint` (the first 8 bytes of SHA-256 over the stored record's metadata key), which CP-019's
     interim already writes (§3.8 "Interim"). The cp-019 interim does not implement the window bound of (i): SEAM-18's
     producer does, when the interim becomes the A1 admission.
   - SEAM-03 (nv-stx, nv-stx5), to fold into SEAM-03 0.32 (pending), which edits that step list anyway, rather than a
     third SEAM-03 number: (a) a pointer from §3.16 `LookupCredential` step 5 (the host gate) to this seam's
     generation-skew residual: a held ring passes step 5 and can still answer 503 for one record (§3.8 "Step 7 under a
     held ring, and the residuals"); (b) SEAM-03's "deduplicated per record in a 1,024-entry set" (§3.16, L2163-2164
     at this change's base) and CT-MD-60's "raise the integrity alarm once per record" become "per record and
     reason", following §3.8's interim rate rule. Both stay true as written today and are only less precise.
   - SEAM-08 (nv-stx, nv-stx8), for §3.15 "The `PUBLISH` re-run" point 5: (a) the `ExecutionGeneration` draw as the
     SEAM-08 owner ruled it on 6 November 2026, owed to SEAM-08's next version: the §3.8 checks run in full first, and
     a `Dispatch` failing one creates no execution, draws no generation, touches no dedupe entry and returns no
     `Accepted`; the §3.9 dedupe runs against the verified request only, and a duplicate attaches to the existing
     execution and `ExecutionRef`, draws nothing, and is refused without attaching when its token fails `verify`;
     only a new execution draws, atomically with inserting it and before `Accepted`, strictly increasing per worker
     instance with a gap allowed when a later failure comes before `Accepted`; (b) the per-capability revoke frame
     (`CapRevoke`), owed, so that a revocation reaches an in-flight re-run without a session close; (c) ruled by the
     SEAM-08 owner on 6 November 2026, owed to SEAM-08's next version: a `GOAWAY` `REVOKED` has drain budget 0, which
     the receiver enforces whatever was sent; both sides wipe the session key and reconcile open streams under their
     fences; `DRAIN` keeps its budget (§3.15 point 5, "Revocation's reach").
6. When a change touches an architecture decision (for example the authentication/authorization split or the
   role hierarchy), raise it for the architecture plan; seam agents do not edit `PLANS/architecture/*.md` without
   that explicit instruction.

Registries are append-only: never renumber `ActionId`s, built-in role IDs, `CapKind`, `CredentialKind`, AUZ ID kind
codes, error codes, invariants (`INV-AUZ-NN`), tests (`CT-AUZ-NN`) or decisions (`OD-AUZ-NN`); mark retired entries
"Retired".

SEAM-02 §3.2 records the AUZ ID-kind codes and prefixes of §3.2 (range `0x00D0-0x00DF`, OD-DM-20, OD-AUZ-25); they
follow the same append-only rule.

## 14 Source trace

| Requirement or statement | Citation |
|---|---|
| Pluggable authentication; built-in `LocalAccountAuthenticator`; broker dispatch; principals then authorization; tenant accounts in shared metadata | MVP §1 L18 |
| Tenant install versus bucket-owner activation; bucket cannot switch off required authorization | MVP §1 L24 |
| Role hierarchy super/tenant/user | MVP §1 L28; ADMIN §1 L11; §2 L78-L83; MVP §15 L1041-L1043; MKT §4 L135-L138; CPD §1 L53; CPD §4 L163 |
| Never remove authorization for a benchmark | MVP §1 L47 |
| LB terminates TLS and performs S3 authentication/authorization | MVP §3 L162; §12 L874 |
| `nv-stxctl` local login console and remote CLI | MVP §3 L173; §15 L1071; §22 L1621 |
| Zero-plugin secure API and local users; pre-auth queues; unique activation material | MVP §3 L185, L187; ADMIN §1.1 L21-L25; ADMIN §1.2 L50 |
| No weakening of hashing/TLS/audit for footprint | MVP §3 L206; §18 L1358; CPD §6 L261 |
| Development mode local-only; authorization remains enforced | MVP §3 L244-L250; ADMIN §9.5 L332-L338; PDE §3 L58-L64; PDE §5 L109, L119 |
| Device admission, no self-approval, internal roles keep independent authorization | MVP §3 L258-L283 |
| RequestContext authority fields; derived from authenticated authority; revalidate at each boundary | MVP §4 L333 |
| Centralized policy checks; trusted baseline administrators | MVP §4 L345 |
| CP-018 trusted policy evaluation; CP-019 scope from verified principal | MVP §6 L383, L387 |
| Runtime isolation; catalog privacy; cached route never grants | MVP §6 L420-L426 |
| Namespace-keyed authentication caches | MVP §6 L440 |
| Namespace-bound S3 credentials; SigV4 against original host; presigned binding | MVP §6 L448 |
| Authorized-only listings; tokens not replayable; admin rights create no sharing | MVP §6 L450 |
| Separate role classes; SID realm binding; inheritance stops at namespace root | MVP §6 L452 |
| Hierarchical limit authority | MVP §6 L456; ADMIN §6 L208 |
| Namespace lifecycle; suspension fences; restore never reactivates credentials | MVP §6 L464, L466 |
| Folder/security descriptor record family | MVP §6 L479 |
| Shared conflict guard; revocation races; database authoritative; no stale cache | MVP §6 L498, L500 |
| Unauthenticated tenant header never assigns capacity; authorization kernel-owned | MVP §7 L504 |
| Authentication and transport contract | MVP §7 L508 |
| Continuation tokens; DeleteObjects per-object checks; search recheck; COPY separate checks; handler activation | MVP §7 L520-L530 |
| GOVERNANCE, COMPLIANCE, legal hold; cached delete permission insufficient | MVP §7 L544-L550 |
| Signed lock capability header; lock never authorizes bypass | MVP §7 L564, L568 |
| Write step 1 and publication re-check | MVP §9 L592, L596 |
| Read authorization before transfer authority; source-dependency authorization | MVP §9 L605, L607 |
| Capability scope and holder binding; instance-generation fencing of the holder | MVP §9 L613; MVP §12 L973 |
| Key revocation invalidates capabilities; LB key purposes; foreign key IDs | MVP §10 L645, L708, L732 |
| Routing candidates authorized; unapproved racks; PROXY protocol audit-only | MVP §12 L818, L822, L828 |
| Capabilities revoked before identity destruction | MVP §12 L860 |
| Immutable namespace context per request; no connection default; certificate coverage not authorization | MVP §12 L866 |
| Only authorized workers inspect/transform; workers revalidate; security findings add denials only | MVP §12 L872-L876 |
| CP-019 adapter scope; routing hit never authorizes; fallback never bypasses authorization | MVP §12 L880-L886 |
| Nonowner needs admission and namespace/role authorization | MVP §12 L900 |
| Loss of namespace authority is not a fallback reason | MVP §12 L969 |
| Windows ACLs in CP-018; descriptor storage; ordered check; inheritance; folders; rights map; generations; conformance; LIST | MVP §13 L975-L993 |
| Backup destination grants | MVP §14 L1001 |
| Enrollment approval; node passwords stay local | MVP §15 L1023; DIST §3 L86-L92; ADMIN §1.3 L58-L68 |
| Admin scope from authenticated identity; no bypass of retention; management credentials not data credentials | MVP §15 L1045; ADMIN §2 L85-L91 |
| Management login/sessions/service accounts independent of data-KMS; identical scope | MVP §15 L1047; ADMIN §3 L95-L99 |
| Parent revocation fences descendants; configuration revalidation; billing edit limits | MVP §15 L1053, L1059, L1065; ADMIN §7 L222 |
| Attestation policy changes need security admin; break-glass limits | MVP §15 L1071, L1073 |
| Audit of authentication, ACL changes, administrator actions; scope of exporters | MVP §16 L1091; ADMIN §3 L104-L106 |
| Raw evidence separately authorized; unknown attribution system-only | MVP §16 L1095, L1107 |
| Telemetry credentials, cursors, revocation deadline, no raw UDP feed | MVP §16 L1145-L1189 |
| Paired denial tests | MVP §18 L1291; PDE §6 L133 |
| Cross-namespace, TLS/SigV4, admission, plugin, admin API, zero-plugin and authentication acceptance tests | MVP §18 L1298-L1356 |
| Isolation and authorization before storing customer data | MVP §18 L1364 |
| Built-in host owns node authentication; local maintenance cannot replace quorum | MVP §20 L1416, L1420 |
| Local accounts, broker, providers, CP-018 separation, CP-021 SigV4 | MVP §20 L1424-L1428, L1467-L1468, L1491-L1492; ADMIN §3.1 L108-L130 |
| Kernel consumes trusted evaluator; evaluators are TCB | MVP §20 L1434, L1440 |
| Recheck before effects; derived outputs follow source ACL; RDMA admission at worker | MVP §20 L1494, L1511, L1522, L1524 |
| Signals/advisors add denials only; privileged config separate; AI/cache rights | MVP §20 L1540-L1552; NVI §2-§5; MKT §9 L448-L454 |
| Stage gates M0-M3, DEV-0..DEV-4 | MVP §21 L1554-L1585; PDE §7 L139-L154; CPD §6 L248-L263 |
| Multi-tenancy mandatory M1; full admin API | MVP §22 L1625, L1662 |
| Identity/SID source to confirm | MVP §23 L1682 |
| Authority independent of transforms; provider loss keeps local recovery | MVP §23 L1704, L1732 |
| Route inventory for identities, roles, tenants, namespaces, credentials, key policies | ADMIN §4 L136-L154 |
| Plugin admission authority split | ADMIN §5 L163-L176; MKT §9 L289-L300; CPD §1 L51-L53 |
| Actor attribution for quotas | ADMIN §6 L212 |
| Every-role table tests and remote-enrollment workflow | ADMIN §8 L249-L251 |
| Object references, Windows routes, S3 credentials, secret references, error non-disclosure | ADMIN §9.1 L271; §9.2 L280-L289 |
| Admission verdicts only from trusted verifier; recovery identity | ADMIN §9.4 L314, L320-L322 |
| Integration adapter authority | ADMIN §9.7 L362-L364 |
| API coverage parity and denial tests | ADMIN §10 L376; COV §3 L91 |
| Marketplace role/authority table; intersection rule; destination grants | MKT §4 L131-L157 |
| Opaque handles grant only their scope | MKT §5 L184 |
| Hooks after authentication; commit-check core only; ACL-change hooks | MKT §6 L192-L242 |
| Derived outputs and caches | MKT §8 L269-L271; MKT §14 L677 |
| Provider contracts (AuthenticationProvider, protocol adapters, evaluator) | MKT §9 L416-L438; CPD §2 L79-L91; CPD §4 L158-L161; CPD §5 L236 |
| Broker enforcement point and credential references | MKT §14 L673-L675 |
| Acceptance 21 and 30 | MKT §17 L761, L770; MKT §16 L727 |
| Disposable identities on the development target | MKT §11 L551 |
| No allow-all authorization in the storage foundation | CPD §5 L194 |
| Configuration field rights, previews, choices, secret references, provider configuration | PCFG §2 L21, L36; §3 L56-L83; §5 L101-L109 |
| Console/card authority on shared prefix; console stores no tenant authorization ledger | DIST §6 L147, L151 |
| Console deployment credential limits | DIST §4 L113-L121 |
| API-B03, B04, B12, B24 ownership | COV §2 L35, L36, L44, L56; COV §3 L79-L91 |
| FF-001 STS and FF-021 SSO/MFA reservations | FUTURE-FEATURES FF-001 L60; COV §6 L163, L183; FPC §2 L32-L34; FPC §8 L175 |
| Confidential owner authority above administration | CONF §5.6 L241-L243; CONF §12 L423-L425; CONF §15.1 L617 |
| `ProtocolAdapter` and `AuthorizationEvaluator` are greenfield contracts; isolation and current authority remain requirements | CHECK L155-L156; CHECK L9, L25 |
| First MVP not represented as the full production specification | MVP §1 L42 |
| BlueField owns or accesses its disks without a host storage service (constraint 3); M0 stop/go | MVP §1 L48; MVP §21 L1582 |
| Mixed placement keeps authentication; development keeps ACL/authentication rules and contracts | MVP §3 L227, L230, L232 |
| Internal roles inherit device admission but keep independent authorization | MVP §3 L280 |
| Hardened retention and full CP-018 integration are production additions | MVP §7 L517 |
| Namespace boundaries and rack protection are hard constraints | MVP §12 L848 |
| Telemetry discovery expiry, no raw-UDP feed, authenticated rack stream | MVP §16 L1151, L1189; MVP §22 L1636; COV §9 L230 |
| Placement hints advisory; telemetry, plugin and configuration acceptance tests | MVP §18 L1307, L1313, L1315, L1327, L1344, L1348 |
| Bucket processing plugin class; later packages keep kernel authority | MVP §20 L1444, L1481 |
| M0 exit needs both BF3 and BF4 development targets | MVP §21 L1570 |
| Routing diagnostics are opaque and scope-authorized | ADMIN §9.3 L301 |
| Configuration privacy and scope-neutral templates | ADMIN §5.1 L186, L192; MKT §9 L316, L320; PCFG §4 L91; PCFG §7 L209; COV §5 L141 |
| Marketplace curation, kernel authority, plugin classes, broker, single authorization engine | MKT §1 L21, L35; MKT §3 L78, L82, L116, L125; MKT §4 L165 |
| Hook placement, commit-check, ACL-change hooks, range reads, core-only functions | MKT §6 L201, L208, L224, L226, L230, L241 |
| Derived representations, ingestion activation, manifest narrowing, quarantine, worker RPC | MKT §9 L335, L344, L354, L377, L471, L493; MKT §10 L501, L507 |
| Build order, card residency, later gates, acceptance 3, 7 and 20 | MKT §11 L592; MKT §16 L712, L720; MKT §17 L743, L747, L760 |
| Framework APIs, registration authority, inventory leakage, derived outputs, signal limits, storage foundation, retrieval | CPD §1 L35, L37; CPD §2 L72, L74; CPD §3 L105, L141; CPD §4 L178; CPD §5 L187; CPD §7 L288 |
| Bootstrap credentials host-only; zero-plugin TLS/local authentication | PDE §2 L29 |
| Distribution rules: authority unchanged, connectors, no re-signing, placement roles | DIST preamble L5; DIST §1 L15; DIST §2 L37; DIST §5 L129-L136 |
| Least privilege; capabilities to CP-014; development grants; console owner; parent-scope resolution | COV §1 L25; COV §4 L114; COV §5 L136, L144; COV §6 L157 |
| Ordinary metadata never grants; retrieval filtering; CORS; diagnostics; distinct confidential scopes; recovery; RDMA | COV §6 L172, L174, L180, L181; COV §9 L215, L228; COV §10 L242; FUTURE-FEATURES FF-010 L112-L114 |
| Confidential profile constraints | CONF §1 L17, L19; CONF §1.2 L46, L52; CONF §5.2 L191; CONF §5.3 L206; CONF §5.4 L223; CONF §5.8 L288; CONF §8 L332; CONF §14 L535, L547, L569 |
| NVIDIA integration limits (external decisions, NIXL, UROM, adapters, controllers, proxies, acceptance) | NVI §2 L29, L97, L113; NVI §3 L136; NVI §4 L146; NVI §5 L152; NVI §6 L174 |
| Future plugin contracts: dispatch, step capabilities, candidates, lineage, egress, cache scope, provenance, dataset pins | FPC §2 L30; FPC §3 L50; FPC §4.2 L72-L76; FPC §5 L90-L92; FPC §6 L106 |
| Raw DB access, management TLS/audit, distinct identity paths, temporary credentials, protected contracts | FUTURE-FEATURES Shared requirements L206; FUTURE-AI-DATA-CENTER-PLAN §3 L48, §8 L117, L123; AI-DATA-FACTORY-FEATURE-GAPS §3.1 L67, §5 L282 |
| Scoped backup/restore administrator; scoped backup/security and explicit recovery authority | COV §4 L105; COV §2 L53-L54 |
| Local transport validates scoped capabilities and authenticates the peer service identity (capability MAC keys) | MVP §12 L934; MVP §4 L333 |
| No requester self-approval; no integration approves its own identity or key release (KMS administration assertion) | MVP §3 L274; NVI §2 NVI-12 L91; MVP §18 L1321 |
| Recovery tests distinguish no quorum from provider unavailable and external dependency | COV §3 L91 |
| Login-attempt throttle: bounded rate limits, no existence disclosure, local node authentication and the node-local maintenance and break-glass logins stay usable (§3.5.1) | ADMIN §3.1 L118, L126; MVP §15 L1071 |
| Authorization provider; zero-provider owner-only evaluator; provider swap advances `PolicyGeneration`; the bucket-policy document as metadata (§3.10, §3.11, §3.11.1, §3.11.2, §3.13, INV-AUZ-53 (0.14 clause), INV-AUZ-62, INV-AUZ-63, CT-AUZ-64, CT-AUZ-65, OD-AUZ-30) | Operator directives, 3 November 2026 ("object ACL's are a plugin as well"; "object and bucket policies are plugins too, every plugin can be swapped in and out, and core runs with zero plugins"), relayed by the XO; MVP §13 L977 (amended in this change); CHECK L155 (`AuthorizationEvaluator` named); SEAM-03 0.18 `PolicyStateAnswer.bucket_owner` (nv-stx5, 3c); nv-stx8 (lb consumer: synchronous pure call, swap fencing) |
| (0.15) Activation claim single use and never reset; restricted host-maintenance session; claim lifetime is SEAM-17's (§3.7, §3.19, INV-AUZ-65, CT-AUZ-02, OD-AUZ-32) | ADMIN §1.1 L25, L36, L46; MVP §18 L1340; SEAM-17 §3.10.3, §3.17.1 |
| (0.15) Node-session rules: token versus route authority, standing by equality, eviction order, table size, revoke retry; `FactorSet` registry; claim-secret prefix (§3.6, §3.7, §6, OD-AUZ-31) | ADMIN §3.1 L116, L118; SEAM-17 §3.1 rules 1-2, §3.10.2; nv-stx7's reviews of #573 (S3c) and #580 (S3d) |
| (0.15) `0x8060` payload and fold rules, node realm persisted with the claim and pinned, `record_verified` generation rule, outcome unknown (§3.4 step 6, §3.19, §6) | ADMIN §1.1 L36 ("do not acknowledge an undurable install"); SEAM-13 INV-ID-12; SEAM-19 §3.20; SEAM-20 INV-ERR-13, INV-ERR-25; nv-stx3's S4b text and the nv-stx ruling of 4 November 2026 |
| The PUT generation: minted by the nv-stx-lb kernel with the PUT token, CSPRNG, ≥ 128 bits, one per token, never client-supplied; step 5 compares `PutTarget.generation`; residual risk for abandoned attempts (§3.15 "The PUT generation", INV-AUZ-64, CT-AUZ-62 (0.16 clause), CT-AUZ-66) | XO ruling X7 (a), 4 November 2026, and the XO ruling of 4 November 2026 on "exists"; MVP §6 L494; MVP §9 L613 |
| (0.18) The lb kernel's issuer: every bound field from the kernel-minted context, the K1-K8 rules, the kind table, the caller inputs and their sources, LIST and delete-marker refusals (§3.15 "Issuer", INV-AUZ-68, CT-AUZ-68, OD-AUZ-33, OD-AUZ-34) | MVP §9 L613 (the bound scope; public aliases resolved first); MVP §4 L333; MVP §18 L1323; XO rulings of 4 and 5 November 2026 (K-CAP plan, LIST, delete markers); nv-stx's confirmation (b) of 4 November 2026 as X7/SEAM-05 owner; SEAM-03 0.25 `PolicyStateAnswer` field 9 (agreed with nv-stx5) |
| (0.18) The owed #607 and #613 review items: PHC parameter order, the node store's damage latch after an unknown rehash write, a failed segment roll as outcome unknown, the realm-pin refusal's attribution, the S4-7 test home, the `0x8060` fold rule, the HostMaintenance action set (§3.4, §3.19, §6, §10, OD-AUZ-35) | ADMIN §1.1 L36, L46; SEAM-19 0.28 §3.20; SEAM-20 INV-ERR-13; XO ruling of 4 November 2026 (the owed items ride in this version) |
| (0.22) The claim attempt budget is the remote consume's only; the two replay renderings of a secret-bearing route; what `AUZ_SECRET_ALREADY_DELIVERED` answers (§3.5.1, §3.7, §6, OD-AUZ-37) | ADMIN §3 L97 (secrets returned once), L100 (repeated requests recover the same result); SEAM-17 §3.9 `secret_not_replayed`, §3.10.5, §3.17.1, INV-MGT-30; SEAM-20 §3.16; nv-stx7's #649/#650 review notes of 5 November 2026; nv-stx's OD-AUZ-37 ruling (a) as SEAM-20 co-owner, 5 November 2026 |
| (0.23) The Windows descriptor core: the `Sid` shape, the binary-form acceptance rules, the encoder layout, the access-check details (empty DACL and the owner's implicit rights, `OWNER RIGHTS`, creator placeholders, generic mapping, no privilege, no traverse bypass) (§3.14, §10 CT-AUZ-22/-23) | MVP §13 L979-L983, L991; MS-DTYP §2.4 and §2.5.3.2 as read, qualify (DEV-3 §9 Q10); open-source layout witnesses impacket 0.12.0 `ldaptypes.py` and Linux v6.8 `fs/smb/client/cifsacl.h`; XO register of 5 November 2026 (WP-D3-07 S1) |
| (0.25) The owed rules: the `PUBLISH` re-run (step 4 once; the step-7 list kept for the session's lifetime, never evicted); expiry at the head and withdrawal at publication through `Credential(c)`; the 409 on a reused key; the `0x8060` equal-generation order; the `0x0061` fold rule; previous-boot node sessions always rejected (§3.7, §3.8, §3.12, §3.15, §3.19, §10 CT-AUZ-01/-04/-26/-62) | nv-stx7's D9-3 Q4 ruling and #673 rulings (5 November 2026); nv-stx's t3c-2 notes on `0x8060`/`0x0061`; MVP §3 L206 (compaction keeps required security records), L278 (known revocation stops new grants); SEAM-05 G2; SEAM-20 §3.13, §3.16, INV-ERR-24; OD-AUZ-05 (b); `crates/nv-stx-auth/src/local/password.rs` `needs_rehash` and `session.rs` boot-bound expiry |
| (0.26) The kernel's acceptance of an S3 decision and the guard set it binds: K-AUTH `S3AuthorityInput::bind` and `from_s3`, credential binding checks 4 and 6, `accept_decision` and the sealed `AcceptedDecision`, the issuer taking the acceptance, the owner-only coverage, the set's namespace, the `BucketPolicy` owner-change bump, the guard-set carriage and holder step 6 (§3.8, §3.11, §3.12, §3.15, §10 CT-AUZ-19/-26/-68, §13) | MVP §13 L977 (the decision bound to principal, action, target and policy generation, validated by the kernel at use); MVP §6 L448 (credential, endpoint and namespace agree), L498 (the shared guard with publication), L500 (no stale authorization; quorum loss fails); MVP §9 L613; nv-stx7's rulings of 5 November 2026 and SEAM-14 0.27; nv-stx's B4 ruling; nv-stx6's SEAM-08 0.14 ruling (`Dispatch.policy_guards`, field 13); SEAM-03 §3.16 `ReadPolicyState` |
| (0.27) Credential binding check 6 (`None` is the only unrestricted credential; every bucket and every action of a request inside `Some(r)`, a COPY's source included; an empty list matches nothing; a no-bucket operation fails; applied by nv-stx-lb after `ReadPolicyState` and before any evaluator, which neither applies nor widens it); which checks may run before the signature (the same answer for every key, or the unknown-key answer byte for byte); the lb's one `ReadPolicyState` re-read; the principal's kind and home only from `CredentialAnswer`, no mint until SEAM-03 carries them (§3.8, §3.10 L2, §3.11, §3.11.1 rule 10, §6, §13) | MVP §6 L448 (namespace-bound S3 credentials); ADMIN §1 L17 (the kernel's identity binding and capability ceilings); ADMIN §2 L89 (grants never combined across tenants); MVP §6 L450 (COPY and upload-part-copy resolve both buckets in the selected namespace), §7 L528 (source-read and destination-write permissions validated separately); SEAM-03 §6 `MD_GUARD_KEY_UNKNOWN`; SEAM-07 OD-S3-22, CT-S3-49, CT-S3-50; nv-stx7's #701 review (comment 6654596386) and rulings to nv-stx8, 5 November 2026; the XO's order of 3 November 2026 (the `AUZ_SERVICE_NOT_ASSIGNED` re-read) |
| (0.28) The ring outage closed at OD-AUZ-29 (r2) for the not-held case (`derive` step 3a; CP-019's host gate before any read); a fault confined to one record answers exactly like an unknown key (`AuthError::SealIntegrity`; a malformed or foreign-owned `0x08`; check 2 in the lb), classified by cause, with the interim integrity alarm; the generation-skew residual; step 6 unreachable from #701; check 6 and a COPY's source bucket; the readiness request corrected (§3.1, §3.8, §6, §10 CT-AUZ-16/-61, §12 OD-AUZ-29, §13) | ADMIN §3.1 L126 (no existence disclosure before authentication); MVP §6 L448; SEAM-13 §3.19 (one ring, one envelope; rule 5; the purpose table); XO ruling of 5 November 2026 (OD-AUZ-29's residual is nv-stx7's design choice); the principle agreed with nv-stx as SEAM-03 owner, 5 November 2026, and nv-stx's option (i) for step 7 (#710 re-approval and follow-up); nv-stx3's interim alarm ruling as SEAM-18 owner, 5 November 2026; cp-021-s3 `adapter.rs` L234 and L682 and `sigv4/mod.rs` L482 at origin/main `acb03212`; SEAM-19 §3.11 `DataReady`; SEAM-12 `lb.readiness` `AuthorityInvalid` |
| (0.29) The #716 follow-ups: the integrity alarm deduplicated per record and reason, one in-process counter per reason, the `record_fingerprint` locator of a record that did not decode, kind 1's window bound and the reserve-full exemption asked of SEAM-18; the host gate's adapter-wide transition flag (read-only healthy path, scope keying owed with namespace rings); the principal's membership state in `CredentialAnswer` and check 4's `Inactive` refusal; check 2's alarm names the endpoint's namespace and, on the cache path, the answer's; the step-5 skew pointer and "per record and reason" asked of SEAM-03; the `PUBLISH` re-run's API (two doors over one core, `StagePass` bound at `take_stage_pass`, `reverify_publish`'s contract, duplicates and the `ExecutionGeneration` draw cited from SEAM-08, revocation's reach) and CT-AUZ-62's owed cases (§3.8, §3.15, §10 CT-AUZ-61/-62, §13) | nv-stx's #716 review F1-F7 (comment 6658726085, 6 November 2026) and nv-stx5's two #716 LOWs; the XO's scope widening (T10) and D9-3b's final names, cases and mutant labels (nv-stx6, plan §21.2 at `385d59a4d`), 6 November 2026; the SEAM-08 owner ruling on the `ExecutionGeneration` draw (nv-stx, 6 November 2026, owed to SEAM-08's next version); the coordinator's ruling on a pass mismatch (`security_event`), 6 November 2026; SEAM-08 §3.5, §3.6 rule 11, §3.9, §3.19, CT-RPC-16; nv-stx3's F1/F2 rulings as SEAM-18 owner for SEAM-18 0.16 (pending), 6 November 2026; SEAM-03 0.32 (nv-stx, pending); the coordinator's #701 3e re-review LOW-4; SEAM-03 §3.4 (the `0x08` key layout) |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-14/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft |
| 0.1 | 31 October 2026 | Verification pass (still 0.1, pre-freeze): citations corrected; ID-kind range, prefixes and `ScopedCapabilityId` moved off collisions (OD-AUZ-25); `/v1/auth` spelling, token wire shape and claim bootstrap aligned with SEAM-17 (OD-AUZ-14); §3.22-§3.24 and INV-AUZ-53..60, CT-AUZ-51..58, OD-AUZ-25..26 added for uncovered architecture rules; stage table made explicit about the single fsp01 BF3, its NVMe-oF disk and the BF4 needed for M0 exit |
| 0.1 | 31 October 2026 | Cross-seam audit fixes (version unchanged, still pre-freeze): CP-018 is linked only in nv-stx-lb and nv-stx-storage and reached from the nv-stx-agent router by `ProductDispatch(Authorization)` (SEAM-01 §3.3, SEAM-17 §3.2), §1, §2 and the §3.18 sequence corrected; `providers/cp-018-authz/` and `providers/authn-reference/` have `seams-owned = []` (SEAM-01 §3.2, §3.8); kernel capability module moved to `kernel::authority::capability` (SEAM-01 §3.5); error fragment renamed `schemas/errors/auz.v1.toml` (SEAM-20 §3.4); OD-AUZ-01 recommends (d), a `CredentialAuthority` in nv-stx-storage beside the CP-019 broker with ring purpose `s3-credential-seal` (requested from SEAM-13) and `derive` over the SEAM-08 metadata adapter channel; `HolderBinding` defined with `instance_generation` and `execution_generation`, verification step 3 rejects a stale holder with `AUZ_STALE_GENERATION`; `ScopedCapabilityId` prefix `cp`→`sk` (TEL `CaptureId`); range note cites SEAM-02 §3.2; `DestinationGrantId` 0x00D8 `gt` kept as the only destination-grant kind, as SEAM-02 §3.2 records, with SEAM-16's egress grant noted as the different `EgressGrantId` 0x0049 `xg`; duplicate `SigningKeyProvider`/`SigningKeyGrant` declarations removed in favour of SEAM-07 §3.6.4 |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: capability DM-CBE struct codes `0x1401` `CapHeader v1`/`0x1402` `CapBody v1` and the AUZ generations as SEAM-02 §3.8 aliases; §3.3 record-placement table naming the SEAM-03 family of every AUZ record; §3.12 guards made namespace-local with `PrincipalMirror`/`TenantMirror`/`SystemMirror` (SEAM-03 OD-MD-24 (a), two-step fenced) and OD-AUZ-06 deferring to OD-MD-07/OD-MD-24; `nv-stx-auth` provides `CredentialAuthority`/`DerivedSigningKey` with no s3 or net edge and `SigningKeyProvider` moves to services/nv-stx-lb; adapter operations named `DeriveSigningKey` (C2 method 4) and `ReadPolicyState` (OD-MD-23); `AuthenticationProvider` is an `nvpv/1` provider process (family `nv-stx.authn.v1`, protobuf, methods 1-7, `authn-provider.v1.proto`, harness in `nv-stx-provider-sdk`); plugin workers and provider processes never receive capability bytes (CapKind 10 held by the broker, handles only); §3.15 verification table with step 3 split (3a `AUZ_CAPABILITY_INVALID`, 3b `AUZ_STALE_GENERATION`) as the order SEAM-08 adopts; new §3.15.1 capability MAC keys (TLS exporter / X25519 + HKDF, `session_key_id` = `cap_key_id`); new §3.20.1 `KmsAdminAssertion`, `Audience::Kms`, roles `system.kms-admin` and `node.kms-officer`, OD-AUZ-27 (shared with OD-KMS-15); `Audience::Dev` and `CredentialKind::EnrollmentClaim` retired; `ActionId = mgmt: + OperationName` (OD-AUZ-09 extended; `node:`/`recovery:` planes retired) and §3.22 prefixes in SEAM-17 form; identity-scoped `/s3-credentials` paths; `namespace.backup-admin` role; audit kinds renamed to SEAM-18 `auz.*`/`s3.access.*`/`mgt.session.*`/`mgt.credential.*` rows (`auz-audit-events.v1.json` dropped); `AUZ_RATE_LIMITED` narrowed (pre-auth is `ADM_PREAUTH_BUDGET`, 429 override) and quorum loss stays `MD_QUORUM_UNAVAILABLE`; local claim via `POST /local/v1/node/claim` on `agent.mgmt.local`, claim consume creates the first node admin, CLI groups and `--local --authority node` per SEAM-17; host-journal payloads `0x8060`/`0x0061`/`0x8012` with `host-journal-auz.v1.cddl`; stale SEAM-04 and SEAM-24 references removed; OD-AUZ-02 drops token MAC keys |
| 0.1 | 31 October 2026 | Cross-seam adjudication, CP-019 LB adapter on C2: C2 method 4 is SEAM-03's `LookupCredential` everywhere; `CredentialAuthority::derive` takes the access key ID, date and region as plain values; `DerivedSigningKey` is spelled out and fills SEAM-03 `CredentialAnswer`; the §3.8 crate-split rationale now matches SEAM-07 `CredentialRestrictionView`; `ReadPolicyState` is C2 method 8; the `PolicyGuardKey`/`PolicyGuardSet` home follows SEAM-03 OD-MD-25 (a) |
| 0.1 | 31 October 2026 | Cross-seam adjudication (SEAM-24 backup actions): `namespace.security-admin` lists `mgmt:namespaces.restores.promote` and `mgmt:namespaces.restores.fence_evidence` (`separation_of_duties = true`); `namespace.backup-admin` names its SEAM-24 IDs in SEAM-17 underscore form, including pause of a `required` policy; the OD-AUZ-09 default now states the underscore spelling and that every `mgmt:` ID is generated from the route registry |
| 0.1 | 31 October 2026 | Cross-seam adjudication (version unchanged, pre-freeze): the `KmsAdminAssertion` signing key is the minter's `svc` leaf (`agent` of the KMS card for node authority, `storage` hosting CP-018 for cluster authority) under the SEAM-13 §3.19.1 signing use `authz-assertion`, with the chain in COSE `x5chain`; there is no separate key purpose or ring. Aligned: the §1 row, the §3.20.1 Form, Signing key and Verification rows, the §5 key-ring row, the §11 SEAM-13 row, the OD-AUZ-27 default and §13 step 5 |
| 0.1 | 31 October 2026 | Cross-seam adjudication (version unchanged, still pre-freeze): §3.15 allocates `CapKind` `BudgetExtend` = 12 (storage kernel → its in-process CP-019 `InfraCatalog`, value form, bound to tenant, namespace, `grant_id`, `grant_generation`, `fence`) for SEAM-21 `budget.extend` under OD-ADM-09 (b1); the reserved range is now 13-255; §1 flows row, §2 CP-019 row, §3.2 `0x00D6` consumers, §3.15 forms paragraph, §11 SEAM-21 row and §13 step 5 updated; if OD-ADM-09 closes on (a) or (b2), code 12 is marked Retired and never reused |
| 0.1 | 31 October 2026 | Cross-seam adjudication with SEAM-03 (IdentityMapping key): §3.3 places `IdentityMapping` in namespace `0x07` keyed `(subject_kind, subject_id)` with an `0xFF` SID lookup row, and the external-identity tuple stays only in administrative `0x0C` AccountMapping; §3.14 adds mapping lookups and the SID lifecycle (a SID names one subject per namespace; retired SID rows are never deleted or reused); §6 appends `AUZ_SID_IN_USE`; CT-AUZ-24 extended; §13 item 5 wording |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: C2 `LookupCredential` (method 4) and `ReadPolicyState` (method 8) with plain-value `derive` and SEAM-03 `CredentialAnswer`; guard-key home per OD-MD-25 (a); SEAM-24 backup and restore `mgmt:` IDs in SEAM-17 underscore form; cluster-scope CP-018 evaluation as SCC `ProductDispatch` `internal.auz.evaluate` (header, §1, §3.18, §3.20, §3.20.1, §11; cross-card reach SEAM-17 OD-MGT-19); `KmsAdminAssertion` signed by the minter's `svc` leaf (SEAM-13 §3.19.1); `CapKind::BudgetExtend` = 12; `IdentityMapping` keyed by subject with SID lookup rows and `AUZ_SID_IN_USE` |
| 0.1 | 31 October 2026 | 31 October 2026: operator decisions D1-D23 recorded; M0 plan §11 recommendation F38 applied under D22 (version kept at 0.1, pre-freeze): new §3.5.1 login-attempt throttle ([PROPOSED]: per-account and per-(account, source) windows, exponential backoff capped at 900 s with `Retry-After`, keyed on the submitted login identifier and the encoded SEAM-21 `SourceKey`, no hard lockout, local-socket break-glass and recovery logins exempt from the per-account window, checked before the two hash permits with local-socket attempts served first, in-memory and monotonic-clock state, audit kind `mgt.session.login_throttled` requested from SEAM-18); §3.4 rows, §3.21 audit row, §6 `AUZ_RATE_LIMITED` meaning, §9 M0 and DEV-0 rows, §11 and §13 SEAM-21 entries and §14 trace updated; CT-AUZ-59 added (unit and DEV-0 real-card parts, paired permitted controls). No OD opened or closed; no INV added |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): §9 fsp01 facts follow D26 (DOCA 3.5.0098, Ubuntu 24.04.4, glibc 2.39); session lifetimes unchanged; version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | WP-M0-07 Gate A pass (lane nv-stx; M0 stage plan Gate A table, D20): OD-AUZ-02 (a) (aligned with SEAM-02 OD-DM-08 (d); ring custody stays SEAM-13 OD-ID-21), OD-AUZ-18 (audience-bound tokens, `Audience::Dev` retired), OD-AUZ-23 (a) and OD-AUZ-24 (a) closed, each row keeping its default text. Three Gate A rows stay open: OD-AUZ-03 waits for the WP-M0-10 task 4 Argon2id measurement on the A78AE (ms per hash and peak RSS at both parameter sets), not yet in committed evidence; OD-AUZ-14 (token shape with SEAM-17) needs the product-owner confirmation this seam's skill requires, routed through the XO; OD-AUZ-14's twin, SEAM-17 OD-MGT-20, is recorded closed in SEAM-17 0.4 and is raised with the XO for the same confirmation. No action, role, code, invariant or test changed |
| 0.3 | 1 November 2026 | WP-M0-10 Gate A input (lane nv-stx6, lent to WP-M0-10 by the XO; owner nv-stx7): OD-AUZ-03 closed at its recommended default (a), with (b) a selectable named policy, the row keeping its default text. The provider qualification the default asked for is done (`aws-lc-rs` 1.18.2 has no Argon2, WP-M0-10 fact A9), so Argon2id is the pinned pure-Rust `argon2` 0.6.0 (#122). The row's decide-by input, the A78AE timing, is not in committed evidence and is NOT_AVAILABLE while fsp01 is down; the closure records it as owed. Closing before it is safe because the measurement can change only m and t, within the default-to-floor range and the §8 budget, and that change is compatible: §3.4's PHC verifier carries its parameters and stale ones are rehashed at the next login. §3.4's Hash row cites the closure. No action, role, code, invariant or test changed; no code site is tagged OD-AUZ-03 (`check-seams --od-report`). OD-AUZ-14 stays open |
| 0.4 | 1 November 2026 | Guard-key type home (lane nv-stx, WP-M0-07; the XO's order; SEAM-03 OD-MD-25 closed (a) with nv-stx5, SEAM-03 0.4). §3.12 records that `PolicyGuardKey` and `PolicyGuardSet` are declared with their DM-CBE bytes in SEAM-02 §3.13b (0.7, `nv-stx-types` module `guard`), one variant code per guard kind of the §3.12 table except `ObjectSecurity`, and that the digest is computed over the set's DM-CBE bytes. `nv-stx-auth::guard` re-exports the types (new `nv-stx-auth` → `nv-stx-types` edge, L0 below the contract layer, SEAM-01 §3.3); the stripe function and digest arrive with the first evaluator slice, which adds the hash dependency under SEAM-01 review. No kind, action, role, code, invariant or test changed |
| 0.5 | 2 November 2026 | `ActionId` gets its text bounds and a type (lane nv-stx, WP-M0-07; the AUZ gap logged on 2 November 2026: `CredentialAnswer.restriction` carried unbounded action texts). §3.9 states the bounds (five live planes, a name of 1..=120 bytes of `[A-Za-z0-9._]` without a leading, trailing or doubled `.`, 128 bytes in all). The type is `nv_stx_types::action::ActionId` (SEAM-02 0.9 §3.13c), re-exported by `nv-stx-auth::action`, because SEAM-03's metadata crate needs it without an auth edge (as OD-MD-25 (a)). §3.1 layout updated. The §3.16 `DestinationGrant` example now spells `nvstx:derived.create`. **Added:** INV-AUZ-61, CT-AUZ-60. No action ID, role, code or registry entry changed. A scan of every seam document found 84 concrete action IDs, and all of them meet the bounds. The other plane-prefixed spellings are not action IDs: selector patterns (`*`, `{list,get,…}`, `<…>`, `\|`, which are `ActionSelector` or prose shorthand), `nvstx://` URIs, SEAM-02 CT-DM-29's own DENY examples, and one SEAM-24 changelog row quoting the retired hyphen form |
| 0.6 | 2 November 2026 | Guarding absence (lane nv-stx, WP-M0-07; the XO's order; owed to nv-stx5 since the #261 ruling; shape agreed with nv-stx5 as SEAM-03 owner on 2 November 2026). SEAM-03 0.7 §3.16 answers `GuardRead::Absent` and left "how a decision binds an absent guard" to this seam. **Added: OD-AUZ-28** (open, M0 with SEAM-03), recommended default (b): no guard is ever bound absent. Non-folder kinds exist by construction, mirrors are created at the current administrative generation through a two-step fenced against pending propagation, and an absent non-folder key is a failed read. A folder create or delete bumps the nearest explicit ancestor's `guard_generation`, or `BucketPolicy`. §3.12 gains a pointer paragraph. My first recommendation, (a) an explicit `Absent` pair, is not the default: it is unbounded in key depth and would change SEAM-02 §3.13b's bytes and the capability digest. No INV, CT, type, encoding or code changes; `SEAM_VERSION` is 0.6 |
| 0.7 | 2 November 2026 | WP-M0-19 S1 (lane nv-stx; co-deciders SEAM-22 owner nv-stx7 and SEAM-17 owner nv-stx). **OD-AUZ-27 closed in draft at (a)**, with SEAM-22 OD-KMS-15. Every part it names is already contract text: §3.20.1 `KmsAdminAssertion`, `system.kms-admin`/`node.kms-officer`, SEAM-13 §3.19.1 `authz-assertion` (INV-ID-49), and SEAM-17's `KmsAdmin` relay. The row records that the KMS signer check ships in code only with CT-ID-52 proving both halves (WP-M0-19 task 4). No other row, INV, CT, type or code changes; `SEAM_VERSION` is 0.7 |
| 0.8 | 2 November 2026 | WP-D0-17 slice 1 (lane nv-stx7, owner; D36; HELD with SEAM-01 0.19 for nv-stx's review). §3.8 [PROPOSED] makes two additions. First, the `derive` refusal order: the caller check first (INV-AUZ-19, binding check 5), date and region bounds, trusted time (OD-AUZ-05, before the lookup, so an outage gives the same answer for every key), then a scoped lookup in which a malformed access key ID is the unknown-key answer, then state, scope window and secret open, with their §6 codes. Second, the `sealed_secret` AEAD: AES-256-GCM under the `s3-credential-seal` member `key_id` names, and a 72-byte AAD that binds the label, tenant, namespace, credential and key ID. That AAD is a new persisted byte form. The slice uses dev-only test credentials, with no production-custody claim (D36 M3); production ring delivery is deferred. §10 adds CT-AUZ-61 (unit). Code: `nv_stx_auth::s3cred` (with `seal`), `nv_stx_auth::error::AuthError` (§3.1 `src/error.rs`), `tests/ct_auz_61_credential_authority_derive.rs` and `examples/auth-cost.rs` (the D36 per-request cost). `SEAM_VERSION` is 0.8. No [ARCH] statement, INV or OD changes |
| 0.9 | 2 November 2026 | AUZ codes become registrable (lane nv-stx7, owner; D36, prerequisite of the WP-D0-16 `SigningKeyProvider` sub-slice; HELD for the XO's GO and nv-stx's SEAM-20 cross-check). §6 gains a [PROPOSED] kind-and-retry table. It gives every `AUZ_*` code a SEAM-20 §3.3 kind whose §3.21 management status equals the existing "Management rendering" column, and a §3.10 `RetryClass`. It agrees with each SEAM-20 §3.6 seed row, so it supersedes those seeds. SEAM-20 §3.6 makes owner codes unregistrable without both. New `schemas/errors/auz.v1.toml` (domain `0x0E`) registers 29 codes in table order. `AUZ_RATE_LIMITED` waits for the generator to express SEAM-20 §3.21's approved `http = 429` override, then takes the next free ordinal. No code meaning, rendering, INV, CT or OD changes. `SEAM_VERSION` is 0.9 |
| 0.10 | 2 November 2026 | D35.2 slice 1 (lane nv-stx7, owner; text only; with SEAM-13 0.12, SEAM-15 0.13, SEAM-22 0.12 and SEAM-02 0.17), from the reviewed addendum #385. §3.8: production custody of the `s3-credential-seal` ring (delivered members in memory only, process-wide protection, re-delivery after current admission; the `sealed_secret` bytes and AAD unchanged); the ring-outage concealment rule for the nv-stx-lb grant cache (refetch on a signature failure, single-flight and ≤ 1 s reuse keyed by the full grant-cache key `(endpoint namespace, access key ID, date, region)`, a refetch replaces or evicts the entry, valid requests served only within the ≤ 5 s deadline, the pre-authentication budget charged before the lookup, waiters bounded by the head deadline; both residuals named; nv-stx8's review of #412; implemented in WP-D0-16 S2). New OD-AUZ-29 (ring availability; default (a) with (c), operator decision). No code beyond `SEAM_VERSION` 0.10 and the `auz.v1.toml` header |
| 0.11 | 3 November 2026 | WP-D0-05 slice S3a (lane nv-stx3; HELD for nv-stx7's review). §3.4 gains the implementation of the verify path, in `nv_stx_auth::local`: `PasswordPolicy` (default and floor, a below-floor policy refused at construction), Argon2id-only `PhcString` verification with `needs_rehash`, the 2 hash permits, the dummy verifier for unknown logins, and one `AUZ_LOGIN_FAILED` for every failure after one computation (INV-AUZ-41). After nv-stx7's review of #457: stored costs outside the floor and a new ceiling (m 262,144 KiB, t 10, p 4) are `Malformed`, never authenticated or computed (F1, INV-AUZ-44; memory bound under the hash permits); a malformed verifier computes the dummy (A1); a post-match store failure is `AUZ_LOGIN_FAILED`, never a distinct answer (A2); the permit wait is bounded by the broker's `PreAuthGate` budget (A3). `verify(realm, &LoginName, &SecretBytes)` takes the broker's `LoginTransaction` when §3.5 lands; the record's `policy_id` is the verifier's own PHC parameters. `AuthError::LoginFailed` (`AUZ_LOGIN_FAILED`, already registered). CT-AUZ-04's unit part, with the RFC 9106 §5.3 Argon2id vector as oracle. Uses argon2 0.6.0 as a normal dependency, allowed by SEAM-01 0.29. `SEAM_VERSION` 0.11 |
| 0.12 | 3 November 2026 | D36 D4b (lane nv-stx7, routed by the XO on 3 November 2026; HELD; reviewer nv-stx or nv-stx3 per the XO; consumer nv-stx8; builds on SEAM-02 0.22 `CapabilityBinding`, #498). §3.15: the holder and the issuer are SEAM-11 `InstanceRef` (OD-TOP-24 settled for capabilities); `execution_generation` leaves the token because the SEAM-08 stream binds the `ExecutionRef` (step 3b); `device_context_digest` is defined over three fields of the holder's SEAM-13 `ServiceAdmissionDecision`, so no HELLO field is added; the encoded token is ≤ 4,096 bytes at both ends; the `CapOps` bit table; a single-shot PUT `Dispatch` carries one `ObjectStage` token with `STAGE` and `PUBLISH` (publication still gated by the permit, SEAM-08 INV-RPC-06). §6 and §11: `AUZ_RATE_LIMITED` registered (SEAM-20 0.16, AUZ 30). Issuance: the lb kernel issues the `Dispatch` token at authorization, drawing the `ScopedCapabilityId` through the kernel minter (XO ruling; SEAM-02 0.23, #510), and storage only verifies. Code: `nv_stx_auth::capability` (`mint` behind the kernel-only feature `mint`; `verify` steps 1-7; `SeenTable`; `CurrencyCheck`; `device_context_digest`; `guard_digest`), `AuthError::{CapabilityInvalid, StaleGeneration}`; struct codes 0x1401 `CapHeader v1` and 0x1402 `CapBody v1` assigned in `struct-codes.v1.json`. **Added:** CT-AUZ-62 (in nv-stx-kernel; oracle `tools/fixture-ref/capability_token_ref.py`). No INV, OD, error code or [ARCH] statement changed. `SEAM_VERSION` 0.12 |
| 0.13 | 3 November 2026 | D36 D4c (lane nv-stx7; HELD; reviewer nv-stx or nv-stx3; consumer nv-stx8, whose P5-3/P5-4 need the key before the first `Dispatch`). §3.15.1: the session capability key's code home (`CapKeyShare`, `SessionCapKey::derive_uds`, `SessionCapKey::from_tls_exporter`, `TLS_EXPORTER_LABEL`, `tls_exporter_context`), the consumed share, and the refusals (share length, small-order point); nonces typed as SEAM-08's fixed 32 bytes and the fixed-key share constructor test-only (nv-stx8's review of #524); the SEAM-13 `channel_binding_proof` coverage of the shares stays open. §3.15: the worker presents `STAGE` at stage time and `PUBLISH` at the step-5 re-run (nv-stx8's review of #513); the `Refusal` doc says every `CapabilityInvalid` is audited. **Added:** CT-AUZ-63 (oracle `tools/fixture-ref/session_cap_key_ref.py`). OD-AUZ-04 stays open with §3.15.1 as its default. No INV, error code or [ARCH] statement changed. `SEAM_VERSION` 0.13 |
| 0.14 | 3 November 2026 | Authorization providers and the zero-plugin owner-only core, lane nv-stx7 (HELD; consumer nv-stx8, the lb P5-3d D13 caller; stacked on 0.13 #524). Applies the operator directives of 3 November 2026, relayed by the XO: "object ACL's are a plugin as well"; "object and bucket policies are plugins too, every plugin can be swapped in and out, and core runs with zero plugins".<br>(1) §3.10 L2/L3: evaluated by the namespace's authorization provider, or with none by the core `OwnerOnlyEvaluator`.<br>(2) §3.11: CP-018 is no longer mandatory. The [ARCH] sentence changes together with MVP §13 L977, in this change, on the operator's directive. `AuthorizationEvaluator` is the provider contract (SEAM-16 `nv-stx.authz.v1`), with first-code fields and kernel acceptance step 1 for no provider.<br>(3) New §3.11.1, the owner-only evaluator: snapshot bound to the request, the owner only, `CreateBucket` for members, nothing else grants, one concealed deny code.<br>(4) New §3.11.2: a provider swap advances `PolicyGeneration`.<br>(5) §3.13: the document is metadata, evaluated only by a provider.<br>(6) INV-AUZ-53 clause; INV-AUZ-62, INV-AUZ-63; CT-AUZ-64 (unit, with the code in `crates/nv-stx-auth/src/decision.rs`), CT-AUZ-65 (DEV-1); OD-AUZ-30.<br>(7) From review of #539 (nv-stx, SEAM-14 reviewer; nv-stx8, consumer):<br>- §3.11.1 rule 8 with `decision::choose_evaluator`/`resolve_evaluator`. Only a persisted explicit `Selection::None` selects owner-only. A missing or undecodable selection, and a selected provider that is unavailable, deny and never fall back.<br>- The §6 provider-failure row is split into "selected but unavailable" and "none selected".<br>- Clauses are added to INV-AUZ-62, CT-AUZ-64 (choice-of-evaluator halves) and CT-AUZ-65 (end-to-end DENY half).<br>- Rule 9: where `namespace_member` comes from, and that the evaluator does not render NoSuchBucket or AccessDenied.<br>- A shared `check_target_kind` pre-check is left to its own change.<br>(8) From nv-stx's CHANGES REQUESTED at 65f2b218, and the XO rulings of 3 November 2026:<br>- B1: rule 8 with explicit none; OD-AUZ-19 rewritten for "selected but absent"; the skill red flag updated.<br>- B2: the lb decision cache keys on the whole `DecisionBinding`, the principal included.<br>- B3: `namespace_member` is `Option<PrincipalId>` and must equal the request's principal (rule 1). Membership is required for every action, as a second fence behind L0/L1 (A8, INV-AUZ-13 stated).<br>- B4: MVP §13 L977 cites the operator directives and the XO's confirmation of owner-only. MVP L383 is amended: CP-018 is swappable and optional, CP-019 still required.<br>- OD-AUZ-30 is closed in draft by the XO: at namespace scope only the namespace owner (tenant root) creates buckets (`PolicySnapshot.namespace_owner`).<br>- §3.3 defines the tenant root, `TenantRecord.root_principal`, mirrored per namespace, and §3.12 `TenantMirror(ns)` gains the tenant-root-change bump. Agreed with nv-stx5 for SEAM-03 0.18 field 5.<br>- A5: rule 6 defers rendering to SEAM-07 OD-S3-22, and the tautological code test is removed.<br>- A6: kernel acceptance step 3 compares `policy_generation`.<br>- A7: owner lists split by target kind (`OWNER_BUCKET_ACTIONS`, `OWNER_OBJECT_ACTIONS`), with the Object Lock note.<br>(9) XO rulings of 3 November 2026, after the cap reset:<br>- B4 is recorded in `PLANS/implementation/OPERATOR-DECISIONS.md` 1.8 as operator directive D38 (13:1x, verbatim) and XO ruling D38.1 (14:2x) under it. OD-AUZ-30 is closed citing D38.1, as are MVP L977 and L383.<br>- A7: the whole Object Lock set leaves owner-only (`OBJECT_LOCK_ACTIONS`). With no versioning/lock provider the pipeline answers 501 `ERR_FEATURE_NOT_INSTALLED` before authorization (operator answer 13:3x). CT-AUZ-64 gains the owner-denied test.<br>(10) Rebased onto #524 after main moved. §3.3's PolicyDocument row now names the values SEAM-03 0.16 assigned (`scope_kind` `0x02`, `doc_kind` `0x01` = `bucket-policy.v1`, SEAM-03 §3.6.11 R15), from nv-stx's #522 review advisory 3, relayed by nv-stx5.<br>Depends on SEAM-03 0.18 (`PolicyStateAnswer.bucket_owner`, nv-stx5) and SEAM-16 0.18 (CP-018 optional). No error code added: denies use `AUZ_DENIED`. `SEAM_VERSION` 0.14 |
| 0.15 | 4 November 2026 | The single SEAM-14 draft of lane nv-stx7 (owner; HELD for nv-stx3, the S4b consumer and SEAM-17 owner, and nv-stx for SEAM-20 consistency), on the XO's rule of 4 November 2026: the owed text of the #573 (S3c) and #580 (S3d) reviews and nv-stx3's S4b asks, in one version. **Numbering:** this lands first as 0.15; X7 (nv-stx's PR) renumbers to 0.16 at its rebase. INV-AUZ-64 and CT-AUZ-66 are left unused and reserved for X7; new IDs start at INV-AUZ-65, CT-AUZ-67, OD-AUZ-31.<br>**#573, §3.6:** the append-only `FactorSet` bit registry (bits 0-3: `password`, `public_key`, `claim_secret`, `local_peer`; 4-15 unassigned, never satisfying a requirement and ignored for grants).<br>**#573, §3.7:** `AUZ_TOKEN_INVALID` is token-level and SEAM-17's 421 is route authority, decided first; a token whose record names another audience is `AUZ_TOKEN_INVALID`, and SEAM-17 is asked to align §3.1 rule 2 (F1); standing compared by equality (F5); the full-table order, sweep the unusable then evict least recently used, ties by revision (F4); the 4,096-session row states 2.25 MiB of records (4,096 × 576 B, measured) and that in-memory hash indexes come on top, about 7 MiB with them (F3; `PRIOR_REFRESH` stays 8); revoke retries a lost compare-and-set in the S4 store (advisory); the stale node-lifetime note fixed (L2).<br>**#573, §6:** the `AUZ_TOKEN_INVALID` row no longer says "Token MAC" (opaque tokens, OD-AUZ-14) (L2).<br>**#580, §3.7 and §3.19:** the claim-consume session is a `NodeMgmt` session with `restriction = HostMaintenance`, never a new `Audience` (F2; code: WP-D0-05 S4); the claim secret's prefix requirement, spelled by SEAM-17 (OD-AUZ-31, F1); gates S4-1 to S4-7 as rules, the claim lifetime left to SEAM-17 with (b), a boot-bound lifetime, recommended (OD-AUZ-32); CT-AUZ-67 for the restriction, owed with S4 (INV-AUZ-13).<br>**#580, §3.21, §4, §10:** a `ClaimRenewed` audit row (`mgt.session.bootstrap_renewed`, name requested); INV-AUZ-65, claim single use and never reset, proved by CT-AUZ-02 (F3).<br>**S4b (nv-stx3), §3.19:** the `0x8060` payload and fold rules, roles a closed set of the four node-local-account roles (`node.admin`, `node.kms-officer`, `node.operator`, `node.read-only`; at most 4, strictly ascending), login 1..=64 bytes, verifier 1..=128 bytes (16-byte salt, PHC parameters exactly `m`, `t` and `p`; §3.4 `verify` refuses the same forms as `Malformed`), anything else a damaged record (nv-stx3's S4b codec bounds); the new `schemas/records/auz/host-journal-auz.v1.cddl` (`local-account-verifier-v1`, keys 1-9; codec, vectors and reference arrive with S4b); the node realm persisted in the SEAM-17 `0x8023` kind-4 body, key 7 `realm` (SEAM-17 0.15, pending), issued by the agent (#593, open) and pinned by the store (S4-7).<br>**S4b, §3.4 step 6:** `record_verified(cred, generation, rehash)` writes a rehash only while the credential is still `Active` at that generation, and `Recorded::Current`, else nothing and the distinct `Recorded::Stale` outcome, on which the login answers `AUZ_LOGIN_FAILED` with no session (the step 5 answer, no oracle); any store failure there is also `AUZ_LOGIN_FAILED`; the trait sketch updated; CT-AUZ-04 gains the stale-generation DENY (code: WP-D0-05 S4b).<br>**S4b, §6:** outcome unknown as prose, not a table row: `StoreError::OutcomeUnknown` → `AuthError::OutcomeUnknown` → SEAM-20 `ERR_OUTCOME_UNKNOWN` with `ReconcileRef::Operation`, refining the [ARCH] host-journal row, rendered only for administrative mutations, never on the login path (code: WP-D0-05 S4b).<br>**nv-stx3's review of #607 (ad50fd23):** gate S4-2 follows §6 (outcome unknown after a failed write, persist-failed only before it; names `bootstrap_renewed`); all four SEAM-17 places that give a wrong-audience token 421 are listed for alignment; the host renders `MGT_LOCAL_PERSIST_FAILED` only for a refusal it can attribute to the journal; an `OutcomeUnknown` rehash write is decided by the restart refold; the renew command is cited to SEAM-17.<br>**Gate follow-ups (check-security L1-L5, check-gaps P8):** step 6 is two calls, a standing check (`rehash = None`; `Stale` or any store failure is `AUZ_LOGIN_FAILED` after one computation, so a refused match costs what a wrong password costs) and, only after `Current`, the compare-and-set rehash write (`Stale` refuses; a store failure is best effort and the login stands, its session refused by §3.7 standing-by-equality after any reset, disable or revoke; §3.7 `session_generation` now also advances on a credential disable, code S4), nv-stx3's S4b 2eddcd90; step 2's salt and `m`/`t`/`p` checks tagged S4b (0.14 `verify` lacks them; a refused form is never computed and the login costs the one dummy); an expired, never-consumed claim stays renewable locally (INV-AUZ-65, gate S4-4); the §6 `AUZ_LOGIN_FAILED` and `AUZ_BOOTSTRAP_CLOSED` meanings; owed CT clauses in CT-AUZ-02 (expired-claim renew, realm pin S4-7), CT-AUZ-04 (computation counts, verifier forms) and CT-AUZ-07 (unassigned `FactorSet` bits).<br>Code: three `nv-stx-auth` doc comments (session.rs `PRIOR_REFRESH` and `Assurance`, token.rs `issue_claim_secret`), no behaviour change. No error code added. `SEAM_VERSION` 0.15 lands before the S4b code that implements the `record_verified` rule and outcome unknown |
| 0.16 | 4 November 2026 | X7, the PUT generation contract (lane nv-stx, drafting; nv-stx7 approves as SEAM-14 owner; XO ruling X7 (a) with conditions, and the XO ruling of 4 November 2026 on "exists"; plan `PLANS/implementation/notes/D36-X7-put-generation-contract-plan.md`; one contract PR with SEAM-05 0.5, SEAM-08 0.10 and SEAM-02 0.28; HELD). Drafted as 0.15 and renumbered 0.16 by XO and owner agreement: 0.15 is reserved for nv-stx7's draft (INV-AUZ-65, CT-AUZ-67, OD-AUZ-31), which leaves INV-AUZ-64 and CT-AUZ-66 to this change. **Why:** the single-shot PUT token binds a generation (0.12, the `ObjectStage` row), and step 5 compares it, but storage minted the generation at W1 and `PutTarget` could not carry one, so no PUT could pass step 5. **Change (§3.15, all [PROPOSED]):** "The PUT generation". The nv-stx-lb kernel draws the PUT's `InternalGenerationId` through `nv-stx-kernel::ids::mint` when it mints the PUT token: a CSPRNG, ≥ 128 bits, one per minted token (an alternate or the re-issue draws anew), never from the client. The binding and SEAM-08 `PutTarget.generation` carry the same bytes, and storage adopts them. The residual risk for abandoned attempts is written there, and storage-side detection is SEAM-03 OD-MD-34. The lb's `ids` feature and `IdEntropy` come with the later SEAM-01 kernel-feature split. Also changed: the `ObjectStage` row; step 5 (a PUT's request generation is `PutTarget.generation`, never the token's own); new INV-AUZ-64; CT-AUZ-62 gains the generation DENY and PRESERVE (`ct_auz_62_step_5_refuses_another_generation`); new CT-AUZ-66 (the lb mint, nv-stx8's later work); §11 rows for SEAM-02, -05 and -08. The token format is unchanged: the generation was already inside the MACed binding, so `CAPABILITY_VERSION`, `NXCAP1` and `capability-token-v1.txt` stay as they are, and `verify` is unchanged. No error code is added. `SEAM_VERSION` 0.16 with the catalogue and the `auz.v1.toml` header (and its generated `auz.rs` line 1) |
| 0.17 | 4 November 2026 | The lb's PUT generation minter exists (lane nv-stx, with SEAM-01 0.53 and SEAM-02 0.29, the kernel ID-minting split, #614 stacked on X7; XO ruling W14; the number 0.17 confirmed by the XO and nv-stx7, the SEAM-14 owner, who approved this text at 5e37c758 as the SEAM-14 owner's sign-off on #614). **Why:** 0.16 said the lb could not yet call the minter (`ids` was `object`-only and the lb had no `IdEntropy`); SEAM-01 0.53 makes `nv-stx-kernel::ids::mint::<Issuer, Kind>` always compiled, and the `Lb` issuer set gains 0x0004. **Change:** §3.15 "The PUT generation": the "Not callable yet" bullet becomes "The minter" (`ids::mint::<Lb, InternalGenerationKind>`, the lb's own `IdEntropy`, `[mint.kernel-kinds]` lb row 0x0004, 0x0016, 0x00D6; agent and kms refused by type, SEAM-01 CT-WS-65); CT-AUZ-66 names the call path instead of "after the SEAM-01 kernel-feature split". No INV, CT, OD, code or format added (INV-AUZ-68, CT-AUZ-68 and OD-AUZ-33 stay reserved for K-CAP at 0.18). The 0.17 stamps (`SEAM_VERSION` in `nv-stx-auth`, the catalogue, the `auz.v1.toml` and `host-journal-auz.v1.cddl` headers, and the generated `auz.rs` line 1) are derived from this fragment by `seam-stamp` (SEAM-01 0.57, INV-WS-63) |
| 0.18 | 5 November 2026 | K-CAP, the lb kernel's capability issuer (lane nv-stx7, owner; HELD for nv-stx as kernel and SEAM-01 owner and nv-stx8 as the P5-3d consumer; with SEAM-01 0.64; XO numbers of 5 November 2026; follows 0.17). **Why:** P5-3d-3 (GET) and P5-3d-4 (PUT) need one kernel function that turns an allowed, kernel-minted `RequestContext` into a token without letting the lb choose what it binds (W12; §6 Q2). **Change:** §3.15 "Issuer (kernel `authority::capability::issue`)": rules K1-K8, the kind table (`ObjectRead` GET, `MetadataRead` HEAD, `ObjectStage` single-shot PUT with `STAGE` and `PUBLISH`, `ObjectDelete` version delete; `ObjectPublish` and LIST refused), the caller inputs and their sources (`provider_profile` from SEAM-03 0.25 `PolicyStateAnswer.namespace_authority` field 9; `plugin_binding` `None` in the zero-plugin core; `write_generation` freshness the caller's, R10), and the residuals (delete markers, the guard set's namespace, Reconcile). New INV-AUZ-68, CT-AUZ-68, OD-AUZ-33 (LIST refused in v1), OD-AUZ-34 (telling a marker DELETE from a version DELETE; default (a), with SEAM-02). INV-AUZ-66 and INV-AUZ-67 stay unallocated. The owed #607/#613 review items: §3.4 step 2 PHC parameter order; §3.4 step 6 the node store's damage latch after an unknown rehash write; §6 a failed segment roll is outcome unknown, and the realm-pin refusal's distinct `StoreError` variant owed to nv-stx3 (S4c; no trait change here); §10 the S4-7 test home; §3.19 the `0x8060` fold rule (code owed with S4c); OD-AUZ-35 the `HostMaintenance` action set (default (a); the number is the next free one, to be confirmed by the XO); §3.21 the `mgt.session.bootstrap_consumed` code stays owed to SEAM-18. Code: `crates/nv-stx-kernel/src/authority/capability.rs` (kernel feature `capabilities`), CT-AUZ-68 in `crates/nv-stx-kernel/tests/ct_auz_68_issuer.rs`, two new vectors from `tools/fixture-ref/capability_token_ref.py`. The token format is unchanged. **Revision 2** (nv-stx3's SEAM-11 owner review, B1 and A1): K3 and K8 no longer wait for "OD-TOP-24 to link" the instance types. OD-TOP-24 (c) closed on 1 November 2026, and the real gap is that the issuer cannot reach the SEAM-11 `Instance` record, so the role check stays until SEAM-02 gives `RequestContext` the lb's `InstanceRef` (a follow-up homed in SEAM-14). The caller-supplied `IssueRequest.issuer` is a named residual and not a fencing input. The 0.18 stamps are derived from this fragment by `seam-stamp` (SEAM-01 0.57, INV-WS-63) |
| 0.19 | 5 November 2026 | WP-D0-05 S4c-1, drafted by lane nv-stx3 under the XO's assignment and HELD for nv-stx7, the SEAM-14 owner. It applies nv-stx's ruling P3 and nv-stx7's P4, P5 and S4-1 condition (4 November 2026). It cites SEAM-18 0.10's kind codes and `audit-kinds.v1.toml` (#626, on main), and SEAM-17 0.16's §3.10.5, `login_required`, `nvx1c_` and OD-MGT-37, so it cannot merge before SEAM-17 0.16. It follows SEAM-14 0.18 (nv-stx7's K-CAP, #648, which holds INV-AUZ-68, CT-AUZ-68 and OD-AUZ-33..35, so this version's test and decision are CT-AUZ-69 and OD-AUZ-36), and is stacked on it. Text only: WP-D0-05 S4c-2 carries the code.<br>**§3.19 S4-1:** the proof is planned as `ClaimProof::LocalRoot(LocalRootProof)`, with private fields and the single constructor `from_peer`. That constructor takes the sealed peer credential that only nv-stx-net's accept builds (SEAM-12, S4c-2) and refuses any uid except 0. nv-stx-auth gets no net edge: the credential type goes in SEAM-12's new `nv-stx-peer-seal`, whose text lands with the crate (nv-stx's ruling Q-B). Renew (`POST /local/v1/node/claim-info`) takes the same proof. `LocalRootProof` has no test constructor: tests use S4c-2's `PeerCred::for_test` behind `[mint.dev-only]`.<br>**S4-2:** a renew is audited as SEAM-17's `mgt.claim.renewed` (SEAM-18 0x00070002). The name `mgt.session.bootstrap_renewed` is withdrawn before first use.<br>**S4-4 and INV-AUZ-65:** the local renew is SEAM-17 §3.10.5's claim-info, and `--renew` is gone.<br>**New S4-8:** `issue_restricted` mints at the committed generation, `CredentialGeneration::FIRST`. A failed issue after a durable consume gives `session: null` plus `login_required`.<br>**New S4-14** (the S4 plan's own S4-9 to S4-13 are other gates, which SEAM-17 0.16 cites, so this rule takes the next free label): the `HostMaintenance` action set has four rows and is enforced fail-closed: self-service, `node.read-only`, the ADMIN §1.1 L46 enrollment providers, and deny everything else. The set is 0.18's OD-AUZ-35 (a). The restriction is the claim session's, not the account's, so it is no boundary against the account holder: a later password login is an unrestricted node-scope session, bounded by INV-AUZ-34, INV-AUZ-13 and INV-AUZ-47 (confirmed by nv-stx7), and CT-AUZ-69 gains its DENY/PRESERVE pair.<br>**§3.21:** `mgt.session.bootstrap_consumed` is 0x00070001. Its `details` are `MgtBootstrapConsumed`, member 458753 (`common`, `claim_id`, `account_id`, `realm`, `session_issued`), in `auz-audit-details.v1.proto`, which S4c-2 creates. It replaces the `.json` file, which was never created. `s3.access.*` is registered as 0x00010001/2, and its `details` are owed with the lb admission slice.<br>**Renames:** every `audit-kinds.v1.yaml` becomes `.toml` (SEAM-18 0.10 §13).<br>**Decisions:** OD-AUZ-31 now cites SEAM-17's `nvx1c_` spelling. OD-AUZ-32 now cites SEAM-17's OD-MGT-37. New OD-AUZ-36 (the scope of the restriction, default (a) the claim session only, not (d); the action set stays 0.18's OD-AUZ-35), registered in README §9 and the open-decision schedule.<br>**New test:** CT-AUZ-69. |
| 0.20 | 5 November 2026 | K-CAP follow-up: OD-AUZ-34 closed in draft at (a), with SEAM-02 0.33 (lane nv-stx7, owner; the number is the XO's; follows #651's 0.19; nv-stx ruled SEAM-02's half, Q1 (i), Q2 (A) and T3a, on 5 November 2026). **Why:** in 0.18-0.19 the delete-marker residual was live in the kernel: `issue` minted an `ObjectDelete` token (362 bytes, CT-AUZ-68's new DENY red before this change) for a DELETE without a `versionId` resolved to the current version, which on a versioning-enabled or suspended bucket creates a delete marker, and the only fence was the lb not resolving it. **Change:** §3.15 K1: an `ObjectDelete` needs a request that named its version, the context's selector (SEAM-02 0.33 `RequestContext::selector()`) `Id(_)` or `Null`, a permanent version deletion in every versioning state (SEAM-05 §3.19 L1004); `Current` is refused in the kernel, resolved or not, an unversioned bucket's plain DELETE included, because (b), the bucket's versioning state, is not taken. SEAM-02 0.33 also makes `with_resolved` refuse a version its selector does not name, so the bound version is the one the request named, for reads as well. The kind table row, the delete-marker residual (now the kernel's refusal; nv-stx-lb must not wire a DELETE without a `versionId` in P5-3d-4 before the follow-up) and OD-AUZ-34's row, README §9 row and schedule row say so. Still owed: admitting a `Current` DELETE with SEAM-05's DELETE and its three conditions, with the token's own marker/version distinction (a `CapOps` bit or a kind); the true reason of a `with_resolved` selector refusal logged at the kernel's resolver call site when it lands. **CT-AUZ-68:** the DENY `ct_auz_68_a_delete_without_a_version_id_is_refused` (with and without a writer fence) and the reworked PRESERVE (`Id(t)` to `Versioned(t)` and `Null` to `Null`, verified at the holder, the selector kept), the fixture deriving the public id from the selector; mutants of K1's check and of `with_resolved`'s rule are detected. Code: `crates/nv-stx-kernel/src/authority/capability.rs` (K1), `crates/nv-stx-types/src/context.rs` (SEAM-02). No INV, CT, OD or error code is added; the token format is unchanged. Not in this change: OD-AUZ-34's sibling residuals (R8 guard-set namespace, the issuer `InstanceRef`, Reconcile) |
| 0.21 | 5 November 2026 | One S3 rendering for a revoked and an unknown access key (lane nv-stx7, owner; XO order and number of 5 November 2026; consumers told: nv-stx as SEAM-20 owner, nv-stx8 for C2's `render_error`, the SEAM-07 owner for the manifest). **Why:** SEAM-20 §3.20 renders S3 `<Message>` from the code's registry template, and `AUZ_CREDENTIAL_REVOKED`'s template ("The access key is not active.") differed from `AUZ_CREDENTIAL_UNKNOWN`'s, so a client holding only an access key ID could learn the key exists in this namespace and was revoked, disabled or expired. **Change:** §6 gains a [PROPOSED] paragraph: the two codes share one S3 rendering and one message template (byte-identical status, S3 code and `<Message>`); their `message_id`s stay distinct (internal only); neither may be listed for `x-nv-stx-error-code` or `<NvStxDetail>` (SEAM-07 §3.22, OD-S3-02); a per-code S3 override is set on both or neither; timing stays with CT-AUZ-16. `schemas/errors/auz.v1.toml` gives REVOKED UNKNOWN's text "The access key is not valid for this endpoint." (regenerated `generated/auz.rs`). CT-AUZ-61 gains `ct_auz_61_a_revoked_key_renders_as_an_unknown_one` (DENY: template, kind (so the S3 status), retry, effect and management HTTP override equal, and the template names no credential state; PRESERVE: names and `message_id`s distinct). INV-AUZ-41's test column names CT-AUZ-61 as its unit half for access keys, and CT-AUZ-61 cites INV-AUZ-41. No code changes kind, retry or ordinal. **Still owed:** the SEAM-07 manifest check that refuses listing either code; when #659's per-code `s3` overrides land, the test also compares `s3_override()`. |
| 0.22 | 5 November 2026 | The owed #649/#650 review items, text only (lane nv-stx7, owner; number and OD-AUZ-37 from the XO's register of 5 November 2026; HELD for nv-stx3's non-author approval, the author of #650 and a SEAM-17 owner, for #650's merge, whose SEAM-17 0.16 §3.9 and §3.10.5 text this version cites, and for #649's (SEAM-20 0.26, whose §3.16 `result` row is the SEAM-20 half of the claim-route record rule); nv-stx named for OD-AUZ-37 as the SEAM-20 owner). **§3.5.1 "What is counted":** the claim attempt budget is the remote consume's only (`POST /v1/system/enrollment-claims/{claim_id}/consume`, SEAM-17 §3.17.1, INV-MGT-30). The local claim routes `POST /local/v1/node/claim` and `POST /local/v1/node/claim-info` take no guessable secret, have no attempt budget and are not counted, because their `node-root` caller is never throttled. **§3.7 (secret-bearing routes):** a replay answers SEAM-20 §3.16's recorded result, which never holds the secret, and has two renderings: credential creates return `secret: null` with `secret_status: "already_delivered"` (unchanged); SEAM-17 §3.10.5's claim routes omit the field and carry the warning `secret_not_replayed`. **D1, found while scoping:** §6 gave `AUZ_SECRET_ALREADY_DELIVERED` 409 for "Replay of a create that returned a secret", which contradicts §3.7 and SEAM-20 §3.16's [ARCH] "same result" (ADMIN §3 L100). The code is not changed here: **OD-AUZ-37** (new) records the question, and the two §6 rows point to it. **nv-stx ruled (a) as SEAM-20 co-owner (5 November 2026), so OD-AUZ-37 is closed in draft:** a replay of a create that returned a secret answers the recorded 2xx with the secret withheld and never raises `AUZ_SECRET_ALREADY_DELIVERED` (SEAM-20 §3.16's [ARCH] "same result", §3.7, OD-AUZ-24); the code stays registered as reserved and raised nowhere, a later non-replay use needs its own §6 row, and it is never reused for a replay; (b) is closed unless the operator changes the [ARCH] text. **§14** gains a 0.22 row. No code, schema, wire or registry change; nv-stx3's two #669 LOWs are SEAM-13 items, owed to the S4c wiring slice. |
| 0.23 | 5 November 2026 | WP-D3-07 S1, the Windows descriptor core (lane nv-stx7, owner; number from the XO's register of 5 November 2026; HELD for a non-author SEAM-14 approval, nv-stx3 or nv-stx8). S2-S6 (SDDL, the SID token and `IdentityMapping`, CP-018 as an `AuthorizationEvaluator`, propagation, `authn-reference`) wait on EN-09 and WP-D3-02. **§3.14 sketch:** `Sid` is a fixed `[u32; 15]` plus `sub_count`, not `ArrayVec`, so there is no new dependency; fields are private behind accessors; `Ace` carries no separate raw bytes (types 0x00-0x02 have no other body). **§3.14 "Binary form (0.23)":** strict, lossless acceptance in `nv_stx_auth::windows::SecurityDescriptor::from_self_relative`. That means header revision 1 and `Sbz1` 0, `SE_SELF_RELATIVE` set, only the seven listed control bits, present flags consistent with the offsets (protected or auto-inherited without present is refused), ≤ 64 KiB, aligned components that neither overlap nor leave a gap or trailing byte, ACL revision 2 with no slack, `AceSize` exact, only the seven listed ACE flags, DACL types 0x00/0x01 and SACL type 0x02 only, and SIDs with ≤ 15 sub-authorities. Every refusal is `AUZ_DESCRIPTOR_UNSUPPORTED`, constructs nothing and leaves the input unchanged, and the canonical bytes are the input. `encode` writes header, SACL, DACL, owner, group (impacket 0.12.0's order, no Windows claim) and refuses what decoding would refuse. **§3.14 "Access check details (0.23)"** (`nv_stx_cp_018_authz::access::access_check`): (1) an empty DACL grants nothing beyond the owner's implicit rights, replacing "empty ⇒ deny", which contradicted the owner rule in the same paragraph; (2) the owner's `READ_CONTROL` and `WRITE_DAC` are granted before the walk, matched on the token's user or groups only, and any `OWNER RIGHTS` ACE suppresses them, inherit-only ones included; (3) `CREATOR OWNER` and `CREATOR GROUP` match nobody in an effective ACE, and Everyone and Authenticated Users match every token; (4) generic bits are mapped in the request and in ACE masks; (5) a zero request, `MAXIMUM_ALLOWED` or an unknown bit is `InvalidInput`; (6) `ACCESS_SYSTEM_SECURITY` is never granted, and there is no traverse bypass (OD-AUZ-12 stays with the path walk); (7) the null DACL's grant is never a standalone allow (INV-AUZ-23). The support matrix's well-known-SID row gains `S-1-3-4` Owner Rights. Every rule is [PROPOSED], following MS-DTYP as read, and is a §9 Q10 qualification item. **§10:** CT-AUZ-22 and the binary half of CT-AUZ-23 name their code and vectors (oracle `tools/fixture-ref/windows_sd_ref.py`, two packers from two open-source layout sources). **§14** gains a 0.23 row. **Code:** `nv_stx_auth::windows`, `AuthError::DescriptorUnsupported`, and `providers/cp-018-authz` `access` (new edge cp-018 → nv-stx-auth, L5 → L2). No record schema, MD family, wire, route or error-registry change; no OD opened or closed. |
| 0.25 | 5 November 2026 | The owed SEAM-14 rules, text only (lane nv-stx7, owner; number from the XO's register of 5 November 2026, 0.24 held by nv-stx3's S4c-2b; HELD for nv-stx's non-author approval, #696 ruling R-T1b). **§3.15 the `PUBLISH` re-run** (D9-3 Q4): in the execution that admitted the token, the re-run at publication repeats steps 1, 2, 3a, 3b, 5, 6 and 7 and never step 4, so a body longer than `ttl_ms` publishes; step 7's list keeps a revoked `capability_id` for the rest of the session's lifetime and never evicts an entry (a revocation that does not fit tears the session down, atomically, before the holder handles anything else under its key); a `PUBLISH` on another `Dispatch` or execution is a replay against the recorded first sight (with `SeenTable`'s reclaimed-entry residual stated); nothing bounds an upload's total duration, so authority at publication rests on steps 5-7 and G2; the code is D9-3b's (nv-stx6). **§3.8 expiry at the head, withdrawal at publication:** `not_after_ms` is checked at the head only (credential binding check 3, after CP-021); an S3 decision binds `Credential(c)` at the evidence's `CredentialGeneration`, so a disable, revoke or configured-expiry change (shortened or extended) mid-body is refused by SEAM-05 G2; recording `Expired` because the configured expiry passed is not an expiry change, and any other move to `Expired` (namespace deletion) is a withdrawal (the §3.12 row says so); the binding is owed with nv-stx8's C2 line (P5-3d-3), G2's re-read with the PUT publication slice. **§3.7:** a reused `Idempotency-Key` with another binding digest is SEAM-20 §3.16 `409 ERR_IDEMPOTENCY_KEY_REUSED`, never executed and secret-free, on both route kinds (claim routes per SEAM-17 §3.10.5), and no existence oracle (records scoped per actor, SEAM-20 INV-ERR-24); a previous-boot node session is always rejected, trusted time or not, because its expiries are monotonic times of its own boot (OD-AUZ-05 (b); `nv_stx_auth::session` agrees). **§3.19 `0x8060`:** at an equal generation the verifier is never below its predecessor's (`m`, `t`, `p` each at least and one strictly greater, matching `needs_rehash`); a reset that also raises a parameter is told apart only by the writer's rule (a reset advances the generation); the order binds `payload_version` 2 pairs only (a pair whose earlier frame is v1 folds by journal sequence, so every existing journal opens, and a v1 frame after a v2 frame at an equal generation is damaged); the writer rehashes to the componentwise maximum of policy and stored verifier, and the store's compare-and-set checks monotonicity against the verifier stored at write time, skipping a non-monotone write while the login stands, so a concurrent rehash race writes one frame (nv-stx's #704 MED-1/MED-2, LOW-1; today's `LocalAccountAuthenticator` and store do not yet; S4c, before the node login path is wired; CT-AUZ-04 gains a barrier race test); compaction keeps equal-generation frames until S4c's check exists (SEAM-19 0.44, t3c-2, in flight). **§3.19 `0x0061`:** a session is over only when §3.7 can never accept it again (another boot, or past its absolute expiry on its boot's monotonic clock); a revocation folds only together with its entry; nothing folds while the boot identity or the monotonic clock cannot be read; whether the fold satisfies SEAM-19 §3.20's [ARCH] compaction row is SEAM-19's to state with the operator's acceptance (t3c-2, SEAM-19 0.44, keeps `0x0061` whole; the fold is a later SEAM-19 version), and until then no `0x0061` revocation is dropped; the record stays non-critical on nv-stx's conditions (below). **§10:** CT-AUZ-01 (fold-rule unit part, owed with S4c), CT-AUZ-04 (the `0x8060` order, owed with S4c), CT-AUZ-26 (credential at publication, owed with P5-3d-3, the PUT publication slice and SEAM-07's C2) and CT-AUZ-62 (the re-run, owed with D9-3b) gain DENY/PRESERVE clauses and falsifications. **§13** lists the requests to SEAM-19, SEAM-07 and SEAM-08, with nv-stx's answers as SEAM-19 and SEAM-08 owner from the #704 review (the `0x0061` fold on four conditions in a later SEAM-19 version; `0x0061` non-critical as one record type and codec with nothing else persisting node sessions, an unknown `payload_version` refusing every node session; a step-7 overflow is `SESSION_ERROR` `RESOURCE_EXHAUSTED` and an immediate close, the list size a SEAM-08 tunable with a `CAP_KEY_ROTATION` `GOAWAY` near it, and a stream `CANCEL` never adds to the list); **§14** gains the 0.25 trace row. The skill states that versions are derived (SEAM-01 INV-WS-63). No new INV, CT or OD; no code, schema, error-code or derived-region change. |
| 0.26 | 5 November 2026 | The kernel's acceptance of an S3 decision and the guard set it binds, as built by WP-D0-16 P5-3d-3a (lane nv-stx8; owner nv-stx7, whose rulings of 5 November 2026 and SEAM-14 0.27 it follows; nv-stx's B4 and nv-stx6's SEAM-08 0.14 rulings adopted; number from the XO's register). **§3.8 K-AUTH:** `S3AuthorityInput::bind(evidence, credential answer, policy view)` is the only way to the kernel's S3 input; it refuses `NamespaceMismatch` when the evidence's tenant or namespace, the credential answer's namespace or the checked policy view's scope is not the endpoint's, or a served tenant home is another tenant's (a `System` home binds on any tenant's endpoint); `CredentialMismatch` when the answer's credential or principal is not the evidence's; `CredentialGenerationMismatch` when its generation is not the evidence's `CredentialGeneration`. The answer's `principal_kind` and `principal_home` are `Option`, never defaulted: unserved, `bind` logs it (the process's first occurrence at `tracing::warn!`, later ones at `debug!`) and binds, and `AuthenticatedNamespaceAuthority::from_s3(&S3AuthorityInput, &AcceptedDecision)` refuses `PrincipalFactsMissing`, so no authority and no `RequestContext` exist and nothing is minted. Kind and home come only from SEAM-03's `CredentialAnswer` (from the namespace mirror), owed to lane nv-stx's next SEAM-03 version (§3.16 `CredentialAnswer` `principal_kind`/`principal_home` and the CP-019 fill); until then nv-stx-lb renders every request that reaches `from_s3` as 503 `DEP_NOT_READY`, and only after the signature (`verify` runs first, so a wrong signature is still 403 and no existence is disclosed, INV-AUZ-41). A foreign tenant home is `AUZ_NAMESPACE_MISMATCH`, rendered `AccessDenied` byte for byte as credential binding check 2 (after the signature; bind runs after `verify`); in 3a the lb fills `None`, so the kernel bind test carries the DENY and the pipeline-level rendering test is owed with the SEAM-03 fill, never faked by an lb-side fill. Credential binding check 6 (the restriction) is the lb's, before any evaluator; no evaluator applies or widens it (0.27; the `nv_stx_auth::decision` module doc says so). The three places that describe the credential's binding (§3.8, 0.25's §13 nv-stx8 bullet and CT-AUZ-26) read "the kernel's acceptance, which precedes the request-context mint, binds it". **K1 residual (stated):** the kernel takes the evidence facts as plain values, so that they are `verify`'s output rests on nv-stx-lb's code; mutant M10a (a principal not the evidence's) is killed, and M10b (the evidence built from the verified grant and endpoint instead of `verify`'s output) survives as an equivalent mutant, because after a successful `verify` those values are equal; a sealed evidence-to-facts constructor with a SEAM-01 call-site rule would close it (§13 request, optional). **§3.11 kernel acceptance as built:** `PolicySnapshot.guards` and `DecisionBinding.guards` exist in code, and the owner-only evaluator binds exactly the pairs it consumed (`NsPolicy{stripe}`, `PrincipalMirror(p)`, `TenantMirror`, and `BucketPolicy(b)` for a bucketed target). `accept_decision(&S3AuthorityInput, snapshot guards, target, action, decision)` runs steps 2-4 in order, the first failure refusing with nothing accepted: `NotAllowed` (the evaluator's deny, rendered `AUZ_DENIED`), `PrincipalMismatch`, `PolicyGenerationMismatch`, `TargetMismatch` (digest recomputed from the input's scope and the target, never taken from the binding; or another action), `GuardNotRead` (a bound pair not in the snapshot at that generation), `CredentialGenerationMismatch` (the snapshot's `Credential(c)` at another generation than the verified one, either direction), all rendered `AUZ_POLICY_CHANGED`, and `Malformed` (`ERR_INTERNAL`). It takes the bound input, never an authority (a test authority holds no credential; a `compile_fail` doctest). It then binds `decision.binding.guards ∪ {Credential(c) at the verified generation}`, encodes the set as DM-CBE and computes `guard_digest` once. The result, `AcceptedDecision`, is sealed: private fields, no `Clone`, no product constructor (`compile_fail` doctests), accessors only, among them `guard_bytes()`, the exact bytes `guard_digest` hashed. `capability::issue()` takes an `IssueRequest` holding the `AcceptedDecision` and the `AuthenticatedNamespaceAuthority` the context was minted from (it cannot be built without the authority), takes the set and digest only from the acceptance, and before K1-K8 refuses `AUZ_CAPABILITY_INVALID`, nothing minted, when the acceptance's principal is not the authority's, its principal or namespace is not the context's, or its target digest differs from the one recomputed from the context's bucket and key. nv-stx-lb's order: `verify` → `ReadPolicyState` #1 (bucket ID only) → stripe → #2 naming exactly the five keys → bucket ID or namespace authority view changed is `AUZ_POLICY_CHANGED`, one retry in total redoing both reads (at most 4 calls, 2 on the happy path) → `Credential(c)` generation equal to the evidence's (else `AUZ_POLICY_CHANGED`) → check 6 → `bind` → snapshot of #2's Present pairs → evaluate → `accept_decision` → `from_s3`; 3a calls no issuer (SEAM-07 0.7's pipeline note). **§3.12:** `BucketPolicy(b)` is also bumped by a bucket owner change, so owner-only's decision on an owner is current at G2; the owner-only coverage line names the five accepted pairs. The guard set carries no namespace and is read only in the decision's namespace: a key of another namespace reads `Absent` there, and at the lb's decision read an `Absent` non-folder guard is a failed read and denies (OD-AUZ-28 (b)); at the holder's step-6 re-check (§3.15) a key with no record in the envelope's namespace is "not current" instead. **§3.15 carriage (SEAM-08 0.14 `Dispatch.policy_guards`, field 13):** the sorted set travels with the token in `guard_digest`'s one encoding (kinds 0x0001-0x0006, 1 to 32 pairs: at most the SEAM-03 §3.16 `ReadPolicyState` `guard_keys` cap, and never empty because `accept_decision` always binds `Credential(c)`, as SEAM-08 0.14 `Dispatch.policy_guards` requires; no `Absent` entry, OD-AUZ-28 (b)); the capability's `guard_digest` binds the SHA-256 prefix (first 16 bytes) of exactly these `PolicyGuardSet` DM-CBE bytes (§3.12); 3b's lb fills field 13 with exactly `AcceptedDecision::guard_bytes()`, and a missing or empty field is refused as Length; storage never derives the set, and G2 uses the same set; SEAM-08 §5 holds P5-3d behind 0.14 (no feature bit). Holder step 6: after steps 1-5 (after the MAC) and before any re-read, `guard_digest(set) ≠ token.guard_digest` is `AUZ_CAPABILITY_INVALID` (not refreshable; never stale), and it never drives a metadata read; then each key is re-read in the one snapshot storage admits the `Dispatch` from (one snapshot per `Dispatch`, never a second read); a key with no record in the envelope's namespace (a foreign `BucketId`, a deleted record, a bound folder now `Absent`) is not current, `AUZ_STALE_GENERATION`, byte for byte a changed generation, because storage cannot tell foreign before the read; a failed snapshot read (a timeout, an unavailable store) is `AUZ_DEPENDENCY_UNAVAILABLE` → `RpcStatus` `AUTHORITY_UNAVAILABLE` (12), retryable under §6, except metadata quorum loss, which stays `MD_QUORUM_UNAVAILABLE` (kind `quorum_unavailable`, also `RpcStatus` 12, SEAM-08 §3.8) per §6's [ARCH] "Metadata quorum loss" row, so recovery tests still tell no quorum apart (COV §3 L91); both codes are `RpcStatus` `AUTHORITY_UNAVAILABLE` (12) on the wire and both are retryable (SEAM-14 owner ruling, 6 November 2026, correcting the B6/#712 wording). Consumer change named: #699's storage `currency.rs` treats a digest mismatch as stale and must refuse it `AUZ_CAPABILITY_INVALID`. **Credential binding check 4 (membership), OWED (the SEAM-14 owner's ruling):** the lb's inputs cannot express an inactive membership today, so the inactive-membership DENY and its active-only PRESERVE are owed with nv-stx's SEAM-03 0.32, which carries the membership's active state in the `PrincipalMirror` facts; a generation bump at G2 cannot stand in, because it only catches a change between the decision and G2 and cannot refuse a membership already inactive at decision time; until then the interim (no `RequestContext` while `CredentialAnswer` lacks kind and home; `from_s3` → `DEP_NOT_READY`) fails closed for every key, and the kernel PRESERVE `preserve_a_system_home_binds_on_any_tenants_endpoint` and the foreign-home DENY stay as they are. **§10:** CT-AUZ-19 kernel tests (`authority::accept::tests`): `ct_auz_19_preserve_the_accepted_set_and_digest_equal_the_oracle` (oracle: SHA-256 over hand-encoded DM-CBE pairs, an `aws-lc-rs` dev edge), `ct_auz_19_preserve_a_bucket_policy_generation_change_alone_changes_the_digest`, `ct_auz_19_preserve_the_guard_bytes_are_the_encoding_the_digest_is_of`, `ct_auz_19_deny_not_allowed`, `ct_auz_19_deny_principal_mismatch`, `ct_auz_19_deny_policy_generation_mismatch`, `ct_auz_19_deny_target_mismatch`, `ct_auz_19_deny_guard_not_read`, `ct_auz_19_deny_credential_generation_mismatch`, `ct_auz_19_deny_malformed`; K-AUTH (`authority::s3_input_tests`): `deny_from_s3_without_principal_kind_or_home` (with the kind-default mutant M01 red), `preserve_a_system_home_binds_on_any_tenants_endpoint`, `deny_a_foreign_namespace_from_each_source`, `deny_a_credential_answer_that_is_not_the_evidences`, `deny_a_policy_view_that_does_not_check`, `preserve_principal_and_namespace_are_the_evidences`, `preserve_the_test_authority_has_no_credential`; CT-AUZ-68 (`crates/nv-stx-kernel/tests/ct_auz_68_issuer.rs`): `ct_auz_68_issue_refuses_an_acceptance_for_another_principal_scope_or_target`, `ct_auz_68_issue_refuses_an_acceptance_with_another_authority`, with the existing CT-AUZ-68 tests now taking an `AcceptedDecision`; CT-AUZ-26 gains the lb site (`services/nv-stx-lb/src/pipeline/tests.rs`): `ct_auz_26_lb_credential_read_ahead_or_behind_is_policy_changed` (one generation ahead and one behind refused, equal passes to the 503) and `ct_auz_26_lb_the_accepted_set_is_exactly_the_five_pairs_at_the_oracle_stripe` (stripe from `schemas/records/md/fixtures/policy-stripe/v1/stripes.tsv`); the owner-change G2 DENY row is owed with P5-3d-4; the pipeline tests `ct_s3_50_an_owner_get_reaching_from_s3_is_503_not_ready_with_no_context_minted` (no `mint_request_context` reached), `inv_auz_41_the_not_ready_503_comes_only_after_verify_accepts_the_signature`, `g3_a_policy_change_between_the_reads_is_decided_on_the_second_read`, `g3_a_bucket_id_or_view_changed_once_is_served_and_twice_refused`, `g3_a_missing_bucket_answers_identically_whichever_read_finds_it`, `ct_s3_50_an_absent_non_folder_guard_is_refused_at_decode`, `present_pairs_never_default_an_absent_guard`, `root_trace_is_the_request_id_with_namespace_scope_no_parent_no_flags` and `p5_3d_3a_the_lb_calls_no_capability_issuer_before_3b`; CreateBucket outside every `Some(r)` restriction, even when `r` lists the action, is `binding_check_6_no_answered_bucket_is_outside_a_restriction` (#701 fix 3). **§13 requests:** to nv-stx (SEAM-03): a one-call stripe read (so the lb need not read twice); to nv-stx and nv-stx5 (SEAM-03, CP-019): `CredentialAnswer` `principal_kind`/`principal_home` from the namespace mirror, and the membership's active state in `PrincipalMirror` (SEAM-03 0.32); to SEAM-03 and CP-023: the `BucketPolicy` bump on a bucket owner change; to nv-stx (SEAM-01, optional): a facts-constructor call-site rule for the K1 residual. **Gate fix 1 (6 November 2026; the P5-3d-3a security gate's MED-1 and LOW-1, and the gaps and self-review advisories):** what changed in K-AUTH and `from_s3` (for the owner, nv-stx7): `from_s3` was in the kernel's default feature set, so any kernel-linking crate (agent, kms, storage, object-io) could build an authority from the public facts structs, and "accepted before authority" rested on the lb's call order. It now exists only with the kernel feature `capabilities` (SEAM-01 `[kernel-features]`: nv-stx-lb only) and takes `accepted: &AcceptedDecision`; it refuses the new `AuthorityRefusal::DecisionMismatch` (rendered `ERR_INTERNAL` by nv-stx-lb, logged at error level: the lb accepts the request it bound, so a mismatch is an lb fault) unless the acceptance's principal and namespace scope are the input's, before the `PrincipalFactsMissing` check. The type enforces bind → `accept_decision` → `from_s3`, and the lb passes the request's own acceptance. Nothing else in K-AUTH changed (`bind`, its checks, the refusal codes of the other variants). Tests: `deny_from_s3_with_the_acceptance_of_another_request` (another principal, namespace or tenant; the drop-the-cross-check mutant turns it red), `preserve_from_s3_takes_the_real_acceptance_of_the_same_request` (the real `accept_decision` over the owner-only decision; DENY with another request's bound input), `preserve_the_authority_and_its_context_are_the_evidences`, `unserved_principal_facts_warn_once_per_process`, and a `compile_fail` doctest on `from_s3` (no authority without an acceptance); the `from_s3` tests run with `capabilities` and the `bind`-only halves without it; the lb's refusal-map test covers `DecisionMismatch`. `bind`'s unserved-facts log keeps nv-stx7's condition (an unserved fact is logged, never defaulted) bounded to one warning per process (SEC LOW-1). **Owed (stated, not done in 3a):** (1) to slice 3a-2 (SEAM-03 0.32): **interim: every key refused (503 `DEP_NOT_READY`) until 3a-2**; 3a-2 carries the request-context mint and its tests (an owner GET mints a context, PRESERVE; a foreign-owner bucket `ScopeMismatch` is the concealed 403, DENY; any other `DomainError` is `ERR_INTERNAL`; the operation is `GET_OBJECT` from the named constant), credential binding check 4's inactive DENY and active PRESERVE, and a bed PRESERVE in which a seeded active principal passes check 4; (2) to P5-3d-3b (#712's exec-client items): `TooLarge` → `ERR_LIMIT_EXCEEDED`, a pre-send refusal of a `Dispatch` whose `policy_guards` would exceed 32 pairs (OD-MD-27 (a) `Present` folders; SEAM-08 0.14 rev 3 LOW-1; the owed line in §3.15 "Guard-set carriage"), and on either one `warn!` and one size-only metric; (3) to P5-3d-3b: `issue()`'s acceptance check does not compare the policy generation (`AcceptedDecision` carries none); 3b carries it or states why not (§3.11); (4) the §13 one-call stripe read now has a decide-by (before the first P5-3d performance measurement), and the §8 target "Guard reads per data request ≤ 1 extra metadata round trip" is annotated: the 3a interim makes 2 reads on the happy path, up to 4. **Consistency (the body agrees):** four more places were updated to match. §3.15's `PUBLISH` re-run, point 2, takes the same "the kernel's acceptance, which precedes the request-context mint, binds it" wording. The §3.8 sequence diagram is reordered to the 0.26 order and marked (0.26), and the `ReadPolicyState` paragraph above it notes the two reads. §6's `AUZ_DEPENDENCY_UNAVAILABLE` code row and the §11 SEAM-20 row state the step-6 rule, quorum loss staying `MD_QUORUM_UNAVAILABLE`; §6's [ARCH] "Metadata quorum loss" row is unchanged. The `nv-stx-seam-authn-authz` skill and its checklist (INV-AUZ-18, -21, -28) are updated for 0.26. Versions are derived (SEAM-01 INV-WS-63): this fragment edits no Version row, `SEAM_VERSION`, catalogue or schema header. No new INV, CT or OD; no schema, error-code or derived-region change. |
| 0.27 | 5 November 2026 | Credential binding check 6, the head-check placement, the lb's `ReadPolicyState` re-read and the principal's kind and home, text only (lane nv-stx7, owner; number from the XO, 5 November 2026; 0.25 is #704, on whose head this stacks, and 0.26 is nv-stx8's P5-3d-3a; from nv-stx7's #701 review and the rulings to nv-stx8 the same day). **§3.8 check 6:** `restriction = None` is the only unrestricted credential; `Some(r)` passes only if every bucket the request touches is in `r.buckets` and every §3.10 action it is evaluated for is in `r.actions` (a `CopyObject` or `UploadPartCopy` needs the source bucket with `s3:GetObject` and the destination with `s3:PutObject`); an empty list matches nothing; an operation with no answered bucket (`ListBuckets`, `CreateBucket`) fails for every `Some(r)`, and those two actions in `r.actions` never take effect in v1 (a per-candidate `ListBuckets` filter would be a later widening); nv-stx-lb applies it after `ReadPolicyState` answers the bucket and before it calls the evaluator, `AUZ_DENIED` rendered as the evaluator's deny, so it reveals nothing that deny would not (SEAM-07 OD-S3-22); the restriction comes only from the verified grant; no evaluator applies or widens it (§3.10's L2 row, §3.11's provider contract and §3.11.1 rule 10 follow); code and tests are owed with #701 (nv-stx8, P5-3d-2 fix round 3, SEAM-07 CT-S3-50; absent at its head `151398f3`). **§3.8 placement:** a binding check may run before CP-021 verifies the signature only if its refusal is the same for every key (role, endpoint, assignment, trusted time: check 5) or is the unknown-key answer byte for byte (check 1, check 3's `InvalidAccessKeyId`, including CP-021's `not_after_ms` bound; SEAM-07 CT-S3-49); checks 2, 4 and 6 and check 3's generation half run after it; an expired key costs the same round trip as an unknown one; `derive` step 7's ring-outage 503 is named as a residual of the outage OD-AUZ-29 records (while the ring is down it tells an `Active` key from an unknown one; "No recency oracle" equalises only cached and uncached keys), unchanged, and OD-AUZ-29's row records it as an open residual with owner nv-stx7 and decide-by D9-4 or the first external-facing bed (XO ruling), the interim (r1) accept and the recommended (r2) key-independent outage answer (the registry and schedule rows follow); `derive` step 6 must render as the unknown-key answer if ever reached; CT-AUZ-16 names nv-stx-lb as a consumer site whose code homes are SEAM-07 CT-S3-50 (check 6) and CT-S3-49 (placement), with no new CT (XO ruling); the §3.8 sequence diagram follows the placement. **§3.8 the principal's kind and home:** the `PrincipalContext` nv-stx-lb builds takes `kind` and `home` only from SEAM-03 `CredentialAnswer` (a system-home principal may hold memberships in several tenants, §3.3), and until SEAM-03 carries them no `RequestContext` is built and nothing is minted (503 `DEP_NOT_READY`, failing closed, answered only after the signature verifies, and nv-stx-lb reports not ready while it holds); a `home` of another tenant is `AUZ_NAMESPACE_MISMATCH` → `AccessDenied` after the signature, like check 2. **§6:** nv-stx-lb re-reads `ReadPolicyState` once on SEAM-03 `MD_GUARD_KEY_UNKNOWN` (SEAM-03's rule; a second one is `AUZ_DENIED`, never shown) or `AUZ_SERVICE_NOT_ASSIGNED` (its retry class stays `no`); `LookupCredential`, which runs before the signature, is never re-read for either. **§13** asks SEAM-03 for the two `CredentialAnswer` fields from the principal's namespace mirror and reports a dangling reference in its §3.16 item (d); **§14** gains the 0.27 trace row. The skill and the checklist (INV-AUZ-18, INV-AUZ-41) follow. No new INV, CT, OD or error code; no code, schema or derived-region change. |
| 0.28 | 5 November 2026 | OD-AUZ-29's ring-outage residual closed at (r2) for the not-held case, the per-record integrity faults answered as an unknown key, and the owed 0.27 follow-ups (lane nv-stx7, owner; number confirmed by the XO before the push; stacked on #710's 0.27 head `10feedd5`; plan `/var/tmp/nvstx-nv-stx7/PLAN-SEAM14-028-ring-outage.md`, two /check-your-plan rounds; HELD for nv-stx as SEAM-14 non-author and SEAM-03 owner of the cp-019 lines). **§3.8 `derive` step 3a:** after trusted time and before the key is validated or looked up, an opener that does not hold every `s3-credential-seal` ring that may seal a record of the endpoint's scope (`SecretOpener::holds_ring(scope)`, required, no default) answers `AUZ_DEPENDENCY_UNAVAILABLE` for every key alike; (r2) is narrowed to the ring's real shape (one ring, one envelope, SEAM-13 §3.19), never "any member missing". CP-019's `lookup_credential` checks it after the role, endpoint and assignment checks and before `read_credential`, with no snapshot opened and one warn per transition. **§3.8 step 7:** a missing member stays 503 (the generation-skew residual, named, bounded to keys created during a delivery-skew window, closed by SEAM-13's "deliver before seal" rule); an AEAD failure under a held ring is the new `AuthError::SealIntegrity`, whose code is `AUZ_CREDENTIAL_UNKNOWN` (nv-stx's option (i)), passed through by `derive` for the host's alarm (no registry row; §3.1 and §6 say two variants share the code). **§3.8 placement rule (the principle agreed with nv-stx as SEAM-03 owner):** key-independent conditions (role, endpoint, assignment, trusted time, the ring not held, the store unreachable) answer the same for every key before the lookup; a fault confined to one record answers exactly like an unknown key, nothing cached, an operator alarm: `derive` step 7, CP-019's malformed or foreign-owned `0x08` (was 503), and check 2 in the lb grant cache (#701 3b, revised from 503); classified by cause, never by count; typed internal reasons, only the edge renders; the systemic-fault cost (every key 403, the alarm the only signal) and the timing residual stated: a faulty record's fetch and unseal can differ in latency from a miss, and the alarm adds nothing that waits before the answer (no fsync, no I/O of its own, no blocking lock; the counter is one atomic add, the dedup set is taken without waiting, and nv-stx-storage installs no `tracing` subscriber today). **The integrity alarm:** the SEAM-18 kinds `auz.credential.seal_integrity_failed` (code `0x00010003`, stream `infrastructure`, A1) with the counter `nvstx_auth_credential_integrity_faults_total{reason}`, and `auz.peer.namespace_mismatch` (`0x00010004`, the lb's check-2 site) with `nvstx_auth_peer_namespace_mismatch_total{path}`, are owed, as accepted by nv-stx3 as SEAM-18 owner on 5 November 2026, in a later SEAM-18 version (subsystem token `auth`; no code uses the counter names until the rows land); until then nv-stx3's interim: one `tracing::error!` with `credential_id`, `credential_generation`, `tenant_id`, `namespace_id` and `reason` (`aead`, `malformed`, `foreign_owner`), never the access key ID or any secret or sealed byte, once per `(credential_id, credential_generation)` per process in an LRU set of 1,024 (a record that did not decode logs both ID fields as absent and is deduplicated on its read scope and stored key), plus an in-process occurrence counter, never exported. **Check 2** renders as the unknown-key answer and leaves the "after the signature" list; **step 6** is unreachable from #701 by CP-021's scope-date and ±15 min skew checks; **check 6:** a COPY under any `Some(r)` fails until SEAM-03 answers its source bucket (the owed tests and CT-AUZ-16 follow). **§13:** SEAM-13 (nv-stx7) "deliver before seal" and the rule-5 re-install; SEAM-07 (nv-stx8) INV-S3-03 and the body validator's check 2; SEAM-03 (nv-stx5, nv-stx) `source_bucket`, cp-019's storage-side namespace refusal and whether the host gate needs its own SEAM-03 fragment; SEAM-18 (nv-stx3) the kind and counter; the 0.27 readiness request corrected from SEAM-11's OD-TOP-25 to SEAM-19 (nv-stx, nv-stx3) §3.11 `DataReady` and SEAM-12 (nv-stx8, nv-stx) `lb.readiness` `AuthorityInvalid`, SEAM-11 (nv-stx5, nv-stx3) a reader. **§10:** CT-AUZ-61 gains `ct_auz_61_no_ring_answers_every_key_alike_before_lookup`; five `ct_auz_61_sealed_secret_binds_its_record` assertions move from `DependencyUnavailable` to `SealIntegrity` (ruled by nv-stx); CP-019's two malformed or foreign-owned tests move from `AUZ_DEPENDENCY_UNAVAILABLE` to the unknown-key answer (ruled by nv-stx). §12 OD-AUZ-29 and its registry and schedule rows follow; §14 a 0.28 row; the 0.27 prose lines over 120 characters rewrapped. Code: `nv-stx-auth` (`s3cred`, `s3cred::seal`, `error`) and CP-019 (`lb_adapter`, `test_doubles`, `bed_source`). No new INV, CT, OD or error code |
| 0.29 | 6 November 2026 | The #716 follow-ups (lane nv-stx7, owner; nv-stx's #716 review F1-F7, comment 6658726085, all LOW; nv-stx5's two #716 LOWs; stacked on #716; plan `/var/tmp/nvstx-nv-stx7/PLAN-SEAM14-029-alarm-followups.md`, /check-your-plan PASS; HELD for nv-stx as SEAM-14 non-author and SEAM-03 owner of the cp-019 lines, and nv-stx5 as SEAM-03 owner; nv-stx as SEAM-08 owner reviews T10's `ExecutionRef` and dedupe sentences, and nv-stx6 confirms T10's names against D9-3b). **§3.8 "The integrity alarm" (F1-F4):** kind 1's records are deduplicated per record and reason, subject to eviction and lock contention, and a per-window bound is SEAM-18's; the interim dedupe key is `(credential_id, credential_generation, reason)` or (read scope, stored key, reason), so a record faulting for a second reason raises a second event; one in-process counter per reason, each event logging its own reason's count as `faults`; a value that did not decode also carries `record_fingerprint` (SEAM-18 0.16's operator-only locator, pending: the first 8 bytes of SHA-256 over the stored `0x08` metadata key, 16 lowercase hex; read by a system-scope audience only, and to become keyed before any lower-entropy access key ID is admitted), CPU-only and computed only for a written event. **Host gate (F7, nv-stx5 LOW 1):** the transition flag is read on the healthy path and written only on a transition; it is adapter-wide, and once per-namespace rings exist the transition must be keyed by scope (owed with them); a held ring can still answer 503 for one record (nv-stx5 LOW 2, the SEAM-14 half). **T7:** `CredentialAnswer` gains the principal's membership state beside kind and home (a principal with no mirror facts gets the unknown key's answer) (SEAM-03 0.32, nv-stx, pending); once it does, check 4 refuses `Inactive` with `AUZ_PRINCIPAL_INACTIVE` → `AccessDenied` after the signature, and an absent value or 0 is refused at decode; the DENY and PRESERVE are owed with 0.32. **T11 (the coordinator's #701 3e re-review LOW-4):** check 2's alarm names the endpoint's namespace and, on the cache path, the answer's namespace (SEAM-18 0.16 makes `answer_namespace` cache-path only; no lb path logs the `EndpointId`). **T10 (the XO's scope widening; text only, the code is nv-stx6's D9-3b, pending; delta /check-your-plan PASS), §3.15 "The `PUBLISH` re-run" point 5 (so §13's "point 4" stays valid):** `verify` and `reverify_publish` are two doors over one private core (`Phase::{Head, PublishRerun}`), and `verify` has no step-4 flag; `StagePass { capability_id, session_key_id, execution }` carries the SEAM-02 `ExecutionGeneration`, never SEAM-08's prost `ExecutionRef` (no `nv-stx-auth` → `nv-stx-rpc` edge), is not `Clone`/`Copy`, has no public constructor or serde, is minted only by a passing head whose ops contain `STAGE`, and is bound when taken by `VerifiedCapability::take_stage_pass(&mut self, execution)` (once; `None` without `STAGE`, and on a re-run's result); `reverify_publish(token, pass, presenting, holder, request, currency)` consumes the pass (a refusal is final) and runs, in D9-3b's order: first the token's `capability_id` and session key and `presenting` against the pass (a mismatch is `AUZ_CAPABILITY_INVALID` with `security_event` set, audited like step 3a: the coordinator's ruling; step 2 still runs on the bytes), then ops of exactly `PUBLISH`, then steps 1, 2, 3a, 3b, 5, 6 and 7, skipping step 4; reads step 7 from the session's live list (never a head-time copy) and never touches a `SeenTable`; duplicates and the `ExecutionGeneration` draw are cited from SEAM-08 (§3.5, §3.9, §3.19, CT-RPC-16) and the SEAM-08 owner ruling of 6 November 2026 (checks first, no draw or dedupe entry on a refused `Dispatch`; a verified duplicate attaches and draws nothing, its pass dropped; only a new execution draws, before `Accepted`), owed to SEAM-08's next version; revocation's reach (`CapRevoke` owed to SEAM-08; until then teardown, `GOAWAY` `REVOKED` and the in-process `ExecSession::revoke`, residual `ttl_ms` plus those; a `GOAWAY` `REVOKED` has drain budget 0, enforced by the receiver whatever was sent, so an in-flight re-run fails closed (the SEAM-08 owner's ruling of 6 November 2026, owed to SEAM-08); a `DRAIN` keeps its budget); CT-AUZ-62 gains D9-3b's cases (plan §21.2 at `385d59a4d`): PRESERVEs (i)-(iii) after `ttl_ms`, and `take_stage_pass` giving `Some` once (`None` on a second take, a head without `STAGE` and a re-run's result); DENYs for another execution, token or session key (each with the matching triple as its PRESERVE), `STAGE` ops and a second re-run after a refusal; a storage-level revoke before the re-run (PRESERVE: a revoke of another id); `GOAWAY` `REVOKED` (an in-flight re-run refused, even with a non-zero budget in the frame) with the `GOAWAY` `DRAIN` PRESERVE (passes inside the budget, refused at step 2 after the close); and mutants M16, M18, M21, M22, M22b, M23, M23b, M24, M26, M27 (the re-run ignores the pass's session key; the other-session-key DENY red) and M28 (it ignores the pass's `capability_id`; the token X/Y DENY red) in D9-3b's numbering, labels local to CT-AUZ-62. **§13:** SEAM-08 (nv-stx, nv-stx8): the draw rules as ruled, the `CapRevoke` frame, and `GOAWAY` `REVOKED` with budget 0 (ruled by the SEAM-08 owner, 6 November 2026). SEAM-18 (nv-stx3, accepted for 0.16, pending): kind 1's window bound (64 per reason per 60 s, then one overflow event with `overflow_count`), `reason` in the dedupe key with an open, append-only reason set (0 refused), admission never gating the answer (no key-specific reserve-full 503; the §3.9 exemption in the row), and `record_fingerprint` as the locator; the cp-019 interim does not implement the window bound. SEAM-03 (nv-stx, nv-stx5), to fold into 0.32 rather than a third number: the §3.16 step-5 pointer to the skew residual, and "per record and reason" in §3.16's alarm sentence and CT-MD-60. **§10** CT-AUZ-61's CP-019 halves name the new adapter tests, and CT-AUZ-62 gains T10's owed cases; **§14** a 0.29 row. Code: CP-019 `lb_adapter` (`AlarmKey` carries the reason, `IntegrityReason::COUNT`, `IntegrityAlarm::faults_for`, `record_fingerprint`, the host gate's read-first flag) and its tests (a second reason not suppressed, the fingerprint against an aws-lc-rs oracle over the SEAM-03 §3.4 layout, per-reason counters, an Active key deriving beside a faulty record, one outage warn per transition). F5 unchanged (an accepted residual under OD-AUZ-29). No new INV, CT, OD or error code; no SEAM-03, SEAM-08, SEAM-18 or error-registry edit |
| 0.30 | 6 November 2026 | Storage binds a token's operation to its target, for multipart and for PUT and DELETE (the XO's rulings of 6 November 2026: on S1's review MED, authorization, required before multipart counts as done; and GO on S2's review MED-1). Lane nv-stx6; code: S1 and S2. Operation codes agreed with nv-stx7 for the lb half (L). [PROPOSED]; contracts follow code (MASTER_PLAN PROCESS: pilot rule 3). **§3.15 at the storage worker, right after the claim decodes and before step 5:** the claim's `operation` must equal the SEAM-07 §3.9 code of the SEAM-08 target: `PutTarget` requires PutObject 20, `DeleteTarget` DeleteObject 23, `PartTarget` UploadPart 31, `UploadTarget` op CREATE CreateMultipartUpload 30 and op ABORT AbortMultipartUpload 34 (any other op is a structure refusal), and `CompleteTarget` CompleteMultipartUpload 33. A mismatch is `AUZ_CAPABILITY_INVALID` before any read of the object, version or upload. Step 5 then compares the token's own operation with the claim's, so a token minted for one operation authorizes no other, even when its kind, operations, object, generation and range would pass. Examples: an UploadPart or Create token on a PUT, an UploadPart token as Complete or Abort, a PutObject claim on a DELETE. A `ReadTarget` (GET 21 or HEAD 22, both read-only) is left to the token's kind. **Minimum token per operation (SEAM-08 0.16):** UploadPart, `ObjectStage` with STAGE and PUBLISH (single-shot like a PUT's, for the PUBLISH re-run) covering [0, `declared_len`); Create and Abort, `ObjectStage` with STAGE covering [0,0); Complete, `ObjectPublish` with PUBLISH covering [0,0), with the kind checked, since an `ObjectStage` token also holds PUBLISH. Storage requires the ops and the range to be contained in the token and does not refuse a wider token (the reference tokens are STAGE and PUBLISH over [0,1024)); the lb should mint the minimum. Each binds the lb-kernel-minted generation its target carries (XO ruling (2), 6 November 2026). **The codes' one home:** `nv_stx_kernel::authority::op` (ungated, so storage can use it without the lb-only `capabilities` feature; `authority::capability::op` re-exports it) holds PUT 20, GET 21, HEAD 22, DELETE 23, Create 30, UploadPart 31, Complete 33 and Abort 34. CT-AUZ-68 (`tests/ct_auz_68_issuer.rs`) asserts each against `S3OperationId::code()`. **Issuer (K1-K8):** unchanged here. The issuer's kind table still holds GET, HEAD, PUT and DELETE, and still refuses `ObjectPublish`; minting the multipart tokens is the lb half's (nv-stx7, L), which adds the four rows and their CT-AUZ-68 pairs. **Tests, both halves at the storage worker:** (1) `deny_pilot_multipart_token_presented_for_another_operation`: an UploadPart claim and token as Abort or Create, a PutObject one as Abort or as a part, and an Abort claim with the UploadPart token; each is refused `CAPABILITY_INVALID` with the grant unspent, at the binding or, for the last, at step 5, and the matching pair is still admitted on the same session. (2) `deny_pilot_complete_with_a_token_or_claim_of_another_operation_or_kind`: an UploadPart or PutObject token or claim as Complete, and a STAGE-kind token bound to 33. (3) `deny_pilot_put_or_delete_with_a_claim_of_another_operation`: UploadPart and Create claims with their tokens on a PutTarget, and a PutObject claim on a DeleteTarget; the PutObject pair is then admitted on the same session and grant. (4) The per-operation allow tests: `pilot_complete_admitted_with_a_publish_token` and S1's. Tokens come from the independent `tools/fixture-ref/d91_dispatch_admission_ref.py`. No INV, CT, OD or error code is added |
| 0.30 | 6 November 2026 | `CapKind::BucketAdmin` = 13, the CreateBucket token (lane nv-stx3, bucket ops PR2b; XO approval of 6 November 2026, numbering accepted; code PR, version stamped by the daily docs PR; [PROPOSED]). §3.15: kind 13 is allocated from the reserved 13-255 range (now 14-255): lb kernel → storage worker, one bucket to create (PR2b) or delete (PR2c). `CapOps` bit 8 `BUCKET_ADMIN` (known bits 0x1FF), allowed only for kind 13, and the only op kind 13 carries; the token's operation (SEAM-07 §3.9 `CreateBucket` 2, `DeleteBucket` 3) says which. **Body:** a bucket has no key, generation or byte range, so a kind 13 `CapBody` (0x1402 v1) carries, in place of the SEAM-02 `CapabilityBinding` (0x0201), a `BucketAdminBinding` v1 at struct code **0x1403** (the first code of SEAM-14's reserved 0x1403-0x14FF block): `NamespaceScope`, target (tag 1 `Create { name }`, bytes16, 1-63 bytes; tag 2 `Delete { bucket }`), `OperationCode`, worker `ServiceInstanceRef`, `PolicyGeneration`; `io` is always absent. The header, MAC, holder, lifetime and revocation rules are unchanged. **Holder:** `nv_stx_auth::capability::verify_bucket_admin` runs steps 1-7 in order; step 5 requires the token's scope, target and operation to equal the request's and its ops to be exactly `BUCKET_ADMIN`; `verify` refuses kind 13 at step 1 and `verify_bucket_admin` refuses every other kind. **Issuer:** `nv-stx-kernel::authority::capability::issue_bucket_admin` (K-rules: the acceptance is the request's with the target recomputed as `Namespace`; operation `CreateBucket`; access class `Admin`; no bucket and no object in the context; an lb-minted context; holder K3; lifetime K4). The name is the one caller field, because the bucket does not exist yet; the decision is on the namespace target (owner-only: the namespace owner, §3.11.1, OD-AUZ-30), so the name confers nothing, and storage compares it with its own target. `DeleteBucket` has no issuer row until PR2c. **Tests:** CT-AUZ-62 (`crates/nv-stx-kernel/tests/ct_auz_62_bucket_admin.rs`: the minted bytes equal the independent reference `tools/fixture-ref/capability_token_ref.py` `token-bucket-create`; DENY another namespace, name or operation, an object kind's ops, an `io` field, a kind 1 header over a bucket binding, another device (security event), a stale generation, a moved authority and a revoked token, each paired with the PRESERVE) and CT-AUZ-68 (`issue_bucket_admin` equals `token-kcap-bucket-create`; DENY another operation, access class, a bucketed context, a bucket-target acceptance, another namespace's authority and an lb holder). No INV, CT, OD or error code is added; SEAM-02 is unchanged. |
| 0.30 | 6 November 2026 | The DeleteBucket issuer row of `CapKind::BucketAdmin` (13) (lane nv-stx3, bucket ops PR2c, stacked on PR2b #797; code PR, version stamped by the daily docs PR; [PROPOSED]). **Issuer:** `nv-stx-kernel::authority::capability::issue_bucket_admin` now issues both targets. The context decides which: operation `CreateBucket` with no bucket gives `Create { name }` (unchanged); operation `DeleteBucket` with a bucket and an empty request name gives `Delete { bucket }`, the bucket taken from the lb-minted context, never from the caller. Every other combination refuses K1 (a CreateBucket context naming a bucket, a DeleteBucket context naming none, a DeleteBucket request carrying a name); another operation refuses K2; an access class other than `Admin` K8. The acceptance is the request's with the target recomputed from the context (`Bucket` for a delete, so a namespace-target acceptance refuses), and the decision is the owner-only evaluator's `s3:DeleteBucket` on the bucket target (bucket owner only, §3.11.1). The holder's `verify_bucket_admin` is unchanged: step 5 already compares a `Delete` target and operation with the request's. **Tests:** CT-AUZ-68 gains `ct_auz_68_bucket_admin_delete_token_equals_the_independent_reference` (the issued bytes equal `tools/fixture-ref/capability_token_ref.py` `token-kcap-bucket-delete`) and `ct_auz_68_bucket_admin_refuses_what_is_not_a_bucket_delete` (DENY no bucket, a name, a non-Admin access class, a namespace-target acceptance; each paired with the PRESERVE). No INV, CT, OD, kind, struct code or error code is added. |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 15 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | §3.8 names `SecretSealer` and `RingSecretSealer`, the sealing counterpart of `SecretOpener` that #993 (S1.14 task 3 PR-A) added: the `Active` member only, none held refused `AUZ_DEPENDENCY_UNAVAILABLE`, never a `VerifyOnly` fallback (lane nv-stx5; XO rulings of 7 November 2026); clarified in place at 1.0, no byte form or code changed |
| 1.0 | 7 November 2026 | WP-M0-10 card evidence (lane nv-stx7; `m0-crypto-bench-1`, #982): OD-AUZ-03 stays closed at the default with the owed A78AE measurement recorded (236.9 ms per hash, 243.2 ms for two concurrent), and OD-AUZ-04's interim records the measured HMAC and Ed25519 costs and hands the closure to WP-M0-07 (the 4 KiB MAC is unmeasured); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.21 records that `mgt.session.created` (0x00070004) and `mgt.session.revoked` (0x00070005) are registered code-first and written by the agent through the journal's audit-only door before the 201/204 (S1.11, #1015, lane nv-stx4): a login whose record fails revokes the session and answers `AUZ_DEPENDENCY_UNAVAILABLE`; a logout whose record fails stays revoked and answers 503; `login_failed` and `login_throttled` stay owed; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.5.1 and §3.21: refused node logins are audited as SEAM-18 `mgt.session.login_failed` / `mgt.session.login_throttled`, folded per source, the source key being the interim peer-address encoding (IPv4 address, IPv6 /64) until SEAM-21 `SourceKey` exists, as #1033 built it (lane nv-stx4, S1.11 items 4/5); [PROPOSED]; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.11 adds the read decision cache: nv-stx-lb may decide GetObject and HeadObject from a cached ReadPolicyState answer (TTL 2 s, at most 1,024 slots, one answer per policy stripe), sound because ResolveRead rechecks the policy generation and every guard pair; a refusal from a cached answer is retried once uncached, and no other operation reads the cache (INV-AUZ-29), as #1032 built it (lane nv-stx7, D37 GET); [PROPOSED]; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.12: a PutObject whose bucket ID nv-stx-lb already holds (a hint per endpoint, credential and bucket name, each with its generation, from an earlier `ReadPolicyState` #1) issues #2 alone; #2's answer decides only when it names the hinted bucket (so it is #2 of an attempt whose #1 answered the hint, at one read timestamp, INV-AUZ-29), and any other outcome drops the hint and runs #1 and #2 once as the request's one retry, at most three reads (INV-AUZ-62); other operations keep two requests (lane nv-stx2, D37 item C fix (a): the two round trips were 5.7 of the lb's 6.9 ms at 1 MiB PUT c1); [PROPOSED]; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.11's read decision cache extends to PutObject (D37 item C (b) step 2, lane nv-stx2; XO design ruling of 7 November 2026): sound because storage step 6 rereads a PUT `Dispatch`'s carried guard pairs and policy generation in its own snapshot (§3.15 holder step 6 items 2-4, #1159) and refuses a moved one `AUZ_STALE_GENERATION` before `Accepted`; the lb then drops the bucket's slots and decides once more, uncached, relaying again only if that fresh decision allows (one re-decision; a second stale refusal, or one after `Accepted`, is the answer); two lbs and a restarted lb need nothing more, since freshness is storage's per PUT; a revoke landing mid-body stays G2's (SEAM-05, owed) (INV-AUZ-29); [PROPOSED]; clarified in place at 1.0 |
| 1.0 | 8 November 2026 | #1105 (lane nv-stx5): §3.15 point 3 states the first-seen table's bound (16,384 entries per session, reclaimed only when full, a full table of live entries refuses and evicts nothing) and the lb's 5 s object-token `ttl_ms`; CT-AUZ-62 gains the prune-only-when-full DENY and the 3,200/s PRESERVE. No new INV, OD or error code; clarified in place at 1.0 |
| 1.0 | 8 November 2026 | #1099 (B3, lane nv-stx7, owner text): §3.15 after the holder verification table, step 6 for an unresolved `Current` GET (storage re-reads every carried `policy_guards` pair in the held snapshot it resolves in, `HeldSnapshot::guards_current`, `check_context`'s rules; a moved or unknown guard is `AUZ_STALE_GENERATION` and the lb evicts its cached decision; a failed read `AUZ_DEPENDENCY_UNAVAILABLE`; the resolved paths unchanged); Issuer K1 "An unresolved `Current` read" (`ObjectRead` with no `read_generation`, step 5 compares the generation only when bound, the holder pins its step-6 resolve, single use, the token binds [0, u64::MAX) and never `range_spec` (served range in `HeadConfirm.served`), K8 applies, a cached decision is redone uncached on `STALE_GENERATION`). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | #1140 (q40 B, lane nv-stx7): INV-AUZ-29 gains the operator's lease rule as an [ARCH] amendment citing q40 B (7 November 2026, 17:56 AEDT), in q40 B's words only ("a storage-local version-head cache with lease invalidation; writers revoke in-commit; a cached guard decision never outlives a revocation"), plus a [PROPOSED] sentence pointing to SEAM-03 INV-MD-62's #1140 clauses (i)-(iv). Clarified in place at 1.0. |
| 1.0 | 8 November 2026 | #1330 (lane nv-stx4): §3.9 lists the console roles `console.admin` and `console.read-only`; §3.19 "Console administrator roles" states the owners' four conditions (the role byte on every `0xC002` write, legacy = admin, unknown = nothing; explicit read flags, deny by default; the role read live at every request, `AUZ_DENIED`; last-admin lockout and the `con.*` role-change audit owed with the first role-change route) and the rollback note (an older console fails closed on the role byte). No new INV, CT, OD or error code; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1669 (WP-D2-05 task 2 PR-1): §3.16 "DestinationGrant as built": the body is SEAM-03 family `0x44`, pilot `schema_id` `0x0321`; release-digest named until PluginBinding, `folder_prefix` reserved; `covers()` fails closed in the order `Revoked`, `Expired`, `OtherBucket`, `OtherRelease`, `NoAction`, and an unknown state never decodes. INV-AUZ-29: the q40 B lease rule covers cached views of mutable records, every SEAM-03 leased family (operator ruling q52, 8 November 2026), as SEAM-03 INV-MD-62 now states. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1545 (CT-AUZ-15): §3.9's delegation rule states the implemented condition direction. Every condition of the granter's covering delegable binding must appear on the new binding; otherwise the grant refuses with `ConditionsDropped` → `AUZ_ESCALATION_REJECTED`, which the earlier "condition set is not a subset" wording read inverted. The role's bindable scope kind (`system_only`, a data role only at `Prefix`) is recorded as owed (#1545 review M1). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1545 (CT-AUZ-15, `nv_stx_auth::rbac::may_grant`): §3.9 delegation "As built" names the code's rule numbering 1-6 (`Escalation`) and the precedence within rule 6, the covering-binding check, as built: `NonDelegableSource` > `WiderScope` > `ConditionsDropped` > `ActionsNotCovered` (the fallback). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1682 (WP-D2-05 task 2 PR-2): §3.10 action map row Create/RevokeDestinationGrant (56, 57) → `nvstx:CreateDestinationGrant` / `nvstx:RevokeDestinationGrant` on the bucket target, on `OWNER_BUCKET_ACTIONS` and owner-pinned in CP-018; §3.16 "DestinationGrant writes as built": owner only (deny `NotOwner`, `OwnerUnknown`, `ActionNotPermitted`), a create writes one `0x44` grant for the context's bucket (`Active`, generation 1, `nvstx:derived.create`, storage-minted ID), a revoke sets `Revoked` and advances the generation, another bucket's grant is concealed as absent, a revoked grant stays as it is (INV-AUZ-36). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Daily docs 20261110 (SEAM-14 owner nv-stx7's S6.25 (F) rulings 1-3, 9-10 November 2026; code on main through #1745, ab7a80547). New §3.16.1 "Outbox scan grant (storage-internal, no principal)": the sealed, kernel-minted `OutboxScanGrant` (never a `RequestContext` or `PrincipalKind`; feature `outbox-scan-mint`, storage only), its live-view mint and per-page revalidation, no principal (actor `minted_by`), and the two metadata purposes `OutboxScan` and `FeedDelivery` with their family sets as ruled (SEAM-03 owns the scope type and gate, §3.3), plus `FeedDelivery`'s get and range reads of `PluginBinding` 0x80 (#1359, 362aca993), namespace-wide because the gate cannot narrow by bucket. Residual #1745 M4 recorded. No new INV, CT or OD; clarified in place at 1.0 [PROPOSED] |
| 1.0 | 16 November 2026 | Daily docs 20261116b: SEAM-14 owner rulings (nv-stx7, 16 November 2026, on #2670, S4.12b parity scrub of every namespace). The kernel-minted scrub context (`mint_scrub_context`, kernel feature `recovery-mint`, nv-stx-storage only) is this storage instance's own read-only identity: principal and credential = the instance's admission bytes, generation = its admission generation, kind `ServiceIdentity`, home `Tenant(scope.tenant)`, authority `Cluster(cluster)`; operation `PARITY_SCRUB` = `OperationCode(0x7F01)`, access Read, no bucket, object, endpoint or fence; minted only while storage is admitted and the namespace is Active in the live view. Every request-scope mint and revalidation refuses 0x7F01 (`ScopeMismatch`), and the metadata `from_verified` refuses it (`MD_SCOPE_VIOLATION`). Standing rule: "ParityScrub may write only the repair's placement switch (RecordDirectory 0x22) and its marker (0x16); a write of any version, head or object family under it is a SEAM-14 MAJOR." The matching SEAM-03 scope purpose is SEAM-03 1.0-35. Section text follows when #2670 merges. No new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119, recorded as built: (1) #2765 (S4.21 task 4; nv-stx7's SEAM-14 conditions met; SEAM-18 owner ruling R36, nv-stx3, accepted by the XO): `auth.sessions.delete_current` (`DELETE /v1/auth/sessions/current`) has authorities node and cluster. At cluster authority storage revokes exactly the presented session (the verified token's hash and session ID; no request field names a session), Active to Revoked(Logout) in one CP-019 transaction, and the J1 `mgt.session.revoked` record (action 9) is durable before the 204; a record not written answers 503 with the session still revoked. A revoked token is 401 `AUZ_SESSION_REVOKED`, an unknown or refused one 401 `AUZ_TOKEN_INVALID`, with no audit row. A cluster login writes J1 `mgt.session.created` (action 8) before the 201; if it fails, 503, no token and one best-effort revoke. Both go to the serving agent's J1 node stream, since main has no System-scope T1 stream (R36) (`services/nv-stx-agent/src/mgmt/session.rs:2324`). (2) #2894 (S4.12b part (b); nv-stx7's conditions 1-8 with R1'-R4, 17 November 2026): kernel operation `SCRUB_OPEN` (0x7F03), minted only by `mint_scrub_open_context` (kernel feature `scrub-open-mint`), per stripe, bound to the namespace's own bucket, deadline at most 60 s (`SCRUB_OPEN_MAX_DEADLINE`); `mint_request_context` and `revalidate` refuse it, so no request path mints it. CP-011 refuses a plain `PARITY_SCRUB` context, a `SCRUB_OPEN` context on the GET entry and a request context on the scrub entry with `ERR_CONCEALED_DENIED` before `bucket_keys` (`crates/nv-stx-kernel/src/authority.rs:187`). (3) #2923 (S4.2-B; owner rulings nv-stx7, 17 November 2026): `system.super-admin` is §3.9 role table row 1 (`ROLE_SYSTEM_SUPER_ADMIN`, ID 0x…0101). Action `mgmt:tenants.limits.update`: System scope, system-only, assurance 1, no reason, held only through an Active System-scope `system.super-admin` binding (not by the system root's implicit `system.infrastructure-admin`, never by a tenant-home principal). CP-019 decides it on the actor's locked 0x04 row and 0x06 bindings: a principal moved since its session is `AUZ_POLICY_CHANGED` (409), a time-bounded binding without trusted time `AUZ_TIME_UNTRUSTED`. `mint_system_authz_read_grant` is not widened (`crates/nv-stx-auth/src/catalogue.rs:50`). |
<!-- nv-stx:seam-changelog end -->
