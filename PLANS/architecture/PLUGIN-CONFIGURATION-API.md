# nv-stx self-describing plugin configuration API

**Status:** Required baseline design, not implemented endpoints

**Date:** 31 October 2026

**Delivery:** M0 contract and M1 management API, SDK and local form preview; production console consumes the same contract later

## 1 Required contract for every plugin

Every system provider, product-service plugin and tenant processing plugin exposes a versioned configuration descriptor through the shared management API. The descriptor defines the available settings, their value types and constraints, permitted configuration scopes, presentation hints and application behavior. It must be sufficient for the proposed console to build a usable settings form without plugin-specific console code. A plugin with no settings publishes an empty object schema with `additionalProperties: false` and declares that it has no configurable fields.

The descriptor is part of the immutable, prebuilt native ARM64 Linux Rust plugin artifact and is pinned with the package digest. Production requires the release signatures; a locally enabled development card may use unsigned builds through the same verifier under its bound development epoch. The built-in host configuration broker loads static schemas from verified local package artifacts without needing a running plugin or remote marketplace. Its TLS management router, built-in LocalAccountAuthenticator and bootstrap node authentication, package inventory/install/configuration/lifecycle, static validation and local status/audit work with zero installed plugins, including no CP-018/019/021/022/023. A plugin does not need its own HTTP server, listener or administrative database. Schemas remain inspectable when an installed worker is stopped or unhealthy. Configuration installation or editing cannot compile plugin source or fetch/build a crate on a production card.

The bounded crash-safe host installation journal holds only host configuration, node-local account verifiers, package/artifact/install records and local audit. It never holds tenant/bucket records or substitutes for TiKV/quorum. CP-023 extends the same router with full product/tenant/billing administration after installation, using CP-019, jobs, audit and outbox for that installed product scope. It is not a prerequisite for the host API that installs/configures it. Optional bounded SDK callbacks provide semantic validation and dynamic choices when their admitted dependencies are available; static schema/configuration inspection does not invoke them. Missing tenant services report unsupported, and installed services with missing dependencies report unavailable rather than empty successful data.

[ADMIN-MANAGEMENT-API.md](ADMIN-MANAGEMENT-API.md) owns administrative roles and route conventions. `PLUGIN-MARKETPLACE-ARCHITECTURE.md` owns execution and warning-only changes. `PLUGIN-DISTRIBUTION-AND-ENROLLMENT.md` owns production-signed packaging, the explicit unsigned development exception, console delivery and CLI card registration. This document specifies their mandatory configuration contract. [API-COVERAGE.md](API-COVERAGE.md) tracks it as API-P11. Configuration APIs do not make encryption, compression or deduplication mandatory, and their absence or explicit `none` remains a valid product state.

## 2 Descriptor and field model

Use a pinned JSON Schema 2020-12 dialect for structural validation, with a documented nv-stx descriptor profile for authorization metadata, presentation and exact numeric stepping. This is a deliberate version pin, not a claim that it is the latest dialect. JSON Schema supplies assertions such as types and bounds, and annotations such as titles/defaults. Its `default`, `readOnly` and `writeOnly` annotations do not by themselves apply values or enforce authorization. The broker implements the behaviors defined here. [JSON Schema validation specification](https://json-schema.org/draft/2020-12/json-schema-validation), [annotation reference](https://json-schema.org/understanding-json-schema/reference/annotations).

The release descriptor contains `descriptor_version`, `schema_version`, `schema_digest`, package/release/digest identity, supported configuration scopes and one configuration schema per supported scope. A stable field ID maps to a JSON Pointer in that scope's schema. Renaming a field cannot silently reinterpret stored configuration. The descriptor also declares supported callbacks and their input/output schemas. Registration rejects unknown required descriptor features; clients inspect supported descriptor versions through capability discovery.

| Field requirement | Schema or descriptor contract |
| --- | --- |
| Type | `string`, `integer`, `number`, `boolean`, `object`, `array`, and explicit nullable unions where allowed. No silent conversion of strings to numbers, strings to booleans or empty strings to null |
| Presence and defaults | Required/optional, valid default if one exists, explicit null support, and whether a local override can be removed. Absence, null, empty string, zero and false have separate meanings |
| Whole numbers and decimals | Inclusive/exclusive minimum and maximum, exact increment and increment origin, precision/wire representation where needed. Whole-number controls reject fractional values |
| Finite valid choices | `enum`, `const`, or disjoint `oneOf` branches with `const` and human-readable titles; labels never replace stable wire values |
| Dynamic choices | A named brokered options resolver, dependency field IDs, single/multiple selection, pagination/search contract and choice validity rules. No arbitrary plugin-provided URL |
| Text and formats | Length bounds, bounded supported patterns, documented format and normalization rules. nv-stx explicitly validates admitted formats; an unknown format cannot silently be treated as an enforced check |
| Lists and nested settings | Typed items/properties, list length, uniqueness, required child fields and explicit extra-property policy. SDK templates default to rejecting undeclared settings |
| Conditional settings | `if`/`then`/`else`, `dependentRequired` and supported composition for cross-field structure; bounded semantic callback for rules not expressible declaratively |
| Units | Canonical wire unit, display unit and exact conversion, for example bytes displayed as MiB or milliseconds displayed as seconds. Display conversion cannot change the accepted range or increment |
| Read/write scope | System, tenant-installation, namespace provider/product or bucket-binding location, requested field actions and sensitivity. Effective view/edit/reset rights are returned by the broker after intersecting actual parent grants and policy |
| Presentation | Plain-text title, description/help, examples, group, ordering, advanced flag and approved widget hints such as toggle, select, numeric input, slider or secret-reference picker |
| Application behavior | `hot_reload`, `worker_restart`, `service_restart` or `creation_only`; required safe drain and expected impact. Framework rules may narrow what a plugin declares |

Conditional requirements and field dependencies have both server and console representations. Hiding or disabling a control is presentation only. It cannot waive validation or permission checks, and hidden fields are never silently cleared. Structural conditional validation follows the pinned dialect. [JSON Schema conditional reference](https://json-schema.org/understanding-json-schema/reference/conditionals).

### Exact numeric values and increments

Use `integer` for whole numbers and `number` for ordinary decimal values. The console provides controls appropriate to each type. `minimum`/`maximum` include endpoints; their exclusive counterparts exclude them. Standard `multipleOf` describes a lattice based at zero, not an increment starting at the minimum. For example, `minimum: 0.1` and `multipleOf: 0.2` accept 0.2, 0.4 and so on, not 0.1, 0.3 and 0.5. [JSON Schema numeric reference](https://json-schema.org/understanding-json-schema/reference/numeric).

For an offset step, the admitted nv-stx profile adds `x-nv-stx-step: {"size": "0.2", "base": "0.1"}`. It asserts that `(value - base) / size` is an integer and is enforced by the broker as well as the generated form. Size must be positive. Integer fields require integral size/base. If both this extension and `multipleOf` appear, both constraints apply; admission rejects contradictory or unusable advertised controls. UI step hints alone never constrain the API.

Preserve numeric tokens and use exact decimal/rational arithmetic for bounds, steps and unit conversion. Do not validate decimal steps using binary floating-point remainder, round a submitted value onto a valid step, or accept a rounded browser value. Cap input token length and numeric magnitude according to the declared configuration field and management request budget. These are configuration validation limits, not object-size or file-count limits.

For integers outside the interoperable JavaScript safe range, or decimal fields requiring precision that generic clients cannot preserve, the schema uses a string wire value and the mandatory `x-nv-stx-exact-number` descriptor. It declares `kind` (`integer` or `decimal`), optional canonical-string bounds, endpoint inclusivity and optional positive `step`/`step_base`, all enforced with exact arithmetic. Canonical strings have no exponent, leading plus, redundant leading/trailing zeros or negative zero; the SDK supplies parsing/formatting. Ordinary numeric fields use numeric wire values, never an ambiguous string-or-number union. The console/CLI preserve exact values and reject unsupported required numeric profiles rather than degrading them.

## 3 Management API and console flow

`P` below is an existing item path: `/v1/system/plugin-installations/{installation_id}`, `/v1/tenants/{tenant_id}/plugin-installations/{installation_id}`, `/v1/namespaces/{namespace_id}/buckets/{bucket_id}/plugin-bindings/{binding_id}` or a logical namespace provider selection at `/v1/namespaces/{namespace_id}/provider-selections/{selection_id}`. `C` is the corresponding parent collection path. These are abbreviations only; OpenAPI publishes the complete routes. Package admission decides which scopes the plugin supports. A namespace selection is configuration for a shared provider, never a dedicated namespace service instance.

The system package/install routes and static release descriptors are built-in host operations on the direct node endpoint before product services are installed. Bind responses, tokens and cursors to `authority_scope=node` and `node_id`; the bootstrap node credential authorizes this installation/host scope, not customer-data access. They remain available after CP-023 removal or metadata failure. Local installation configuration commits use the host journal and local audit/event generations; product/tenant configuration commits use their installed authoritative backend. These are distinct record scopes, not competing copies of tenant state. CP-023 uses the same route/schema contract with explicit cluster authority, and an unavailable cluster request cannot silently become a node-local configuration write. No CP-019, data XFS or KMS dependency is introduced merely to inspect a package or configure static host installation settings.

Mode and development epoch are read-only host control metadata, not plugin settings or writable schema fields. Configuration previews, semantic callbacks and deferred apply requests on a development card bind the current mode epoch as well as their ordinary scope/schema/configuration generations. Changing mode invalidates prior execution grants; no field alias, dynamic option or console-generated form can enable unsigned policy or debugging. Existing node status exposes the effective verification policy so clients can label an unsigned development artifact accurately.

Namespace-owned product configuration, including key, backup, metadata and telemetry policy, also uses this schema engine. Its existing canonical product resource exposes descriptor/preview links and uses its documented mutation path; it does not acquire a second configuration database or a competing authority. The coverage manifest maps each configurable plugin/provider setting to its canonical resource and scope. Authorized namespace administrators/delegates configure those resources under the existing product-specific guards.

Independent `AuthenticationProvider` configurations use the same descriptor engine at `/v1/system/identity-providers/{provider_id}` or `/v1/tenants/{tenant_id}/identity-providers/{provider_id}` and their collection previews, with the canonical routes/actions defined by the administration plan. System administrators admit code and configure system realms; tenant administrators configure only approved implementations for their own realm. This configuration is never a bucket binding. Schemas cover issuer/realm, bounded endpoint/audience settings, credential references, assurance requirements and permitted claim-mapping inputs; returned claims cannot grant roles or permissions by themselves. Host-owned `/v1/auth` methods/challenges/callbacks/sessions remain broker interfaces, not provider-configurable route overrides.

Provider enable/disable, credential rotation and health/status use the same authorized lifecycle. Disable/removal revokes provider-bound sessions and fences refresh without requiring a healthy callback or adding historical change blockers. An external outage fails that authentication path and cannot select a local account with the same username. Built-in local node authentication remains available independently; product local-user verification reads CP-019 records, CP-023 provides their administration, and neither reconstructs tenant identity state from the node installation journal. M1 requires this local/interface/reference configuration foundation; full enterprise federation/MFA/STS adapters retain their future feature gates.

| Operation | Contract |
| --- | --- |
| `GET /v1/plugin-catalog/{package_id}/releases/{release_id}/config-schema` | Immutable release descriptor and schemas for approved catalogue readers, with digest and ETag; no tenant-specific values, choices, secrets or topology |
| `POST C/config-preview` | Non-persistent pre-creation form API: mode `describe`, `options` or `validate`, proposed admitted release/digest, and optional draft settings/field query. Returns the same scoped descriptor/defaults, bounded options or validation result for the authorized prospective context. Requires relevant create/configure rights and creates no installation, binding or draft resource |
| `GET P/config-schema` | Caller-scoped effective descriptor: pinned schema identity, field view/edit/reset rights, applicable parent ceilings, eligible capabilities, supported actions, policy generation and options links. Constraints may be narrowed by authority or hardware qualification, never widened beyond the package contract |
| `GET P/config` | Authorized configured values, resolved desired values, effective runtime values, per-field source, resource revision, desired/observed generation and rollout status. Sensitive values are omitted; permitted secret metadata reports only set/unset and authorized reference metadata |
| `POST P/config-options/{field_id}/queries` | Read-only paginated search for dynamic choices, accepting a bounded draft dependency set and returning stable value/label pairs, authorized availability/reason, cursor and options revision. POST keeps draft values out of URLs; it does not mutate configuration |
| `POST P/validate` | Existing validation action, extended for configuration: validate a draft/patch against the pinned schema and current authority, return field errors, warnings, effective preview and application impact. Preview does not apply settings or reserve an indefinite authorization |
| `PATCH P/config` | Apply typed partial changes with `If-Match`, pinned schema digest/version and idempotency key; revalidate, atomically persist desired generation and corresponding audit/event record in the host journal for local installations or installed product backend/outbox for product scope, then return convergence status or an operation ID |
| `GET P/status`, operation/event APIs | Report application progress, per-worker observed generation, restart/drain state, effective configuration and bounded failure reason through existing scoped status and reliable administrative events |

Existing create and parent-item PATCH APIs use the same configuration engine for configuration writes and activation. They cannot bypass these checks through a second path. A create request may submit initial configuration and validates the complete initial candidate before the installation/binding is committed. Parent PATCH can atomically change release/configuration/desired activation when appropriate; a package change is validated against the proposed pinned release, not the old schema. No new settings form requires direct console-to-plugin connectivity.

Disable, revoke, remove and necessary drain/cancel are core-authorized lifecycle actions and never depend on plugin configuration validation, dynamic choices or a healthy worker. They remain possible with a missing release, invalid stored settings or failed callbacks, subject only to the existing authority and safe drain/fence rules. A combined request that edits invalid settings may fail, but an independent teardown action remains available. Activation and configuration changes still require current validation; lifecycle teardown never gains a historical compatibility blocker.

The production console obtains the selected signed executable package from the marketplace and delivers it to authorized registered cards through the distribution contract. The PDK uses the same registered controller/channel and package API for iterative builds, including unsigned packages only while local development mode is active. Each card applies the active verification policy and checks the native ARM64 Linux artifact digest/layout, ABI/SDK compatibility, capabilities, quota and admitted privilege profile. A catalogue preview can display the release's static schema before installation. Dynamic callbacks use only a verified, system-admitted Rust executable release in a separate native preview worker under the existing prospective scope, process sandbox and CPU/memory/time/output budgets; they neither compile source nor install or activate a tenant/bucket binding as a side effect. Broker/RPC messages carry typed scoped context, not ambient host credentials or direct database/device access. The console then fetches descriptor and configuration, builds the form, lazily loads allowed choices, optionally previews validation, submits changes, and watches the accepted generation converge. Before a resource exists it uses the collection preview, so required dynamic choices and scoped constraints can be resolved before submitting a valid create request. The broker derives the prospective scope from the authorized parent, not a plugin-provided context; creation revalidates everything. The console shows immutable or unauthorized settings as read-only when view permission allows them. It shows units, valid range/step, requiredness, source/default and restart impact beside the control. Unsupported presentation hints fall back to a safe generic typed editor; unsupported required validation features disable editing with a clear reason. Console, CLI and generated clients use the same contracts.

The catalogue schema is generic package metadata. Effective descriptors/configuration/options are private scoped responses and cannot use a shared public cache. Cache keys bind tenant/namespace/resource, caller authorization generation, release/schema digest and relevant parent-policy generation. Authorization is checked before a cached result is returned; public catalogue metadata never embeds dynamic customer choices.

## 4 Partial changes, defaults and runtime application

`PATCH P/config` accepts a `changes` array with `set` or `unset` operations addressed by JSON Pointer in `path`. `set` includes a typed `value`; `unset` removes the local override. Reject duplicate/overlapping paths in one request, out-of-schema paths, protected fields and unsupported operations. Omitted fields remain unchanged, including fields hidden from the caller. Setting null means null only where permitted; it never means remove, reset or keep the old value. Secret fields follow the same explicit operations using scoped references, never a redacted placeholder as a value.

Resolve initial missing values from authorized scope templates and then the pinned package defaults, with explicit local values taking precedence. Materialize the resolved result and record the source and template generation. No default may contain a secret. A default is not automatically injected by a generic JSON Schema validator. `unset` explicitly resolves the current authorized template/default and materializes it, or leaves the value absent where optional; a missing required value fails validation. Parent template changes do not silently rewrite existing materialized settings. An explicit authorized update uses the same validation, revision, audit and rollout path. This is configuration templating, not shared customer state between namespaces.

The broker merges the partial changes with complete server-held state, applies field permissions and current ceilings, validates the complete candidate, and invokes the optional bounded semantic validator. Preview and ordinary semantic validation are side-effect-free: they do not change resources, test external credentials, start jobs or process customer content. Any offered connection test is a separate explicit, scoped and bounded operation. This allows a caller to edit one permitted field without reading or replacing other protected settings. The effective descriptor is a view for form generation; the private complete schema/state remains authoritative for whole-configuration validation. Resource references, quota generations, capability grants and dynamic-choice eligibility are checked again at commit, with reservations/fencing where required. A preview result cannot authorize a later stale write.

Validation errors identify stable code, field ID, JSON Pointer, schema digest, violated constraint and safe correction information. Do not echo credentials, foreign IDs or sensitive submitted values. A missing dynamic resolver returns an explicit unavailable result; the server does not accept an arbitrary choice as a fallback. New desired generations reach workers through the existing authenticated configuration channel. Prepare and validate before cutover; requests/jobs pin the effective configuration generation so an in-flight operation never mixes incompatible settings from two generations. Runtime hot reload and restart behavior obey the plugin's qualified contract.

Commit means desired state is durable, not that every worker has applied it. Report old effective and new desired generations separately during rollout or failure. Do not silently revert a committed desired configuration or claim a failed rollout succeeded. Retaining the running generation until a safe cutover is runtime coordination, not a promise to preserve historical decoders. A retry or operator reapplication is explicit and audited. New request admission uses the declared fail/hold behavior while generations differ; security revocation still fences immediately.

All changes retain the existing informational plugin-change warning without an additional approval click. Validation checks current configuration, runtime ABI, safety and authority, not historical data readability. Do not introduce compatibility scans, automatic migration, automatic rollback, old-plugin retention or historical dependency removal blockers. Creation-time encryption contract changes, including `none`, still require a new bucket and ordinary copy under the existing plan; a generic settings PATCH cannot bypass that rule.

## 5 Dynamic choices, secrets and security

Dynamic resolvers can supply permitted models, workflow targets, codecs, admitted hardware profiles or scoped secret-reference IDs. They receive authenticated context from the broker and only the declared, authorized dependency fields. They cannot choose their own tenant/namespace, enumerate another scope, acquire new credentials, read object contents or invoke S3 data processing merely because the console opened a form. Use existing host capabilities with bounded CPU, memory, query count, time and output. No direct TiKV access, raw RDMA capability or unbounded network call is exposed by the settings API.

Tenant-wide installation templates are scope-neutral. They cannot capture a namespace's secret handle, destination, object reference or other customer-owned resource and fan it out to other namespaces. Resolve namespace-owned references only in an explicitly authorized namespace selection or bucket binding, with an independent grant for every use. A tenant-installation callback can inspect admitted package-level settings but cannot enumerate namespace customer resources merely because the tenant contains those namespaces. System integration secrets remain system-scoped and never become an implicit tenant/bucket credential.

Choice responses are paginated and bound to scope, schema, dependency fingerprint and policy generation. Search text, counts, cursors and error messages have the same isolation rules. Validate selected IDs even when they are absent from the current page; an already configured value that is no longer eligible is displayed as unavailable without silently clearing it. Membership alone is not authorization. Apply rechecks live policy and resource eligibility, and runtime use rechecks/fences the relevant grants. A refreshed options revision is not itself a failure if the submitted choice is still authorized and valid.

Prefer references created through the existing system/namespace secret-reference APIs. Secret contents are write-only at those APIs; the plugin config holds only a scoped handle. The configuration broker verifies the caller may bind the reference and the plugin has the admitted use capability. Handles are not portable credentials. Secret replacement/rotation/revocation uses the secret lifecycle, and removing a reference requires an explicit permitted `unset` or a nullable clear as declared. No secret appears in a schema default, sample, GET response, validation diff, audit, error, trace, dynamic-choice dependency or browser cache. Field permissions govern whether even reference identity or set/unset status is visible.

Plugin-authored role hints do not grant system authority. Super administrators configure system providers; tenant administrators configure their installations; authorized namespace administrators/delegates configure namespace provider/product settings; bucket owners configure their bindings, all within independently enforced field actions and parent ceilings. Bucket controls cannot edit process arguments, host filesystem paths, network destinations or provider privileges unless the platform explicitly admits a typed, constrained capability for that setting. Mandatory core security, namespace isolation, retention and the future confidential owner's trust policy cannot become disable switches in a plugin form.

Treat schemas and descriptions as untrusted package input even after signature verification. Admission checks descriptor/schema bounds, supported keywords, required extensions, default/example validity, recursion/reference limits, bounded patterns and safe presentation. Resolve schema references only within the pinned admitted bundle or explicitly pinned platform schemas, with no runtime URL fetching. No plugin JavaScript, HTML, executable expressions or privileged embedded console page is accepted. Safe display and schema compilation occur in the management plane, outside the S3/RDMA data path. Workers use validated typed configuration cached by generation; no schema lookup or form validation occurs for every object or chunk.

## 6 Example descriptor and form

This illustrative processing plugin supports bucket settings. It is not a new required plugin or a claim about a particular model's parameters. The `schema_version` and schema digest belong to the immutable release descriptor outside this example's schema body, with production signatures or the explicit locally enabled development policy.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["batch_size", "threshold", "mode", "emit_metadata"],
  "properties": {
    "batch_size": {
      "type": "integer",
      "title": "Batch size",
      "description": "Maximum items processed in one batch.",
      "minimum": 1,
      "maximum": 4096,
      "multipleOf": 1,
      "default": 64
    },
    "threshold": {
      "type": "number",
      "title": "Confidence threshold",
      "minimum": 0,
      "maximum": 1,
      "multipleOf": 0.05,
      "default": 0.8
    },
    "mode": {
      "type": "string",
      "title": "Processing mode",
      "oneOf": [
        {"const": "fast", "title": "Fast"},
        {"const": "balanced", "title": "Balanced"},
        {"const": "thorough", "title": "Thorough"}
      ],
      "default": "balanced"
    },
    "emit_metadata": {
      "type": "boolean",
      "title": "Write extracted metadata",
      "default": true
    },
    "metadata_prefix": {
      "type": "string",
      "title": "Metadata field prefix",
      "minLength": 1,
      "maxLength": 32,
      "pattern": "^[a-z][a-z0-9_]*$"
    }
  },
  "allOf": [
    {
      "if": {"properties": {"emit_metadata": {"const": true}}, "required": ["emit_metadata"]},
      "then": {"required": ["metadata_prefix"]}
    }
  ]
}
```

The generated form presents a whole-number batch-size input from 1 to 4096; a decimal threshold from 0 to 1 in steps of 0.05; a three-choice mode selector; a metadata toggle; and a required prefix when that toggle is on. Initial configuration must supply a prefix or explicitly turn metadata output off. The admitted descriptor supplies stable field IDs, bucket scope, field actions, source/default information and application behavior. A tenant ceiling may narrow batch size to 128; the scoped API displays that effective ceiling and the server enforces it.

An example configuration update is:

```json
{
  "schema_version": "1",
  "schema_digest": "sha256:<pinned-schema-digest>",
  "changes": [
    {"op": "set", "path": "/batch_size", "value": 128},
    {"op": "set", "path": "/threshold", "value": 0.85},
    {"op": "set", "path": "/mode", "value": "fast"}
  ]
}
```

The request also carries `If-Match` and its idempotency key. A batch size of 3.5, threshold of 0.83, mode of `turbo` or an allocation beyond the effective tenant ceiling fails with a field-specific error, whether submitted by the console, CLI or a direct API caller.

## 7 Developer experience and delivery gates

The Rust-only plugin scaffold generates a minimal descriptor, schema, typed Rust configuration structure and valid/invalid fixtures. Authors normally edit one schema and supply Rust business logic; they implement no web server, custom settings page, authentication stack or option-pagination framework. One native ARM64 Linux Rust SDK/artifact contract covers isolated workers and qualified privileged platform providers; these differ in admitted permissions, not deployment target. Optional callbacks use generated typed Rust broker/RPC bindings and actual scoped contexts from the real developer runtime. Unit fixtures may test individual rules but do not qualify integration. No network resolver or callback is required for static settings. Ordinary author code forbids unsafe Rust; explicitly admitted platform adapters and audited SDK ABI shims may use narrow reviewed unsafe/FFI boundaries for vendor libraries under the package policy, without making C/C++ a tenant-plugin language. Rust and package signing do not replace the native worker's Linux process sandbox or resource limits.

Scaffolds pin the Rust toolchain and `Cargo.lock`; tooling builds and packages native ARM64 Linux executables off card. Static descriptors and callbacks share immutable package identity, source/build records, executable/dependency digests, target instruction baseline, ABI/SDK compatibility and privilege/sandbox profile. Production packages require admitted signatures. Locally enabled development mode permits unsigned iterative builds without automatic signing or a marketplace account; unsigned status remains explicit and grants no production trust. Both policies retain layout/digest, target, capability and resource checks. The card never invokes Cargo, a compiler or a package build hook while generating a form, installing a package, validating configuration or restarting a worker. Verification policy is independent of configuration semantic validation and the warning-only change rule.

Development uses the [real BF3/BF4 PDK](PLUGIN-DEVELOPMENT-ENVIRONMENT.md) on a dedicated drained card with disposable test data. Explicit authenticated SSH/fleet bootstrap installs the core before any nv-stx API can be used, followed by the ordinary local registration flow. The PDK acts as the single registered console controller and delivers iterative plugins through the same package, configuration and operation APIs as production. Only privileged local `sudo nv-stxctl development enable/disable` changes mode. Remote configuration, schema callbacks, CLI-over-console and Claude Code/MCP cannot set that security policy; status exposes mode/epoch read-only. Conditional `/dev/v1` operations use the existing authenticated channel, not a separate listener. Full remote core/plugin debugging, stacks/memory, traces and runtime analysis require explicit current-epoch grants. Core pause/crash may drop the console channel and leave configuration APIs unavailable. Existing authenticated SSH and discovered OS supervision provide inspection/restart within the already granted development scope, without repeated approval for routine recovery or reliance on the unavailable core API. Optional live core debugging uses ordinary on-demand tools and private IPC over SSH, with no resident nv-stx debug relay or additional public listener. Ordinary configuration outputs stay redacted, while separately authorized debug artifacts may include disposable test secrets.

During core outage, record authorized SSH/OS actions in the available OS audit and reconcile them into recovered host audit. Restart loses volatile debug context. After reconnect, revalidate node identity, binding, mode epoch and session authority, then inspect durable operation/configuration generations before retrying an uncertain preview or apply. Do not report missing API responses as success or reissue a committed mutation blindly. Normal artifact/configuration delivery resumes through the core channel; SSH recovery does not become another plugin installer.

First exercise the zero-plugin host configuration/package API, then install actual providers. Test exact numeric checks and static form preview against real node-administrator rights, followed by actual system/tenant/namespace/bucket permissions, scoped choices, test secret references and generation/restart behavior. The preview uses the same renderer contract as the future console. M1 integration acceptance requires real BF3/BF4 execution; unit tests or a VM do not replace it. SDK conformance identifies the field, constraint and fix. Mode disable fences stale sessions, callbacks, previews and queued changes; a preview accepted in development cannot authorize production apply. Production re-entry requires qualified artifacts, required sanitization, potentially exposed credential rotation and independent admission, not simply clearing the flag.

M0 freezes descriptor profile, supported schema keywords/formats, numeric representations, field action mapping, callback limits and route/error schemas, and proves static package/configuration APIs on the zero-plugin host. M1 delivers registration, schema/configuration/options/validation APIs, authoritative apply, CLI, reliable rollout events and local preview for all M1 plugin classes. Later packages implement the same contract at their own release stage. Production graphical console delivery remains later.

Required acceptance evidence includes:

1. Static, nested, enum, conditional and configless descriptors generate usable forms and typed Rust SDK/API/CLI operations, including explicit null/unset/default behavior and protected-field preservation. Pre-creation previews resolve required dynamic settings through an already admitted executable release without storing drafts or creating an installation/binding as a side effect; unavailable callbacks fail explicitly. Namespace provider/product settings reuse canonical authority.
2. Reject fractional integers, out-of-range values, unsupported choices and invalid steps; accept exact values such as 0.85 with a 0.05 quantum and offset 0.3 with base 0.1/step 0.2. Preserve large integers and exact decimals across SDK, browser, wire and server without rounding.
3. Test system/tenant/namespace/bucket view/edit/reset grants, dynamic-option pagination/search, foreign IDs, policy revocation and scoped cache reuse. Revalidate a formerly valid preview after permissions, quota or choices change. Tenant templates cannot reuse a namespace's secret/resource handle in another namespace.
4. Prove secret contents never reach descriptors, reads, previews, options, errors, audit, logs or form fixtures; malicious descriptions/references/regexes/unknown required extensions cannot execute or escape their management budget.
5. Exercise stale schema/ETag conflicts, idempotent retries, failover, partial worker application, safe drain/restart, create-only settings and reliable desired/observed generation reporting. Direct parent PATCH and create enforce identical rules.
6. Prove identity-provider configuration cannot cross realms, grant roles through claims, override authentication routes or require a bucket binding. Exercise disable/removal during refresh, unavailable identity services without username fallback, and continued built-in node-local access. Prove the zero-plugin host serves its authenticated package/configuration API and static descriptors without CP-023/019 or other CP providers; install through it, restart during local configuration commits, remove the last provider and fail metadata while host inventory/configuration/diagnostics remain usable. Missing dynamic dependencies fail explicitly and unavailable tenant data never appears as an empty result. Configuration-only plugins need no extra network service, inactive-worker schemas remain inspectable, and schema/choice work does not enter the per-object/RDMA path. Preserve raw/no-data-KMS administration, warning-only changes and the new-bucket encryption rule.
7. Build native ARM64 Linux Rust configuration examples and deploy them to a real BF3/BF4 through the same registered console/PDK channel, CLI and Claude Code/MCP path. Accept unsigned callbacks only after privileged local development enablement; reject them in production and reject remote mode changes, tampered digests, incompatible target/ABI/SDK or privilege profiles and source/`.crate` deployment in both modes. Verify schema/package identity, full callback/core debugging, traces, actual resource limits, expected channel loss, authorized SSH/OS inspection/restart, recovered audit and mode/journal reconciliation through preview/apply/restart. Discover the actual service profile and preserve existing session authority rather than inventing commands or requesting approval again for each routine recovery. A paused process or outstanding DMA is not safe to reclaim because a callback timeout expired. Test production re-entry and credential renewal/rotation after debug access. Configuration APIs remain usable with card-side compiler/build tools absent; static schema inspection never launches plugin code.

> **Source availability.** Some cited planning documents and operator tools were omitted from this source distribution. Their filenames are retained as plain text to preserve the original references.
