# CP-007 multi-hook metadata validator: behaviour specification

This is the specification an author (or an agent repairing the plugin from a fresh checkout) works from. It states
what CP-007 does today; every rule names the function or file that implements it and the unit tests that pin it.
When code and this text disagree, the disagreement is a defect to report: neither the code nor the scenario
assertions are changed to hide it.

CP-007 is a bucket plugin (`nv-stx-plugin.toml`, class `bucket-plugin`, `nvwk/1`) built only on the public SDK
(`nv-stx-plugin-sdk`, `nv-stx-plugin-sdk-macros`) with `#![forbid(unsafe_code)]`. It sees request metadata and, for
`put.inspect`, the first window of the body; it never sees anything else.

## 1. Hooks and bundles

| Hook | Function (`src/main.rs`) | Bundle | Required | What it answers |
|---|---|---|---|---|
| `put.admit` | `validate_metadata` | `core` | yes | Continue, Deny with a declared code, or Indeterminate |
| `object.pre-publish` | `confirm_and_version` | `core` | yes | publish with the `schema-version` proposal, Deny, or Indeterminate |
| `head.admit` | `hide_embargoed` | `core` | yes | Continue or Restrict, never Deny |
| `get.admit` | `deny_unversioned_read` | `deny-read` | no | Continue or Deny |
| `put.inspect` | `inspect_records` | `inspect-body` | no | Continue, Deny, or Indeterminate |
| `object.committed` | `audit` | `observe-committed` | no | always acknowledges (an observer never vetoes) |

`Continue` means "no additional veto"; it never grants anything. Indeterminate blocks publication exactly as a Deny
does, because the required gates' failure policy is `deny` (`Verdict::Unsupported` doc). A Deny on a required gate
refuses the S3 request with `EXT_HOOK_DENIED`, which the S3 client sees as `AccessDenied` (HTTP 403), and an
Indeterminate renders the same `AccessDenied` 403 (`gate_indeterminate`, `schemas/errors/s3-mapping.v1.toml`); the plugin's
own declared code reaches only the operator's own-scope results, never the S3 wire (`nv-stx-plugin.toml` `[[errors]]`
comment; `tests/scenarios/ext/receipts-required-gates/` shows the 403).

Capabilities requested (`nv-stx-plugin.toml`): `log.emit`, `metric.emit` (for `object.committed`) and
`state.private` (correlated state, section 5). No other host method is called.

## 2. The metadata schema

`src/schema.rs` `DEFAULT`, checked by `schema::check` in schema order; the first violation is reported, so the same
metadata always gives the same reason. Keys are S3 user-metadata names (lower case, without `x-amz-meta-`).

| Key | Required | Type | Violation text |
|---|---|---|---|
| `dataset-id` | yes | any non-empty text | `dataset-id: required`, `dataset-id: must not be empty` |
| `classification` | yes | exactly one of `public`, `internal`, `restricted` (case-sensitive) | `classification: required`, `classification: must be one of public, internal, restricted` |
| `record-count` | no | ASCII digits only, no sign or space, fits in a `u64` | `record-count: must be a non-negative decimal integer` |

Keys the schema does not name are allowed (subject to `mode`, section 3). A reason is always `<key>: <constraint>`:
it never carries a metadata value or a client key the schema does not declare (`schema::Violation`; tests
`unit_put_admit_deny_*`, `unit_settings_choose_the_mode_and_the_field_bound`).

## 3. Binding settings

`Settings` (`src/main.rs`, `#[config]`; the generated schema is pinned by `unit_settings_schema_is_the_declared_subset`).
Every setting is optional; `{}` keeps the defaults. Settings the worker cannot read (an unknown member, a value outside
its bound or enum, a decimal off its step or not in canonical form, or a JSON number where a decimal string is
required) make every gate answer Indeterminate with `the binding's settings cannot be read` (fail closed), never a
default.

| Setting | Values | Default | Effect |
|---|---|---|---|
| `mode` | `strict`, `lenient` | `lenient` | `strict`: an undeclared user-metadata key (or body-record field) is unsupported content: Indeterminate |
| `max_fields` | integer 1..=64 | no bound | more user-metadata fields than this: Deny `metadata.fields` |
| `min_valid_ratio` | decimal string `"0"`..`"1"`, step `"0.05"` | none | fewer declared fields than this share of all fields: Deny `metadata.share` |
| `max_record_bytes` | integer 1..=16384 | 16384 | a body record longer than this: Deny `record.length` |
| `max_inspect_bytes` | integer 1..=1048576 | the whole window | a body longer than this: Indeterminate |

## 4. The metadata verdict (`put.admit` and `object.pre-publish`)

`judge` decides, in this order, stopping at the first rule that applies:

1. settings unreadable: Indeterminate (section 3);
2. more keys than `max_fields`: Deny `metadata.fields`, reason `user metadata: at most <max> fields`;
3. the schema (section 2): Deny `metadata.schema` with the violation;
4. `strict` and any key the schema does not declare: Indeterminate, `user metadata: a key the schema does not declare
   (strict mode)`;
5. `min_valid_ratio` not met: Deny `metadata.share`, reason `user metadata: fewer than <ratio> of the fields are
   declared by the schema`;
6. otherwise the metadata conforms.

The share is exact (`meets`): `declared * 10^scale >= mantissa * total` in integers, never a binary float, so 17 of 20
meets `0.85` and 16 of 20 does not; an object with no user metadata meets every share; arithmetic that cannot place
the share fails closed (not met). Tests: `unit_settings_min_valid_ratio_is_an_exact_share`.

`put.admit` (`validate_metadata`): a conforming PUT records its admission (section 5) and continues; Deny and
Indeterminate are answered as judged.

`object.pre-publish` (`confirm_and_version`) runs on the exact candidate. First it compares the candidate with the
admission record (section 5); then it judges the candidate's own metadata again with the same rules. A conforming
candidate publishes with the metadata proposal `schema-version` = `1` (`schema::SCHEMA_VERSION`); the kernel rechecks
the proposal and stores it as `x-nvstx-plugin-<binding>-schema-version`. Tests: `unit_pre_publish_*`.

## 5. Correlated state (the request's admission record)

`put.admit` stores what it admitted under the request's correlation key, and the same request's `object.pre-publish`
reads it (`record_admission`, `admitted`, `src/state.rs`).

- The record is format byte `1`, then each admitted `(key, value)` pair in ascending key order, each part a big-endian
  `u16` length followed by its bytes (`state::encode`). A part longer than `u16::MAX` cannot be recorded: `put.admit`
  answers Indeterminate (`user metadata: a field is too long to record`), `pre-publish` Indeterminate (`user metadata:
  a field is too long to compare`).
- `put.admit` writes with compare-and-exchange from "absent"; when the key already holds a version (a retried
  `put.admit` of the same request) it replaces that record once, at the version the host reported.
- `pre-publish` compares the stored record with the candidate's own encoding (`state::compare`):

| Stored record | Answer |
|---|---|
| none (no correlation key, no earlier `put.admit` of this request, a multipart completion, another host) | the candidate is judged on its own |
| byte-identical to the candidate's | the candidate is judged on its own |
| format `1` but different | Indeterminate, `user metadata: the candidate is not what put.admit admitted` |
| another format byte | Indeterminate, `the request's admission record is of an unknown format` |
| the read fails for another reason | Indeterminate, `the request's admission record could not be read` |

- A host that keeps no request context answers `EXT_UNSUPPORTED`, `EXT_CAPABILITY_DENIED` or `no_invocation`
  (`state::no_context`). CP-007 then runs without correlated state, and the worker process makes no further state call
  for its lifetime (`state::known_absent`): the platform ends a worker at its third call outside its allowlist. Any
  other state-write failure fails `put.admit` closed (Indeterminate, `the admission could not be recorded for the
  pre-publish gate`).

## 6. Body inspection (`put.inspect`, optional `inspect-body`)

`inspect_records` and `src/records.rs` `judge`. The gate is shown the body's first window only.

1. Settings unreadable: Indeterminate.
2. The window does not start at offset 0 or does not end the object: Indeterminate, `body: longer than the one window
   inspected (incomplete coverage)`. A body longer than `max_inspect_bytes` (capped at 1 MiB): Indeterminate, `body:
   longer than max_inspect_bytes (<max>; incomplete coverage)`. The gate never gives a clean verdict over bytes it was
   not shown, in either mode.
3. Records are the body's lines split on `\n`; empty lines are skipped and are not records, but they count in the
   1-based line number `n` a reason names.
4. Per record, in order: longer than `max_record_bytes`: Deny `record.length`, `body record <n>: longer than
   max_record_bytes (<m>)`; not UTF-8 or not a flat JSON object: Deny `record.schema`; its fields fail the schema of
   section 2 (`record-count` as a JSON integer, the others as JSON strings): Deny `record.schema`, `body record <n>:
   <violation>`; in `strict` mode a field the schema does not declare: Indeterminate.
5. When the PUT's user metadata declares a `record-count` that parses as a `u64` and it differs from the number of
   records: Deny `record.count`, `record-count: the body holds another number of records`.

## 7. HEAD and GET

- `head.admit` (`hide_embargoed`): user metadata `embargo` exactly `true` restricts the HEAD (`the version is
  embargoed`); any other value or none continues. It never denies.
- `get.admit` (`deny_unversioned_read`, optional `deny-read`): a GET is admitted only when the version's stored
  metadata carries `x-nvstx-plugin-dev-schema-version` exactly `1`. Absent: Deny `object.unversioned`, `<name>:
  required`; another value: Deny `object.unversioned`, `<name>: must be 1`. The client's own unprefixed
  `schema-version` does not count. The prefix is fixed to the binding label `dev` (storage's development bed), because
  the SDK does not tell a worker its binding label (`schema::STORED_SCHEMA_VERSION_NAME`).

## 8. Committed-object audit (`object.committed`, optional `observe-committed`)

`audit` checks a committed object's user metadata against the schema of section 2 only (not the binding settings),
adds 1 to the counter `objects_conforming` or `objects_nonconforming`, and for a nonconforming object writes one Warn
log line with the fixed message `cp-007: a committed object's metadata does not match the schema` and the field
`violation` (`<key>: <constraint>`), never the object's key, bucket or a value. It always acknowledges; a refused
metric or log call is ignored. Tests: `unit_object_committed_*`.

## 9. Declared error codes

| Code | Kind | Raised by |
|---|---|---|
| `metadata.schema` | `validation_failed` | sections 2 and 4 |
| `metadata.fields` | `limit_exceeded` | `max_fields` |
| `metadata.share` | `validation_failed` | `min_valid_ratio` |
| `record.schema` | `validation_failed` | section 6 |
| `record.length` | `limit_exceeded` | `max_record_bytes` |
| `record.count` | `validation_failed` | section 6 rule 5 |
| `object.unversioned` | `validation_failed` | `get.admit` |

## 10. Evidence boundary

The unit tests in `src/main.rs`, `src/schema.rs`, `src/records.rs` and `src/state.rs` exercise the decision logic
with SDK-built contexts only; they are never host, integration or card evidence. The card-level checks of this
specification are the scenarios under `tests/scenarios/ext/` (the agent-loop set: `dev2-agent-loop`).
