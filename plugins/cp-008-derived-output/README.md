# CP-008 derived output: behaviour specification

This is the specification an author (or an agent repairing the plugin from a fresh checkout) works from. It states
what CP-008 does today; every rule names the function or file that implements it and the tests that pin it. When code
and this text disagree, the disagreement is a defect to report: neither the code nor the scenario assertions are
changed to hide it.

CP-008 is a bucket plugin (`nv-stx-plugin.toml`, class `bucket-plugin`, `nvwk/1`) built only on the public SDK with
`#![forbid(unsafe_code)]`. For each committed object version it writes one deterministic JSON summary as a derived
output, under the destination grant the host names for the job.

## 1. Hooks and capabilities

| Hook | Function (`src/main.rs`) | Bundle | When it runs |
|---|---|---|---|
| `object.committed` | `derive_on_commit` | `observe` (optional) | after the PUT was acknowledged; its answer never changes that PUT |
| `job.requested` | `derive_on_request` | `observe` (optional) | an authorised reprocessing request for one pinned version; the same summary as `object.committed` |

Capabilities: `derived.create` (open, write and close the one output a job may write) and `source.read` (read the
committed version's bytes). No other host method is called.

## 2. One job, one output

`derive_on_commit`, in this order; any `Err` is an author error the host retries and then dead-letters, and it never
changes the acknowledged PUT:

0. The input selector: an event whose key is under `.nvstx-derived/` returns success at once, with no read and no
   output (see below).

1. The event must be delivered as a job (`ev.job()`), else `not delivered as a job: no derived output can be
   written`.
2. The job must name a destination grant (`ev.output_grant()`), else `the job names no destination grant`.
3. The event must name the committed version (`ev.version()`: its ordinal `seq` and kind), else `the event names no
   committed version: no per-version output key`.
4. The source bytes are read and hashed (section 3). A failed read writes nothing: a summary never lacks its hash.
5. The summary (section 4) is written as the job's one output: `begin_output(grant, key, "application/json", idem)`,
   one `write_output` of the whole summary, then `finish_output` with the summary's SHA-256. A host refusal at any of
   the three is the author error `output refused: <host code>`; the reason carries the host's code only, never object
   data (`refused`).

The output key is `.nvstx-derived/cp-008/<source key>/v<seq>.summary.json` (`output_key`): one key per version, so an
overwrite never replaces an older version's summary and two versions delivered out of order never collide.

CP-008 never triggers on its own outputs, for two separate reasons:

- **The kernel's derived-origin marker.** A derived publication's committed event carries the kernel's derived-origin
  marker (`Committed::is_derived`, `crates/nv-stx-object-io/src/pipeline/committed_event.rs`), which a client cannot
  forge, and the host never dispatches such an event (SEAM-16 INV-EXT-35). This is what keeps outputs from being
  delivered. The `.nvstx-derived/` prefix is not a security boundary: a client's own object under it is an ordinary
  client object, and the host delivers its event.
- **CP-008's input selector excludes the output prefix** (WP-D2-09 design). `derive_on_commit` (and so
  `derive_on_request`) first checks the event's key (`selected`): a key under `.nvstx-derived/`, a client's object
  included, is skipped with success, before step 1 below. Nothing is read and no output is opened, so a client object
  there never yields a nested `.nvstx-derived/cp-008/.nvstx-derived/…` summary. A reprocessing request (`job.requested`)
  naming such a key is skipped the same way. Tests:
  `unit_a_key_under_the_generated_prefix_is_skipped_with_no_read_and_no_output` (deny) and
  `unit_an_ordinary_key_is_selected` (allow).

The idempotency key passed to `begin_output` is the SHA-256 of the format name, a zero byte, the output key, a zero
byte and the summary bytes. A redelivery of the same version with the same bytes therefore asks for the same output
under the same idempotency key; another version (another `seq`, so another output key) or other bytes never shares it.
How the host deduplicates on that key is the host's contract, not CP-008's.

The host, not CP-008, publishes the output through its `PublicationSink`, rechecking the grant, authority, locks,
retention, quota and the job fence. Storage's test `s3_9_cp008_stages_its_summary_under_the_jobs_grant`
(`services/nv-stx-storage/src/exec/committed_feed/tests.rs`) runs this worker for real.

## 3. Source hash and key scan

`source_sha256` reads the committed version the event names through its Source handle, sequentially from offset 0 in
chunks of at most `READ_MAX_LEN` (SDK `host::READ_MAX_LEN`) until the host reports end of file.

- No Source handle (the binding lacks `source.read`): `no source handle: the summary's sha256 needs source.read`.
- A refused read: `source read refused: <host code>`.
- A chunk of no bytes before the end: `source read made no progress before the end`.
- A total length other than the event's size: `source read ended at another length than the event's`.

When the event's size is at most 1 MiB (`KEYS_SCAN_MAX`), the same bytes are kept for the key scan; a larger source
gets no key members. `top_level_keys` lists the keys of the source only when it is exactly one JSON object (RFC 8259,
whitespace around it allowed), in document order with escapes decoded; any other value, invalid JSON, invalid UTF-8,
a lone surrogate in a string or nesting deeper than 64 gives no key members. `bounded_keys` then sorts the keys by
UTF-16 code units (the order RFC 8785 sorts member names in), removes duplicates, leaves out keys longer than 128 UTF-8
bytes and keeps at most 32; `top_level_keys_truncated` is `true` exactly when something was left out.

## 4. The summary

`summary` writes RFC 8785 (JCS) canonical JSON: members sorted by name, no insignificant whitespace, strings escaped as
JCS does (`push_string`: `"` and `\` escaped, `\b \t \n \f \r`, other C0 controls as `\u00xx` in lower-case hex,
everything else as itself), integers as decimal.

| Member | Value | Present |
|---|---|---|
| `bucket` | the bucket as the event names it | always |
| `content_type` | the committed version's content type | always |
| `format` | `cp-008.summary.v4` | always |
| `key` | the source key | always |
| `schema_version` | the version's user metadata `schema-version` | only when that metadata is present |
| `sha256` | the source bytes' SHA-256, lower-case hex | always |
| `size` | the source length in bytes | always |
| `top_level_keys` | the bounded key list (section 3) | only for a listable JSON object source |
| `top_level_keys_truncated` | `true` or `false` | with `top_level_keys` |
| `version_kind` | `null` or `versioned` | always |
| `version_seq` | the version's place in its key's version order | always |

The golden pair `tests/golden/source-v4.json` and `tests/golden/summary-v4.json` pins the exact bytes
(`unit_summary_matches_the_golden_output`; the golden hash was computed by `sha256sum`, not by this code). Other unit
tests: `unit_summary_without_a_schema_version`, `unit_top_level_keys_of_an_object`,
`unit_no_keys_for_anything_but_one_json_object`, `unit_key_list_is_bounded_and_sorted_as_jcs_sorts`,
`unit_sha256_is_lower_case_hex`, `unit_strings_are_escaped_as_jcs_does`,
`unit_output_key_is_per_version_under_the_generated_prefix`, `unit_without_a_job_writes_nothing`.

Several members are assigned by the server, not by the client: `bucket` (on storage's bed the bucket ID's lower-case
hex text, per the storage test above) and `version_seq`. Two runs on fresh buckets therefore produce summaries that
differ in those members even when everything else matches; the agent-loop repeatability rule
(`tests/scenarios/ext/dev2-agent-loop/README.md`) compares such members by count and order, never by value.

## 5. Evidence boundary

The unit tests in `src/main.rs` exercise CP-008's own logic with `CommittedEvent::new` only; they are never host,
integration or card evidence. The storage test above is the host evidence; the card-level checks of this
specification are the scenarios under `tests/scenarios/ext/` (the agent-loop set: `dev2-agent-loop`).
