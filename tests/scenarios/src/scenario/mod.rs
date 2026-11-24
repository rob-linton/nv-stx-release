//! `scenario.toml` v1 and its driver (WP-D1-09 task 1; PDE §4 L85, §6 L129; per SEAM-01 §3.19-§3.20).
//!
//! A scenario lives at `tests/scenarios/<seam-code>/<scenario>/scenario.toml` (per SEAM-01 §3.19), for example
//! `tests/scenarios/s3/put-get-head-delete/scenario.toml` for SEAM-07 (code S3):
//!
//! ```toml
//! schema  = "nv-stx.scenario.v1"
//! code    = "s3"                       # the seam code, lower case: the parent directory's parent
//! name    = "put-get-head-delete"      # the parent directory
//! seed    = 20261109
//! purpose = "what the scenario shows"
//!
//! [health]
//! probes = ["s3-endpoint-reachable"]   # run before and after the steps
//!
//! [[step]]
//! op   = "put"                         # put | get | head | list | delete
//! key  = "scenarios/s3/object-1"       # for `list`, the prefix
//! size = 1048576                       # put only, and required there
//!
//! [[step]]
//! op     = "get"
//! key    = "scenarios/s3/object-1"
//! expect = { status = 200, body = "same-as-put" }
//! ```
//!
//! Every table refuses unknown fields; a missing or other `schema` is refused before anything else is read, so a later
//! version is never half-read as this one. [`Scenario::load`] also refuses a file whose `code` and `name` are not its
//! two directory names. Object bytes are a pure function of `seed` and `key` ([`object_index`]), so a GET is checked
//! against the PUT without keeping its body. `expect` is optional: the status defaults to the op's S3 success status
//! ([`Op::default_status`]).
//!
//! Optional, additive (WP-D3-01 task 3; a file without them parses and runs as before):
//!
//! ```toml
//! [[actor]]
//! name = "a"                           # a slug; each actor is bound to its own endpoint and credentials at run time
//!
//! [[step]]
//! actor = "a"                          # required on every step iff [[actor]] is declared
//! via   = "b"                          # the actor whose endpoint (address, SNI/Host, bucket) carries the request;
//!                                      # default the step's own actor; the credentials stay the step actor's
//! id    = "a-cross"                    # a slug, unique; the step's assertion ID (default `step-<n>-<op>`)
//! op    = "get"
//! key   = "k"
//! expect   = { status = 403 }          # a negative step needs an explicit status that is not 2xx
//! negative = { paired_positive = "a-own", pairing = "denied-vs-permitted-same-fixture",
//!              guard = "InvalidAccessKeyId",
//!              falsified_by = "known-invalid" }   # or "deliberate-omission"; the pair is an earlier positive step's id
//! ```
//!
//! `pairing` may also be `"expired-or-revoked-vs-valid"` (S3.11): the request under an expired, revoked or fenced
//! session or grant, paired with the same request under a valid one.
//!
//! With actors declared, an object's bytes are a function of `seed`, actor and key ([`object_index_for`]): the same key
//! put by two actors has different bytes, and `same-as-put` names the latest earlier put of that key by the same actor.
//!
//! Management steps, optional and additive (S2.9 part A): a step with `op = "mgmt"` sends one HTTPS request to a `/v1`
//! route of the management endpoint bound to its actor at run time, beside the S3 steps:
//!
//! ```toml
//! [[step]]
//! id              = "install"
//! op              = "mgmt"
//! method          = "POST"                 # GET | POST | PUT | PATCH | DELETE
//! path            = "/v1/tenants/{tenant}/plugin-installations"   # `/v1/...`; `{name}` is a placeholder
//! body            = { plugin = "{plugin}" }  # optional; a table, sent as JSON; its string values may hold placeholders
//!                                          # (a value exactly "{json:<name>}" is `<name>`'s value parsed as JSON)
//! idempotency_key = "install-{plugin}"     # optional; sent as `Idempotency-Key`
//! if_match        = '"{version}"'          # optional; sent as `If-Match`
//! expect          = { status = 201, json = { "/plugin" = "{plugin}" } }
//! save            = { installation = "/id" }   # the answer's value at that JSON Pointer becomes `{installation}`
//! ```
//!
//! A `mgmt` path is a `/v1/...` route or, in the development class only, a `/dev/v1/...` route of the PDK console's
//! development API ([`DEV_API_PREFIX`]; S3.11, the agent-loop guard variants): the run binds that actor's management
//! endpoint to the console, never to a card. Tier B refuses `/dev/` paths ([`tier_b_path_refusal`]).
//!
//! A `mgmt` step names `method`, `path` and `expect.status` (there is no default status), and never `key`, `size`,
//! `via` or `body = "same-as-put"`; the mgmt fields are refused on an S3 step. A placeholder is `{name}`, `name` 1-64
//! of `[a-z0-9_]`; a `{` always opens one. Its value comes from `--var name=value` or an earlier step's `save`; a value
//! filled into `path` is percent-encoded outside the URI unreserved characters. `expect` adds, for `mgmt` only, `code`
//! (the problem document's `code`), `pointer` (a JSON Pointer the problem's `field_errors[].pointer` must name) and
//! `json` (JSON Pointer -> the expected value, a string compared with a string there, or with the JSON text of a number
//! or boolean). A negative `mgmt` step's `guard` is the problem's `code`, and it names no `expect.code` and no `save`.
//!
//! A `mgmt` step's `precondition`, optional and additive (S3.3): what the bed must show before the scenario can say
//! anything about the product, judged only once the step's `expect` held:
//!
//! ```toml
//! precondition = { json   = { "/effective_state" = "active" },        # 1 or more, the `expect.json` rules
//!                  reason = "binding not active",                     # why a mismatch is a setup problem
//!                  absent = "effective_state absent: an older server" }   # optional; default `reason`
//! ```
//!
//! `precondition` is for positive `mgmt` steps only (refused on every other op and on a negative step). `json` names
//! at least one JSON Pointer -> the required value (placeholders allowed), matched as `expect.json` is. `reason` and
//! `absent` are 1-[`MAX_REASON_BYTES`] printable ASCII bytes, taken as written (no placeholders). A value that is not
//! the required one ends the run as `HarnessFailure` with `reason`; a pointer that is absent (or not a string, number or
//! boolean) ends it with `absent`, else `reason`. An absent pointer never counts as the required value. See [`run`].
//!
//! `precondition.missing = { status = 503, detail_code = "EXT_PROVIDER_MISSING" }`, optional (S3.11): the refusal a
//! route answers when the fixture is not there at all, so the step never reaches its `expect`. It is judged first: an
//! answer with exactly that status and that problem `detail_code` ends the run as `HarnessFailure` with `reason`;
//! any other answer is judged as before, so another refusal at the same status stays a product failure. `status` is
//! a 4xx or 5xx other than `expect.status`; `detail_code` is 1-64 of `[A-Za-z0-9_]`.
//!
//! Writer-lock and wait steps, optional and additive (S5.12; SEAM-06 §3.7, the S3 extension operations 58-62):
//!
//! ```toml
//! [[step]]
//! actor            = "a"
//! id               = "a-acquire"
//! op               = "lock"
//! lock             = "acquire"             # acquire | heartbeat | release | reconcile | break
//! key              = "k"                   # POST /{bucket}/{key}?x-nv-stx-lock-<lock>
//! lock_token       = "{a_token}"           # optional; the signed `x-nv-stx-lock-token`
//! expected_counter = "{a_counter}"         # optional; the signed `x-nv-stx-lock-expected-counter`
//! reason           = "operator break"      # optional; the signed `x-nv-stx-lock-reason`
//! save             = { a_token = "LockToken", a_counter = "FencingCounter" }   # <WriterLockResult> element names
//!
//! [[step]]
//! op = "wait"
//! ms = 61000                               # 1..=600000; sends nothing and asserts nothing
//! ```
//!
//! A `lock` step names `lock` and `key`; its status defaults to 200. `lock_token`, `expected_counter` and `reason` are
//! 1 or more printable ASCII bytes with placeholders (the `mgmt` rules), each sent as its signed `x-nv-stx-lock-*`
//! header; whether the operation accepts the header is the server's to judge, so a scenario may send one to show its
//! refusal. `lock_token` is also allowed on `put` (the whole PutObject's token); the other lock fields are refused on
//! every op but `lock`. A `lock` step's `save` maps a placeholder to an element of the answer's `<WriterLockResult>`
//! (1-64 of `[A-Za-z0-9]`, a letter first), read from a 2xx answer only; a negative `lock` step saves nothing. A `wait`
//! step names `ms` and may name its `actor` (whose pause it is), and nothing else; it is neither an assertion nor a
//! request, and needs no `actor` when `[[actor]]` is declared. A negative `put` wrote nothing, so `same-as-put` never
//! names one.
//!
//! Multipart steps, optional and additive (S5.12 slice 2; SEAM-07 §3.15):
//!
//! ```toml
//! [[step]]
//! op         = "mpu-create"                # POST /{bucket}/{key}?uploads
//! key        = "k"
//! lock_token = "{a_token}"                 # optional, as on a put
//! save       = { a_upload = "UploadId" }   # <InitiateMultipartUploadResult> element names
//!
//! [[step]]
//! op          = "mpu-part"                 # PUT /{bucket}/{key}?partNumber=<n>&uploadId=<id>
//! key         = "k"
//! upload_id   = "{a_upload}"
//! part_number = 1                          # 1..=10000
//! size        = 12288                      # the part's seeded bytes (seed, actor, key, part number)
//! save        = { a_etag1 = "ETag" }       # the answer's ETag header, the only thing an mpu-part saves
//!
//! [[step]]
//! op        = "mpu-complete"               # POST /{bucket}/{key}?uploadId=<id>, body <CompleteMultipartUpload>
//! key       = "k"
//! upload_id = "{a_upload}"
//! parts     = ["{a_etag1}"]                # parts 1..=n in this order, each its ETag
//!
//! [[step]]
//! op        = "mpu-abort"                  # DELETE /{bucket}/{key}?uploadId=<id>; status defaults to 204
//! key       = "k"
//! upload_id = "{a_upload}"
//! ```
//!
//! Every `mpu-*` step names `key` and may name `lock_token` (sent as on a put, signed); its status defaults to 200
//! (`mpu-abort` 204). `upload_id` is required on `mpu-part`, `mpu-complete` and `mpu-abort` and refused elsewhere;
//! `part_number` and `size` on `mpu-part` only (`size` also on `put`); `parts` on `mpu-complete` only. `upload_id` and
//! each `parts` entry are 1-1,024 printable ASCII bytes with placeholders, checked again once filled. `save` on
//! `mpu-create` reads an `<InitiateMultipartUploadResult>` element and on `mpu-part` only the `ETag` header, from a
//! 2xx answer (a negative step saves nothing). A part's bytes are a function of seed, actor, key and part number
//! ([`part_index_for`]), never a whole PUT's. A positive `mpu-complete` publishes other bytes, so `same-as-put` never
//! names a put that a positive `mpu-complete` of the key by the same actor follows.
//!
//! `unsigned_headers = ["x-nv-stx-lock-token"]`, optional on every S3 step and refused on the others: the named headers,
//! which must be `x-nv-stx-*` headers the step itself sends ([`UNSIGNED_PREFIX`]; any other name is refused, so no
//! step can leave `host`, an `x-amz-*` header or any other signing input unsigned), are sent with their values but left
//! out of SigV4's `SignedHeaders`: an INV-S3-25 refusal test (SEAM-07: an unsigned `x-nv-stx-*` header refuses the
//! request before any lookup).
//!
//! User metadata on a `put`, optional and additive (S3.3; a file without it parses and runs as before):
//!
//! ```toml
//! [[step]]
//! op   = "put"
//! key  = "k"
//! size = 1024
//! meta = { dataset-id = "ds-7", classification = "internal", record-count = "42" }
//! ```
//!
//! `meta` is for `put` steps only (a negative `put` included) and is refused on every other op. A key is 1-64 of
//! `[a-z0-9-]` ([`valid_meta_key`]; lower case, as S3 stores user-metadata names); a value is a TOML string of 1 to
//! [`MAX_META_VALUE_BYTES`] printable ASCII bytes, with placeholders (the `mgmt` rules); the keys and values together
//! are at most [`MAX_META_TOTAL_BYTES`] bytes (S3's 2 KiB user-metadata limit). The limits are checked as written and
//! again once the placeholders are filled. Each entry is sent as the header `x-amz-meta-<key>` ([`meta_header`]), in
//! SigV4's `SignedHeaders`; the PUT's bytes are unchanged (still a function of seed, actor and key). `steps.json.raw`
//! records the key names only (its `meta`), never a value: another scenario's values may be sensitive.
//!
//! `expect.retry_after = true | false`, optional on every S3 step (`lock` and `put` included) and refused on `mgmt`:
//! the answer must carry a `Retry-After` header (`true`) or none (`false`). It tells two refusals with the same status
//! and `<Code>` apart where the renderer sends `Retry-After` for one kind only.
//!
//! The tier-B driver class, optional and additive (WP-D4-02 task 3; MVP §18 L1289; DEV-4 §1.2 tier B: public
//! interfaces only, physical and OS-level faults only, no failpoints and no `/dev/v1`):
//!
//! ```toml
//! class = "tier-b"                             # top level; absent = the development class, as before
//!
//! [[step]]
//! id                = "stop-storage"
//! op                = "fault"                  # tier-b only
//! controller        = "os-service"             # pdu-outlet | switch-port | haproxy-process | os-service
//! target            = "nv-stx-storage.service" # a name the lab fault controller maps, never an address
//! action            = "stop"                   # pdu-outlet off|on, switch-port down|up, the others stop|start
//! positive_precheck = { step = "get-before", state = "running" }
//! ```
//!
//! With `class = "tier-b"`, [`Scenario::parse`] also refuses ([`Scenario::tier_b_errors`]): a `mgmt` path under
//! `/dev/` (the development API, `/dev/v1`) or `/local/` (the root-only admin socket's routes), whatever the generic
//! `/v1/` rule says; a `mgmt` path segment `faults` or naming a failpoint, and a `mgmt` body key or string value that
//! names one ([`failpoint_like`]: a `<seam-code>.<step>.<point>` name, SEAM-17 §3.18.6, or anything containing
//! `failpoint`). Every other step kind is public S3 (`put`, `get`, `head`, `list`, `delete`, `lock`, the SEAM-07
//! extension operations), the management API's `/v1` (`mgmt`) or a pause (`wait`); an unknown op or field is refused
//! by every class. A `fault` step outside `class = "tier-b"` is refused: its contract (an external lab controller,
//! never the product) is the tier-B class's, and a development scenario arms faults through `/dev/v1` instead.
//!
//! A tier-B scenario may also run `nv-stxctl` (MASTER_PLAN §9.8.10 WP-D4-02 task 3; XO ruling, 17 November 2026):
//!
//! ```toml
//! [[step]]
//! id     = "readiness-after"               # optional
//! op     = "ctl"                           # tier-b only
//! ctl    = ["node", "show", "{node}"]      # an allowlisted command's words, then its arguments
//! expect = { exit = 0 }                    # optional; default 0 (SEAM-20 §3.26 exit codes, never 2)
//! ```
//!
//! A `ctl` step's leading words must be exactly one command of the reviewed allowlist [`ctl::ALLOWED`] (node,
//! cluster and S3 commands only; never a console, local-socket, offline, development or local-admin command, nor
//! `api call`/`api get`, which take an arbitrary route). Its arguments may hold placeholders and are refused when they
//! select nv-stxctl's target, transport, session or output (`--profile`, `--endpoint`, `--ca-file`, `--socket`, …:
//! those are bound at run time only), carry or prompt for a secret, or name a development or local-admin family, a
//! `/dev/` or `/local/` route, fault arming or a failpoint ([`ctl::arg_refusal`]). A `ctl` step names `ctl` and may
//! name `id` and `expect.exit`, nothing else (no `actor`: it runs under the run's nv-stxctl binding, and no
//! `negative`). It is a positive assertion. Its run rules are [`ctl`]'s module docs.
//!
//! ctl S3 commands, optional and additive (S2.19 slice 15 (iii), XO ruling (D) of 22 November 2026): a ctl step whose
//! command is S3-served (`grant …` and `s3 …`, [`ctl::is_s3_command`]) may also name
//!
//! ```toml
//! [[step]]
//! id       = "n-show"
//! op       = "ctl"
//! actor    = "n"                         # signs with n's credentials (the --actor binding's 0600 file)
//! via      = "a"                         # over a's endpoint (address, SNI); default the actor's own
//! ctl      = ["s3", "identity-mappings", "show", "--subject", "{subject}"]
//! expect   = { exit = 4 }
//! negative = { paired_positive = "a-show", pairing = "denied-vs-permitted-same-fixture",
//!              guard = "AccessDenied", falsified_by = "known-invalid" }
//!
//! [[step]]
//! op     = "ctl"
//! actor  = "a"
//! ctl    = ["grant", "create", "--bucket", "{bucket_a}", "--release", "{release}"]
//! save   = { a_grant = "stdout" }        # the whole stdout, one token (the grant ID)
//! expect = { stdout = ["gt_"] }          # line prefixes stdout holds, in order
//! ```
//!
//! With `actor`, the driver passes nv-stxctl the S3 connection the actor's `--actor` binding names: `--endpoint
//! <address of the via actor> --sni <its SNI> --ca <the run's --ca file> --credentials <the actor's 0600 creds
//! file>`, after the run's `--nvstxctl-arg`s and before the step's own arguments (none of which may name them). A
//! negative step's guard is the S3 `<Code>` nv-stxctl's one refusal line on stderr names (else its
//! `x-nv-stx-error-code`); it needs an explicit refusal `expect.exit` (not 0, 2, 9 or 13). `save` and `expect.stdout`
//! are for positive steps expecting exit 0. Neither stdout, stderr nor a filled value is ever recorded: the record
//! holds the guard it observed and the names a `save` set. Run rules: [`ctl`]'s module docs.
//!
//! A `fault` step names `controller`, `target`, `action` and `positive_precheck`, and may name its `id`; nothing else
//! (no `actor`: a fault acts on the lab, not as a party). `target` is 1-128 of `[A-Za-z0-9._@/+-]`, an alphanumeric
//! first, no `..` segment and no segment that is an IPv4 address ([`valid_target`]): it can never be read as an
//! option by the controller. `positive_precheck.step` is the `id` of an earlier positive step that is an assertion
//! (not `wait`, `fault` or negative): the run record's `fault_injection.positive_precheck` (SEAM-01 INV-WS-43), the
//! passing assertion that reached the intended path before the fault. `positive_precheck.state` is the state the lab
//! controller must report for the target before the action, and must be the state the action changes
//! ([`transition`]): on before off, off before on, up before down, down before up, running before stop, stopped before
//! start. The driver runs the controller as described in [`run`]'s module docs.
//!
//! A request in flight across a fault, optional and additive (S5.10, CT-TR-12's storage half; a fault step without
//! it parses and runs as before):
//!
//! ```toml
//! [[step]]
//! id                = "stop-mid-put"
//! op                = "fault"
//! controller        = "os-service"
//! target            = "nv-stx-storage.service"
//! action            = "stop"
//! positive_precheck = { step = "get-control", state = "running" }
//! inflight          = { op = "put", key = "k", size = 268435456, fire_after_bytes = 33554432 }
//! ```
//!
//! `inflight` is for `fault` steps (and, a `put` only, `mgmt` steps: below). `op` is `put` or `get`; `key` is a valid S3 key ([`valid_key`]); a `put`
//! names its `size` (2..=[`MAX_PUT_BYTES`]) and a `get` names none: its key must be one an earlier positive `put` step
//! put, whose size and bytes it is checked against. `fire_after_bytes` is 1 to the size less one: the request is still
//! inside its body when the fault fires. It runs as the single implicit actor, so it is refused with `[[actor]]`
//! declared. A scenario with an `inflight` has an S3 step ([`Scenario::has_s3_step`]). The in-flight request's
//! outcome is its own positive assertion `<step id>-inflight`, which passes only when the request did NOT succeed: a
//! `put` with no 2xx answer, a `get` that is not a `200` with the whole, byte-identical body; a transport error or a
//! non-2xx answer is the pass. Its run rules are [`run`]'s module docs.
//!
//! A `mgmt` step takes an `inflight` too (CP-001 / S4.23 T2 (b) P2: a `POST /v1/system/config/apply` that relaunches
//! storage while a PUT is in its body), with the same fields, a `put` only. Its assertion `<step id>-inflight` follows
//! the step's own and passes when the put either completed (2xx) and reads back byte-exact, was refused (no 2xx)
//! and reads back absent (404), or got no 2xx but reads back byte-exact (committed, then stopped before the answer;
//! the XO's item 4 (iii)): never half-written, never the wrong bytes. Its optional `hold` (a mgmt step's put only)
//! keeps the put inside its body after the mgmt answer, trickling a few bytes at a time (never the last one), until
//! an audit event is in the node's list, then releases it:
//!
//! ```toml
//! inflight = { op = "put", key = "k", size = 268435456, fire_after_bytes = 33554432,
//!              hold = { kind = "dep.storage.relaunched", result = "succeeded", after = "{mark}", within_ms = 120000 } }
//! ```
//!
//! `kind` is an audit kind name, `result` one of [`AUDIT_RESULTS`] (absent: any), `after` a position template (only a
//! later event counts; absent: any), `within_ms` 1..=[`MAX_HOLD_MS`]. A hold whose event is not seen in time is
//! released and judged as usual, but never passes (`not-reached`).
//!
//! A `mgmt` step may scan the node's audit list (CP-001 P2, the XO's item 4 (i)): a positive `GET` of exactly
//! [`AUDIT_PATH`] with `expect.status = 200` and an `audit` table, which follows the list page by page to its end:
//!
//! ```toml
//! audit = { mark = "mark" }                                                        # saves the last position
//! audit = { kind = "dep.storage.relaunched", result = "succeeded", after = "{mark}" }  # one such event, later
//! ```
//!
//! `mark` saves the last position the list holds (`0` when empty) as a placeholder; `kind` (with `result` and
//! `after` as in a hold) requires one matching event, else the step is a mismatch. Either or both.
//!
//! A scenario with no S3 step (no `put`, `get`, `head`, `list`, `delete`, `lock` or `mpu-*`:
//! [`Scenario::has_s3_step`]) may run with no S3 binding at all (WP-D4-02 task 3, the fsp01 tier-B dry run over a card
//! that serves no S3); it then probes its management endpoints instead:
//!
//! ```toml
//! [health]
//! probes = ["mgmt-endpoint-reachable"]   # a TCP connect and a verified TLS handshake with each bound mgmt endpoint
//! ```
//!
//! `mgmt-endpoint-reachable` needs a bound management endpoint and `s3-endpoint-reachable` an S3 one; a run that lists
//! a probe whose endpoint is not bound is refused before anything is sent ([`run::check_probes`]).
//!
//! Isolation steps, optional and additive (S5.11, WP-D4-11 single-card subset; a file without them parses and runs as
//! before):
//!
//! ```toml
//! [[step]]
//! op       = "get"
//! host_of  = "a"                   # S3 steps: the Host header (signed) is actor a's name, the TLS SNI stays the
//!                                  # carrying endpoint's: a modified signed host (SEAM-07 INV-S3-04)
//! presigned = true                 # get and head only: query authentication, no Authorization header
//! expect   = { status = 501 }
//! negative = { ..., guard = "NotImplemented" }
//!
//! [[step]]
//! op                 = "list"
//! max_keys           = 1                                     # 1..=1000
//! continuation_token = "{a_next}"                            # with placeholders
//! save               = { a_next = "NextContinuationToken" }  # a <ListBucketResult> element, from a 2xx answer
//!
//! [[step]]
//! op       = "limits"              # PutBucketLimits: PUT /{bucket}?x-nv-stx-limits, a JSON body; no `key`
//! body     = { set = [{ dimension = "logical_total_bytes", ceiling = { mode = "max", value = "1048576" },
//!              guaranteed = "0", burst = { mode = "none" } }] }
//! if_match = '"lim-0"'             # required by the operation; with placeholders
//! save     = { a_lim = "ETag" }    # the answer's ETag header only
//!
//! [[step]]
//! op         = "put"
//! key        = "k"                 # the requests' keys are k-1 .. k-<n>
//! size       = 307200
//! concurrent = 4                   # 2..=16 PUTs started together; a negative step only
//! expect     = { status = 403, admitted = 1, message = "The request would exceed a configured quota." }
//! negative   = { ..., guard = "QuotaExceeded" }
//! ```
//!
//! `expect.message` (negative S3 steps only): the error document's `<Message>` must be exactly this text. The S3
//! `<Code>` is a kind's rendering and many registered codes share one; the message is the registered code's own
//! template (CP-021 `render_error`), so it names the exact refusal on the wire. A `concurrent` put passes when
//! exactly `expect.admitted` (0 to n-1) of its requests got a 2xx answer and every other one the step's status, guard
//! and message; its admitted objects are owned by the run like any 2xx put's.
//!
//! A top-level `[[not_available]]` (additive) names a case the product cannot be asked yet, the missing piece by
//! `file:line`, and the negative step that shows its refusal on the wire; the entries are copied into
//! `steps.json.raw` (`not_available`) as written, so the run's record says what it did not prove:
//!
//! ```toml
//! [[not_available]]
//! case    = "presigned-url-replay"
//! missing = "providers/cp-021-s3/src/sigv4/mod.rs:248-258 refuses every presigned request (SEAM-07 §3.6.1, DEV-1)"
//! deny    = "a-presigned-on-b"
//! ```
//!
//! [`run`] executes a scenario against a real S3 endpoint and builds its `nv-stx.evidence.run.v1` record.

pub mod ctl;
pub mod fault;
pub mod run;

use serde::Deserialize;
use std::collections::BTreeMap;

/// The `schema` of a v1 scenario.
pub const SCENARIO_V1: &str = "nv-stx.scenario.v1";
/// The longest key a step may name (the S3 key limit, SEAM-07 §3.24).
pub const MAX_KEY_BYTES: usize = 1024;
/// The largest single PUT a step may ask for (5 GiB, the S3 single-PUT limit).
pub const MAX_PUT_BYTES: u64 = 5 << 30;
/// The PDK console's development API (`/dev/v1`, SEAM-17 §3.18.5): a development-class `mgmt` step may name a route
/// under it (S3.11, the agent-loop guard variants); tier B refuses it ([`tier_b_path_refusal`]).
pub const DEV_API_PREFIX: &str = "/dev/v1/";

/// A parsed, checked scenario.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// Always [`SCENARIO_V1`].
    pub schema: String,
    /// The driver class; absent is the development class every scenario had before `class` existed.
    #[serde(default)]
    pub class: Option<Class>,
    /// The code of the seam the scenario exercises, lower case (`s3` for SEAM-07), 1-8 of `[a-z0-9]`; the scenario's
    /// directory sits under `tests/scenarios/<code>/`.
    pub code: String,
    /// The scenario's name within its seam directory, `[a-z0-9-]+`; its directory's name.
    pub name: String,
    /// Seeds the object bytes ([`object_index`]).
    pub seed: u64,
    /// What the scenario shows, in one sentence.
    pub purpose: String,
    /// The probes run before and after the steps.
    pub health: Health,
    /// `[[actor]]`: the parties the steps act as; empty means one implicit actor on the single endpoint.
    #[serde(default, rename = "actor")]
    pub actors: Vec<Actor>,
    /// The steps, run in order.
    #[serde(rename = "step")]
    pub steps: Vec<Step>,
    /// `[[not_available]]`: the cases this scenario cannot ask the product yet (module docs).
    #[serde(default, rename = "not_available")]
    pub not_available: Vec<NotAvailable>,
}

/// `[[not_available]]` (S5.11): a case the product cannot be asked yet, the missing piece and the refusal shown.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct NotAvailable {
    /// A slug naming the case.
    pub case: String,
    /// What is missing, by `file:line`: 1-[`MAX_MISSING_BYTES`] printable ASCII bytes.
    pub missing: String,
    /// The `id` of the negative step that shows the refusal on the wire.
    pub deny: String,
}

/// `[[actor]]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    /// A slug (`[a-z0-9-]`, 1-64), unique among the actors.
    pub name: String,
}

/// `[health]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    /// Run before the first step and after the last; at least one.
    pub probes: Vec<Probe>,
}

/// A health probe (closed vocabulary).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Probe {
    /// A TCP connect and a verified TLS handshake with the endpoint ([`run::S3EndpointReachable`]).
    S3EndpointReachable,
    /// A TCP connect and a verified TLS handshake with each bound management endpoint
    /// ([`run::MgmtEndpointReachable`]).
    MgmtEndpointReachable,
}

/// A scenario's driver class (`class`; WP-D4-02 task 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    /// Tier B (DEV-4 §1.2): public S3, the `/v1` management API, the allowlisted `nv-stxctl` commands
    /// ([`ctl::ALLOWED`]) and the external lab fault controller only; no `/dev/v1`, no failpoints
    /// ([`Scenario::tier_b_errors`]).
    TierB,
}

/// A step's operation: an S3 operation, `lock` (an S3 writer-lock extension operation), `mgmt` (one management-API
/// request), `wait` (a pause), `fault` (one action of the external lab fault controller, tier-b only) or `ctl` (one
/// allowlisted `nv-stxctl` command, tier-b only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Put,
    Get,
    Head,
    List,
    Delete,
    Mgmt,
    Lock,
    Wait,
    Fault,
    Ctl,
    /// CreateMultipartUpload (`POST /{bucket}/{key}?uploads`).
    #[serde(rename = "mpu-create")]
    MpuCreate,
    /// UploadPart (`PUT /{bucket}/{key}?partNumber=<n>&uploadId=<id>`).
    #[serde(rename = "mpu-part")]
    MpuPart,
    /// CompleteMultipartUpload (`POST /{bucket}/{key}?uploadId=<id>`).
    #[serde(rename = "mpu-complete")]
    MpuComplete,
    /// AbortMultipartUpload (`DELETE /{bucket}/{key}?uploadId=<id>`).
    #[serde(rename = "mpu-abort")]
    MpuAbort,
    /// PutBucketLimits (`PUT /{bucket}?x-nv-stx-limits`, S3 extension operation 64; SEAM-21 §3.20).
    Limits,
}

impl Op {
    /// The status a step expects when its `expect` names none: the operation's S3 success status. `mgmt` has none
    /// (0): a `mgmt` step must name its `expect.status`; `wait` and `fault` send nothing to the product (0), and a
    /// `ctl` step is judged on its exit code ([`ctl::expected_exit`]), not a status (0).
    pub fn default_status(self) -> u16 {
        match self {
            Op::Delete | Op::MpuAbort => 204,
            Op::Put
            | Op::Get
            | Op::Head
            | Op::List
            | Op::Lock
            | Op::MpuCreate
            | Op::MpuPart
            | Op::MpuComplete
            | Op::Limits => 200,
            Op::Mgmt | Op::Wait | Op::Fault | Op::Ctl => 0,
        }
    }

    /// Whether the step is an S3 request (`put`, `get`, `head`, `list`, `delete`, `lock` or an `mpu-*` step) and so
    /// needs the S3 binding; `mgmt`, `ctl`, `fault` and `wait` do not.
    pub fn is_s3(self) -> bool {
        match self {
            Op::Put | Op::Get | Op::Head | Op::List | Op::Delete | Op::Lock => true,
            Op::MpuCreate | Op::MpuPart | Op::MpuComplete | Op::MpuAbort | Op::Limits => true,
            Op::Mgmt | Op::Wait | Op::Fault | Op::Ctl => false,
        }
    }

    /// Whether the step is one of the multipart steps (`mpu-create`, `mpu-part`, `mpu-complete`, `mpu-abort`).
    pub fn is_mpu(self) -> bool {
        matches!(
            self,
            Op::MpuCreate | Op::MpuPart | Op::MpuComplete | Op::MpuAbort
        )
    }

    /// The lower-case name, as written in `scenario.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Op::Put => "put",
            Op::Get => "get",
            Op::Head => "head",
            Op::List => "list",
            Op::Delete => "delete",
            Op::Mgmt => "mgmt",
            Op::Lock => "lock",
            Op::Wait => "wait",
            Op::Fault => "fault",
            Op::Ctl => "ctl",
            Op::MpuCreate => "mpu-create",
            Op::MpuPart => "mpu-part",
            Op::MpuComplete => "mpu-complete",
            Op::MpuAbort => "mpu-abort",
            Op::Limits => "limits",
        }
    }
}

/// A `fault` step's lab fault controller (DEV-4 §1.2 tier B: power, link, HAProxy host loss, process stop by the
/// authorized operator).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FaultController {
    /// A switched PDU outlet.
    PduOutlet,
    /// A switch port.
    SwitchPort,
    /// The HAProxy host process.
    HaproxyProcess,
    /// An OS service, stopped by the authorized operator.
    OsService,
}

impl FaultController {
    /// The name, as written in `scenario.toml` and passed to the controller.
    pub fn as_str(self) -> &'static str {
        match self {
            FaultController::PduOutlet => "pdu-outlet",
            FaultController::SwitchPort => "switch-port",
            FaultController::HaproxyProcess => "haproxy-process",
            FaultController::OsService => "os-service",
        }
    }

    /// The two states the controller's `status` may report for a target of this kind.
    pub fn states(self) -> [&'static str; 2] {
        match self {
            FaultController::PduOutlet => ["on", "off"],
            FaultController::SwitchPort => ["up", "down"],
            FaultController::HaproxyProcess | FaultController::OsService => ["running", "stopped"],
        }
    }
}

/// A `fault` step's action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FaultAction {
    Off,
    On,
    Down,
    Up,
    Stop,
    Start,
}

impl FaultAction {
    /// The name, as written in `scenario.toml` and passed to the controller.
    pub fn as_str(self) -> &'static str {
        match self {
            FaultAction::Off => "off",
            FaultAction::On => "on",
            FaultAction::Down => "down",
            FaultAction::Up => "up",
            FaultAction::Stop => "stop",
            FaultAction::Start => "start",
        }
    }
}

/// `action` on a `controller` target: (the state it needs before, the state it leaves), or `None` when the controller
/// has no such action.
pub fn transition(
    controller: FaultController,
    action: FaultAction,
) -> Option<(&'static str, &'static str)> {
    use {FaultAction as A, FaultController as C};
    match (controller, action) {
        (C::PduOutlet, A::Off) => Some(("on", "off")),
        (C::PduOutlet, A::On) => Some(("off", "on")),
        (C::SwitchPort, A::Down) => Some(("up", "down")),
        (C::SwitchPort, A::Up) => Some(("down", "up")),
        (C::HaproxyProcess | C::OsService, A::Stop) => Some(("running", "stopped")),
        (C::HaproxyProcess | C::OsService, A::Start) => Some(("stopped", "running")),
        _ => None,
    }
}

/// A `fault` step's `positive_precheck`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PositivePrecheck {
    /// The `id` of an earlier positive assertion step that reached the intended path (SEAM-01 INV-WS-43).
    pub step: String,
    /// The state the controller must report for the target before the action.
    pub state: String,
}

/// A `fault` step's `inflight` (S5.10): one S3 request held in flight while the fault fires (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inflight {
    pub op: InflightOp,
    /// The object key ([`valid_key`]); for `get`, a key an earlier positive `put` step put.
    pub key: String,
    /// `put` only, and required there: the body's size in bytes, 2..=[`MAX_PUT_BYTES`].
    #[serde(default)]
    pub size: Option<u64>,
    /// The body bytes sent (`put`) or read (`get`) before the request pauses and the fault fires: 1 to the size less
    /// one.
    pub fire_after_bytes: u64,
    /// A `mgmt` step's put only (CP-001 P2, the XO's item 4 (ii)): after the mgmt answer, the put stays inside its
    /// body, trickling, until this audit event is seen (module docs); absent, it is released at the answer.
    #[serde(default)]
    pub hold: Option<InflightHold>,
}

/// `GET /v1/system/audit`, the node's audit events oldest first (SEAM-17 §3.12): the one path an `audit` scan reads.
pub const AUDIT_PATH: &str = "/v1/system/audit";

/// The `outcome.result` words an audit match may name (`nv_stx_mgmt_api::audit`'s `RESULT_*`).
pub const AUDIT_RESULTS: [&str; 5] = ["succeeded", "denied", "failed", "ambiguous", "interrupted"];

/// The longest in-flight `hold`, in ms.
pub const MAX_HOLD_MS: u64 = 600_000;

/// A `mgmt` step's `audit` scan (CP-001 P2, the XO's item 4 (i); module docs): the step's `GET /v1/system/audit`
/// is followed page by page to the end of the node's audit list.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditScan {
    /// Saves the last position the list holds now (`0` when empty) into this placeholder: the mark a later `after`
    /// names.
    #[serde(default)]
    pub mark: Option<String>,
    /// The event that must be in the list (after `after`), by kind name, e.g. `dep.storage.relaunched`.
    #[serde(default)]
    pub kind: Option<String>,
    /// Its `outcome.result` ([`AUDIT_RESULTS`]); absent, any.
    #[serde(default)]
    pub result: Option<String>,
    /// Only an event whose position is above this one counts (a template, e.g. `{mark}`); absent, any position.
    #[serde(default)]
    pub after: Option<String>,
}

/// A mgmt step's in-flight put `hold` (module docs): released once an event of `kind` (with `result`, above
/// position `after`) is in the node's audit list, or after `within_ms` (then the put is not judged a pass).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InflightHold {
    pub kind: String,
    #[serde(default)]
    pub result: Option<String>,
    #[serde(default)]
    pub after: Option<String>,
    /// 1..=[`MAX_HOLD_MS`].
    pub within_ms: u64,
}

/// An `inflight` request's operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InflightOp {
    Put,
    Get,
}

impl InflightOp {
    pub fn as_str(self) -> &'static str {
        match self {
            InflightOp::Put => "put",
            InflightOp::Get => "get",
        }
    }
}

/// The seam codes, lower case (the registry `PLANS/architecture/seams/README.md`): a failpoint's first name segment
/// is its owning seam's code (SEAM-17 §3.18.6).
pub const SEAM_CODES: [&str; 26] = [
    "ws", "dm", "md", "pf", "io", "lk", "s3", "rpc", "tr", "ffi", "top", "net", "id", "auz", "key",
    "ext", "mgt", "tel", "dep", "err", "adm", "kms", "con", "bak", "bil", "nvp",
];

/// A failpoint name, or text that names one: anything containing `failpoint` (any case), or a
/// `<seam-code>.<step>.<point>` name (three or more `.` segments of `[a-z0-9_]`, the first a [`SEAM_CODES`] entry; SEAM-17
/// §3.18.6, for example `io.w6.before_commit`). Tier B never names one (DEV-4 §1.2).
pub fn failpoint_like(s: &str) -> bool {
    if s.to_ascii_lowercase().contains("failpoint") {
        return true;
    }
    let segs: Vec<&str> = s.split('.').collect();
    segs.len() >= 3
        && SEAM_CODES.contains(&segs[0])
        && segs.iter().all(|g| {
            !g.is_empty()
                && g.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

/// A `fault` step's `target`: 1-128 of `[A-Za-z0-9._@/+-]`, an alphanumeric first (never an option to the
/// controller), no `.` or `..` segment, and no `/`- or `@`-separated part that is an IPv4 address (a target is a name
/// the lab controller maps, never an address, which evidence never carries).
pub fn valid_target(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 128
        && t.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._@/+-".contains(&b))
        && !t.split('/').any(|seg| seg == "." || seg == "..")
        && !t
            .split(['/', '@'])
            .any(|p| p.parse::<std::net::Ipv4Addr>().is_ok())
}

/// A `lock` step's writer-lock operation (SEAM-06 §3.7; S3 operations 58-62).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LockAction {
    Acquire,
    Heartbeat,
    Release,
    Reconcile,
    Break,
}

impl LockAction {
    /// The lower-case name, as written in `scenario.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            LockAction::Acquire => "acquire",
            LockAction::Heartbeat => "heartbeat",
            LockAction::Release => "release",
            LockAction::Reconcile => "reconcile",
            LockAction::Break => "break",
        }
    }

    /// The request's query, a bare parameter: `POST /{bucket}/{key}?x-nv-stx-lock-<action>`.
    pub fn query(self) -> &'static str {
        match self {
            LockAction::Acquire => "x-nv-stx-lock-acquire",
            LockAction::Heartbeat => "x-nv-stx-lock-heartbeat",
            LockAction::Release => "x-nv-stx-lock-release",
            LockAction::Reconcile => "x-nv-stx-lock-reconcile",
            LockAction::Break => "x-nv-stx-lock-break",
        }
    }
}

/// The longest `wait` a step may ask for (10 minutes).
pub const MAX_WAIT_MS: u64 = 600_000;

/// The signed header each lock field is sent as: (field, header).
pub const LOCK_HEADERS: [(&str, &str); 3] = [
    ("lock_token", "x-nv-stx-lock-token"),
    ("expected_counter", "x-nv-stx-lock-expected-counter"),
    ("reason", "x-nv-stx-lock-reason"),
];

/// The prefix of the only header names a step may send outside SigV4's `SignedHeaders` (`unsigned_headers`).
pub const UNSIGNED_PREFIX: &str = "x-nv-stx-";
/// The highest S3 part number (SEAM-07 §3.15).
pub const MAX_PART_NUMBER: u16 = 10_000;
/// The longest upload ID or part ETag template, and filled value, a multipart step may send.
pub const MAX_MPU_TEXT_BYTES: usize = 1024;

/// The longest `meta` key (the part after `x-amz-meta-`).
pub const MAX_META_KEY_BYTES: usize = 64;
/// The longest `meta` value, as written and once filled.
pub const MAX_META_VALUE_BYTES: usize = 256;
/// The most bytes a put's `meta` keys and values may hold together (S3's 2 KiB user-metadata limit).
pub const MAX_META_TOTAL_BYTES: usize = 2048;
/// The longest `precondition.reason` or `precondition.absent`.
pub const MAX_REASON_BYTES: usize = 256;
/// The longest `[[not_available]]` `missing` text (S5.11).
pub const MAX_MISSING_BYTES: usize = 512;
/// The longest `expect.message` (S5.11): a registered message template is far shorter.
pub const MAX_MESSAGE_BYTES: usize = 256;
/// The most requests one `concurrent` put starts (S5.11).
pub const MAX_CONCURRENT: u16 = 16;
/// The largest LIST page a `max_keys` may ask for (SEAM-07 INV-S3-12).
pub const MAX_LIST_KEYS: u32 = 1000;
/// The longest continuation-token template and filled value (CP-021 `list::TOKEN_TEXT_MAX`).
pub const MAX_TOKEN_TEXT_BYTES: usize = 4096;
/// The largest `limits` body once encoded (nv-stx-admission `bucket::LIMITS_BODY_MAX`).
pub const MAX_LIMITS_BODY_BYTES: usize = 4096;

/// A `meta` key: 1-[`MAX_META_KEY_BYTES`] of `[a-z0-9-]`.
pub fn valid_meta_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= MAX_META_KEY_BYTES
        && k.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The header a `meta` key is sent as: `x-amz-meta-<key>`.
pub fn meta_header(key: &str) -> String {
    format!("x-amz-meta-{key}")
}

/// Why a put's `meta` (written, or filled at run time) breaks the value or total limits, or `None`. The message names
/// the key, never a value.
pub fn meta_limit_refusal<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Option<String> {
    let mut total = 0usize;
    for (k, v) in entries {
        if !valid_header_text(v) {
            return Some(format!("meta.{k} is not 1 or more printable ASCII"));
        }
        if v.len() > MAX_META_VALUE_BYTES {
            return Some(format!(
                "meta.{k} is longer than {MAX_META_VALUE_BYTES} bytes"
            ));
        }
        total += k.len() + v.len();
    }
    (total > MAX_META_TOTAL_BYTES).then(|| {
        format!("meta's keys and values hold {total} bytes, more than {MAX_META_TOTAL_BYTES}")
    })
}

/// A `mgmt` step's HTTP method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    /// The method token, as sent.
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
        }
    }
}

/// `[[step]]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub op: Op,
    /// The object key; for `list`, the prefix. Required on an S3 step, refused on `mgmt`.
    #[serde(default)]
    pub key: Option<String>,
    /// The object size in bytes; `put` only, and required there.
    pub size: Option<u64>,
    pub expect: Option<Expect>,
    /// The declared actor this step acts as (its credentials); required iff `[[actor]]` is declared.
    #[serde(default)]
    pub actor: Option<String>,
    /// The declared actor whose endpoint carries the request; absent means the step's own actor.
    #[serde(default)]
    pub via: Option<String>,
    /// The step's ID (a slug, unique), used as its assertion ID and by a negative step's `paired_positive`.
    #[serde(default)]
    pub id: Option<String>,
    /// Makes the step a negative assertion: the request must be refused by `guard`.
    #[serde(default)]
    pub negative: Option<Negative>,
    /// `mgmt` only, and required there: the HTTP method.
    #[serde(default)]
    pub method: Option<Method>,
    /// `mgmt` only, and required there: the route, `/v1/...`, with placeholders.
    #[serde(default)]
    pub path: Option<String>,
    /// `mgmt` only: the request's JSON body, a table whose string values may hold placeholders.
    #[serde(default)]
    pub body: Option<serde_json::Value>,
    /// `mgmt` only: the `Idempotency-Key` header, with placeholders.
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// `mgmt` only: the `If-Match` header, with placeholders.
    #[serde(default)]
    pub if_match: Option<String>,
    /// `mgmt` and `lock` only: placeholder name -> the JSON Pointer (`mgmt`) or the `<WriterLockResult>` element name
    /// (`lock`) of the answer's value it takes, for later steps; on a `ctl` S3 command, `stdout` (its one token).
    #[serde(default)]
    pub save: BTreeMap<String, String>,
    /// `lock` only, and required there: the writer-lock operation.
    #[serde(default)]
    pub lock: Option<LockAction>,
    /// `lock`, `put` and `mpu-*` only: the signed `x-nv-stx-lock-token` header, with placeholders.
    #[serde(default)]
    pub lock_token: Option<String>,
    /// `mpu-part`, `mpu-complete` and `mpu-abort` only, and required there: the upload's `uploadId`, with placeholders
    /// (an earlier `mpu-create`'s `save` of `UploadId`).
    #[serde(default)]
    pub upload_id: Option<String>,
    /// `mpu-part` only, and required there: the part number, 1..=[`MAX_PART_NUMBER`].
    #[serde(default)]
    pub part_number: Option<u16>,
    /// `mpu-complete` only, and required there: each part's ETag (with placeholders: an earlier `mpu-part`'s `save` of
    /// `ETag`), for parts 1..=n in this order.
    #[serde(default)]
    pub parts: Vec<String>,
    /// S3 steps only: the names of this step's own `x-nv-stx-*` headers that are sent outside SigV4's `SignedHeaders`
    /// (an INV-S3-25 refusal test). Only [`UNSIGNED_PREFIX`] names, so no step can leave `host`, an `x-amz-*` or any
    /// other signing input unsigned.
    #[serde(default)]
    pub unsigned_headers: Vec<String>,
    /// `lock` only: the signed `x-nv-stx-lock-expected-counter` header, with placeholders.
    #[serde(default)]
    pub expected_counter: Option<String>,
    /// `lock` only: the signed `x-nv-stx-lock-reason` header, with placeholders.
    #[serde(default)]
    pub reason: Option<String>,
    /// `wait` only, and required there: the pause in milliseconds, 1..=[`MAX_WAIT_MS`].
    #[serde(default)]
    pub ms: Option<u64>,
    /// `fault` only, and required there: the lab fault controller.
    #[serde(default)]
    pub controller: Option<FaultController>,
    /// `fault` only, and required there: the controller's target ([`valid_target`]).
    #[serde(default)]
    pub target: Option<String>,
    /// `fault` only, and required there: the action ([`transition`]).
    #[serde(default)]
    pub action: Option<FaultAction>,
    /// `fault` only, and required there.
    #[serde(default)]
    pub positive_precheck: Option<PositivePrecheck>,
    /// `fault` (and `mgmt`, a put only) only, optional: an S3 request held in flight while the fault fires or the
    /// management request is sent ([`Inflight`]).
    #[serde(default)]
    pub inflight: Option<Inflight>,
    /// `mgmt` steps only (CP-001 P2): the `GET /v1/system/audit` scan (module docs).
    #[serde(default)]
    pub audit: Option<AuditScan>,
    /// `ctl` only, and required there: an allowlisted nv-stxctl command's words, then its arguments
    /// ([`ctl::errors`]).
    #[serde(default)]
    pub ctl: Option<Vec<String>>,
    /// `put` only: user metadata, key -> value (with placeholders), each sent as the signed `x-amz-meta-<key>`.
    #[serde(default)]
    pub meta: BTreeMap<String, String>,
    /// S3 steps only (S5.11): the declared actor whose endpoint name is sent (and signed) as `Host`, while the TLS
    /// SNI stays the carrying endpoint's.
    #[serde(default)]
    pub host_of: Option<String>,
    /// `get` and `head` only (S5.11): SigV4 query authentication instead of the `Authorization` header.
    #[serde(default)]
    pub presigned: bool,
    /// `list` only (S5.11): the page size, 1..=[`MAX_LIST_KEYS`].
    #[serde(default)]
    pub max_keys: Option<u32>,
    /// `list` only (S5.11): the `continuation-token`, with placeholders.
    #[serde(default)]
    pub continuation_token: Option<String>,
    /// `put` only, on a negative step (S5.11): this many PUTs (2..=[`MAX_CONCURRENT`]) of `<key>-1`..`<key>-<n>`,
    /// started together.
    #[serde(default)]
    pub concurrent: Option<u16>,
    /// Positive `mgmt` only: what the answer must hold, once `expect` held, for the run to go on; else it ends as
    /// `HarnessFailure` (a setup problem, never a product verdict).
    #[serde(default)]
    pub precondition: Option<Precondition>,
}

/// A `mgmt` step's `precondition` (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Precondition {
    /// JSON Pointer -> the required value (with placeholders), matched as `expect.json`; at least one.
    #[serde(default)]
    pub json: BTreeMap<String, String>,
    /// Why a value that is not the required one is a setup problem; the run's `harness_failure` names it.
    pub reason: String,
    /// The `harness_failure` when a pointer is absent; `None` uses `reason`.
    #[serde(default)]
    pub absent: Option<String>,
    /// S3.11: the refusal that says the fixture is missing, judged before `expect` (module docs).
    #[serde(default)]
    pub missing: Option<MissingAnswer>,
}

/// A `precondition.missing` refusal (S3.11): the answer's status and the problem document's `detail_code`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissingAnswer {
    pub status: u16,
    pub detail_code: String,
}

/// A negative step's assertion (`nv_stx_testkit::evidence` negative `AssertionRecord`, SEAM-01 INV-WS-25).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Negative {
    /// The `id` of an earlier positive step on the same fixture.
    pub paired_positive: String,
    pub pairing: NegativePairing,
    /// The S3 error `<Code>` (or `x-nv-stx-error-code`) that must refuse the request; on a `mgmt` step, the problem
    /// document's `code`.
    pub guard: String,
    pub falsified_by: NegativeFalsification,
}

/// How a negative step pairs with its positive (the testkit's pairings a scenario run can carry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NegativePairing {
    DeniedVsPermittedSameFixture,
    /// S3.11: a request under an expired, revoked or fenced session or grant, paired with the same request under a
    /// valid one (the testkit's `ExpiredOrRevokedVsValid`).
    ExpiredOrRevokedVsValid,
}

/// How a negative step is shown able to fail (never by disabling production security).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NegativeFalsification {
    KnownInvalid,
    DeliberateOmission,
}

/// A step's expected result.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    /// The HTTP status; absent means [`Op::default_status`] (a `mgmt` step must name it).
    pub status: Option<u16>,
    /// The body; `get` only.
    pub body: Option<BodyExpect>,
    /// `mgmt` only: the problem document's `code`.
    #[serde(default)]
    pub code: Option<String>,
    /// `mgmt` only: a JSON Pointer the problem document's `field_errors[].pointer` must name.
    #[serde(default)]
    pub pointer: Option<String>,
    /// `mgmt` only: JSON Pointer -> the value the answer holds there (with placeholders).
    #[serde(default)]
    pub json: BTreeMap<String, String>,
    /// S3 steps only: the answer carries a `Retry-After` header (`true`) or none (`false`); absent, not checked.
    #[serde(default)]
    pub retry_after: Option<bool>,
    /// `ctl` only: nv-stxctl's exit code (a SEAM-20 §3.26 code, never 2); absent means 0.
    #[serde(default)]
    pub exit: Option<i32>,
    /// Positive `ctl` S3 commands only (S2.19 slice 15 (iii)): line prefixes (with placeholders) that nv-stxctl's
    /// stdout must hold in this order, each on a later line than the one before ([`ctl::stdout_mismatch`]).
    #[serde(default)]
    pub stdout: Vec<String>,
    /// Negative S3 steps only (S5.11): the error document's `<Message>`, exactly (the registered code's template).
    #[serde(default)]
    pub message: Option<String>,
    /// A `concurrent` put only (S5.11): how many of its requests must get a 2xx answer, 0 to n-1.
    #[serde(default)]
    pub admitted: Option<u16>,
}

/// What a GET's body must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BodyExpect {
    /// Exactly the bytes the latest earlier `put` of the same key wrote (length and SHA-256).
    SameAsPut,
}

impl Step {
    /// The status this step expects.
    pub fn expected_status(&self) -> u16 {
        self.expect
            .as_ref()
            .and_then(|e| e.status)
            .unwrap_or_else(|| self.op.default_status())
    }

    /// The body this step expects, if any.
    pub fn expected_body(&self) -> Option<BodyExpect> {
        self.expect.as_ref().and_then(|e| e.body)
    }

    /// The actor whose endpoint carries this step's request: `via`, else the step's own actor.
    pub fn endpoint_actor(&self) -> Option<&str> {
        self.via.as_deref().or(self.actor.as_deref())
    }

    /// The fault fields this step sets, by name.
    fn fault_fields(&self) -> impl Iterator<Item = &'static str> {
        [
            ("controller", self.controller.is_some()),
            ("target", self.target.is_some()),
            ("action", self.action.is_some()),
            ("positive_precheck", self.positive_precheck.is_some()),
        ]
        .into_iter()
        .filter_map(|(f, set)| set.then_some(f))
    }

    /// The lock fields this step sets: (field, signed header, template), in [`LOCK_HEADERS`] order.
    pub fn lock_fields(&self) -> impl Iterator<Item = (&'static str, &'static str, &str)> {
        LOCK_HEADERS
            .iter()
            .zip([&self.lock_token, &self.expected_counter, &self.reason])
            .filter_map(|(&(field, header), v)| v.as_deref().map(|t| (field, header, t)))
    }

    /// This step's assertion ID: its `id`, else `step-<n>-<op>` for the 1-based step `n`.
    pub fn assertion_id(&self, n: usize) -> String {
        self.id
            .clone()
            .unwrap_or_else(|| format!("step-{n}-{}", self.op.as_str()))
    }
}

/// The generator index of `key`'s bytes: the first 8 bytes of SHA-256(`key`), little-endian. With the scenario seed
/// it selects the object's bytes in [`crate::s3load::data`], so the same seed and key always give the same bytes.
pub fn object_index(key: &str) -> u64 {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key.as_bytes());
    let mut w = [0u8; 8];
    w.copy_from_slice(&d.as_ref()[..8]);
    u64::from_le_bytes(w)
}

/// The generator index of the object `actor` puts at `key`: [`object_index`] of `actor` NUL `key`, so the same key in
/// two actors' namespaces has different bytes; without an actor (no `[[actor]]` declared), [`object_index`]`(key)`.
pub fn object_index_for(actor: Option<&str>, key: &str) -> u64 {
    match actor {
        None => object_index(key),
        Some(a) => object_index(&format!("{a}\0{key}")),
    }
}

/// The generator index of part `part` that `actor` uploads for `key`: [`object_index_for`] of `key` NUL `part-<n>`, so
/// a part's bytes differ from a whole PUT's of the same key and from every other part's.
pub fn part_index_for(actor: Option<&str>, key: &str, part: u16) -> u64 {
    object_index_for(actor, &format!("{key}\0part-{part}"))
}

fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A key the driver can put into a request line and a signature unchanged: URI-unreserved characters and `/`, no
/// leading `/` and no `.` or `..` segment (a server must never be asked to normalise a key, SEAM-07 INV-S3-02).
pub fn valid_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= MAX_KEY_BYTES
        && !k.starts_with('/')
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~/".contains(&b))
        && !k.split('/').any(|seg| seg == "." || seg == "..")
}

/// A placeholder's name: 1-64 of `[a-z0-9_]`.
pub fn valid_var_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A JSON Pointer a step may name: a leading `/` (the whole document is never named), at most 1024 bytes.
fn valid_pointer(p: &str) -> bool {
    p.starts_with('/') && p.len() <= 1024
}

/// An XML element name a `lock` step may save: 1-64 of `[A-Za-z0-9]`, a letter first.
pub fn valid_element(s: &str) -> bool {
    s.len() <= 64
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A header value a lock field may hold, before or after its placeholders are filled: 1 or more printable ASCII
/// bytes (0x20..=0x7E).
pub fn valid_header_text(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// An error code a step may expect: 1-64 of `[A-Za-z0-9_]`, not [`nv_stx_testkit::evidence::OBSERVED_ACCEPTED`].
fn valid_code(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= 64
        && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && c != nv_stx_testkit::evidence::OBSERVED_ACCEPTED
}

/// `template` with each `{name}` replaced by `value(name)`.
///
/// # Errors
/// A `}` that closes nothing, an unclosed `{`, a name that is not [`valid_var_name`], or a name `value` has no value
/// for. The message names the placeholder, never a value.
pub fn fill(template: &str, value: impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(at) = rest.find(['{', '}']) {
        out.push_str(&rest[..at]);
        if rest.as_bytes()[at] == b'}' {
            return Err("a `}` closes no placeholder".to_owned());
        }
        let after = &rest[at + 1..];
        let close = after.find('}').ok_or("a `{` opens no closed placeholder")?;
        let name = &after[..close];
        if !valid_var_name(name) {
            return Err(format!("placeholder `{{{name}}}` is not 1-64 of [a-z0-9_]"));
        }
        out.push_str(&value(name).ok_or_else(|| format!("placeholder `{{{name}}}` has no value"))?);
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// `v` with [`fill`] applied to every string value inside it (object keys are kept as written). A string value that is
/// exactly `{json:<name>}` (CP-001 P2: a whole desired-configuration `services` array a run binds with `--var`) is
/// replaced by `<name>`'s value parsed as JSON; the `json:` form was refused by [`fill`] before, so no earlier scenario
/// holds one.
///
/// # Errors
/// The first [`fill`] error, or a `{json:<name>}` whose name is not [`valid_var_name`], has no value or whose value is
/// not JSON. The message names the placeholder, never a value.
pub fn fill_json(
    v: &serde_json::Value,
    value: &impl Fn(&str) -> Option<String>,
) -> Result<serde_json::Value, String> {
    use serde_json::Value;
    Ok(match v {
        Value::String(s) if s.starts_with("{json:") && s.ends_with('}') => {
            let name = &s["{json:".len()..s.len() - 1];
            if !valid_var_name(name) {
                return Err(format!(
                    "placeholder `{{json:{name}}}` is not 1-64 of [a-z0-9_]"
                ));
            }
            let text =
                value(name).ok_or_else(|| format!("placeholder `{{json:{name}}}` has no value"))?;
            serde_json::from_str(&text)
                .map_err(|_| format!("placeholder `{{json:{name}}}`'s value is not JSON"))?
        }
        Value::String(s) => Value::String(fill(s, value)?),
        Value::Array(a) => Value::Array(
            a.iter()
                .map(|x| fill_json(x, value))
                .collect::<Result<_, _>>()?,
        ),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| Ok((k.clone(), fill_json(x, value)?)))
                .collect::<Result<_, String>>()?,
        ),
        other => other.clone(),
    })
}

impl Scenario {
    /// Whether any step is an S3 request ([`Op::is_s3`]): only then does a run need the S3 binding.
    pub fn has_s3_step(&self) -> bool {
        self.steps
            .iter()
            .any(|s| s.op.is_s3() || s.inflight.is_some())
    }

    /// Parses and checks a `scenario.toml`. The `schema` is checked first: a missing or other one is refused before
    /// any other field is read.
    pub fn parse(text: &str) -> Result<Scenario, String> {
        let table: toml::Table = toml::from_str(text).map_err(|e| format!("not TOML: {e}"))?;
        match table.get("schema") {
            None => {
                return Err(format!(
                    "no `schema`: a v1 scenario says `schema = \"{SCENARIO_V1}\"`"
                ));
            }
            Some(toml::Value::String(s)) if s == SCENARIO_V1 => {}
            Some(toml::Value::String(s)) => {
                return Err(format!("schema \"{s}\" is not \"{SCENARIO_V1}\""));
            }
            Some(other) => {
                return Err(format!(
                    "schema is a {}, not \"{SCENARIO_V1}\"",
                    other.type_str()
                ));
            }
        }
        let sc: Scenario = toml::Value::Table(table)
            .try_into()
            .map_err(|e| format!("not a valid {SCENARIO_V1}: {e}"))?;
        let errors = sc.errors();
        if errors.is_empty() {
            Ok(sc)
        } else {
            Err(errors.join("; "))
        }
    }

    /// Reads and parses a `scenario.toml` file, and checks its place in the layout: the file is named
    /// `scenario.toml`, its directory is `name` and that directory's parent is `code` (per SEAM-01 §3.19).
    pub fn load(path: &std::path::Path) -> Result<Scenario, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let sc = Scenario::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        sc.check_location(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(sc)
    }

    /// Refuses a path that is not `<code>/<name>/scenario.toml` for this scenario.
    pub fn check_location(&self, path: &std::path::Path) -> Result<(), String> {
        let file = path.file_name().and_then(|f| f.to_str());
        if file != Some("scenario.toml") {
            return Err("the file is not named scenario.toml".to_owned());
        }
        let dir_name = |p: Option<&std::path::Path>| {
            p.and_then(|d| d.file_name())
                .and_then(|n| n.to_str())
                .map(str::to_owned)
                .unwrap_or_default()
        };
        let scenario_dir = path.parent();
        let name_dir = dir_name(scenario_dir);
        let code_dir = dir_name(scenario_dir.and_then(|d| d.parent()));
        if name_dir != self.name {
            return Err(format!(
                "name `{}` is not its directory `{name_dir}` (layout <seam-code>/<scenario>/scenario.toml)",
                self.name
            ));
        }
        if code_dir != self.code {
            return Err(format!(
                "code `{}` is not its seam directory `{code_dir}` (layout <seam-code>/<scenario>/scenario.toml)",
                self.code
            ));
        }
        Ok(())
    }

    /// The rules serde cannot express.
    fn errors(&self) -> Vec<String> {
        let mut e = Vec::new();
        if self.code.is_empty()
            || self.code.len() > 8
            || !self
                .code
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            e.push(format!(
                "code `{}` is not a seam code: 1-8 of [a-z0-9], the seam's code in lower case",
                self.code
            ));
        }
        if !is_slug(&self.name) {
            e.push(format!("name `{}` is not 1-64 of [a-z0-9-]", self.name));
        }
        if self.purpose.trim().is_empty() {
            e.push("purpose is empty".to_owned());
        }
        if self.health.probes.is_empty() {
            e.push(
                "[health] probes is empty: a run without a probe is NO DATA (per SEAM-01 §3.20)"
                    .to_owned(),
            );
        }
        if self.steps.is_empty() {
            e.push("no [[step]]".to_owned());
        }
        let mut actor_names = std::collections::BTreeSet::new();
        for a in &self.actors {
            if !is_slug(&a.name) {
                e.push(format!("actor `{}` is not 1-64 of [a-z0-9-]", a.name));
            }
            if !actor_names.insert(a.name.as_str()) {
                e.push(format!("actor `{}` is declared twice", a.name));
            }
        }
        let mut ids = std::collections::BTreeSet::new();
        for (i, s) in self.steps.iter().enumerate() {
            let n = i + 1;
            for (field, v) in [("actor", &s.actor), ("via", &s.via)] {
                match v {
                    Some(a) if self.actors.is_empty() => e.push(format!(
                        "step {n}: `{field}` names `{a}` but no [[actor]] is declared"
                    )),
                    Some(a) if !actor_names.contains(a.as_str()) => e.push(format!(
                        "step {n}: {field} `{a}` is not a declared [[actor]]"
                    )),
                    _ => {}
                }
            }
            if let Some(id) = &s.id {
                // `step-` is the default assertion ID's form: an explicit one could collide with another step's
                if !is_slug(id) || id.starts_with("step-") {
                    e.push(format!(
                        "step {n}: id `{id}` is not 1-64 of [a-z0-9-] or starts with `step-`"
                    ));
                }
                if !ids.insert(id.as_str()) {
                    e.push(format!("step {n}: id `{id}` is used twice"));
                }
            }
            if s.op == Op::Put {
                meta_errors(n, s, &mut e);
            } else if !s.meta.is_empty() {
                e.push(format!(
                    "step {n}: `meta` is for put steps only, not {}",
                    s.op.as_str()
                ));
            }
            isolation_errors(n, s, &actor_names, &mut e);
            match &s.precondition {
                Some(_) if s.op != Op::Mgmt => e.push(format!(
                    "step {n}: `precondition` is for mgmt steps only, not {}",
                    s.op.as_str()
                )),
                Some(p) => precondition_errors(n, s, p, &mut e),
                None => {}
            }
            match &s.audit {
                Some(_) if s.op != Op::Mgmt => e.push(format!(
                    "step {n}: `audit` is for mgmt steps only, not {}",
                    s.op.as_str()
                )),
                Some(a) => audit_scan_errors(n, s, a, &mut e),
                None => {}
            }
            match &s.inflight {
                Some(_) if !matches!(s.op, Op::Fault | Op::Mgmt) => e.push(format!(
                    "step {n}: `inflight` is for fault steps only, not {} (a mgmt step takes an inflight put)",
                    s.op.as_str()
                )),
                Some(f) => {
                    // CP-001 P2: a mgmt step holds a put in flight across its request, never a get
                    if s.op == Op::Mgmt && f.op != InflightOp::Put {
                        e.push(format!(
                            "step {n}: a mgmt step's inflight is a put, not {}",
                            f.op.as_str()
                        ));
                    }
                    match &f.hold {
                        Some(_) if s.op != Op::Mgmt => e.push(format!(
                            "step {n}: an inflight `hold` is for a mgmt step's put only"
                        )),
                        Some(h) => {
                            if !(1..=MAX_HOLD_MS).contains(&h.within_ms) {
                                e.push(format!(
                                    "step {n}: inflight hold within_ms {} is not 1..={MAX_HOLD_MS}",
                                    h.within_ms
                                ));
                            }
                            audit_match_errors(
                                n,
                                "inflight hold",
                                Some(&h.kind),
                                h.result.as_deref(),
                                h.after.as_deref(),
                                &mut e,
                            );
                        }
                        None => {}
                    }
                    inflight_errors(n, f, &self.steps[..i], !self.actors.is_empty(), &mut e);
                    // the in-flight assertion's ID must not be another step's
                    let id = format!("{}-inflight", s.assertion_id(n));
                    if self
                        .steps
                        .iter()
                        .any(|t| t.id.as_deref() == Some(id.as_str()))
                    {
                        e.push(format!(
                            "step {n}: its inflight assertion `{id}` is another step's id"
                        ));
                    }
                }
                None => {}
            }
            if s.op == Op::Ctl {
                ctl_errors(n, s, self.class, &self.steps[..i], &mut e);
                continue;
            }
            if s.expect.as_ref().is_some_and(|x| !x.stdout.is_empty()) {
                e.push(format!(
                    "step {n}: `expect.stdout` is for ctl steps only, not {}",
                    s.op.as_str()
                ));
            }
            if s.ctl.is_some() {
                e.push(format!(
                    "step {n}: `ctl` is for ctl steps only, not {}",
                    s.op.as_str()
                ));
            }
            if s.expect.as_ref().is_some_and(|x| x.exit.is_some()) {
                e.push(format!(
                    "step {n}: `expect.exit` is for ctl steps only, not {}",
                    s.op.as_str()
                ));
            }
            if s.op == Op::Fault {
                fault_errors(n, s, &self.steps[..i], self.class, &mut e);
                continue;
            }
            for field in s.fault_fields() {
                e.push(format!(
                    "step {n}: `{field}` is for fault steps only, not {}",
                    s.op.as_str()
                ));
            }
            if s.op == Op::Wait {
                wait_errors(n, s, &mut e);
                continue;
            }
            if !self.actors.is_empty() && s.actor.is_none() {
                e.push(format!(
                    "step {n}: [[actor]] is declared, so the step names its `actor`"
                ));
            }
            if s.ms.is_some() {
                e.push(format!(
                    "step {n}: `ms` is for wait only, not {}",
                    s.op.as_str()
                ));
            }
            if let Some(neg) = &s.negative {
                match s.expect.as_ref().and_then(|x| x.status) {
                    Some(st) if !(200..300).contains(&st) => {}
                    _ => e.push(format!(
                        "step {n}: a negative step needs an explicit expect.status that is not 2xx"
                    )),
                }
                if s.expected_body().is_some() {
                    e.push(format!("step {n}: a negative step expects no body"));
                }
                if !valid_code(&neg.guard) {
                    e.push(format!(
                        "step {n}: guard `{}` is not an error code (1-64 of [A-Za-z0-9_], not {})",
                        neg.guard,
                        nv_stx_testkit::evidence::OBSERVED_ACCEPTED
                    ));
                }
                match self.steps[..i]
                    .iter()
                    .find(|p| p.id.as_deref() == Some(neg.paired_positive.as_str()))
                {
                    None => e.push(format!(
                        "step {n}: paired_positive `{}` is no earlier step's id",
                        neg.paired_positive
                    )),
                    Some(p) if p.negative.is_some() => e.push(format!(
                        "step {n}: paired_positive `{}` is a negative step, not a positive one",
                        neg.paired_positive
                    )),
                    Some(_) => {}
                }
            }
            if s.op == Op::Lock {
                lock_errors(n, s, &mut e);
            } else {
                if s.lock.is_some() {
                    e.push(format!(
                        "step {n}: `lock` is for lock steps only, not {}",
                        s.op.as_str()
                    ));
                }
                for (field, _, t) in s.lock_fields() {
                    if field == "lock_token" && (s.op == Op::Put || s.op.is_mpu()) {
                        header_template(n, field, t, &mut e);
                    } else if field == "lock_token" {
                        e.push(format!(
                            "step {n}: `lock_token` is for lock, put and mpu-* steps only, not {}",
                            s.op.as_str()
                        ));
                    } else {
                        e.push(format!(
                            "step {n}: `{field}` is for lock steps only, not {}",
                            s.op.as_str()
                        ));
                    }
                }
            }
            if s.op.is_mpu() {
                mpu_errors(n, s, &mut e);
            } else {
                for (field, set, ops) in [
                    (
                        "upload_id",
                        s.upload_id.is_some(),
                        "mpu-part, mpu-complete and mpu-abort",
                    ),
                    ("part_number", s.part_number.is_some(), "mpu-part"),
                    ("parts", !s.parts.is_empty(), "mpu-complete"),
                ] {
                    if set {
                        e.push(format!(
                            "step {n}: `{field}` is for {ops} steps only, not {}",
                            s.op.as_str()
                        ));
                    }
                }
            }
            unsigned_errors(n, s, &mut e);
            if s.op == Op::Mgmt {
                mgmt_errors(n, s, &mut e);
            } else {
                let expect = s.expect.as_ref();
                for (field, set) in [
                    ("method", s.method.is_some()),
                    ("path", s.path.is_some()),
                    // a limits step sends its body and If-Match (`isolation_errors`)
                    ("body", s.body.is_some() && s.op != Op::Limits),
                    ("idempotency_key", s.idempotency_key.is_some()),
                    ("if_match", s.if_match.is_some() && s.op != Op::Limits),
                    // a lock step saves from its <WriterLockResult> (`lock_errors`), an mpu-create from its
                    // <InitiateMultipartUploadResult> and an mpu-part its ETag (`mpu_errors`), a list its
                    // <ListBucketResult> and a limits step its ETag (`isolation_errors`)
                    (
                        "save",
                        !s.save.is_empty()
                            && !matches!(
                                s.op,
                                Op::Lock | Op::MpuCreate | Op::MpuPart | Op::List | Op::Limits
                            ),
                    ),
                    ("expect.code", expect.is_some_and(|x| x.code.is_some())),
                    (
                        "expect.pointer",
                        expect.is_some_and(|x| x.pointer.is_some()),
                    ),
                    ("expect.json", expect.is_some_and(|x| !x.json.is_empty())),
                ] {
                    if set {
                        e.push(format!(
                            "step {n}: `{field}` is for mgmt steps only, not {}",
                            s.op.as_str()
                        ));
                    }
                }
                match &s.key {
                    // PutBucketLimits addresses the bucket
                    None if s.op == Op::Limits => {}
                    Some(_) if s.op == Op::Limits => {
                        e.push(format!("step {n}: a limits step names no `key`"))
                    }
                    None => e.push(format!("step {n}: a {} needs `key`", s.op.as_str())),
                    // a concurrent put's keys are `<key>-<i>`, so the longest must be valid too
                    Some(k)
                        if s.concurrent.is_some()
                            && !valid_key(&format!("{k}-{}", s.concurrent.unwrap_or(0))) =>
                    {
                        e.push(format!(
                            "step {n}: key `{k}` with its concurrent suffix is not a valid key"
                        ))
                    }
                    Some(k) if !valid_key(k) => e.push(format!(
                        "step {n}: key `{k}` is not 1-{MAX_KEY_BYTES} bytes of [A-Za-z0-9-._~/] without a leading `/` \
                         or a `.`/`..` segment"
                    )),
                    Some(_) => {}
                }
            }
            match (s.op, s.size) {
                (Op::Put | Op::MpuPart, None) => {
                    e.push(format!("step {n}: a {} needs `size`", s.op.as_str()))
                }
                (Op::Put | Op::MpuPart, Some(z)) if z > MAX_PUT_BYTES => e.push(format!(
                    "step {n}: size {z} exceeds the {MAX_PUT_BYTES}-byte single PUT"
                )),
                (Op::Put | Op::MpuPart, Some(_)) | (_, None) => {}
                (op, Some(_)) => e.push(format!(
                    "step {n}: `size` is for put and mpu-part only, not {}",
                    op.as_str()
                )),
            }
            if let Some(st) = s.expect.as_ref().and_then(|x| x.status)
                && !(100..=599).contains(&st)
            {
                e.push(format!(
                    "step {n}: expect.status {st} is not an HTTP status"
                ));
            }
            if s.expected_body() == Some(BodyExpect::SameAsPut) {
                let key = s.key.as_deref().unwrap_or_default();
                if s.op != Op::Get {
                    e.push(format!("step {n}: body = \"same-as-put\" is for get only"));
                } else if self.put_size_before(i, key).is_none() {
                    e.push(format!(
                        "step {n}: body = \"same-as-put\" but no earlier put of `{key}`"
                    ));
                } else if let Some(c) = self.completed_after_put(i, key) {
                    e.push(format!(
                        "step {n}: body = \"same-as-put\" but step {c}, a positive mpu-complete of `{key}`, comes \
                         after that put"
                    ));
                }
            }
        }
        // S5.11: a case not available names its missing piece and the negative step showing its refusal
        for (k, na) in self.not_available.iter().enumerate() {
            if !is_slug(&na.case) {
                e.push(format!(
                    "not_available[{k}]: case `{}` is not 1-64 of [a-z0-9-]",
                    na.case
                ));
            }
            if na.missing.len() > MAX_MISSING_BYTES || !valid_header_text(&na.missing) {
                e.push(format!(
                    "not_available[{k}]: missing is not 1-{MAX_MISSING_BYTES} printable ASCII bytes"
                ));
            }
            match self
                .steps
                .iter()
                .find(|s| s.id.as_deref() == Some(na.deny.as_str()))
            {
                Some(s) if s.negative.is_some() => {}
                Some(_) => e.push(format!(
                    "not_available[{k}]: deny `{}` is a positive step: the refusal is a negative one",
                    na.deny
                )),
                None => e.push(format!(
                    "not_available[{k}]: deny `{}` is no step's id",
                    na.deny
                )),
            }
        }
        if self.class == Some(Class::TierB) {
            e.extend(self.tier_b_errors());
        }
        e
    }

    /// The tier-B class's refusals (module docs): no `/dev/` or `/local/` management route, no `faults` route and no
    /// failpoint named in a `mgmt` step's path or body. Every op of [`Op`] is otherwise a public interface, an
    /// unknown op or field is refused by serde for every class, and a fault target is checked by [`valid_target`]
    /// and [`failpoint_like`] in `fault_errors`.
    pub fn tier_b_errors(&self) -> Vec<String> {
        let mut e = Vec::new();
        for (i, s) in self.steps.iter().enumerate() {
            let n = i + 1;
            if let Some(p) = &s.path
                && let Some(why) = tier_b_path_refusal(p)
            {
                e.push(format!("step {n}: class tier-b refuses path `{p}`: {why}"));
            }
            if let Some(b) = &s.body {
                let mut named = Vec::new();
                json_failpoints(b, &mut named);
                for f in named {
                    e.push(format!(
                        "step {n}: class tier-b refuses a body naming `{f}`: no failpoints in tier B"
                    ));
                }
            }
        }
        e
    }

    /// The size of the latest put of `key` before step index `i` (0-based) by step `i`'s actor (with no `[[actor]]`
    /// declared, every step's actor is the same implicit one). A negative put is skipped: it must be refused, so it
    /// wrote nothing (and a run whose negative put was accepted stops there).
    pub fn put_size_before(&self, i: usize, key: &str) -> Option<u64> {
        self.latest_put_before(i, key)
            .and_then(|j| self.steps[j].size)
    }

    /// The 0-based index of the step [`Scenario::put_size_before`] names.
    fn latest_put_before(&self, i: usize, key: &str) -> Option<usize> {
        let actor = self.steps.get(i).and_then(|s| s.actor.as_deref());
        self.steps[..i.min(self.steps.len())].iter().rposition(|s| {
            s.op == Op::Put
                && s.negative.is_none()
                && s.key.as_deref() == Some(key)
                && s.actor.as_deref() == actor
        })
    }

    /// The 1-based step of a positive `mpu-complete` of `key` by step index `i`'s actor that comes after the put
    /// [`Scenario::put_size_before`] names and before step `i`: it would publish other bytes, so `same-as-put` cannot
    /// name that put.
    fn completed_after_put(&self, i: usize, key: &str) -> Option<usize> {
        let j = self.latest_put_before(i, key)?;
        let actor = self.steps.get(i).and_then(|s| s.actor.as_deref());
        self.steps[j + 1..i.min(self.steps.len())]
            .iter()
            .position(|s| {
                s.op == Op::MpuComplete
                    && s.negative.is_none()
                    && s.key.as_deref() == Some(key)
                    && s.actor.as_deref() == actor
            })
            .map(|k| j + 1 + k + 1)
    }
}

/// The rules of a step's `unsigned_headers` (step `n`, 1-based): S3 steps only; each name lower case, beginning
/// [`UNSIGNED_PREFIX`] (so `host`, `x-amz-*`, `authorization` and every other signing input can never be named), named
/// once, and one of the `x-nv-stx-*` headers the step itself sends.
fn unsigned_errors(n: usize, s: &Step, e: &mut Vec<String>) {
    if s.unsigned_headers.is_empty() {
        return;
    }
    if !s.op.is_s3() {
        e.push(format!(
            "step {n}: `unsigned_headers` is for S3 steps only, not {}",
            s.op.as_str()
        ));
        return;
    }
    let mut seen = std::collections::BTreeSet::new();
    for h in &s.unsigned_headers {
        if !h.starts_with(UNSIGNED_PREFIX)
            || !h
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            e.push(format!(
                "step {n}: unsigned_headers `{h}` is not a lower-case {UNSIGNED_PREFIX}* header name: only those may \
                 be sent unsigned (SEAM-07 INV-S3-25 refusal tests), every other header is always signed"
            ));
        } else if !s.lock_fields().any(|(_, header, _)| header == h) {
            e.push(format!(
                "step {n}: unsigned_headers `{h}` is not a header this step sends"
            ));
        }
        if !seen.insert(h.as_str()) {
            e.push(format!("step {n}: unsigned_headers names `{h}` twice"));
        }
    }
}

/// The rules of an `mpu-*` step (step `n`, 1-based) serde cannot express; its key, size, lock token and the mgmt-only
/// fields are checked with the S3 steps'. `upload_id` on mpu-part, mpu-complete and mpu-abort (required) and never on
/// mpu-create; `part_number` on mpu-part only (required, 1..=[`MAX_PART_NUMBER`]); `parts` on mpu-complete only (1 to
/// [`MAX_PART_NUMBER`] ETags); `save` on mpu-create (an `<InitiateMultipartUploadResult>` element, `UploadId`) and
/// mpu-part (its `ETag` header) only, from a 2xx answer.
fn mpu_errors(n: usize, s: &Step, e: &mut Vec<String>) {
    let op = s.op.as_str();
    let template = |field: &str, t: &str, e: &mut Vec<String>| {
        if t.len() > MAX_MPU_TEXT_BYTES {
            e.push(format!(
                "step {n}: {field} is longer than {MAX_MPU_TEXT_BYTES} bytes"
            ));
        }
        header_template(n, field, t, e);
    };
    match (&s.upload_id, s.op) {
        (None, Op::MpuPart | Op::MpuComplete | Op::MpuAbort) => {
            e.push(format!("step {n}: an {op} needs `upload_id`"))
        }
        (Some(_), Op::MpuCreate) => e.push(format!(
            "step {n}: `upload_id` is for mpu-part, mpu-complete and mpu-abort steps only, not {op}"
        )),
        (Some(t), _) => template("upload_id", t, e),
        (None, _) => {}
    }
    match (s.part_number, s.op) {
        (None, Op::MpuPart) => e.push(format!("step {n}: an mpu-part needs `part_number`")),
        (Some(p), Op::MpuPart) if !(1..=MAX_PART_NUMBER).contains(&p) => e.push(format!(
            "step {n}: part_number {p} is not 1..={MAX_PART_NUMBER}"
        )),
        (Some(_), Op::MpuPart) | (None, _) => {}
        (Some(_), _) => e.push(format!(
            "step {n}: `part_number` is for mpu-part steps only, not {op}"
        )),
    }
    if s.op == Op::MpuComplete {
        if s.parts.is_empty() || s.parts.len() > usize::from(MAX_PART_NUMBER) {
            e.push(format!(
                "step {n}: an mpu-complete needs `parts`, 1-{MAX_PART_NUMBER} ETags"
            ));
        }
        for (k, t) in s.parts.iter().enumerate() {
            template(&format!("parts[{k}]"), t, e);
        }
    } else if !s.parts.is_empty() {
        e.push(format!(
            "step {n}: `parts` is for mpu-complete steps only, not {op}"
        ));
    }
    if s.save.is_empty() {
        return;
    }
    match s.op {
        Op::MpuCreate => save_errors(n, s, "<InitiateMultipartUploadResult>", e),
        Op::MpuPart => {
            save_errors(n, s, "UploadPart answer", e);
            for (var, what) in &s.save {
                if what != "ETag" {
                    e.push(format!(
                        "step {n}: save {var}: an mpu-part saves `ETag` (its answer's header) only, not `{what}`"
                    ));
                }
            }
        }
        // the S3 steps' field check refuses a save on mpu-complete and mpu-abort
        _ => {}
    }
}

/// The rules of an `mpu-create` or `mpu-part` step's `save` (step `n`, 1-based): placeholder names, element
/// names, and a positive step expecting a 2xx `answer` (what the values are read from).
fn save_errors(n: usize, s: &Step, answer: &str, e: &mut Vec<String>) {
    for (var, elem) in &s.save {
        if !valid_var_name(var) {
            e.push(format!(
                "step {n}: save `{var}` is not a placeholder name (1-64 of [a-z0-9_])"
            ));
        }
        if !valid_element(elem) {
            e.push(format!(
                "step {n}: save {var}: `{elem}` is not an XML element name (1-64 of [A-Za-z0-9], a letter first)"
            ));
        }
    }
    if s.negative.is_some() && !s.save.is_empty() {
        e.push(format!("step {n}: a negative step saves nothing"));
    } else if !s.save.is_empty() && !(200..300).contains(&s.expected_status()) {
        e.push(format!(
            "step {n}: an {} step saves from a 2xx {answer} only, not a {} answer",
            s.op.as_str(),
            s.expected_status()
        ));
    }
}

/// A lock field's template (step `n`, 1-based): printable ASCII with a valid placeholder syntax; its value only exists
/// at run time.
fn header_template(n: usize, field: &str, t: &str, e: &mut Vec<String>) {
    if !valid_header_text(t) {
        e.push(format!(
            "step {n}: {field} is not 1 or more printable ASCII"
        ));
    }
    if let Err(why) = fill(t, |_| Some(String::new())) {
        e.push(format!("step {n}: {field}: {why}"));
    }
}

/// The rules of a mgmt step's `precondition` (step `n`, 1-based): a positive step, 1 or more `json` entries (valid
/// pointers, placeholder syntax), and `reason` and `absent` 1-[`MAX_REASON_BYTES`] printable ASCII.
fn precondition_errors(n: usize, s: &Step, p: &Precondition, e: &mut Vec<String>) {
    if s.negative.is_some() {
        e.push(format!(
            "step {n}: a negative step has no precondition (its answer is a refusal)"
        ));
    }
    if p.json.is_empty() {
        e.push(format!(
            "step {n}: precondition.json is empty: name at least one pointer and its required value"
        ));
    }
    for (ptr, v) in &p.json {
        if !valid_pointer(ptr) {
            e.push(format!(
                "step {n}: precondition.json `{ptr}` is not a JSON Pointer with a leading `/`"
            ));
        }
        if let Err(why) = fill(v, |_| Some(String::new())) {
            e.push(format!("step {n}: precondition.json: {why}"));
        }
    }
    for (field, v) in [("reason", Some(&p.reason)), ("absent", p.absent.as_ref())] {
        if let Some(v) = v
            && (!valid_header_text(v) || v.len() > MAX_REASON_BYTES)
        {
            e.push(format!(
                "step {n}: precondition.{field} is not 1-{MAX_REASON_BYTES} printable ASCII bytes"
            ));
        }
    }
    if let Some(m) = &p.missing {
        let expected = s.expect.as_ref().and_then(|x| x.status);
        if !(400..=599).contains(&m.status) || expected == Some(m.status) {
            e.push(format!(
                "step {n}: precondition.missing.status is not a 4xx or 5xx other than expect.status"
            ));
        }
        if !valid_code(&m.detail_code) {
            e.push(format!(
                "step {n}: precondition.missing.detail_code is not 1-64 of [A-Za-z0-9_]"
            ));
        }
    }
}

/// The rules of a put's `meta` (step `n`, 1-based) as written: each key ([`valid_meta_key`]), each value's placeholder
/// syntax, and the limits ([`meta_limit_refusal`]); the filled values are checked again at run time. No message holds a
/// value.
fn meta_errors(n: usize, s: &Step, e: &mut Vec<String>) {
    for (k, v) in &s.meta {
        if !valid_meta_key(k) {
            e.push(format!(
                "step {n}: meta key `{k}` is not 1-{MAX_META_KEY_BYTES} of [a-z0-9-]"
            ));
        }
        if let Err(why) = fill(v, |_| Some(String::new())) {
            e.push(format!("step {n}: meta.{k}: {why}"));
        }
    }
    if let Some(why) = meta_limit_refusal(s.meta.iter().map(|(k, v)| (k.as_str(), v.as_str()))) {
        e.push(format!("step {n}: {why}"));
    }
}

/// The rules of a `lock` step (step `n`, 1-based) serde cannot express; its key and the mgmt-only fields are checked
/// with the S3 steps'.
fn lock_errors(n: usize, s: &Step, e: &mut Vec<String>) {
    if s.lock.is_none() {
        e.push(format!("step {n}: a lock step needs `lock`"));
    }
    for (field, _, t) in s.lock_fields() {
        header_template(n, field, t, e);
    }
    for (var, elem) in &s.save {
        if !valid_var_name(var) {
            e.push(format!(
                "step {n}: save `{var}` is not a placeholder name (1-64 of [a-z0-9_])"
            ));
        }
        if !valid_element(elem) {
            e.push(format!(
                "step {n}: save {var}: `{elem}` is not an XML element name (1-64 of [A-Za-z0-9], a letter first)"
            ));
        }
    }
    if s.negative.is_some() && !s.save.is_empty() {
        e.push(format!("step {n}: a negative step saves nothing"));
    } else if !s.save.is_empty() && !(200..300).contains(&s.expected_status()) {
        e.push(format!(
            "step {n}: a lock step saves from a 2xx <WriterLockResult> only, not a {} answer",
            s.expected_status()
        ));
    }
}

/// The rules of a `wait` step (step `n`, 1-based): `ms`, an optional `actor`, nothing else.
fn wait_errors(n: usize, s: &Step, e: &mut Vec<String>) {
    match s.ms {
        None => e.push(format!("step {n}: a wait needs `ms`")),
        Some(ms) if !(1..=MAX_WAIT_MS).contains(&ms) => {
            e.push(format!("step {n}: ms {ms} is not 1..={MAX_WAIT_MS}"))
        }
        Some(_) => {}
    }
    for (field, set) in [
        ("key", s.key.is_some()),
        ("size", s.size.is_some()),
        ("expect", s.expect.is_some()),
        ("via", s.via.is_some()),
        ("id", s.id.is_some()),
        ("negative", s.negative.is_some()),
        ("method", s.method.is_some()),
        ("path", s.path.is_some()),
        ("body", s.body.is_some()),
        ("idempotency_key", s.idempotency_key.is_some()),
        ("if_match", s.if_match.is_some()),
        ("save", !s.save.is_empty()),
        ("lock", s.lock.is_some()),
        ("lock_token", s.lock_token.is_some()),
        ("expected_counter", s.expected_counter.is_some()),
        ("reason", s.reason.is_some()),
        ("upload_id", s.upload_id.is_some()),
        ("part_number", s.part_number.is_some()),
        ("parts", !s.parts.is_empty()),
        ("unsigned_headers", !s.unsigned_headers.is_empty()),
    ] {
        if set {
            e.push(format!(
                "step {n}: `{field}` is not for a wait (a wait names `ms` and its `actor` only)"
            ));
        }
    }
}

/// Why tier B refuses the management path `p` (written or filled), or `None`: the development API (`/dev/`), the
/// root-only admin socket's routes (`/local/`), a `faults` segment (the fault-arming routes) or a segment naming a
/// failpoint ([`failpoint_like`]).
pub fn tier_b_path_refusal(p: &str) -> Option<&'static str> {
    if p.starts_with("/dev/") || p == "/dev" {
        return Some("`/dev/v1` is the development API, never a tier-B interface");
    }
    if p.starts_with("/local/") {
        return Some("`/local/` routes are the root-only admin socket's, never a tier-B interface");
    }
    let path = p.split(['?', '#']).next().unwrap_or_default();
    if path
        .split('/')
        .any(|seg| seg.eq_ignore_ascii_case("faults") || failpoint_like(seg))
    {
        return Some("it names fault arming or a failpoint: no failpoints in tier B");
    }
    None
}

/// Every key and string value in `v` that names a failpoint ([`failpoint_like`]) or is the key `faults`.
fn json_failpoints(v: &serde_json::Value, out: &mut Vec<String>) {
    use serde_json::Value;
    match v {
        Value::String(s) if failpoint_like(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| json_failpoints(x, out)),
        Value::Object(o) => {
            for (k, x) in o {
                if failpoint_like(k) || k.eq_ignore_ascii_case("faults") {
                    out.push(k.clone());
                }
                json_failpoints(x, out);
            }
        }
        _ => {}
    }
}

/// The rules of a `fault` step (step `n`, 1-based; `earlier` the steps before it): tier-b only, its four fields, an
/// `id` at most, and a positive precheck naming an earlier positive assertion and the state the action changes.
/// A fault step's `inflight` rules (module docs): a valid key; `size` on a `put` (2..=[`MAX_PUT_BYTES`]) and never on
/// a `get`, whose key an earlier positive `put` step put; `fire_after_bytes` 1 to the size less one; no `[[actor]]`.
fn inflight_errors(n: usize, f: &Inflight, earlier: &[Step], actors: bool, e: &mut Vec<String>) {
    if actors {
        e.push(format!(
            "step {n}: `inflight` runs as the single implicit actor: not with [[actor]] declared"
        ));
    }
    if !valid_key(&f.key) {
        e.push(format!(
            "step {n}: inflight key `{}` is not 1-{MAX_KEY_BYTES} bytes of [A-Za-z0-9._~/-]",
            f.key
        ));
    }
    let size = match (f.op, f.size) {
        (InflightOp::Put, None) => {
            e.push(format!("step {n}: an inflight put needs `size`"));
            return;
        }
        (InflightOp::Put, Some(sz)) if !(2..=MAX_PUT_BYTES).contains(&sz) => {
            e.push(format!(
                "step {n}: inflight size {sz} is not 2..={MAX_PUT_BYTES} (a body to pause inside)"
            ));
            return;
        }
        (InflightOp::Put, Some(sz)) => sz,
        (InflightOp::Get, Some(_)) => {
            e.push(format!(
                "step {n}: an inflight get names no `size` (it is the earlier put's)"
            ));
            return;
        }
        (InflightOp::Get, None) => {
            let put = earlier.iter().rev().find(|s| {
                s.op == Op::Put && s.negative.is_none() && s.key.as_deref() == Some(&f.key)
            });
            match put.and_then(|s| s.size) {
                Some(sz) => sz,
                None => {
                    e.push(format!(
                        "step {n}: an inflight get of `{}` needs an earlier positive put of that key",
                        f.key
                    ));
                    return;
                }
            }
        }
    };
    if f.fire_after_bytes == 0 || f.fire_after_bytes >= size {
        e.push(format!(
            "step {n}: inflight fire_after_bytes {} is not 1..{size} (inside the {size}-byte body)",
            f.fire_after_bytes
        ));
    }
}

fn fault_errors(n: usize, s: &Step, earlier: &[Step], class: Option<Class>, e: &mut Vec<String>) {
    if class != Some(Class::TierB) {
        e.push(format!(
            "step {n}: a fault step needs class = \"tier-b\" (development scenarios arm faults through /dev/v1)"
        ));
    }
    for (field, set) in [
        ("actor", s.actor.is_some()),
        ("key", s.key.is_some()),
        ("size", s.size.is_some()),
        ("expect", s.expect.is_some()),
        ("via", s.via.is_some()),
        ("negative", s.negative.is_some()),
        ("method", s.method.is_some()),
        ("path", s.path.is_some()),
        ("body", s.body.is_some()),
        ("idempotency_key", s.idempotency_key.is_some()),
        ("if_match", s.if_match.is_some()),
        ("save", !s.save.is_empty()),
        ("lock", s.lock.is_some()),
        ("lock_token", s.lock_token.is_some()),
        ("expected_counter", s.expected_counter.is_some()),
        ("reason", s.reason.is_some()),
        ("ms", s.ms.is_some()),
        ("upload_id", s.upload_id.is_some()),
        ("part_number", s.part_number.is_some()),
        ("parts", !s.parts.is_empty()),
        ("unsigned_headers", !s.unsigned_headers.is_empty()),
    ] {
        if set {
            e.push(format!(
                "step {n}: `{field}` is not for a fault (a fault names controller, target, action, \
                 positive_precheck and its id only)"
            ));
        }
    }
    match &s.target {
        None => e.push(format!("step {n}: a fault step needs `target`")),
        Some(t) if !valid_target(t) => e.push(format!(
            "step {n}: target `{t}` is not 1-128 of [A-Za-z0-9._@/+-], an alphanumeric first, without a `.`/`..` \
             segment or an IPv4 address"
        )),
        Some(t) if failpoint_like(t) => e.push(format!(
            "step {n}: target `{t}` names a failpoint: no failpoints in tier B"
        )),
        Some(_) => {}
    }
    let (Some(c), Some(a)) = (s.controller, s.action) else {
        for (field, set) in [
            ("controller", s.controller.is_some()),
            ("action", s.action.is_some()),
        ] {
            if !set {
                e.push(format!("step {n}: a fault step needs `{field}`"));
            }
        }
        return;
    };
    let Some((before, _)) = transition(c, a) else {
        e.push(format!(
            "step {n}: action `{}` is not a {} action",
            a.as_str(),
            c.as_str()
        ));
        return;
    };
    let Some(pre) = &s.positive_precheck else {
        e.push(format!(
            "step {n}: a fault step needs `positive_precheck` (MVP §18 L1289)"
        ));
        return;
    };
    if pre.state != before {
        e.push(format!(
            "step {n}: positive_precheck.state `{}` is not `{before}`, the state {} {} changes",
            pre.state,
            c.as_str(),
            a.as_str()
        ));
    }
    match earlier
        .iter()
        .find(|p| p.id.as_deref() == Some(pre.step.as_str()))
    {
        None => e.push(format!(
            "step {n}: positive_precheck.step `{}` is no earlier step's id",
            pre.step
        )),
        Some(p) if p.negative.is_some() || matches!(p.op, Op::Wait | Op::Fault) => {
            e.push(format!(
                "step {n}: positive_precheck.step `{}` is not a positive assertion (a negative, wait or fault step)",
                pre.step
            ))
        }
        Some(_) => {}
    }
}

/// The rules of a `ctl` step (step `n`, 1-based; `earlier` the steps before it): tier-b only, `ctl` ([`ctl::errors`]),
/// an `id` and `expect.exit` at most; an S3 command ([`ctl::is_s3_command`], S2.19 slice 15 (iii)) may also name
/// `actor`, `via`, `negative`, `save` and `expect.stdout` ([`ctl_s3_errors`]).
fn ctl_errors(n: usize, s: &Step, class: Option<Class>, earlier: &[Step], e: &mut Vec<String>) {
    if class != Some(Class::TierB) {
        e.push(format!(
            "step {n}: a ctl step needs class = \"tier-b\" (its allowlist is the tier-B class's)"
        ));
    }
    let expect = s.expect.as_ref();
    let s3 = s
        .ctl
        .as_deref()
        .and_then(ctl::command)
        .is_some_and(|(w, _)| ctl::is_s3_command(w));
    if s3 {
        ctl_s3_errors(n, s, earlier, e);
    }
    for (field, set) in [
        ("actor", !s3 && s.actor.is_some()),
        ("key", s.key.is_some()),
        ("size", s.size.is_some()),
        ("via", !s3 && s.via.is_some()),
        ("negative", !s3 && s.negative.is_some()),
        ("method", s.method.is_some()),
        ("path", s.path.is_some()),
        ("body", s.body.is_some()),
        ("idempotency_key", s.idempotency_key.is_some()),
        ("if_match", s.if_match.is_some()),
        ("save", !s3 && !s.save.is_empty()),
        (
            "expect.stdout",
            !s3 && expect.is_some_and(|x| !x.stdout.is_empty()),
        ),
        ("lock", s.lock.is_some()),
        ("lock_token", s.lock_token.is_some()),
        ("expected_counter", s.expected_counter.is_some()),
        ("reason", s.reason.is_some()),
        ("ms", s.ms.is_some()),
        ("controller", s.controller.is_some()),
        ("target", s.target.is_some()),
        ("action", s.action.is_some()),
        ("positive_precheck", s.positive_precheck.is_some()),
        ("upload_id", s.upload_id.is_some()),
        ("part_number", s.part_number.is_some()),
        ("parts", !s.parts.is_empty()),
        ("unsigned_headers", !s.unsigned_headers.is_empty()),
        ("expect.status", expect.is_some_and(|x| x.status.is_some())),
        ("expect.body", expect.is_some_and(|x| x.body.is_some())),
        ("expect.code", expect.is_some_and(|x| x.code.is_some())),
        (
            "expect.pointer",
            expect.is_some_and(|x| x.pointer.is_some()),
        ),
        ("expect.json", expect.is_some_and(|x| !x.json.is_empty())),
        (
            "expect.retry_after",
            expect.is_some_and(|x| x.retry_after.is_some()),
        ),
    ] {
        if set {
            e.push(format!(
                "step {n}: `{field}` is not for a ctl step (a ctl step names ctl, and may name its id and \
                 expect.exit)"
            ));
        }
    }
    if let Some(x) = expect.and_then(|x| x.exit)
        && (x == ctl::EXIT_USAGE || !ctl::EXIT_CODES.contains(&x))
    {
        e.push(format!(
            "step {n}: expect.exit {x} is not a SEAM-20 §3.26 exit code other than {} (a usage error is never a \
             verdict)",
            ctl::EXIT_USAGE
        ));
    }
    match &s.ctl {
        None => e.push(format!("step {n}: a ctl step needs `ctl`")),
        Some(argv) => e.extend(
            ctl::errors(argv)
                .into_iter()
                .map(|why| format!("step {n}: {why}")),
        ),
    }
}

/// The rules of a `ctl` S3 command's optional fields (S2.19 slice 15 (iii); module docs, "ctl S3 commands"): `via`
/// only with `actor`; a negative step expects a refusal exit (not 0, 2, 9 or 13), names an error code as its guard and
/// pairs with an earlier positive step; `save` (positive, exit 0) takes `stdout` only; `expect.stdout` (positive, exit
/// 0) holds 1-[`ctl::MAX_STDOUT_EXPECT`] line prefixes of printable ASCII or tab.
fn ctl_s3_errors(n: usize, s: &Step, earlier: &[Step], e: &mut Vec<String>) {
    let exit = ctl::expected_exit(s);
    let stdout = s.expect.as_ref().map_or(&[][..], |x| &x.stdout[..]);
    if s.via.is_some() && s.actor.is_none() {
        e.push(format!(
            "step {n}: `via` needs `actor` (whose credentials the request is signed with)"
        ));
    }
    if let Some(neg) = &s.negative {
        if s.expect.as_ref().and_then(|x| x.exit).is_none()
            || [
                0,
                ctl::EXIT_USAGE,
                ctl::EXIT_UNSUPPORTED,
                ctl::EXIT_TRANSPORT,
            ]
            .contains(&exit)
        {
            e.push(format!(
                "step {n}: a negative ctl step needs an explicit expect.exit that is a refusal (not 0, {}, {} or {})",
                ctl::EXIT_USAGE,
                ctl::EXIT_UNSUPPORTED,
                ctl::EXIT_TRANSPORT
            ));
        }
        if !valid_code(&neg.guard) {
            e.push(format!(
                "step {n}: guard `{}` is not an error code (1-64 of [A-Za-z0-9_], not {})",
                neg.guard,
                nv_stx_testkit::evidence::OBSERVED_ACCEPTED
            ));
        }
        match earlier
            .iter()
            .find(|p| p.id.as_deref() == Some(neg.paired_positive.as_str()))
        {
            None => e.push(format!(
                "step {n}: paired_positive `{}` is no earlier step's id",
                neg.paired_positive
            )),
            Some(p) if p.negative.is_some() => e.push(format!(
                "step {n}: paired_positive `{}` is a negative step, not a positive one",
                neg.paired_positive
            )),
            Some(_) => {}
        }
        if !s.save.is_empty() || !stdout.is_empty() {
            e.push(format!(
                "step {n}: a negative ctl step names no `save` and no `expect.stdout`"
            ));
        }
    }
    if (!s.save.is_empty() || !stdout.is_empty()) && exit != 0 {
        e.push(format!(
            "step {n}: `save` and `expect.stdout` need the expected exit 0 (a refusal prints nothing on stdout)"
        ));
    }
    for (var, from) in &s.save {
        if !valid_var_name(var) {
            e.push(format!(
                "step {n}: save `{var}` is not a placeholder name (1-64 of [a-z0-9_])"
            ));
        }
        if from != ctl::SAVE_STDOUT {
            e.push(format!(
                "step {n}: save {var}: a ctl step saves `{}` only (its one-token stdout), not `{from}`",
                ctl::SAVE_STDOUT
            ));
        }
    }
    if stdout.len() > ctl::MAX_STDOUT_EXPECT {
        e.push(format!(
            "step {n}: expect.stdout has more than {} entries",
            ctl::MAX_STDOUT_EXPECT
        ));
    }
    for (k, p) in stdout.iter().enumerate() {
        if !ctl::valid_stdout_prefix(p) {
            e.push(format!(
                "step {n}: expect.stdout entry {} is not 1-{} bytes of printable ASCII or tab",
                k + 1,
                ctl::MAX_ARG_BYTES
            ));
        }
        if let Err(why) = fill(p, |_| Some(String::new())) {
            e.push(format!("step {n}: expect.stdout entry {}: {why}", k + 1));
        }
    }
}

/// The rules of a mgmt step's `audit` scan (step `n`, 1-based; module docs): a positive `GET` of exactly
/// [`AUDIT_PATH`] expecting 200, inflight-free, that marks, matches or both.
fn audit_scan_errors(n: usize, s: &Step, a: &AuditScan, e: &mut Vec<String>) {
    if s.method != Some(Method::Get) || s.path.as_deref() != Some(AUDIT_PATH) {
        e.push(format!(
            "step {n}: `audit` scans `GET {AUDIT_PATH}` only (no query: the scan pages itself)"
        ));
    }
    if s.expect.as_ref().and_then(|x| x.status) != Some(200) {
        e.push(format!("step {n}: an `audit` step expects status 200"));
    }
    if s.negative.is_some() || s.inflight.is_some() {
        e.push(format!(
            "step {n}: an `audit` step is a positive step with no inflight"
        ));
    }
    match &a.mark {
        Some(m) if !valid_var_name(m) => e.push(format!(
            "step {n}: audit mark `{m}` is not a placeholder name (1-64 of [a-z0-9_])"
        )),
        Some(m) if s.save.contains_key(m) => e.push(format!(
            "step {n}: audit mark `{m}` is also a `save` of the step"
        )),
        _ => {}
    }
    if a.mark.is_none() && a.kind.is_none() {
        e.push(format!(
            "step {n}: `audit` needs a `mark`, a `kind` or both"
        ));
    }
    if a.kind.is_none() && (a.result.is_some() || a.after.is_some()) {
        e.push(format!(
            "step {n}: audit `result` and `after` qualify a `kind`"
        ));
    }
    audit_match_errors(
        n,
        "audit",
        a.kind.as_deref(),
        a.result.as_deref(),
        a.after.as_deref(),
        e,
    );
}

/// An audit match's fields (`audit` or an inflight `hold`): a kind name of `[a-z][a-z0-9._]*` (1-128), a result
/// of [`AUDIT_RESULTS`], an `after` template.
fn audit_match_errors(
    n: usize,
    field: &str,
    kind: Option<&str>,
    result: Option<&str>,
    after: Option<&str>,
    e: &mut Vec<String>,
) {
    if let Some(k) = kind
        && !(k.len() <= 128
            && k.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && k.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_'))
    {
        e.push(format!(
            "step {n}: {field} kind `{k}` is not an audit kind name ([a-z][a-z0-9._]*, 1-128)"
        ));
    }
    if let Some(r) = result
        && !AUDIT_RESULTS.contains(&r)
    {
        e.push(format!(
            "step {n}: {field} result `{r}` is not one of {}",
            AUDIT_RESULTS.join(", ")
        ));
    }
    if let Some(t) = after
        && let Err(why) = fill(t, |_| Some(String::new()))
    {
        e.push(format!("step {n}: {field} after: {why}"));
    }
}

/// The rules of a `mgmt` step (step `n`, 1-based) serde cannot express.
/// The S5.11 isolation fields' rules (step `n`, 1-based; module docs "Isolation steps"), for every op: `host_of` on
/// S3 steps naming another declared actor than the carrying endpoint's; `presigned` on get and head without any
/// `x-nv-stx-*` header; `max_keys`, `continuation_token` and a `NextContinuationToken` save on list only; `body`,
/// `if_match` and an `ETag` save on limits (both required); `concurrent` on a negative put with `expect.admitted`
/// below it; `expect.message` on negative S3 steps only.
fn isolation_errors(
    n: usize,
    s: &Step,
    actors: &std::collections::BTreeSet<&str>,
    e: &mut Vec<String>,
) {
    let op = s.op.as_str();
    if let Some(h) = &s.host_of {
        if !s.op.is_s3() {
            e.push(format!(
                "step {n}: `host_of` is for S3 steps only, not {op}"
            ));
        } else if !actors.contains(h.as_str()) {
            e.push(format!(
                "step {n}: host_of `{h}` is not a declared [[actor]]"
            ));
        } else if s.endpoint_actor() == Some(h.as_str()) {
            e.push(format!(
                "step {n}: host_of `{h}` is the carrying endpoint's own actor: Host would equal the SNI"
            ));
        }
    }
    if s.presigned {
        if !matches!(s.op, Op::Get | Op::Head) {
            e.push(format!(
                "step {n}: `presigned` is for get and head only, not {op}"
            ));
        }
        if s.lock_fields().next().is_some() || !s.unsigned_headers.is_empty() {
            e.push(format!(
                "step {n}: a presigned step sends no x-nv-stx-* header: its query signs host only"
            ));
        }
    }
    if s.op == Op::List {
        if let Some(k) = s.max_keys
            && !(1..=MAX_LIST_KEYS).contains(&k)
        {
            e.push(format!("step {n}: max_keys {k} is not 1..={MAX_LIST_KEYS}"));
        }
        if let Some(t) = &s.continuation_token {
            if t.len() > MAX_TOKEN_TEXT_BYTES {
                e.push(format!(
                    "step {n}: continuation_token is longer than {MAX_TOKEN_TEXT_BYTES} bytes"
                ));
            }
            header_template(n, "continuation_token", t, e);
        }
        for (var, what) in &s.save {
            if what != "NextContinuationToken" {
                e.push(format!(
                    "step {n}: save {var}: a list saves `NextContinuationToken` only, not `{what}`"
                ));
            }
        }
        save_errors(n, s, "<ListBucketResult>", e);
    } else {
        for (field, set) in [
            ("max_keys", s.max_keys.is_some()),
            ("continuation_token", s.continuation_token.is_some()),
        ] {
            if set {
                e.push(format!(
                    "step {n}: `{field}` is for list steps only, not {op}"
                ));
            }
        }
    }
    if s.op == Op::Limits {
        match &s.body {
            None => e.push(format!("step {n}: a limits step needs `body`")),
            Some(b @ serde_json::Value::Object(_)) => {
                match fill_json(b, &|_| Some("null".to_owned())) {
                    Err(why) => e.push(format!("step {n}: body: {why}")),
                    Ok(v) if v.to_string().len() > MAX_LIMITS_BODY_BYTES => e.push(format!(
                        "step {n}: body is longer than {MAX_LIMITS_BODY_BYTES} bytes"
                    )),
                    Ok(_) => {}
                }
            }
            Some(_) => e.push(format!("step {n}: `body` is not a table")),
        }
        // PutBucketLimits is conditional by construction (SEAM-21 §3.20), so the step names its If-Match
        match &s.if_match {
            None => e.push(format!("step {n}: a limits step needs `if_match`")),
            Some(v) if v.is_empty() || !v.bytes().all(|b| (0x21..=0x7e).contains(&b)) => {
                e.push(format!("step {n}: if_match is not 1 or more visible ASCII"))
            }
            Some(v) => header_template(n, "if_match", v, e),
        }
        for (var, what) in &s.save {
            if what != "ETag" {
                e.push(format!(
                    "step {n}: save {var}: a limits step saves `ETag` (its answer's header) only, not `{what}`"
                ));
            }
        }
        save_errors(n, s, "PutBucketLimits answer", e);
    }
    let expect = s.expect.as_ref();
    let admitted = expect.and_then(|x| x.admitted);
    match (s.concurrent, admitted) {
        (Some(_), _) if s.op != Op::Put => e.push(format!(
            "step {n}: `concurrent` is for put steps only, not {op}"
        )),
        (Some(c), _) if !(2..=MAX_CONCURRENT).contains(&c) => e.push(format!(
            "step {n}: concurrent {c} is not 2..={MAX_CONCURRENT}"
        )),
        (Some(_), _) if s.negative.is_none() => e.push(format!(
            "step {n}: a concurrent put is a negative step: its refused requests name the guard"
        )),
        (Some(_), None) => e.push(format!("step {n}: a concurrent put needs expect.admitted")),
        (Some(c), Some(a)) if a >= c => e.push(format!(
            "step {n}: expect.admitted {a} is not below concurrent {c}: one request at least is refused"
        )),
        (None, Some(_)) => e.push(format!(
            "step {n}: `expect.admitted` is for a concurrent put only"
        )),
        _ => {}
    }
    if let Some(m) = expect.and_then(|x| x.message.as_deref()) {
        if !s.op.is_s3() || s.negative.is_none() {
            e.push(format!(
                "step {n}: `expect.message` is for negative S3 steps only, not this {op}"
            ));
        }
        if m.len() > MAX_MESSAGE_BYTES || !valid_header_text(m) {
            e.push(format!(
                "step {n}: expect.message is not 1-{MAX_MESSAGE_BYTES} printable ASCII bytes"
            ));
        }
    }
}

fn mgmt_errors(n: usize, s: &Step, e: &mut Vec<String>) {
    // a placeholder's syntax is checked here; its value only exists at run time
    let template = |field: &str, t: &str, e: &mut Vec<String>| {
        if let Err(why) = fill(t, |_| Some(String::new())) {
            e.push(format!("step {n}: {field}: {why}"));
        }
    };
    for (field, set) in [("key", s.key.is_some()), ("via", s.via.is_some())] {
        if set {
            e.push(format!("step {n}: `{field}` is for S3 steps, not mgmt"));
        }
    }
    if s.method.is_none() {
        e.push(format!("step {n}: a mgmt step needs `method`"));
    }
    match &s.path {
        None => e.push(format!("step {n}: a mgmt step needs `path`")),
        Some(p)
            if !(p.starts_with("/v1/") || p.starts_with(DEV_API_PREFIX))
                || !p.bytes().all(|b| (0x21..=0x7e).contains(&b)) =>
        {
            e.push(format!(
                "step {n}: path `{p}` is not a `/v1/` route of visible ASCII nor a `{DEV_API_PREFIX}` one"
            ))
        }
        Some(p) => template("path", p, e),
    }
    match &s.body {
        None => {}
        Some(b @ serde_json::Value::Object(_)) => {
            // the check value is JSON too (`null`), so a `{json:<name>}` checks its name only
            if let Err(why) = fill_json(b, &|_| Some("null".to_owned())) {
                e.push(format!("step {n}: body: {why}"));
            }
        }
        Some(_) => e.push(format!("step {n}: `body` is not a table")),
    }
    for (field, v) in [
        ("idempotency_key", &s.idempotency_key),
        ("if_match", &s.if_match),
    ] {
        if let Some(v) = v {
            if v.is_empty() || !v.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                e.push(format!("step {n}: {field} is not 1 or more visible ASCII"));
            }
            template(field, v, e);
        }
    }
    for (var, p) in &s.save {
        if !valid_var_name(var) {
            e.push(format!(
                "step {n}: save `{var}` is not a placeholder name (1-64 of [a-z0-9_])"
            ));
        }
        if !valid_pointer(p) {
            e.push(format!(
                "step {n}: save {var}: `{p}` is not a JSON Pointer with a leading `/`"
            ));
        }
    }
    if s.negative.is_some() && !s.save.is_empty() {
        e.push(format!("step {n}: a negative step saves nothing"));
    }
    let Some(x) = &s.expect else {
        e.push(format!(
            "step {n}: a mgmt step needs an explicit expect.status"
        ));
        return;
    };
    if x.status.is_none() {
        e.push(format!(
            "step {n}: a mgmt step needs an explicit expect.status"
        ));
    }
    if let Some(c) = &x.code {
        if s.negative.is_some() {
            e.push(format!(
                "step {n}: a negative step's code is its guard, not expect.code"
            ));
        }
        if !valid_code(c) {
            e.push(format!(
                "step {n}: expect.code `{c}` is not an error code (1-64 of [A-Za-z0-9_])"
            ));
        }
    }
    if x.retry_after.is_some() {
        e.push(format!(
            "step {n}: `expect.retry_after` is for S3 steps, not mgmt"
        ));
    }
    if let Some(p) = &x.pointer
        && !valid_pointer(p)
    {
        e.push(format!(
            "step {n}: expect.pointer `{p}` is not a JSON Pointer with a leading `/`"
        ));
    }
    for (p, v) in &x.json {
        if !valid_pointer(p) {
            e.push(format!(
                "step {n}: expect.json `{p}` is not a JSON Pointer with a leading `/`"
            ));
        }
        template("expect.json", v, e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = r#"
schema  = "nv-stx.scenario.v1"
code    = "lk"
name    = "t"
seed    = 1
purpose = "p"

[health]
probes = ["s3-endpoint-reachable"]
"#;

    fn parse(steps: &str) -> Result<Scenario, String> {
        Scenario::parse(&format!("{HEAD}\n{steps}"))
    }

    fn refused(steps: &str, want: &str) {
        let e = parse(steps).unwrap_err();
        assert!(e.contains(want), "`{want}` not in: {e}");
    }

    const ACQUIRE: &str = r#"
[[step]]
id   = "acq"
op   = "lock"
lock = "acquire"
key  = "k"
save = { tok = "LockToken", ctr = "FencingCounter" }
"#;

    /// The lock fields, `wait` and a put's token parse; a lock step's status defaults to 200, a wait's to none.
    #[test]
    fn lock_wait_and_put_token_parse() {
        let sc = parse(&format!(
            r#"{ACQUIRE}
[[step]]
op               = "lock"
lock             = "break"
key              = "k"
expected_counter = "{{ctr}}"
reason           = "operator break"
expect           = {{ status = 409 }}
negative         = {{ paired_positive = "acq", pairing = "denied-vs-permitted-same-fixture", guard = "OperationAborted", falsified_by = "known-invalid" }}

[[step]]
op = "wait"
ms = 61000

[[step]]
op         = "put"
key        = "k"
size       = 10
lock_token = "{{tok}}"
"#
        ))
        .unwrap();
        let s = &sc.steps;
        assert_eq!((s[0].op, s[0].lock), (Op::Lock, Some(LockAction::Acquire)));
        assert_eq!(s[0].expected_status(), 200);
        assert_eq!(s[0].save.get("tok").map(String::as_str), Some("LockToken"));
        assert_eq!(
            s[1].lock.map(LockAction::query),
            Some("x-nv-stx-lock-break")
        );
        let fields: Vec<_> = s[1].lock_fields().collect();
        assert_eq!(
            fields,
            [
                (
                    "expected_counter",
                    "x-nv-stx-lock-expected-counter",
                    "{ctr}"
                ),
                ("reason", "x-nv-stx-lock-reason", "operator break")
            ]
        );
        assert_eq!(
            (s[2].op, s[2].ms, s[2].expected_status()),
            (Op::Wait, Some(61000), 0)
        );
        assert_eq!(
            s[3].lock_fields().collect::<Vec<_>>(),
            [("lock_token", "x-nv-stx-lock-token", "{tok}")]
        );
        for (a, q) in [
            (LockAction::Acquire, "x-nv-stx-lock-acquire"),
            (LockAction::Heartbeat, "x-nv-stx-lock-heartbeat"),
            (LockAction::Release, "x-nv-stx-lock-release"),
            (LockAction::Reconcile, "x-nv-stx-lock-reconcile"),
        ] {
            assert_eq!(a.query(), q);
        }
    }

    /// DENY: lock fields on get, list and mgmt are refused, `lock_token` everywhere but lock and put; PRESERVE: the
    /// same fields parse on a lock step (`lock_wait_and_put_token_parse`).
    #[test]
    fn lock_fields_refused_off_lock_steps() {
        for op in ["get", "list", "head", "delete"] {
            for (field, value) in [
                ("lock", "\"acquire\""),
                ("expected_counter", "\"1\""),
                ("reason", "\"r\""),
            ] {
                refused(
                    &format!("[[step]]\nop = \"{op}\"\nkey = \"k\"\n{field} = {value}\n"),
                    &format!("step 1: `{field}` is for lock steps only, not {op}"),
                );
            }
            refused(
                &format!("[[step]]\nop = \"{op}\"\nkey = \"k\"\nlock_token = \"t\"\n"),
                &format!("step 1: `lock_token` is for lock, put and mpu-* steps only, not {op}"),
            );
        }
        let mgmt = "[[step]]\nop = \"mgmt\"\nmethod = \"GET\"\npath = \"/v1/x\"\nexpect = { status = 200 }\n";
        refused(
            &format!("{mgmt}lock = \"release\"\n"),
            "step 1: `lock` is for lock steps only, not mgmt",
        );
        refused(
            &format!("{mgmt}lock_token = \"t\"\n"),
            "step 1: `lock_token` is for lock, put and mpu-* steps only, not mgmt",
        );
        refused(
            &format!("{mgmt}reason = \"r\"\n"),
            "step 1: `reason` is for lock steps only, not mgmt",
        );
        // a put's save stays mgmt/lock only
        refused(
            "[[step]]\nop = \"put\"\nkey = \"k\"\nsize = 1\nsave = { a = \"LockToken\" }\n",
            "step 1: `save` is for mgmt steps only, not put",
        );
        refused(
            "[[step]]\nop = \"put\"\nkey = \"k\"\nsize = 1\nms = 5\n",
            "step 1: `ms` is for wait only, not put",
        );
    }

    /// The multipart steps parse: their ops, status defaults (abort 204), `upload_id`, `part_number`, `parts`, the
    /// lock token and the saves; `unsigned_headers` naming the step's own `x-nv-stx-*` header parses on an S3 step.
    #[test]
    fn mpu_steps_and_unsigned_headers_parse() {
        let sc = parse(
            r#"
[[step]]
id         = "create"
op         = "mpu-create"
key        = "k"
lock_token = "{tok}"
save       = { up = "UploadId" }

[[step]]
op          = "mpu-part"
key         = "k"
upload_id   = "{up}"
part_number = 10000
size        = 5
lock_token  = "{tok}"
save        = { e1 = "ETag" }

[[step]]
op         = "mpu-complete"
key        = "k"
upload_id  = "{up}"
parts      = ["{e1}"]
lock_token = "{tok}"

[[step]]
op        = "mpu-abort"
key       = "k"
upload_id = "{up}"

[[step]]
op               = "lock"
lock             = "heartbeat"
key              = "k"
lock_token       = "{tok}"
unsigned_headers = ["x-nv-stx-lock-token"]
expect           = { status = 400 }
negative         = { paired_positive = "create", pairing = "denied-vs-permitted-same-fixture", guard = "InvalidRequest", falsified_by = "deliberate-omission" }
"#,
        )
        .unwrap();
        let s = &sc.steps;
        let ops: Vec<_> = s.iter().map(|s| (s.op, s.op.as_str())).collect();
        assert_eq!(
            ops,
            [
                (Op::MpuCreate, "mpu-create"),
                (Op::MpuPart, "mpu-part"),
                (Op::MpuComplete, "mpu-complete"),
                (Op::MpuAbort, "mpu-abort"),
                (Op::Lock, "lock"),
            ]
        );
        let statuses: Vec<_> = s.iter().map(Step::expected_status).collect();
        assert_eq!(statuses, [200, 200, 200, 204, 400]);
        assert!(s[..4].iter().all(|s| s.op.is_s3() && s.op.is_mpu()));
        assert!(!s[4].op.is_mpu());
        assert_eq!(s[0].save.get("up").map(String::as_str), Some("UploadId"));
        assert_eq!(
            (s[1].upload_id.as_deref(), s[1].part_number, s[1].size),
            (Some("{up}"), Some(10000), Some(5))
        );
        assert_eq!(s[2].parts, ["{e1}"]);
        assert_eq!(
            s[2].lock_fields().collect::<Vec<_>>(),
            [("lock_token", "x-nv-stx-lock-token", "{tok}")]
        );
        assert_eq!(s[4].unsigned_headers, ["x-nv-stx-lock-token"]);
        // a part's bytes are its own: never the whole PUT's, nor another part's
        assert_ne!(part_index_for(None, "k", 1), object_index_for(None, "k"));
        assert_ne!(part_index_for(None, "k", 1), part_index_for(None, "k", 2));
    }

    /// DENY: `unsigned_headers` naming anything but a lower-case `x-nv-stx-*` header (`host`, `authorization`, an
    /// `x-amz-*` signing input or user metadata, an upper-case name), a header the step does not send, a repeat, or on
    /// a non-S3 step; PRESERVE: the step's own lock header parses (`mpu_steps_and_unsigned_headers_parse`).
    #[test]
    fn unsigned_headers_rules() {
        let put = "[[step]]\nop = \"put\"\nkey = \"k\"\nsize = 1\nlock_token = \"t\"\nmeta = { m = \"v\" }\n";
        for name in [
            "host",
            "authorization",
            "x-amz-date",
            "x-amz-content-sha256",
            "x-amz-security-token",
            "x-amz-meta-m",
            "content-length",
            "X-Nv-Stx-Lock-Token",
            "x-nv-stx-lock token",
        ] {
            refused(
                &format!("{put}unsigned_headers = [\"{name}\"]\n"),
                &format!(
                    "step 1: unsigned_headers `{name}` is not a lower-case x-nv-stx-* header name"
                ),
            );
        }
        refused(
            &format!("{put}unsigned_headers = [\"x-nv-stx-lock-reason\"]\n"),
            "step 1: unsigned_headers `x-nv-stx-lock-reason` is not a header this step sends",
        );
        refused(
            &format!(
                "{put}unsigned_headers = [\"x-nv-stx-lock-token\", \"x-nv-stx-lock-token\"]\n"
            ),
            "step 1: unsigned_headers names `x-nv-stx-lock-token` twice",
        );
        refused(
            "[[step]]\nop = \"mgmt\"\nmethod = \"GET\"\npath = \"/v1/x\"\nexpect = { status = 200 }\n\
             unsigned_headers = [\"x-nv-stx-lock-token\"]\n",
            "step 1: `unsigned_headers` is for S3 steps only, not mgmt",
        );
        refused(
            "[[step]]\nop = \"wait\"\nms = 1\nunsigned_headers = [\"x-nv-stx-lock-token\"]\n",
            "step 1: `unsigned_headers` is not for a wait",
        );
        // PRESERVE: the put's own token
        parse(&format!(
            "{put}unsigned_headers = [\"x-nv-stx-lock-token\"]\n"
        ))
        .unwrap();
    }

    /// DENY: an mpu step without its required fields, a field on the wrong op, a part number out of range, a save that
    /// is not the op's, a save on a negative step, and `same-as-put` after a positive mpu-complete of the key.
    #[test]
    fn mpu_rules() {
        refused(
            "[[step]]\nop = \"mpu-part\"\nkey = \"k\"\nsize = 1\npart_number = 1\n",
            "step 1: an mpu-part needs `upload_id`",
        );
        refused(
            "[[step]]\nop = \"mpu-part\"\nkey = \"k\"\nupload_id = \"u\"\nsize = 1\n",
            "step 1: an mpu-part needs `part_number`",
        );
        refused(
            "[[step]]\nop = \"mpu-part\"\nkey = \"k\"\nupload_id = \"u\"\npart_number = 1\n",
            "step 1: a mpu-part needs `size`",
        );
        for p in [0, 10001] {
            refused(
                &format!(
                    "[[step]]\nop = \"mpu-part\"\nkey = \"k\"\nupload_id = \"u\"\nsize = 1\npart_number = {p}\n"
                ),
                &format!("step 1: part_number {p} is not 1..=10000"),
            );
        }
        refused(
            "[[step]]\nop = \"mpu-complete\"\nkey = \"k\"\nupload_id = \"u\"\n",
            "step 1: an mpu-complete needs `parts`",
        );
        refused(
            "[[step]]\nop = \"mpu-abort\"\nkey = \"k\"\n",
            "step 1: an mpu-abort needs `upload_id`",
        );
        refused(
            "[[step]]\nop = \"mpu-create\"\nkey = \"k\"\nupload_id = \"u\"\n",
            "step 1: `upload_id` is for mpu-part, mpu-complete and mpu-abort steps only, not mpu-create",
        );
        refused(
            "[[step]]\nop = \"mpu-complete\"\nkey = \"k\"\nupload_id = \"u\"\nparts = [\"e\"]\npart_number = 1\n",
            "step 1: `part_number` is for mpu-part steps only, not mpu-complete",
        );
        refused(
            "[[step]]\nop = \"mpu-abort\"\nkey = \"k\"\nupload_id = \"u\"\nparts = [\"e\"]\n",
            "step 1: `parts` is for mpu-complete steps only, not mpu-abort",
        );
        refused(
            "[[step]]\nop = \"mpu-complete\"\nkey = \"k\"\nupload_id = \"u\"\nparts = [\"{E}\"]\n",
            "step 1: parts[0]: placeholder `{E}` is not 1-64 of [a-z0-9_]",
        );
        for (field, value, ops) in [
            ("upload_id", "\"u\"", "mpu-part, mpu-complete and mpu-abort"),
            ("part_number", "1", "mpu-part"),
            ("parts", "[\"e\"]", "mpu-complete"),
        ] {
            refused(
                &format!("[[step]]\nop = \"put\"\nkey = \"k\"\nsize = 1\n{field} = {value}\n"),
                &format!("step 1: `{field}` is for {ops} steps only, not put"),
            );
        }
        refused(
            "[[step]]\nop = \"mpu-part\"\nkey = \"k\"\nupload_id = \"u\"\npart_number = 1\nsize = 1\n\
             save = { e = \"UploadId\" }\n",
            "step 1: save e: an mpu-part saves `ETag` (its answer's header) only, not `UploadId`",
        );
        refused(
            "[[step]]\nop = \"mpu-complete\"\nkey = \"k\"\nupload_id = \"u\"\nparts = [\"e\"]\nsave = { e = \"ETag\" }\n",
            "step 1: `save` is for mgmt steps only, not mpu-complete",
        );
        refused(
            "[[step]]\nop = \"mpu-create\"\nkey = \"k\"\nexpect = { status = 409 }\nsave = { u = \"UploadId\" }\n",
            "step 1: an mpu-create step saves from a 2xx <InitiateMultipartUploadResult> only, not a 409 answer",
        );
        // same-as-put never names a put a positive mpu-complete of the key follows; a refused one does not count
        let base = "[[step]]\nid = \"p\"\nop = \"put\"\nkey = \"k\"\nsize = 1\n\
                    [[step]]\nop = \"mpu-complete\"\nkey = \"k\"\nupload_id = \"u\"\nparts = [\"e\"]\n";
        refused(
            &format!(
                "{base}[[step]]\nop = \"get\"\nkey = \"k\"\nexpect = {{ status = 200, body = \"same-as-put\" }}\n"
            ),
            "step 3: body = \"same-as-put\" but step 2, a positive mpu-complete of `k`, comes after that put",
        );
        parse(&format!(
            "{base}expect = {{ status = 409 }}\nnegative = {{ paired_positive = \"p\", pairing = \
             \"denied-vs-permitted-same-fixture\", guard = \"OperationAborted\", falsified_by = \"known-invalid\" }}\n\
             [[step]]\nop = \"get\"\nkey = \"k\"\nexpect = {{ status = 200, body = \"same-as-put\" }}\n"
        ))
        .unwrap();
    }

    /// DENY: a lock step without `lock` or `key`, a bad save element, a save on a negative or non-2xx step, a
    /// non-printable header or a broken placeholder, and a wait without `ms`, outside its range or with other fields.
    #[test]
    fn lock_and_wait_rules() {
        refused(
            "[[step]]\nop = \"lock\"\nkey = \"k\"\n",
            "step 1: a lock step needs `lock`",
        );
        refused(
            "[[step]]\nop = \"lock\"\nlock = \"acquire\"\n",
            "step 1: a lock needs `key`",
        );
        refused(
            "[[step]]\nop = \"lock\"\nlock = \"acquire\"\nkey = \"k\"\nsave = { t = \"<LockToken>\" }\n",
            "is not an XML element name",
        );
        refused(
            "[[step]]\nop = \"lock\"\nlock = \"acquire\"\nkey = \"k\"\nsave = { T = \"LockToken\" }\n",
            "save `T` is not a placeholder name",
        );
        refused(
            "[[step]]\nop = \"lock\"\nlock = \"acquire\"\nkey = \"k\"\nexpect = { status = 409 }\nsave = { t = \"LockToken\" }\n",
            "saves from a 2xx <WriterLockResult> only",
        );
        refused(
            &format!(
                "{ACQUIRE}[[step]]\nop = \"lock\"\nlock = \"acquire\"\nkey = \"k\"\nsave = {{ t = \"LockToken\" }}\n\
                 expect = {{ status = 409 }}\nnegative = {{ paired_positive = \"acq\", pairing = \
                 \"denied-vs-permitted-same-fixture\", guard = \"OperationAborted\", falsified_by = \"known-invalid\" }}\n"
            ),
            "step 2: a negative step saves nothing",
        );
        refused(
            "[[step]]\nop = \"lock\"\nlock = \"heartbeat\"\nkey = \"k\"\nlock_token = \"a\\tb\"\n",
            "step 1: lock_token is not 1 or more printable ASCII",
        );
        refused(
            "[[step]]\nop = \"lock\"\nlock = \"heartbeat\"\nkey = \"k\"\nlock_token = \"{Tok}\"\n",
            "step 1: lock_token: placeholder `{Tok}` is not 1-64 of [a-z0-9_]",
        );
        refused(
            "[[step]]\nop = \"lock\"\nlock = \"acquire\"\nkey = \"k\"\nsize = 1\n",
            "step 1: `size` is for put and mpu-part only, not lock",
        );
        refused("[[step]]\nop = \"wait\"\n", "step 1: a wait needs `ms`");
        refused(
            "[[step]]\nop = \"wait\"\nms = 0\n",
            "step 1: ms 0 is not 1..=600000",
        );
        refused(
            "[[step]]\nop = \"wait\"\nms = 600001\n",
            "step 1: ms 600001 is not 1..=600000",
        );
        for (field, value) in [
            ("key", "\"k\""),
            ("id", "\"w\""),
            ("expect", "{ status = 200 }"),
            ("lock_token", "\"t\""),
        ] {
            refused(
                &format!("[[step]]\nop = \"wait\"\nms = 1\n{field} = {value}\n"),
                &format!("step 1: `{field}` is not for a wait"),
            );
        }
    }

    /// A wait needs no actor when actors are declared (it may name one, which must be declared); every other step
    /// still does.
    #[test]
    fn wait_actor_is_optional() {
        let actors = "[[actor]]\nname = \"a\"\n";
        parse(&format!(
            "{actors}[[step]]\nactor = \"a\"\nop = \"put\"\nkey = \"k\"\nsize = 1\n[[step]]\nop = \"wait\"\nms = 1\n\
             [[step]]\nactor = \"a\"\nop = \"wait\"\nms = 1\n"
        ))
        .unwrap();
        refused(
            &format!("{actors}[[step]]\nactor = \"z\"\nop = \"wait\"\nms = 1\n"),
            "step 1: actor `z` is not a declared [[actor]]",
        );
        refused(
            &format!("{actors}[[step]]\nop = \"lock\"\nlock = \"acquire\"\nkey = \"k\"\n"),
            "step 1: [[actor]] is declared, so the step names its `actor`",
        );
    }

    /// A negative put wrote nothing: `same-as-put` names the latest earlier positive put of the key.
    #[test]
    fn same_as_put_skips_a_negative_put() {
        let sc = parse(
            r#"
[[step]]
id   = "p"
op   = "put"
key  = "k"
size = 10

[[step]]
op       = "put"
key      = "k"
size     = 20
expect   = { status = 409 }
negative = { paired_positive = "p", pairing = "denied-vs-permitted-same-fixture", guard = "OperationAborted", falsified_by = "known-invalid" }

[[step]]
op     = "get"
key    = "k"
expect = { status = 200, body = "same-as-put" }
"#,
        )
        .unwrap();
        assert_eq!(sc.put_size_before(2, "k"), Some(10));
    }

    #[test]
    fn element_and_header_text() {
        assert!(valid_element("LockToken") && valid_element("A1"));
        assert!(!valid_element("") && !valid_element("1A") && !valid_element("a-b"));
        assert!(!valid_element(&"a".repeat(65)));
        assert!(valid_header_text("a b ~") && !valid_header_text("") && !valid_header_text("a\nb"));
    }

    /// ALLOW: `meta` parses on a put and a negative put, with placeholders, and at its limits exactly; absent, it is
    /// empty. Each key's header is `x-amz-meta-<key>`.
    #[test]
    fn put_meta_parses_up_to_its_limits() {
        let sc = parse(
            r#"
[[step]]
id   = "p"
op   = "put"
key  = "k"
size = 1
meta = { dataset-id = "ds-7", classification = "internal", record-count = "{count}" }

[[step]]
op       = "put"
key      = "k2"
size     = 1
meta     = { classification = "public" }
expect   = { status = 403 }
negative = { paired_positive = "p", pairing = "denied-vs-permitted-same-fixture", guard = "AccessDenied", falsified_by = "deliberate-omission" }

[[step]]
op   = "put"
key  = "k3"
size = 1
"#,
        )
        .unwrap();
        let keys: Vec<&str> = sc.steps[0].meta.keys().map(String::as_str).collect();
        assert_eq!(keys, ["classification", "dataset-id", "record-count"]);
        assert_eq!(
            sc.steps[0].meta.get("record-count").map(String::as_str),
            Some("{count}")
        );
        assert_eq!(sc.steps[1].meta.len(), 1);
        assert!(sc.steps[2].meta.is_empty());
        assert_eq!(meta_header("dataset-id"), "x-amz-meta-dataset-id");
        // at the limits: a 64-byte key, a 256-byte value, and 2048 bytes in total (40-byte keys: 6 x (40 + 256) +
        // (40 + 232) = 2048; `meta_limits_are_enforced` refuses 7 x (40 + 256) = 2072)
        let k64 = "a".repeat(MAX_META_KEY_BYTES);
        parse(&format!(
            "[[step]]\nop = \"put\"\nkey = \"k\"\nsize = 1\nmeta = {{ {k64} = \"{}\" }}\n",
            "v".repeat(MAX_META_VALUE_BYTES)
        ))
        .unwrap();
        let mut entries: Vec<String> = (0..6)
            .map(|i| format!("k{i:039} = \"{}\"", "v".repeat(256)))
            .collect();
        entries.push(format!("k{:039} = \"{}\"", 6, "v".repeat(232)));
        let at = format!(
            "[[step]]\nop = \"put\"\nkey = \"k\"\nsize = 1\nmeta = {{ {} }}\n",
            entries.join(", ")
        );
        assert_eq!(
            parse(&at).unwrap().steps[0]
                .meta
                .iter()
                .map(|(k, v)| k.len() + v.len())
                .sum::<usize>(),
            MAX_META_TOTAL_BYTES
        );
    }

    /// DENY: `meta` on every op but put (S3, lock, mgmt and wait; fault and ctl in tier-b); PRESERVE: the same table
    /// on a put parses (`put_meta_parses_up_to_its_limits`).
    #[test]
    fn meta_is_refused_off_put_steps() {
        let meta = "meta = { dataset-id = \"ds-7\" }\n";
        for op in ["get", "head", "list", "delete"] {
            refused(
                &format!("[[step]]\nop = \"{op}\"\nkey = \"k\"\n{meta}"),
                &format!("step 1: `meta` is for put steps only, not {op}"),
            );
        }
        refused(
            &format!("[[step]]\nop = \"lock\"\nlock = \"acquire\"\nkey = \"k\"\n{meta}"),
            "step 1: `meta` is for put steps only, not lock",
        );
        refused(
            &format!(
                "[[step]]\nop = \"mgmt\"\nmethod = \"GET\"\npath = \"/v1/x\"\nexpect = {{ status = 200 }}\n{meta}"
            ),
            "step 1: `meta` is for put steps only, not mgmt",
        );
        refused(
            &format!("[[step]]\nop = \"wait\"\nms = 1\n{meta}"),
            "step 1: `meta` is for put steps only, not wait",
        );
        tier_b_refused(
            &format!("{PRE}{STOP}{meta}"),
            "step 3: `meta` is for put steps only, not fault",
        );
        tier_b_refused(
            &format!("{}{meta}", ctl_step("[\"health\", \"show\"]", "")),
            "step 1: `meta` is for put steps only, not ctl",
        );
    }

    /// DENY: a key outside `[a-z0-9-]` or 1-64, a value that is empty, not printable ASCII, over 256 bytes or with a
    /// broken placeholder, a total over 2 KiB, and a non-string value; no message holds the value.
    #[test]
    fn meta_limits_are_enforced() {
        let put =
            |meta: &str| format!("[[step]]\nop = \"put\"\nkey = \"k\"\nsize = 1\nmeta = {meta}\n");
        for key in ["Dataset-Id", "data_set", "\"a b\"", "\"\"", &"a".repeat(65)] {
            refused(
                &put(&format!("{{ {key} = \"v\" }}")),
                "is not 1-64 of [a-z0-9-]",
            );
        }
        let secret = "hunter2";
        for (value, why) in [
            (String::new(), "meta.d is not 1 or more printable ASCII"),
            (
                format!("{secret}\\t"),
                "meta.d is not 1 or more printable ASCII",
            ),
            (
                format!("{secret}é"),
                "meta.d is not 1 or more printable ASCII",
            ),
            (
                format!("{secret}{}", "v".repeat(250)),
                "meta.d is longer than 256 bytes",
            ),
            (
                format!("{secret}{{Count}}"),
                "meta.d: placeholder `{Count}` is not 1-64 of [a-z0-9_]",
            ),
            (
                format!("{secret}{{count"),
                "meta.d: a `{` opens no closed placeholder",
            ),
        ] {
            let e = parse(&put(&format!("{{ d = \"{value}\" }}"))).unwrap_err();
            assert!(e.contains(&format!("step 1: {why}")), "`{why}` not in: {e}");
            assert!(!e.contains(secret), "a value reached the message: {e}");
        }
        let over: Vec<String> = (0..7)
            .map(|i| format!("k{i:039} = \"{}\"", "v".repeat(256)))
            .collect();
        refused(
            &put(&format!("{{ {} }}", over.join(", "))),
            "step 1: meta's keys and values hold 2072 bytes, more than 2048",
        );
        refused(&put("{ record-count = 42 }"), "not a valid");
        refused(&put("\"dataset-id\""), "not a valid");
    }

    const BIND: &str = "[[step]]\nid = \"bind\"\nop = \"mgmt\"\nmethod = \"POST\"\npath = \"/v1/x\"\n\
                        expect = { status = 201 }\n";

    /// ALLOW: a `precondition` on a positive mgmt step parses, with a placeholder value and with or without `absent`.
    #[test]
    fn a_mgmt_precondition_parses() {
        let sc = parse(&format!(
            "{BIND}precondition = {{ json = {{ \"/effective_state\" = \"active\", \"/x\" = \"{{want}}\" }}, \
             reason = \"binding not active (pending: staged release != CP-007 digest)\", absent = \"no state\" }}\n\
             [[step]]\nop = \"mgmt\"\nmethod = \"GET\"\npath = \"/v1/y\"\nexpect = {{ status = 200 }}\n\
             precondition = {{ json = {{ \"/a\" = \"b\" }}, reason = \"r\" }}\n"
        ))
        .unwrap();
        let p = sc.steps[0].precondition.as_ref().unwrap();
        assert_eq!(
            p.json.get("/effective_state").map(String::as_str),
            Some("active")
        );
        assert_eq!(p.absent.as_deref(), Some("no state"));
        assert_eq!(sc.steps[1].precondition.as_ref().unwrap().absent, None);
        assert_eq!(p.missing, None);
    }

    /// S3.11 ALLOW: `precondition.missing` parses with a 4xx or 5xx other than `expect.status` and a code. DENY: a
    /// 2xx, `expect.status` itself, a status out of range, a malformed code and an unknown member are refused.
    #[test]
    fn a_precondition_missing_refusal_parses_and_is_bounded() {
        let pre = |m: &str| {
            format!(
                "{BIND}precondition = {{ json = {{ \"/s\" = \"active\" }}, missing = {m}, reason = \"r\" }}\n"
            )
        };
        let sc = parse(&pre(
            "{ status = 503, detail_code = \"EXT_PROVIDER_MISSING\" }",
        ))
        .unwrap();
        assert_eq!(
            sc.steps[0].precondition.as_ref().unwrap().missing,
            Some(MissingAnswer {
                status: 503,
                detail_code: "EXT_PROVIDER_MISSING".to_owned(),
            })
        );
        for m in [
            "{ status = 201, detail_code = \"X\" }",
            "{ status = 204, detail_code = \"X\" }",
            "{ status = 600, detail_code = \"X\" }",
        ] {
            refused(
                &pre(m),
                "step 1: precondition.missing.status is not a 4xx or 5xx other than expect.status",
            );
        }
        for m in [
            "{ status = 503, detail_code = \"\" }",
            "{ status = 503, detail_code = \"EXT-MISSING\" }",
        ] {
            refused(
                &pre(m),
                "step 1: precondition.missing.detail_code is not 1-64 of [A-Za-z0-9_]",
            );
        }
        refused(
            &pre("{ status = 503, detail_code = \"X\", code = \"plugin_missing\" }"),
            "unknown field `code`",
        );
    }

    /// DENY: a `precondition` on a put (and every other non-mgmt op) or on a negative mgmt step, an empty or missing
    /// `json`, a bad pointer or placeholder, a missing, empty, non-printable or over-long `reason` or `absent`, and an
    /// unknown field; PRESERVE: `a_mgmt_precondition_parses`.
    #[test]
    fn precondition_rules() {
        let pre = "precondition = { json = { \"/s\" = \"active\" }, reason = \"r\" }\n";
        refused(
            &format!("[[step]]\nop = \"put\"\nkey = \"k\"\nsize = 1\n{pre}"),
            "step 1: `precondition` is for mgmt steps only, not put",
        );
        for op in ["get", "head", "delete", "list"] {
            refused(
                &format!("[[step]]\nop = \"{op}\"\nkey = \"k\"\n{pre}"),
                &format!("step 1: `precondition` is for mgmt steps only, not {op}"),
            );
        }
        refused(
            &format!("[[step]]\nop = \"wait\"\nms = 1\n{pre}"),
            "step 1: `precondition` is for mgmt steps only, not wait",
        );
        refused(
            &format!(
                "{BIND}[[step]]\nop = \"mgmt\"\nmethod = \"GET\"\npath = \"/v1/x\"\nexpect = {{ status = 403 }}\n\
                 negative = {{ paired_positive = \"bind\", pairing = \"denied-vs-permitted-same-fixture\", guard = \
                 \"permission_denied\", falsified_by = \"known-invalid\" }}\n{pre}"
            ),
            "step 2: a negative step has no precondition",
        );
        for (p, why) in [
            (
                "{ json = {}, reason = \"r\" }",
                "precondition.json is empty",
            ),
            ("{ reason = \"r\" }", "precondition.json is empty"),
            (
                "{ json = { \"s\" = \"a\" }, reason = \"r\" }",
                "precondition.json `s` is not a JSON Pointer",
            ),
            (
                "{ json = { \"/s\" = \"{Bad}\" }, reason = \"r\" }",
                "precondition.json: placeholder `{Bad}`",
            ),
            (
                "{ json = { \"/s\" = \"a\" }, reason = \"\" }",
                "precondition.reason is not 1-256 printable ASCII bytes",
            ),
            (
                "{ json = { \"/s\" = \"a\" }, reason = \"a\\tb\" }",
                "precondition.reason is not 1-256 printable ASCII bytes",
            ),
            (
                "{ json = { \"/s\" = \"a\" }, reason = \"r\", absent = \"\" }",
                "precondition.absent is not 1-256 printable ASCII bytes",
            ),
        ] {
            refused(
                &format!("{BIND}precondition = {p}\n"),
                &format!("step 1: {why}"),
            );
        }
        refused(
            &format!(
                "{BIND}precondition = {{ json = {{ \"/s\" = \"a\" }}, reason = \"{}\" }}\n",
                "r".repeat(MAX_REASON_BYTES + 1)
            ),
            "step 1: precondition.reason is not 1-256 printable ASCII bytes",
        );
        refused(
            &format!("{BIND}precondition = {{ json = {{ \"/s\" = \"a\" }} }}\n"),
            "missing field `reason`",
        );
        refused(
            &format!(
                "{BIND}precondition = {{ json = {{ \"/s\" = \"a\" }}, reason = \"r\", default = \"active\" }}\n"
            ),
            "unknown field `default`",
        );
    }

    /// `expect.retry_after` parses on S3 steps (lock, put and get) and is absent by default; DENY: refused on mgmt.
    #[test]
    fn retry_after_parses_on_s3_steps_and_is_refused_on_mgmt() {
        let sc = parse(&format!(
            r#"{ACQUIRE}
[[step]]
op       = "lock"
lock     = "acquire"
key      = "k"
expect   = {{ status = 409, retry_after = true }}
negative = {{ paired_positive = "acq", pairing = "denied-vs-permitted-same-fixture", guard = "OperationAborted", falsified_by = "known-invalid" }}

[[step]]
op     = "put"
key    = "k"
size   = 1
expect = {{ status = 200, retry_after = false }}

[[step]]
op  = "get"
key = "k"
"#
        ))
        .unwrap();
        let ra = |i: usize| sc.steps[i].expect.as_ref().and_then(|x| x.retry_after);
        assert_eq!(
            (ra(0), ra(1), ra(2), ra(3)),
            (None, Some(true), Some(false), None)
        );
        refused(
            "[[step]]\nop = \"mgmt\"\nmethod = \"GET\"\npath = \"/v1/x\"\nexpect = { status = 503, retry_after = true }\n",
            "step 1: `expect.retry_after` is for S3 steps, not mgmt",
        );
        refused(
            "[[step]]\nop = \"get\"\nkey = \"k\"\nexpect = { retry_after = \"yes\" }\n",
            "not a valid",
        );
    }

    // The tier-B driver class (WP-D4-02 task 3).

    const TIER_B: &str = "class = \"tier-b\"\n";

    /// A positive GET to name as the precheck, then a fault on an os-service.
    const PRE: &str = r#"
[[step]]
id   = "put"
op   = "put"
key  = "k"
size = 1

[[step]]
id     = "get"
op     = "get"
key    = "k"
expect = { status = 200, body = "same-as-put" }
"#;

    const STOP: &str = r#"
[[step]]
id                = "stop"
op                = "fault"
controller        = "os-service"
target            = "nv-stx-storage.service"
action            = "stop"
positive_precheck = { step = "get", state = "running" }
"#;

    fn tier_b(steps: &str) -> Result<Scenario, String> {
        Scenario::parse(&format!("{TIER_B}{HEAD}\n{steps}"))
    }

    fn tier_b_refused(steps: &str, want: &str) {
        let e = tier_b(steps).unwrap_err();
        assert!(e.contains(want), "`{want}` not in: {e}");
    }

    /// ALLOW: a tier-b scenario with S3, `/v1` mgmt, wait and fault steps parses; every controller's actions and
    /// states are the pairs the docs name.
    #[test]
    fn a_tier_b_fault_step_parses() {
        let sc = tier_b(&format!(
            "{PRE}[[step]]\nop = \"mgmt\"\nmethod = \"GET\"\npath = \"/v1/health\"\nexpect = {{ status = 200 }}\n\
             {STOP}[[step]]\nop = \"wait\"\nms = 1\n\
             [[step]]\nop = \"fault\"\ncontroller = \"os-service\"\ntarget = \"nv-stx-storage.service\"\n\
             action = \"start\"\npositive_precheck = {{ step = \"get\", state = \"stopped\" }}\n"
        ))
        .unwrap();
        assert_eq!(sc.class, Some(Class::TierB));
        let f = &sc.steps[3];
        assert_eq!(
            (f.op, f.controller, f.action, f.target.as_deref()),
            (
                Op::Fault,
                Some(FaultController::OsService),
                Some(FaultAction::Stop),
                Some("nv-stx-storage.service")
            )
        );
        assert_eq!(
            f.positive_precheck,
            Some(PositivePrecheck {
                step: "get".into(),
                state: "running".into()
            })
        );
        assert_eq!((f.expected_status(), f.assertion_id(4)), (0, "stop".into()));
        use {FaultAction as A, FaultController as C};
        for (c, a, want) in [
            (C::PduOutlet, A::Off, ("on", "off")),
            (C::PduOutlet, A::On, ("off", "on")),
            (C::SwitchPort, A::Down, ("up", "down")),
            (C::SwitchPort, A::Up, ("down", "up")),
            (C::HaproxyProcess, A::Stop, ("running", "stopped")),
            (C::HaproxyProcess, A::Start, ("stopped", "running")),
            (C::OsService, A::Stop, ("running", "stopped")),
            (C::OsService, A::Start, ("stopped", "running")),
        ] {
            assert_eq!(transition(c, a), Some(want));
            assert!(c.states().contains(&want.0) && c.states().contains(&want.1));
        }
        assert_eq!(transition(C::PduOutlet, A::Stop), None);
        assert_eq!(transition(C::OsService, A::Down), None);
    }

    /// DENY: in tier-b, the development API (`/dev/v1`), `/local/` routes, a `faults` route and any failpoint in a
    /// mgmt path or body; PRESERVE: the same mgmt step on a public `/v1` route parses (`a_tier_b_fault_step_parses`).
    #[test]
    fn tier_b_refuses_dev_v1_local_and_failpoints() {
        let mgmt = |path: &str, body: &str| {
            format!(
                "[[step]]\nop = \"mgmt\"\nmethod = \"POST\"\npath = \"{path}\"\n{body}expect = {{ status = 200 }}\n"
            )
        };
        for path in [
            "/dev/v1/sessions/ds1/faults",
            "/dev/v1/sessions",
            "/local/v1/development/enable",
        ] {
            tier_b_refused(
                &mgmt(path, ""),
                &format!("step 1: class tier-b refuses path `{path}`"),
            );
        }
        tier_b_refused(
            &mgmt("/v1/system/faults", ""),
            "names fault arming or a failpoint",
        );
        tier_b_refused(
            &mgmt("/v1/x/io.w6.before_commit", ""),
            "names fault arming or a failpoint",
        );
        tier_b_refused(
            &mgmt("/v1/x", "body = { failpoint = \"io.w6.before_commit\" }\n"),
            "class tier-b refuses a body naming `failpoint`",
        );
        tier_b_refused(
            &mgmt(
                "/v1/x",
                "body = { a = [\"mgt.journal.after_append_before_fsync\"] }\n",
            ),
            "naming `mgt.journal.after_append_before_fsync`",
        );
        tier_b_refused(
            &mgmt("/v1/x", "body = { faults = [] }\n"),
            "naming `faults`",
        );
        // the rule itself, independent of the generic `/v1/` rule
        assert!(tier_b_path_refusal("/dev/v1/sessions/x/faults").is_some());
        assert!(tier_b_path_refusal("/local/v1/development").is_some());
        assert!(tier_b_path_refusal("/v1/tenants/t1/Faults").is_some());
        assert!(tier_b_path_refusal("/v1/health").is_none());
        assert!(tier_b_path_refusal("/v1/system/device-authorizations").is_none());
        // PRESERVE: the tier-b rules leave every other class unchanged (its body is the scenario's business)
        parse(&mgmt(
            "/v1/x",
            "body = { failpoint = \"io.w6.before_commit\" }\n",
        ))
        .unwrap();
    }

    /// DENY: an unknown op or field is refused in tier-b (by serde, as in every class): a failpoint op or field never
    /// parses.
    #[test]
    fn tier_b_refuses_an_unknown_op_or_failpoint_field() {
        tier_b_refused(
            "[[step]]\nop = \"failpoint\"\nkey = \"k\"\n",
            "unknown variant `failpoint`",
        );
        tier_b_refused(
            "[[step]]\nop = \"dev\"\nkey = \"k\"\n",
            "unknown variant `dev`",
        );
        tier_b_refused(
            &format!(
                "{PRE}[[step]]\nop = \"get\"\nkey = \"k\"\nfailpoint = \"io.w6.before_commit\"\n"
            ),
            "unknown field `failpoint`",
        );
        // PRESERVE: the same step without the field parses in tier-b
        assert!(tier_b("[[step]]\nop = \"get\"\nkey = \"k\"\n").is_ok());
        let e = Scenario::parse(&format!("class = \"tier-a\"\n{HEAD}\n{PRE}")).unwrap_err();
        assert!(e.contains("unknown variant `tier-a`"), "{e}");
    }

    /// DENY: a fault step outside tier-b, without each of its fields, with an action its controller does not have, a
    /// precheck state that is not the one the action changes, a precheck step that is no earlier positive assertion,
    /// a target that is an option, an address or a failpoint, and other steps' fields; the fault fields on another op.
    #[test]
    fn fault_step_rules() {
        let e = parse(&format!("{PRE}{STOP}")).unwrap_err();
        assert!(
            e.contains("step 3: a fault step needs class = \"tier-b\""),
            "{e}"
        );
        let stop = |from: &str, to: &str| format!("{PRE}{}", STOP.replace(from, to));
        for field in ["controller", "target", "action"] {
            let without: String = STOP
                .lines()
                .filter(|l| !l.starts_with(field))
                .map(|l| format!("{l}\n"))
                .collect();
            tier_b_refused(
                &format!("{PRE}{without}"),
                &format!("step 3: a fault step needs `{field}`"),
            );
        }
        tier_b_refused(
            &stop(
                "positive_precheck = { step = \"get\", state = \"running\" }",
                "",
            ),
            "step 3: a fault step needs `positive_precheck`",
        );
        tier_b_refused(
            &stop("action            = \"stop\"", "action = \"off\""),
            "step 3: action `off` is not a os-service action",
        );
        tier_b_refused(
            &stop("state = \"running\"", "state = \"stopped\""),
            "positive_precheck.state `stopped` is not `running`",
        );
        tier_b_refused(
            &stop("step = \"get\"", "step = \"later\""),
            "positive_precheck.step `later` is no earlier step's id",
        );
        tier_b_refused(
            &format!(
                "{PRE}[[step]]\nid = \"w\"\nop = \"wait\"\nms = 1\n{}",
                STOP.replace("step = \"get\"", "step = \"w\"")
            ),
            "positive_precheck.step `w` is not a positive assertion",
        );
        tier_b_refused(
            &format!(
                "{PRE}[[step]]\nid = \"neg\"\nop = \"get\"\nkey = \"k\"\nexpect = {{ status = 403 }}\nnegative = \
                 {{ paired_positive = \"get\", pairing = \"denied-vs-permitted-same-fixture\", guard = \"AccessDenied\", \
                 falsified_by = \"known-invalid\" }}\n{}",
                STOP.replace("step = \"get\"", "step = \"neg\"")
            ),
            "positive_precheck.step `neg` is not a positive assertion",
        );
        for target in [
            "-rf",
            "/etc/x",
            "a/../b",
            "pdu@192.0.2.7", // RFC 5737 TEST-NET-1, a documentation address
            "a b",
            "host:22",
            "",
        ] {
            tier_b_refused(
                &stop("\"nv-stx-storage.service\"", &format!("\"{target}\"")),
                "is not 1-128 of [A-Za-z0-9._@/+-]",
            );
        }
        tier_b_refused(
            &stop("\"nv-stx-storage.service\"", "\"io.w6.before_commit\""),
            "names a failpoint: no failpoints in tier B",
        );
        for (field, value) in [
            ("key", "\"k\""),
            ("expect", "{ status = 200 }"),
            ("path", "\"/v1/x\""),
            ("ms", "1"),
        ] {
            tier_b_refused(
                &format!("{PRE}{STOP}{field} = {value}\n"),
                &format!("step 3: `{field}` is not for a fault"),
            );
        }
        tier_b_refused(
            &format!(
                "[[actor]]\nname = \"a\"\n[[step]]\nactor = \"a\"\nid = \"get\"\nop = \"get\"\nkey = \"k\"\n\
                 {STOP}actor = \"a\"\n"
            ),
            "step 2: `actor` is not for a fault",
        );
        for (field, value) in [
            ("controller", "\"os-service\""),
            ("target", "\"t\""),
            ("action", "\"stop\""),
            (
                "positive_precheck",
                "{ step = \"get\", state = \"running\" }",
            ),
        ] {
            tier_b_refused(
                &format!("{PRE}[[step]]\nop = \"head\"\nkey = \"k\"\n{field} = {value}\n"),
                &format!("step 3: `{field}` is for fault steps only, not head"),
            );
        }
        // PRESERVE: the valid targets of each controller kind
        for target in [
            "nv-stx-provider@cp-014.service",
            "Ethernet1/1",
            "pdu1-outlet7",
            "haproxy",
            "swp1s0",
        ] {
            assert!(valid_target(target), "{target}");
        }
    }

    fn ctl_step(argv: &str, more: &str) -> String {
        format!("[[step]]\nop = \"ctl\"\nctl = {argv}\n{more}")
    }

    /// ALLOW: allowlisted node, cluster and S3 commands parse in tier-b, with arguments, placeholders, an `id` and an
    /// `expect.exit`; the exit defaults to 0 and a ctl step is a positive assertion a fault may name as its precheck.
    #[test]
    fn a_tier_b_ctl_step_parses() {
        let sc = tier_b(&format!(
            "{}{}{}{}",
            ctl_step("[\"readiness\", \"show\"]", "id = \"ready\"\n"),
            ctl_step(
                "[\"node\", \"show\", \"{node}\", \"--wait-timeout-s\", \"5\"]",
                ""
            ),
            ctl_step("[\"backup\", \"status\"]", "expect = { exit = 9 }\n"),
            ctl_step(
                "[\"accounts\", \"create\", \"--login\", \"op\", \"--password-file\", \"{pw_file}\"]",
                ""
            ),
        ))
        .unwrap();
        let s = &sc.steps;
        assert_eq!(s[0].op, Op::Ctl);
        assert_eq!(
            (ctl::expected_exit(&s[0]), s[0].assertion_id(1)),
            (0, "ready".to_owned())
        );
        assert_eq!(ctl::expected_exit(&s[2]), 9);
        assert_eq!(s[1].assertion_id(2), "step-2-ctl");
        for argv in [
            "[\"search\", \"--tenant\", \"t\"]",
            "[\"racks\", \"snapshot\"]",
            "[\"grant\", \"create\", \"--bucket\", \"b\", \"--release\", \"r\"]",
            "[\"s3\", \"folder-security\", \"get\", \"--bucket\", \"b\"]",
            "[\"console\", \"bindings\", \"show\"]",
            "[\"racks\", \"watch\"]",
        ] {
            tier_b(&ctl_step(argv, "")).unwrap();
        }
        tier_b(&format!(
            "{}{}",
            ctl_step("[\"health\", \"show\"]", "id = \"get\"\n"),
            STOP
        ))
        .unwrap();
    }

    /// DENY: development, local-socket, console, offline and route-taking commands, and unknown ones, are refused at
    /// load whatever their arguments; PRESERVE: `a_tier_b_ctl_step_parses`.
    #[test]
    fn tier_b_refuses_a_ctl_command_off_the_allowlist() {
        for argv in [
            "[\"development\", \"enable\"]",
            "[\"development\", \"status\"]",
            "[\"local\", \"x\"]",
            "[\"node\", \"claim\", \"--admin\", \"a\"]",
            "[\"console\", \"unregister\"]",
            "[\"console\", \"dev\", \"faults\", \"create\"]",
            "[\"console\", \"devices\", \"list\"]",
            "[\"api\", \"call\", \"system.upgrades.list\"]",
            "[\"api\", \"get\", \"/v1/health\"]",
            "[\"core\", \"enable\"]",
            "[\"core\", \"update\"]",
            "[\"trust\", \"reprovision\"]",
            "[\"recovery\", \"status\"]",
            "[\"schema\"]",
            "[\"profile\", \"list\"]",
            // console rows too: the bound profile, not the words, picks the authority
            "[\"login\", \"--username\", \"u\", \"--password-file\", \"/f\"]",
            "[\"logout\"]",
            "[\"frobnicate\"]",
            "[\"health\"]",
            "[]",
            "[\"--profile\", \"x\", \"health\", \"show\"]",
        ] {
            tier_b_refused(
                &ctl_step(argv, ""),
                "is not an allowlisted nv-stxctl command",
            );
        }
        tier_b_refused(
            &ctl_step("[\"development\", \"enable\"]", ""),
            "ctl `development enable` is not an allowlisted nv-stxctl command (a development or local-admin family)",
        );
    }

    /// DENY: a target or transport flag, an inline or interactive secret, a `/dev/v1` or `/local/` route, fault
    /// arming, a failpoint, a denied family word or a broken placeholder in a ctl argument; the message never holds
    /// the argument's value.
    #[test]
    fn tier_b_refuses_ctl_arguments() {
        for flag in ctl::TARGET_FLAGS {
            for argv in [
                format!("[\"health\", \"show\", \"{flag}\", \"lab-target-x\"]"),
                format!("[\"health\", \"show\", \"{flag}=lab-target-x\"]"),
            ] {
                let e = tier_b(&ctl_step(&argv, "")).unwrap_err();
                assert!(
                    e.contains("step 1: ctl argument 1 is refused: it selects nv-stxctl's target"),
                    "{flag}: {e}"
                );
                assert!(!e.contains("lab-target-x"), "{e}");
            }
        }
        for flag in [
            "--password",
            "--token",
            "--secret",
            "--password-prompt",
            "--key",
        ] {
            let e = tier_b(&ctl_step(
                &format!(
                    "[\"accounts\", \"create\", \"--login\", \"op\", \"{flag}\", \"hunter2-value\"]"
                ),
                "",
            ))
            .unwrap_err();
            assert!(
                e.contains("ctl argument 3 is refused: an inline or interactive secret"),
                "{e}"
            );
            assert!(!e.contains("hunter2-value"), "{e}");
        }
        for (arg, why) in [
            ("/dev/v1/sessions/ds1/faults", "`/dev/` or `/local/` route"),
            ("https://card/dev/v1/sessions", "`/dev/` or `/local/` route"),
            ("/local/v1/development/enable", "`/dev/` or `/local/` route"),
            ("faults", "`/dev/` or `/local/` route or fault arming"),
            ("io.w6.before_commit", "names a failpoint"),
            ("--failpoint", "names a failpoint"),
            ("development", "development or local-admin command family"),
            ("-v", "a short option"),
            ("--", "a bare `--`"),
        ] {
            let e = tier_b(&ctl_step(&format!("[\"node\", \"show\", \"{arg}\"]"), "")).unwrap_err();
            assert!(
                e.contains("step 1: ctl argument 1 is refused: ") && e.contains(why),
                "{arg}: {e}"
            );
        }
        tier_b_refused(
            &ctl_step("[\"node\", \"show\", \"{node\"]", ""),
            "step 1: ctl argument 1: a `{` opens no closed placeholder",
        );
    }

    /// DENY: a ctl step outside tier-b, without `ctl`, with another step kind's field, a status or a non-table exit
    /// (2 included), or `negative`; `ctl` and `expect.exit` on another op.
    #[test]
    fn ctl_step_rules() {
        let e = parse(&ctl_step("[\"health\", \"show\"]", "")).unwrap_err();
        assert!(
            e.contains("step 1: a ctl step needs class = \"tier-b\""),
            "{e}"
        );
        tier_b_refused("[[step]]\nop = \"ctl\"\n", "step 1: a ctl step needs `ctl`");
        for (field, value) in [
            ("key", "\"k\""),
            ("path", "\"/v1/x\""),
            ("ms", "1"),
            ("target", "\"t\""),
            ("expect", "{ status = 200 }"),
            ("expect", "{ exit = 0, json = { \"/a\" = \"b\" } }"),
        ] {
            tier_b_refused(
                &ctl_step("[\"health\", \"show\"]", &format!("{field} = {value}\n")),
                "is not for a ctl step",
            );
        }
        tier_b_refused(
            &format!(
                "[[actor]]\nname = \"a\"\n{}",
                ctl_step("[\"health\", \"show\"]", "actor = \"a\"\n")
            ),
            "step 1: `actor` is not for a ctl step",
        );
        tier_b_refused(
            &format!(
                "{PRE}{}",
                ctl_step(
                    "[\"health\", \"show\"]",
                    "expect = { exit = 4 }\nnegative = { paired_positive = \"get\", pairing = \
                     \"denied-vs-permitted-same-fixture\", guard = \"permission_denied\", falsified_by = \
                     \"known-invalid\" }\n"
                )
            ),
            "step 3: `negative` is not for a ctl step",
        );
        for x in [2, 16, 99, -1] {
            tier_b_refused(
                &ctl_step(
                    "[\"health\", \"show\"]",
                    &format!("expect = {{ exit = {x} }}\n"),
                ),
                &format!("step 1: expect.exit {x} is not a SEAM-20 §3.26 exit code"),
            );
        }
        tier_b_refused(
            "[[step]]\nop = \"get\"\nkey = \"k\"\nctl = [\"health\", \"show\"]\n",
            "step 1: `ctl` is for ctl steps only, not get",
        );
        tier_b_refused(
            "[[step]]\nop = \"get\"\nkey = \"k\"\nexpect = { exit = 0 }\n",
            "step 1: `expect.exit` is for ctl steps only, not get",
        );
    }

    /// Two actors for the ctl S3 command tests.
    const ACTORS: &str = "[[actor]]\nname = \"a\"\n\n[[actor]]\nname = \"b\"\n";

    /// A ctl S3 command step: `argv` then the extra lines.
    fn s3_ctl(argv: &str, more: &str) -> String {
        ctl_step(argv, more)
    }

    const SHOW: &str = "[\"s3\", \"identity-mappings\", \"show\", \"--subject\", \"{subject}\"]";

    /// S2.19 slice 15 (iii) ALLOW: a ctl S3 command (`s3 …`, `grant …`) may name `actor`, `via`, a `negative` with a
    /// refusal exit and an earlier positive pair, `save = { x = "stdout" }` and `expect.stdout` (tab and placeholders
    /// allowed); a node command without them parses as before.
    #[test]
    fn a_ctl_s3_command_takes_actor_via_negative_save_and_stdout() {
        let sc = tier_b(&format!(
            "{ACTORS}{}{}{}{}",
            s3_ctl(
                SHOW,
                "id = \"a-show\"\nactor = \"a\"\nexpect = { stdout = [\"{subject}\\tS-1-5-32-544\\t\"] }\n"
            ),
            s3_ctl(
                SHOW,
                "actor = \"b\"\nvia = \"a\"\nexpect = { exit = 4 }\nnegative = { paired_positive = \"a-show\", \
                 pairing = \"denied-vs-permitted-same-fixture\", guard = \"InvalidAccessKeyId\", falsified_by = \
                 \"known-invalid\" }\n"
            ),
            s3_ctl(
                "[\"grant\", \"create\", \"--bucket\", \"{b}\", \"--release\", \"{r}\"]",
                "actor = \"a\"\nsave = { g = \"stdout\" }\nexpect = { exit = 0, stdout = [\"gt_\"] }\n"
            ),
            s3_ctl(
                "[\"grant\", \"revoke\", \"--bucket\", \"{b}\", \"--grant\", \"{g}\"]",
                "actor = \"a\"\n"
            ),
        ))
        .unwrap();
        let s = &sc.steps;
        assert_eq!(
            s[0].expect.as_ref().unwrap().stdout,
            ["{subject}\tS-1-5-32-544\t"]
        );
        assert_eq!(
            (s[1].actor.as_deref(), s[1].endpoint_actor()),
            (Some("b"), Some("a"))
        );
        assert_eq!(ctl::expected_exit(&s[1]), 4);
        assert_eq!(s[1].negative.as_ref().unwrap().guard, "InvalidAccessKeyId");
        assert_eq!(s[2].save["g"], ctl::SAVE_STDOUT);
        // a node command still parses without any of them, and an S3 command without an actor
        tier_b(&ctl_step("[\"health\", \"show\"]", "")).unwrap();
        tier_b(&ctl_step(SHOW, "")).unwrap();
    }

    /// S2.19 slice 15 (iii) DENY: the new fields stay refused on a node command (in the existing words), `via` needs
    /// `actor`, an actor must be declared, a negative needs a refusal exit (never 0, 2, 9 or 13), an error-code guard
    /// and an earlier positive pair, a `save` takes `stdout` only and with `expect.stdout` needs exit 0 and a positive
    /// step, an entry is printable ASCII or tab with valid placeholders, and `expect.stdout` is for ctl steps only.
    /// PRESERVE: `a_ctl_s3_command_takes_actor_via_negative_save_and_stdout`.
    #[test]
    fn ctl_s3_command_field_rules() {
        let neg = |exit: &str, pair: &str, guard: &str| {
            format!(
                "{exit}negative = {{ paired_positive = \"{pair}\", pairing = \"denied-vs-permitted-same-fixture\", \
                 guard = \"{guard}\", falsified_by = \"known-invalid\" }}\n"
            )
        };
        let pos = s3_ctl(SHOW, "id = \"p\"\nactor = \"a\"\n");
        for (field, more) in [
            ("actor", "actor = \"a\"\n"),
            ("via", "via = \"a\"\n"),
            ("save", "save = { g = \"stdout\" }\n"),
            ("expect.stdout", "expect = { stdout = [\"x\"] }\n"),
        ] {
            tier_b_refused(
                &format!("{ACTORS}{}", ctl_step("[\"health\", \"show\"]", more)),
                &format!("step 1: `{field}` is not for a ctl step"),
            );
        }
        tier_b_refused(
            &format!("{ACTORS}{}", s3_ctl(SHOW, "via = \"a\"\n")),
            "step 1: `via` needs `actor`",
        );
        tier_b_refused(
            &s3_ctl(SHOW, "actor = \"a\"\n"),
            "step 1: `actor` names `a` but no [[actor]] is declared",
        );
        tier_b_refused(
            &format!("{ACTORS}{}", s3_ctl(SHOW, "actor = \"c\"\n")),
            "step 1: actor `c` is not a declared [[actor]]",
        );
        for exit in [
            "",
            "expect = { exit = 0 }\n",
            "expect = { exit = 9 }\n",
            "expect = { exit = 13 }\n",
        ] {
            tier_b_refused(
                &format!(
                    "{ACTORS}{pos}{}",
                    s3_ctl(SHOW, &neg(exit, "p", "AccessDenied"))
                ),
                "step 2: a negative ctl step needs an explicit expect.exit that is a refusal",
            );
        }
        tier_b_refused(
            &format!(
                "{ACTORS}{pos}{}",
                s3_ctl(
                    SHOW,
                    &neg("expect = { exit = 4 }\n", "nope", "AccessDenied")
                )
            ),
            "step 2: paired_positive `nope` is no earlier step's id",
        );
        tier_b_refused(
            &format!(
                "{ACTORS}{pos}{}{}",
                s3_ctl(
                    SHOW,
                    &format!(
                        "id = \"q\"\n{}",
                        neg("expect = { exit = 4 }\n", "p", "AccessDenied")
                    )
                ),
                s3_ctl(SHOW, &neg("expect = { exit = 4 }\n", "q", "AccessDenied"))
            ),
            "step 3: paired_positive `q` is a negative step, not a positive one",
        );
        tier_b_refused(
            &format!(
                "{ACTORS}{pos}{}",
                s3_ctl(SHOW, &neg("expect = { exit = 4 }\n", "p", "not a code"))
            ),
            "step 2: guard `not a code` is not an error code",
        );
        tier_b_refused(
            &format!(
                "{ACTORS}{pos}{}",
                s3_ctl(
                    SHOW,
                    &format!(
                        "save = {{ g = \"stdout\" }}\n{}",
                        neg("expect = { exit = 4 }\n", "p", "AccessDenied")
                    )
                )
            ),
            "step 2: a negative ctl step names no `save` and no `expect.stdout`",
        );
        tier_b_refused(
            &s3_ctl(SHOW, "save = { g = \"Body\" }\n"),
            "step 1: save g: a ctl step saves `stdout` only",
        );
        tier_b_refused(
            &s3_ctl(SHOW, "save = { G = \"stdout\" }\n"),
            "step 1: save `G` is not a placeholder name",
        );
        tier_b_refused(
            &s3_ctl(SHOW, "expect = { exit = 5, stdout = [\"x\"] }\n"),
            "step 1: `save` and `expect.stdout` need the expected exit 0",
        );
        tier_b_refused(
            &s3_ctl(SHOW, "expect = { stdout = [\"\"] }\n"),
            "step 1: expect.stdout entry 1 is not 1-4096 bytes of printable ASCII or tab",
        );
        tier_b_refused(
            &s3_ctl(SHOW, "expect = { stdout = [\"a\\nb\"] }\n"),
            "step 1: expect.stdout entry 1 is not 1-4096 bytes of printable ASCII or tab",
        );
        tier_b_refused(
            &s3_ctl(SHOW, "expect = { stdout = [\"{Bad}\"] }\n"),
            "step 1: expect.stdout entry 1: placeholder `{Bad}` is not 1-64 of [a-z0-9_]",
        );
        let many = vec!["\"x\""; ctl::MAX_STDOUT_EXPECT + 1].join(", ");
        tier_b_refused(
            &s3_ctl(SHOW, &format!("expect = {{ stdout = [{many}] }}\n")),
            "step 1: expect.stdout has more than 16 entries",
        );
        tier_b_refused(
            "[[step]]\nop = \"get\"\nkey = \"k\"\nexpect = { stdout = [\"x\"] }\n",
            "step 1: `expect.stdout` is for ctl steps only, not get",
        );
    }

    /// Every failpoint the registry names (`schemas/records/mgmt/failpoints.v1.json`, an oracle independent of
    /// [`failpoint_like`]) and the SEAM-05 `io.*` points are failpoint-like; service, port and outlet names are not.
    #[test]
    fn failpoint_like_matches_the_registry() {
        let reg: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../schemas/records/mgmt/failpoints.v1.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let names: Vec<&str> = reg["failpoints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap())
            .collect();
        assert!(!names.is_empty());
        for n in names
            .iter()
            .copied()
            .chain(["io.w6.before_commit", "io.reuse.after_pin_before_commit"])
        {
            assert!(failpoint_like(n), "{n}");
        }
        for n in [
            "nv-stx-storage.service",
            "pdu1.lab.local",
            "health",
            "io.w6",
            "a.b.c",
        ] {
            assert!(!failpoint_like(n), "{n}");
        }
        assert!(failpoint_like("my-FailPoint-x"));
    }
}
