---
name: nv-stxctl
description: Drive nv-stxctl, the nv-stx management CLI, as an agent. Load it before running any nv-stxctl command or reading its output - node, cluster or console authority, profiles and login (token file, key-pair, --password-ssm), node claim, plugin upload/install/upgrade, core and service upgrades, console registration and approval, recovery login/status/resume, observability and trust get/apply, the S3-served admin verbs (s3 bucket|principal|lock|object, grant, identity-mappings, folder-security), operations and --wait, audit and logs with cursors - and when parsing its envelope or exit codes. PDK development sessions go through the nv-stx-pdk-mcp MCP server instead.
---

# nv-stxctl for agents

nv-stxctl is the one client of every management surface: a node's `agent.mgmt`, the cluster's `agent.mgmt.cluster`,
the console API, the card's local sockets and the lb's S3 listener. This file is the contract an agent relies on;
`references/` holds the recipes and the generated command index.

## 1. Discover from `schema`, never from help text

```sh
nv-stxctl schema
nv-stxctl --output raw schema --format skill-index
```

- `nv-stxctl schema` needs no endpoint, profile or network. Its envelope's `result` is the `nv-stxctl.schema.v1`
  document: every command (`id`, `words`, `authority`, `transport`, `operations`, `args` with value kinds and
  `secret_source`, `examples`, the command's own `exits`), the value forms, the output modes, the envelope and error
  JSON Schemas and the exit table. It is printed from the same table the parser reads, so it cannot drift.
- `references/commands.md` is the same table as a markdown index, one line per command. Grep it to find a verb, then
  read that command's entry in `schema` before calling it. Never scrape usage text.

## 2. Authority, profiles and tokens

- **Authority** (`--authority node|cluster|console`; default the profile's, else `node`): the endpoint fixes it on
  the wire, so a flag that differs from the profile's is exit 2. Cluster and console verbs are listed under their
  own headings in the index; pass `--authority cluster` or `--authority console` with them.
- **Profiles**: `$XDG_CONFIG_HOME/nv-stxctl/config.toml` (else `~/.config/nv-stxctl/config.toml`): `version = 1`,
  optional `default_profile`, and `[profiles.<name>]` with `authority`, `endpoint` (https), `ca_file` (node and
  cluster: the node's MK certificate), `pin` (console only: `sha256:<64 hex>`), optional `output` and `ssm_helper`
  (absolute path of the operator host's `ssm-secrets.py`). Parsing is strict; the file never holds a secret.
  `--endpoint`, `--ca-file` and `--output` override a profile one by one. `profile list` / `profile show` print them.
- **Tokens**: `login` writes the session token to `$XDG_STATE_HOME/nv-stxctl/<profile>.token` (else
  `~/.local/state/nv-stxctl/`), mode 0600, atomically, or to `--token-file`; `logout` removes it. Every other verb
  reads it, or takes `--token-file <0600 file>` or `--token-ssm <name>` (not on `login`/`logout`). An explicit
  `--endpoint`/`--ca-file` retargets the command and drops the profile's token unless `--token-file` names one.
- **Local verbs** (the "Local sockets" heading: `node claim`, `recovery …`, `console renew|unregister`, …) run on
  the card, usually with `sudo`, over `agent.mgmt.local`, `agent.admin.local` or `agent.recovery.local`, and refuse
  `--profile`. **S3 verbs** take no profile either (section 4).

## 3. Login and secrets

| Login | Form |
|---|---|
| Password | `login --username <u>` with `--password-file <0600 file>` or `--password-ssm <parameter name>` |
| Key pair (`ref-keypair`) | `login --subject <s>` with `--key-file <0600 PKCS#8 Ed25519 PEM>` or `--key-ssm <name>` |
| Recovery (on the card) | `sudo nv-stxctl recovery login --key-file <0600 key>`; token in `recovery.session.token` |
| Human at a terminal only | `--password-prompt` (opt-in; never prompts otherwise) |

```sh
nv-stxctl --profile lab login --username admin --password-ssm /nottracked/example/password
nv-stxctl --profile lab login --subject alice --key-file /var/tmp/alice-ed25519.key
nv-stxctl --profile lab me show
```

- A secret is read only from a regular 0600 file the caller owns (no symlink) or, with `--<secret>-ssm <name>`,
  through the profile's `ssm_helper` over a pipe. The parameter name is not a secret; the value never touches argv,
  the environment or any output. Find names with the `SsmSecrets` skill.
- `-ssm` works only on the operator host with a profile that has `ssm_helper`; local verbs refuse it (exit 2, nothing
  sent). The S3 verbs' `--credentials-ssm` uses the `default_profile`'s `ssm_helper`.
- `--password <value>`, `--password=…` and any token-shaped argument are refused (exit 2).

## 4. S3-served admin verbs

`s3 bucket …`, `s3 principal create`, `s3 lock …`, `s3 object legal-hold|retention …`, `s3 identity-mappings …`,
`s3 folder-security …` and `grant create|revoke` speak SigV4 to an S3 endpoint of the node's lb, not the management
API.

- Every one takes `--endpoint <host:port> --sni <dns name> --ca <ca.pem>` and exactly one of `--credentials <0600
  file>` (`access_key_id=` and `secret_access_key=` lines) or `--credentials-ssm <name>`.
- **Owner rule**: the endpoint's namespace is the one acted on, and the namespace-level verbs (`s3 bucket create`,
  `s3 principal create`, `s3 identity-mappings …`, `s3 folder-security …`) serve its owner only; bucket-level verbs
  serve the bucket's owner. Anyone else gets 403, exit 4: stop, do not retry with other credentials.
- `s3 principal create --secret-out <new file>` writes the new credential only to that new 0600 file; nothing prints it.
- No S3 verb takes `--idempotency-key` (CP-021 reads none). A create or put with no answer is 12: read back (`get`,
  `s3 bucket list`) before any retry. `s3 bucket limits apply` is the safe declarative form (its `If-Match`).

## 5. The agent contract

**Output.** `--output agent` is the default for every command (no TTY sniffing): one JSON envelope on stdout,
`schema` `nv-stxctl.v1/<command-id>`, with members `ok`, `exit`, `command`, `authority`, `endpoint`, `node_id`,
`operation`, `http_status`, `etag`, `idempotency_key`, `result`, `next_cursor`, `warnings`, `error`, `messages`.
`result` is the server's JSON spliced byte for byte (exact numbers kept); JSON Lines become an array; other text a JSON
string. On failure stderr has one human line and `error` holds: `kind`, `detail_code`, `message`, `exit`, `effect`,
`retry {class, after_ms}`, `retryable`, `reconcile`, `operation_id`, `request_id`, `http_status`, `idempotency_key`,
`replay` (argv array), `hint`, `state`, `problem` (the server's problem+json verbatim). `--output json`/`raw` print the
body as received, `table` is for humans: never parse tables.

**Exit codes** (SEAM-20 §3.26, `schemas/errors/cli-exit-codes.v1.toml`; nv-stxctl adds none). Act on the exit, then
on `error`:

| Exit | Meaning | Agent action |
|---:|---|---|
| 0 | Completed successfully (a `202` is not completion) | use result |
| 1 | Internal or unexpected error | stop and report |
| 2 | Usage or request invalid | fix the arguments: `nv-stxctl schema` lists every command and its arguments |
| 3 | Not authenticated | log in (`nv-stxctl login`), then retry |
| 4 | Permission denied | stop: a role is missing |
| 5 | Not found | re-list; never infer existence |
| 6 | Conflict | re-read, re-derive the request, retry once |
| 7 | Limit, quota or capacity | stop, or free capacity |
| 8 | Gate decision | read error; it is an operator decision |
| 9 | Not supported or not installed | stop; `nv-stxctl capabilities show` names what is installed |
| 10 | Unavailable, retry later | back off per error.retry, then retry |
| 11 | Overloaded or exhausted | back off per error.retry, then retry |
| 12 | Outcome unknown: reconcile before retrying (also: no response received for a mutation) | reconcile with `nv-stxctl operations show`, or replay with the same idempotency key (error.replay); never a new key |
| 13 | Deadline, cancellation or transport failure with nothing done | nothing was done: safe to retry |
| 14 | Integrity failure | stop and report |
| 15 | Partially succeeded | read the per-item result |
| 17 | Accepted, not complete (`--no-wait`, or `--wait` timed out) | accepted, not complete: `nv-stxctl operations show <op_id> --wait` |

**Retry and reconcile.** A management mutation always carries an `Idempotency-Key`: yours (`--idempotency-key`) or
one the CLI generates, echoed as `idempotency_key`. `error.retryable` is true only when `effect` is `none` and
`retry.class` is `backoff`, `reselect` or `client_restart`. On 12 (or any `effect` `unknown`) first reconcile:
`operations show <error.operation_id>` or a `get`/`show`; if it did not happen, run `error.replay` as is (same argv,
same key). A new key after a 12 can apply the change twice.

**`--wait`.** `--wait[=<s>]` (one token, `--wait` or `--wait=600`; default 300 s, 1..=3600) on `operations show`,
`plugins install` and `plugins installations set-state|revoke`; `--wait` with `--wait-timeout-s <s>` (default 600) on
`upgrades show` and `service-upgrades start`. Terminal success 0; a failed operation exits by its `detail_code`'s kind;
cancelled 13; still running at the limit 17 (`error.state` has the state, `awaiting_reconciliation` included): wait
again with `operations show <op_id> --wait` (or the same `show --wait`). Exception: `console deploy --wait[=<s>]` exits
12 when the job is still running at the limit or a poll is lost; reconcile with `console jobs show <dj_…>`.

**Declarative `get` / `apply`.** `system observability`, `trust`, `console devices desired-state` and
`s3 bucket limits` have `apply --file <doc> [--dry-run]` (and a `get`, or `limits get`). Apply reads first; equal
documents give `result.changed` false, exit 0, nothing sent; otherwise one write under `If-Match` = the generation read
(stale: 6, re-run apply). `--dry-run` writes nothing and returns the RFC 6902 diff with `validated_by` `server` or
`none` (a client diff only). Run apply under the default `agent` output: for `system observability apply`,
`--output json|table` without `--dry-run` is the old single PUT.

```sh
nv-stxctl --profile lab system observability apply --file /var/tmp/sinks.json --dry-run
nv-stxctl --profile lab operations show op_00000000000000000000000001 --wait=600
```

## 6. Never

- Put a secret on argv or in an environment variable: use a 0600 file or `--<secret>-ssm <name>`.
- Use a new idempotency key after exit 12 or an `unknown` effect: reconcile, then replay `error.replay`.
- Parse `--output table` or stderr text; read the envelope (`result`, `error`, `next_cursor`).
- Scrape `--help`/usage text for verbs or flags; read `schema`.
- Run `node claim-info` as a check: every call renews the claim secret (it goes only to `--secret-out <new file>`).
- Treat exit 17 or a `202` as done, or infer that something exists from a 5.

## Read on demand

| File | Covers |
|---|---|
| `references/recipes.md` | claim and login; plugin upload, install and wait; core upgrade plan/start/wait; observability apply; console registration and approval; recovery login/status/resume; audit and logs with cursors; an S3 admin call |
| `references/commands.md` | the generated command index (`nv-stxctl schema --format skill-index`), one line per command |
| `tools/pdk-mcp/README.md` | `nv-stx-pdk-mcp`, the MCP server for PDK development sessions (runs `nv-stxctl --output json`); use it, not this skill, for `/dev/v1` session work through Claude Code |

`cargo test -p nv-stxctl` holds this skill to the CLI (`commands/skill_tests.rs`): every `nv-stxctl` line in a `sh`
fence here and in the recipes resolves to a command with declared options, the exit table equals the TOML, and the
index equals the generator's output.
