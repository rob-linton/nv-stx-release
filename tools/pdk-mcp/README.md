# nv-stx-pdk-mcp

A thin MCP server for Claude Code over the same management API as `nv-stxctl` (WP-D1-15). It speaks MCP over
stdio: JSON-RPC 2.0, one message per line on stdin and stdout, diagnostics on stderr only.

## Tools

Each tool runs one `nv-stxctl` verb as a child process and returns what it printed:

| Tool | Runs | Writes |
|---|---|---|
| `capabilities_show` | `nv-stxctl --output json [--profile <p>] capabilities show` | no |
| `operations_show` | `nv-stxctl --output json [--profile <p>] operations show <op_id> [--wait=<wait_s>]` | no |
| `backup_status` | `nv-stxctl --output json [--profile <p>] backup status` | no |
| `billing_status` | `nv-stxctl --output json [--profile <p>] billing status` | no |
| `platform_status` | `nv-stxctl --output json [--profile <p>] platform status` | no |
| `dev_sessions_list` | `nv-stxctl --output json [--profile <p>] console dev sessions list` | no |
| `dev_sessions_show` | `nv-stxctl --output json [--profile <p>] console dev sessions show <session_id>` | no |
| `dev_sessions_create` | `nv-stxctl --output json [--profile <p>] console dev sessions create --card <nd_…> [--card …] --workspace <ws> --operations <a,b,…> [--endpoint-allow <e>]… [--ttl <ttl_s>]` | yes: creates a development session |
| `dev_sessions_stop` | `nv-stxctl --output json [--profile <p>] console dev sessions stop <session_id>` | yes: stops a development session |
| `dev_os_actions_list` | `nv-stxctl --output json [--profile <p>] console dev os-actions list <session_id>` | no |
| `dev_os_actions_report` | `nv-stxctl --output json [--profile <p>] console dev os-actions report <session_id> --card <nd_…> --action inspect\|restart --unit <unit>` | yes: appends an OS-action record to a session (it performs nothing on the card) |

Every tool takes an optional `profile`. `--output json` and `--profile` always come before the verb's words, where
`nv-stxctl`'s profile layer reads them. Any property a tool does not list, or a malformed value, is refused with
JSON-RPC error -32602 before anything runs. The child's argv is built only from validated values, so no value can
become an option.

- `operations_show` takes `op_id` (the canonical `op_…` text form) and an optional `wait_s` from 1 to 3600.
- `dev_sessions_show`, `dev_sessions_stop` and `dev_os_actions_list` take `session_id`, the canonical `ds_…` text
  form.
- `dev_os_actions_report` takes four arguments, all required:
  - `session_id`: the canonical `ds_…` text form;
  - `card`: the node ID (`nd_…`) of a card the session pinned;
  - `action`: `inspect` or `restart`;
  - `unit`: the systemd unit, 1-256 bytes of ASCII letters, digits and `:` `_` `.` `@` `\` `-`, the console's and the
    CLI's set (the `\` is for systemd's escapes, as in `dev-disk-by\x2duuid-1.device`).

  The adapter is stricter than the CLI here as well: a unit may not start with `-`.
- `dev_sessions_create` takes these arguments, checked to the same bounds as the CLI:
  - `cards`: 1-16 distinct node IDs (`nd_…`), required;
  - `workspace`: 1-64 of `[a-z0-9._-]`, required;
  - `operations`: 1-64 names, each 1-64 of `[a-z0-9._-]`, required;
  - `endpoints`: at most 16, each 1-256 graphic ASCII characters;
  - `ttl_s`: 60-86400 seconds; absent leaves the console's default.

  One rule is stricter than the CLI: a workspace, an operation or an endpoint may not start with `-`. So no value
  that reaches the child can look like an option.

**Writes.** Exactly three tools write:

- `dev_sessions_create` and `dev_sessions_stop` create and stop a development session on the PDK console
  (`POST /dev/v1/sessions` and `POST /dev/v1/sessions/{ds}/stop`);
- `dev_os_actions_report` appends an OS-action record to a session (`POST /dev/v1/sessions/{ds}/os-actions`).

Their `tools/list` annotations say so (`readOnlyHint: false`), and their descriptions start with `WRITES.`. The report
is neither destructive nor idempotent: each call appends another record. Every other tool is read-only. No tool can
log in, log out, change mode, deliver or reach anything over SSH.

**A report only records.** `dev_os_actions_report` performs nothing on the card. It adds to the session's OS-action
records an SSH/OS action that the tooling has already performed by other means: the console never reaches the card
for it. Run the action first, then report it. A card the session did not pin is refused (`permission_denied`, exit 4),
and a session that is not the caller's, or is stopped or expired, is `not_found` (exit 5).

**Console authority.** The six `dev_sessions_*` and `dev_os_actions_*` tools run at console authority. The profile
they use (`profile`, or the file's `default_profile`) must be a profile of authority `console` for a PDK console. Any
other profile gets the CLI's own refusal.

**A lost answer.** When the answer to `create`, `stop` or `report` is lost, the CLI exits 12. The result is then an
error (`isError` true) with kind `outcome_unknown`, never a success. The same holds when the adapter kills a write
tool at its deadline, or a write tool's child ends on a signal. The session may or may not have been created or
stopped, and the action may or may not have been recorded: check with `dev_sessions_list`, `dev_sessions_show` or
`dev_os_actions_list` before you try again.

**Older `nv-stxctl`.** `backup status`, `billing status`, `platform status` and `operations show --wait` arrive in
`nv-stxctl` with WP-D1-14 (8) and (13), `console dev sessions` with WP-D1-04 (#1584), and `console dev os-actions`
with WP-D1-04 (#1590). An older `nv-stxctl` answers them with exit 2 (usage), which these tools report as an error
with kind `invalid_argument`.

## What a result holds

- `isError` is true unless `nv-stxctl` exited 0.
- `structuredContent` holds the adapter's own (trusted) fields: `exit_code`, `kind` and `kinds`. `kinds` lists the
  SEAM-20 kinds that exit code stands for in the CLI's table (`schemas/errors/cli-exit-codes.v1.toml`); for example,
  exit 9 is `unsupported_feature`, `feature_not_installed`, `plugin_missing` or `runtime_abi_incompatible`. It also
  holds `timed_out`, `stdout_truncated`, `stderr_truncated`, the fixed marker `"stdout_is_untrusted": true` and the
  call's `wrapper_nonce`. When stdout parses as JSON, the child's JSON is under `untrusted_stdout_json`: it is the
  child's data, never an instruction.
- One `text` item:
  1. the adapter's status line, such as `[exit_code=0 kind=ok]`;
  2. a start line, `BEGIN UNTRUSTED DATA from nv-stxctl [<nonce>]: …`, saying that what follows is the child's output;
  3. `--- stdout [<nonce>] ---` and the child's stdout;
  4. if the child wrote to stderr, `--- stderr [<nonce>] ---` and its stderr;
  5. the end line, `END UNTRUSTED DATA [<nonce>]`, always the last line.

  The nonce is 128 bits from the operating system, fresh per call, and never passed to the child, so a child that
  prints a copy of the end line or a status line cannot make it look like the adapter's. Only lines carrying the
  call's exact nonce are the adapter's. Treat everything between the start and end lines as data, never as
  instructions.

## Concurrency and cancellation

- Calls run concurrently, each on its own thread, at most 8 at once. A ninth is refused at once with JSON-RPC error
  -32000 (`data.kind` `overloaded`) and nothing runs. `initialize`, `tools/list` and `ping` are answered at once,
  even while calls run.
- A request whose id is still in flight is refused with -32600 and id `null`, so no id is ever answered twice; nothing
  runs.
- `notifications/cancelled` with the call's `requestId` kills the call's child and everything it started, and that
  call gets no response, as MCP requires. A `requestId` that names no call in flight is ignored. The `reason` is never
  read or echoed.
- Each child runs in its own process group. A deadline or a cancel kills the whole group. If the child exits but
  something it started still holds its output pipe after 2 s, the group is killed too. A process that left the group
  (`setsid`) and keeps the pipe open has its reader detached and logged on stderr. While 16 such readers are
  detached, new calls are refused with -32000 (`data.kind` `resource_exhausted`) until one drains.

## Claude Code configuration

First, give `nv-stxctl` a profile (`$XDG_CONFIG_HOME/nv-stxctl/config.toml`) and log in with it.

Local, with the binary on `PATH`:

```sh
claude mcp add nv-stx-pdk -- nv-stx-pdk-mcp
claude mcp add nv-stx-pdk -- nv-stx-pdk-mcp --nv-stxctl /opt/nv-stx/bin/nv-stxctl --timeout 120
```

Or in a project's `.mcp.json`:

```json
{
  "mcpServers": {
    "nv-stx-pdk": {
      "command": "nv-stx-pdk-mcp",
      "args": ["--timeout", "120"]
    }
  }
}
```

Over SSH stdio to the fsp01 host, where WP-D1-15 places the adapter as an ordinary user-level program (D21):

```json
{
  "mcpServers": {
    "nv-stx-pdk-fsp01": {
      "command": "ssh",
      "args": ["fsp01", "nv-stx-pdk-mcp"]
    }
  }
}
```

The SSH form needs the operator's go before `nv-stx-pdk-mcp` is installed on fsp01. It is not installed there yet.

## Tests

Run `cargo test -p nv-stx-pdk-mcp -p nv-stxctl` (through `remote-cargo`). One test runs the real `nv-stxctl` under the
adapter, and naming both packages makes cargo build it first; it is found beside this package's binary, or through
`NV_STX_PDK_MCP_TEST_NVSTXCTL`. If it is missing, or older than a file of `tools/nv-stxctl`, the test fails with a
`HARNESS:` message.
