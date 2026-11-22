# nv-stxctl recipes

Each recipe is the real command sequence, with placeholder IDs in their canonical forms (`nd_000…01`, `op_000…01`,
`sha256:0011…`). Replace them with the values the previous step's envelope gave you: read `result`, `error` and
`next_cursor` from the JSON envelope, never a table. Every `nv-stxctl` line in a `sh` fence here is checked against the
command table by `cargo test -p nv-stxctl`. Exits and actions: `SKILL.md` §5.

Paths like `/var/tmp/admin.password` stand for regular files of mode 0600 that you own; SSM names like
`/nottracked/example/password` are parameter names (find real ones with the `SsmSecrets` skill), never values.

## 1. Claim a node and log in

On the card (local socket, node-root), once, with the first administrator's password from a 0600 file on standard
input (descriptor 0). Not a higher descriptor: sudo closes inherited descriptors from 3 up, so `--password-fd 3` under
sudo fails with "No such file or directory" and nothing is sent:

```sh
sudo nv-stxctl node claim --admin admin --password-fd 0 < /var/tmp/admin.password
```

On the operator host, a profile for the node (`ca_file` is the node's MK certificate; `ssm_helper` enables `-ssm`):

```toml
version = 1
default_profile = "lab"

[profiles.lab]
authority = "node"
endpoint = "https://node.example:8443"
ca_file = "/var/tmp/lab-mk.pem"
ssm_helper = "/opt/ops/ssm-secrets.py"
```

```sh
nv-stxctl --profile lab login --username admin --password-ssm /nottracked/example/password
nv-stxctl --profile lab me show
nv-stxctl --profile lab health show
```

- `login` exits 3 on a wrong password and writes no token; 0 writes `~/.local/state/nv-stxctl/lab.token` (or under
  `$XDG_STATE_HOME`). Key-pair instead: `login --subject <s> --key-file <0600 key>`.
- `node claim-info --secret-out <new file>` renews the claim secret on every call; run it only when a step needs the
  new secret, never as a check.

## 2. Upload a plugin, install it and wait

```sh
nv-stxctl --profile lab plugins upload /var/tmp/cp-023.nvx
nv-stxctl --profile lab plugins staged show sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
nv-stxctl --profile lab plugins install sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff --instance cp-023 --expected-generation 0 --wait=600
nv-stxctl --profile lab plugins installations list --page-size 50
```

- An interrupted upload resumes: `plugins upload <file> --resume pu_00000000000000000000000001`.
- `install` without `--wait` answers with an accepted operation (exit 0 is "accepted", not "installed"); follow it
  with `operations show <op_id> --wait`. With `--wait`, 17 means still running: wait again, never re-install.
- A 12 on `install`: `operations list` / `plugins installations list` first; then replay `error.replay` (same
  `--idempotency-key`).
- Change state with `plugins installations set-state in_00000000000000000000000001 --desired disabled --if-match
  <revision from show> --wait`.

## 3. Core upgrade: plan, start, wait

The core `.nvx` is staged with `plugins upload` first (it stages any kind). The three expected values must equal the
node's current ones (config 0 when none is applied); a mismatch is a revision conflict, exit 6: re-read and re-plan.

```sh
nv-stxctl --profile lab plugins upload /var/tmp/nv-stx-core.nvx
nv-stxctl --profile lab upgrades plan sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff --expected-core-generation 1 --expected-config-generation 0 --expected-development-epoch 1
nv-stxctl --profile lab upgrades start op_00000000000000000000000001
nv-stxctl --profile lab upgrades show op_00000000000000000000000001 --wait --wait-timeout-s 1800
```

- `upgrades show --wait` polls every 2 s until completed, cancelled, reverted or failed; 17 at the limit (the upgrade
  continues on the node): run the same `show --wait` again.
- Native-dependency and data-service upgrades: `service-upgrades plan <digest> --kind data-service`, then
  `service-upgrades start <upgrade_id> --wait`.

## 4. Observability: get, dry-run, apply

```sh
nv-stxctl --profile lab system observability get
nv-stxctl --profile lab system observability apply --file /var/tmp/sinks.json --dry-run
nv-stxctl --profile lab system observability apply --file /var/tmp/sinks.json --idempotency-key ik_0123456789ABCDEFGHJKMNPQRS
```

- The dry run's `result` is the RFC 6902 diff and `validated_by` (`server`, or `none`: a client diff only).
- Apply sends nothing when the document is unchanged (`result.changed` false), except that a document with any sink
  endpoint is always written (`result.unverifiable` lists those paths). A stale generation is 6: run apply again.
- Keep the default `agent` output for apply. `trust get` / `trust apply --file <policy.json> [--dry-run]` work the
  same way (`validated_by` `none`: the node has no trust validate route).

## 5. Register the node with a console and approve it

On the node (a `node.admin` session):

```sh
nv-stxctl --profile lab console register --url https://console.example:8443 --ca-sha256 ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100 --groups observe,dev
```

The 202 `result` holds the binding ID (`cb_…`), the user code, the card's `nvfp1:` fingerprint, `request_nonce_sha256`
and the operation. A console administrator approves exactly that request (a console profile has `authority =
"console"` and `pin` instead of `ca_file`):

```sh
nv-stxctl --profile con --authority console login --username admin --password-ssm /nottracked/example/console-password
nv-stxctl --profile con --authority console console authorizations list --user-code ABCD-EFGH
nv-stxctl --profile con --authority console console authorizations approve ABCD-EFGH --fingerprint nvfp1:0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000 --request-nonce-sha256 ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100 --actions observe,dev
nv-stxctl --profile lab operations show op_00000000000000000000000001 --wait
nv-stxctl --profile lab console bindings show cb_00000000000000000000000001
```

- Compare the fingerprint and `request_nonce_sha256` with what the card printed (read over a trusted route too);
  never approve a code you cannot tie to this registration. A wrong digest is refused and counted.
- Deny instead with `console authorizations deny <user_code> --reason <text>`.

## 6. Recovery: login, status, resume (on the card)

```sh
sudo nv-stxctl recovery login --key-file /var/tmp/recovery-ed25519.key
sudo nv-stxctl recovery status
sudo nv-stxctl recovery evidence
sudo nv-stxctl recovery resume
```

- These use `agent.recovery.local`; the session token goes to `recovery.session.token` under the state directory (or
  `--token-file`), and later verbs read it. They take no profile and no `-ssm` source.
- `resume` reports whether a reconcile was requested, the providers and readiness; read `status` again after it.

## 7. Audit and logs, page by page

```sh
nv-stxctl --profile lab system audit list --page-size 100
nv-stxctl --profile lab system audit list --page-size 100 --cursor abc
nv-stxctl --profile lab system logs list --page-size 100 --min-level warn
nv-stxctl --profile lab system logs list --page-size 100 --min-level warn --cursor abc
nv-stxctl --profile lab events watch --max-seconds 30
```

- Each page's envelope carries `next_cursor`; pass it unchanged as `--cursor` (`abc` above stands for it) until it is
  `null`, repeating the same filters with each cursor.
- `events watch` prints one `<id> <event> <data>` text line per event until the node ends the stream or
  `--max-seconds` (1..=300) passes; under the default output that text arrives as one JSON string in `result`, in one
  envelope at the end. Resume with `--last-event-id <id>`.
- Console audit: `nv-stxctl --authority console console audit lookup <request_id>`.

## 8. An S3 admin call

```sh
nv-stxctl s3 bucket list --endpoint s3.example:9443 --sni s3.example --ca /var/tmp/lb-ca.pem --credentials /var/tmp/owner.s3creds
nv-stxctl s3 bucket limits get photos --endpoint s3.example:9443 --sni s3.example --ca /var/tmp/lb-ca.pem --credentials-ssm /nottracked/example/s3-credentials
nv-stxctl s3 bucket limits apply photos --file /var/tmp/limits.json --dry-run --endpoint s3.example:9443 --sni s3.example --ca /var/tmp/lb-ca.pem --credentials /var/tmp/owner.s3creds
nv-stxctl s3 principal create --secret-out /var/tmp/new-principal.s3creds --endpoint s3.example:9443 --sni s3.example --ca /var/tmp/lb-ca.pem --credentials /var/tmp/owner.s3creds
```

- The credentials file holds `access_key_id=` and `secret_access_key=` lines, mode 0600. The namespace-level verbs
  serve the namespace owner only and bucket-level verbs the bucket's owner: anyone else is 403, exit 4.
- `--credentials-ssm` reads through the `default_profile`'s `ssm_helper`.
