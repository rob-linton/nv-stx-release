# nv-stxctl command index (generated)

Every command nv-stxctl serves, from its command table (`COMMANDS`), one line each: the command words, each argument
with its value kind, then the one-line summary. `nv-stxctl schema` describes each value kind (`values`), each
command's operations, result schema and own exits; read it for anything this index leaves out.

Notation: `<v>` a required positional, `[<v>]` an optional one, `[<v>...]` trailing ones; `--f <v>` a required
option, `[--f <v>]` an optional (or conditional) one, `...` after it repeatable; `[--f]` a switch; `[--f[=<v>]]` an
optional attached value (`--wait` or `--wait=30`, never `--wait 30`). The node and console connection options
(`--profile`, `--authority`, `--endpoint`, `--ca-file` or `--pin`, `--token-file` or `--token-ssm`) and the global
`--output` are not repeated per line.

Do not edit between the markers: regenerate with `nv-stxctl --output raw schema --format skill-index` and paste the
output in place. `cargo test -p nv-stxctl` (`commands::skill_tests::the_skill_index_is_generated`) fails on any drift.

<!-- generated:commands -->
### Node authority (`agent.mgmt`) (76)

- `accounts create --login <login> --roles <node_roles> [--password-file <secret_file>] [--password-ssm <ssm_parameter>] [--idempotency-key <idempotency_key>]`: Creates a local account; the password only from a 0600 file or the operator host's SSM helper (one of the two is required).
- `accounts disable <principal_id> [--idempotency-key <idempotency_key>]`: Disables a local account.
- `accounts list`: The node's local accounts.
- `api call <operation> [<path_param>...] [--file <secret_file>] [--if-match <generation>] [--idempotency-key <idempotency_key>]`: One call of any network route of the compiled registry, by operation; method, path, body, If-Match and key rules are the row's, and so is the authority (a cluster row with --authority cluster).
- `api get <api_path>`: One GET of any /v1/ path of the node (the operation is the path's registry row).
- `api matrix`: The node's action and role matrix, from its OpenAPI document.
- `backup status`: The backup family's feature state (exit 9 until installed).
- `billing status`: The billing family's feature state (exit 9 until installed).
- `capabilities show`: The node's capabilities and feature states.
- `config apply --file <path> --if-match <generation> [--idempotency-key <idempotency_key>]`: Applies the node's desired configuration document (--if-match 0 before the first apply).
- `config export`: The node's redacted desired configuration document.
- `config show`: The node's configuration state.
- `config validate --file <path>`: Validates a candidate desired configuration document (no side effects).
- `console bindings show <binding_id>`: The card's console binding.
- `console register --url <https_url> --ca-sha256 <hex64> [--spki-sha256 <hex64>] [--groups <channel_groups>] [--idempotency-key <idempotency_key>]`: Registers the card with a console; the 202 names the user code, the card's fingerprint and its request nonce digest (request_nonce_sha256), the approval's inputs.
- `events watch [--last-event-id <count>] [--max-seconds <stream_seconds>]`: The node's event stream, one line per event, for at most --max-seconds.
- `health show`: The node's health.
- `keys unseal-share status`: The card's KMS unseal progress: its seal state, threshold and held share count.
- `keys unseal-share submit --share-fd <secret_fd>`: Submits one officer unseal share to the card's sealed KMS; its raw bytes only from an inherited descriptor.
- `login --username <login> [--password-file <secret_file>] [--password-ssm <ssm_parameter>] [--password-prompt]`: A local-account session; the access token goes to the token file (0600). The password comes from exactly one of a 0600 file, the operator host's SSM helper or, only when asked for, a terminal prompt.
- `login --subject <subject> [--key-file <secret_file>] [--key-ssm <ssm_parameter>]`: A ref-keypair session: the challenge signed with the Ed25519 key (PEM PKCS#8) from a 0600 file or the operator host's SSM helper (exactly one of the two).
- `logout`: Ends the session; the token file is removed whatever the answer.
- `me show`: The caller's own principal, roles and session.
- `node accelerators show [--node <node_id>]`: A node's accelerator capability facts (absent, never 0, without a report).
- `node capabilities [<node_id>]`: A node's capabilities.
- `node footprint`: The node's core footprint report.
- `node inventory show [--node <node_id>]`: A node's inventory report.
- `node ownership list [--node <node_id>]`: A node's resource ownership.
- `node reservations show [--node <node_id>]`: A node's staging budget and what upload sessions hold of it.
- `node resource-policy get [--node <node_id>]`: A node's resource policy.
- `node roles [<node_id>]`: A node's roles.
- `node services [<node_id>]`: A node's services.
- `node show [<node_id>]`: One node (this node when no ID is given, read from readiness).
- `node storage-discoveries show [--node <node_id>]`: What storage's read-only discovery pass found on a node.
- `node topology show [--node <node_id>]`: A node's topology.
- `operations list`: The node's operations.
- `operations show <op_id> [--wait[=<wait_seconds>]]`: One operation; --wait polls until it is terminal (a limit reached first exits 17).
- `platform baseline show [--node <node_id>]`: The admitted preset's platform baseline on a node.
- `platform status`: The NVIDIA platform family's feature state (exit 9 until installed).
- `plugins import-dir <path>`: Stages a profile bundle directory: its pinned .nvx files (core, role or plugin releases), then the profile; installs nothing.
- `plugins install <digest> --instance <instance> [--expected-generation <generation>] [--idempotency-key <idempotency_key>] [--wait[=<wait_seconds>]]`: Installs a staged release as a provider instance (an operation to follow with operations show --wait, or --wait here, which polls it until terminal; a limit reached first exits 17).
- `plugins installations list [--page-size <page_size>] [--cursor <cursor>]`: The node's plugin and provider installations, one page.
- `plugins installations remove <installation_id> [--teardown <teardown>] [--idempotency-key <idempotency_key>]`: Removes an installation; its running provider drains (the default) or is cancelled.
- `plugins installations revoke <installation_id> --reason <text> [--mode <teardown>] [--idempotency-key <idempotency_key>] [--wait[=<wait_seconds>]]`: Revokes an installation with a reason; its running provider drains (the default) or is cancelled; --wait polls its operation until terminal (a limit reached first exits 17).
- `plugins installations set-state <installation_id> --desired <desired_state> --if-match <installation_revision> [--idempotency-key <idempotency_key>] [--wait[=<wait_seconds>]]`: Records an installation's desired state, enabled or disabled, at the revision installations show reports; --wait polls its operation until terminal (a limit reached first exits 17).
- `plugins installations show <installation_id>`: One plugin or provider installation, with its revision as the ETag.
- `plugins staged delete <digest> [--idempotency-key <idempotency_key>]`: Deletes a staged artifact no installation references.
- `plugins staged show <digest>`: A staged artifact's identity and configuration descriptor.
- `plugins upload <path> [--resume <upload_id>]`: Uploads a .nvx package: reserve, chunks, complete, then wait for the verification.
- `plugins uploads delete <upload_id>`: Deletes an upload session.
- `plugins uploads show <upload_id>`: One upload session.
- `readiness show`: The node's readiness.
- `service-upgrades cancel <upgrade_id> [--idempotency-key <idempotency_key>]`: Cancels a service upgrade (a reserved row, stage D1: the node answers 501).
- `service-upgrades list`: Lists the node's service upgrades (a reserved row, stage D1: the node answers 501).
- `service-upgrades plan <digest> [--kind <service_upgrade_kind>] [--idempotency-key <idempotency_key>]`: Plans the upgrade to a staged native dependency or (--kind data-service) data service; stage it first with plugins upload.
- `service-upgrades show <upgrade_id>`: One service upgrade's view: its state and, once failed, its failure.
- `service-upgrades start <upgrade_id> [--wait] [--wait-timeout-s <wait_timeout_seconds>] [--idempotency-key <idempotency_key>]`: Starts a planned service upgrade; --wait reads it every 2 s until activated or installed (a limit reached first exits 17).
- `system audit list [--page-size <page_size>] [--cursor <cursor>]`: The node's audit events, one page.
- `system diagnostics show`: The node's diagnostics: services, roles, health, providers and the storage SCC in one list.
- `system health show`: The node-authority health inventory.
- `system logs list [--page-size <page_size>] [--cursor <cursor>] [--min-level <log_level>]`: The agent's own log records, one page.
- `system metrics`: The node's system-scope metrics (Prometheus text).
- `system observability alerts`: The built-in alerts and their state.
- `system observability apply --file <path> [--dry-run] [--if-match <generation>] [--idempotency-key <idempotency_key>]`: Stores the export-sink document declaratively: reads it first; nothing is sent when it is unchanged (result.changed false); else a PUT with If-Match = the generation read (an explicit --if-match wins) and an Idempotency-Key (the caller's or generated, echoed). A sink endpoint is never served, so a document with any sink is always written: re-applying an unchanged one is a write (new generation), not a no-op, and result.unverifiable lists the endpoint paths, never their values. --dry-run: no write; the RFC 6902 diff and the node's validation (validated_by server, or none when the route gave no answer). --output json|table without --dry-run: the single PUT, as before.
- `system observability get`: The declarative read: the stored export-sink configuration with its generation (the If-Match apply sends).
- `system observability show`: The stored export-sink configuration and its provider's state.
- `system observability validate --file <path>`: Validates a candidate export-sink document (no side effects).
- `system support-bundle create [--output-file <new_file>]`: A support bundle, to stdout or a new 0600 file.
- `trust apply --file <path> [--dry-run] [--idempotency-key <idempotency_key>] [--timestamp <path>]`: Replaces the trust policy declaratively: reads it first and compares the canonical policy (keys by their proven fingerprints); nothing is sent when it is unchanged (result.changed false); else a PUT of the file's exact bytes with If-Match = the generation read and an Idempotency-Key (the caller's or generated, echoed). --dry-run: no write; the RFC 6902 diff with validated_by none (the node has no trust validate route). --timestamp: the root-signed envelope a changed freshness needs.
- `trust get`: The declarative read: the trust policy view with its generation (the If-Match `trust apply` sends).
- `trust show`: The package trust policy the node verifies under.
- `trust update --file <path> --if-match <generation> [--idempotency-key <idempotency_key>] [--retry] [--timestamp <path>]`: Replaces the trust policy (--retry: up to 3 attempts, same key and body).
- `upgrades list`: Lists the node's core upgrades (a reserved row, stage M1: the node answers 501).
- `upgrades plan <digest> --expected-core-generation <generation> --expected-config-generation <generation> --expected-development-epoch <generation> [--drain-deadline <seconds>] [--idempotency-key <idempotency_key>]`: Plans the core upgrade to a staged core (the expected values are the node's now).
- `upgrades show <upgrade_id> [--wait] [--wait-timeout-s <wait_timeout_seconds>]`: One core upgrade; --wait reads it every 2 s until completed, cancelled, reverted or failed (a limit reached first exits 17).
- `upgrades start <upgrade_id> [--idempotency-key <idempotency_key>]`: Starts a planned core upgrade.

### Cluster authority (`--authority cluster`, `agent.mgmt.cluster`) (66)

- `bucket integrity set --authority <authority_cluster> --namespace <namespace_id> --bucket-id <bucket_id> --file <path> --if-match <integrity_revision> [--idempotency-key <idempotency_key>]`: Sets or clears one bucket's "requires whole SHA-256" setting from the file's document, at its revision.
- `bucket integrity show --authority <authority_cluster> --namespace <namespace_id> --bucket-id <bucket_id>`: One bucket's "requires whole SHA-256" setting and its revision (the tenant root only).
- `bucket list --authority <authority_cluster> --namespace <namespace_id>`: A namespace's buckets.
- `bucket ownership transfer --authority <authority_cluster> --namespace <namespace_id> --bucket-id <bucket_id> --new-owner <principal_id> --if-match <bucket_policy_generation> [--idempotency-key <idempotency_key>]`: Transfers one bucket to another principal of its namespace at the bucket's policy generation (the bucket's owner or a namespace.admin; the owner level and usage move with it).
- `bucket plugin-bindings config options --authority <authority_cluster> --namespace <namespace_id> --bucket-id <bucket_id> <plugin_binding_id> --field <config_field_id> [--search <options_search>] [--cursor <options_cursor>] [--page-size <options_page_size>]`: One page of a plugin binding field's dynamic choices from the pinned release's options callback (non-mutating; the bucket owner only).
- `bucket plugin-bindings config set --authority <authority_cluster> --namespace <namespace_id> --bucket-id <bucket_id> <plugin_binding_id> --file <path> --if-match <binding_config_revision> [--idempotency-key <idempotency_key>]`: Changes a plugin binding's configuration with the file's PluginBindingConfigPatch document, at the revision config show reports.
- `bucket plugin-bindings config show --authority <authority_cluster> --namespace <namespace_id> --bucket-id <bucket_id> <plugin_binding_id>`: A plugin binding's configuration: its values, revision and schema digest.
- `bucket plugin-bindings create --authority <authority_cluster> --namespace <namespace_id> --bucket-id <bucket_id> --file <path> [--idempotency-key <idempotency_key>]`: Binds a tenant installation to a bucket with the file's PluginBindingCreate document (no If-Match: a create has no revision).
- `bucket plugin-bindings disable --authority <authority_cluster> --namespace <namespace_id> --bucket-id <bucket_id> <plugin_binding_id> [--teardown <teardown>] [--idempotency-key <idempotency_key>]`: Disables a plugin binding of a bucket; the body names the teardown, drain (the default) or cancel.
- `bucket plugin-bindings enable --authority <authority_cluster> --namespace <namespace_id> --bucket-id <bucket_id> <plugin_binding_id> [--idempotency-key <idempotency_key>]`: Enables a plugin binding of a bucket.
- `bucket plugin-bindings show --authority <authority_cluster> --namespace <namespace_id> --bucket-id <bucket_id> <plugin_binding_id>`: One plugin binding of a bucket: its desired and effective state at its generation.
- `bucket show --authority <authority_cluster> --namespace <namespace_id> --bucket-id <bucket_id>`: One bucket of a namespace of the caller's tenant.
- `bucket versions --authority <authority_cluster> --tenant <tenant_id> --namespace <namespace_id> --bucket-id <bucket_id>`: A bucket's version counts.
- `index list --authority <authority_cluster> --tenant <tenant_id> --namespace <namespace_id> --bucket-id <bucket_id>`: A bucket's metadata indexes.
- `login --authority <authority_cluster> --username <login> [--password-file <secret_file>] [--password-ssm <ssm_parameter>] [--password-prompt]`: A cluster-realm session on agent.mgmt.cluster; the access token goes to the token file (0600). The password comes from exactly one source, as for the node login (S2.19 slice 2: no default source).
- `logout --authority <authority_cluster>`: Ends the cluster session on agent.mgmt.cluster; the token file is removed whatever the answer.
- `metrics --authority <authority_cluster> --namespace <namespace_id>`: A namespace's metrics (Prometheus text), or `not recorded (recorder cap)`.
- `namespace backup-policies create --authority <authority_cluster> --namespace <namespace_id> --file <path> [--idempotency-key <idempotency_key>]`: Creates a namespace's backup policy and its destination from the file's document.
- `namespace backup-policies show --authority <authority_cluster> --namespace <namespace_id> <backup_policy_id>`: One backup policy's public fields.
- `namespace backup-policies verify --authority <authority_cluster> --namespace <namespace_id> <backup_policy_id> --seq <checkpoint_seq> --trust-anchor <spki_base64>`: Verifies one checkpoint of a backup policy's repository against the trust anchor (non-mutating); exits 0 only when it verified, 14 (integrity failure) when it did not.
- `namespace backups create --authority <authority_cluster> --namespace <namespace_id> --policy <backup_policy_id> [--idempotency-key <idempotency_key>]`: Opens the next Full checkpoint of one of the namespace's backup policies and starts its build.
- `namespace backups show --authority <authority_cluster> --namespace <namespace_id> <checkpoint_id>`: One backup checkpoint's state, sequence, kind and barrier.
- `namespace create --authority <authority_cluster> --tenant <tenant_id> <namespace_name> [--idempotency-key <idempotency_key>]`: Creates a namespace in the tenant (a system super administrator only); the namespace ID is the storage kernel's.
- `namespace keys list --authority <authority_cluster> --namespace <namespace_id>`: The namespace's key lineages with their Active and next versions (metadata only; namespace.key-admin).
- `namespace keys show --authority <authority_cluster> --namespace <namespace_id> <key_id>`: One key lineage of the namespace and its versions' states (metadata only; namespace.key-admin).
- `namespace limits set --authority <authority_cluster> --namespace <namespace_id> --file <path> --if-match <limits_revision> [--idempotency-key <idempotency_key>]`: Changes a namespace's configured limits with the file's LimitsPatch.
- `namespace limits show --authority <authority_cluster> --namespace <namespace_id>`: A namespace's configured limits; its etag "r<n>" gives `namespace limits set` its --if-match n.
- `namespace list --authority <authority_cluster> --tenant <tenant_id>`: A tenant's namespaces.
- `namespace restores abort --authority <authority_cluster> --namespace <namespace_id> <restore_id> [--idempotency-key <idempotency_key>]`: Aborts a planned restore and frees the namespace's restore slot (the tenant root only).
- `namespace restores create --authority <authority_cluster> --namespace <namespace_id> <backup_policy_id> --target-mode <restore_target_mode> --trust-anchor <spki_base64> [--seq <checkpoint_seq>] [--idempotency-key <idempotency_key>]`: Plans a restore of a backup policy's latest accepted checkpoint, or of checkpoint --seq, into the same namespace, verified against the operator's trust anchor (the tenant root only).
- `namespace restores show --authority <authority_cluster> --namespace <namespace_id> <restore_id>`: One restore's state, source, mode, plan digest, failure and dependencies; the trust anchor only as its fingerprint.
- `namespace role-bindings grant --authority <authority_cluster> --namespace <namespace_id> --principal <principal_id> --role <namespace_role> [--idempotency-key <idempotency_key>]`: Grants a principal a built-in namespace role (the tenant root only).
- `namespace role-bindings revoke --authority <authority_cluster> --namespace <namespace_id> <role_binding_id> [--idempotency-key <idempotency_key>]`: Revokes one of a namespace's role bindings (the tenant root only).
- `namespace security-profile set --authority <authority_cluster> --namespace <namespace_id> --file <path> --if-match <profile_revision> [--idempotency-key <idempotency_key>]`: Replaces a namespace's encryption and compression defaults with the file's document, at the profile's revision.
- `namespace show --authority <authority_cluster> --namespace <namespace_id>`: One namespace of the caller's tenant.
- `racks sessions create --authority <authority_cluster> --namespace <namespace_id> --ticket-out <new_file> [--publisher <publisher_id>]`: A signed 30 Hz fast-session ticket for a native client; the ticket goes only to --ticket-out, a new 0600 file, and its expiry, WebTransport URL and endpoint digest are printed.
- `racks snapshot --authority <authority_cluster> --namespace <namespace_id>`: A namespace's reliable rack view: baseline age and the fast channel apart, each edge's own rate.
- `racks watch --authority <authority_cluster> --namespace <namespace_id> [--count <event_count>] [--duration <stream_seconds>]`: A namespace's 1 Hz rack stream, one line per event, until --count baseline events or --duration.
- `search --authority <authority_cluster> --tenant <tenant_id> --namespace <namespace_id> --bucket <bucket_name> [--prefix <key_prefix>] [--content-type <content_type>] [--size-min <bytes>] [--size-max <bytes>] [--page-size <page_size>] [--cursor <cursor>] [--count] [--facet <facet>]...`: A typed metadata search of one bucket (--content-type or a size range, not both).
- `system ingress-groups apply --authority <authority_cluster> <ingress_group_id> --file <path> --if-match <ingress_revision> [--idempotency-key <idempotency_key>]`: Creates or replaces an ingress group's network desired state with the file's document, at the record's revision (0 creates only).
- `system ingress-groups frontend-config --authority <authority_cluster> <ingress_group_id> --frontend <frontend_token>`: The rendered HAProxy configuration of one customer-managed frontend of an ingress group, with its digest.
- `system ingress-groups show --authority <authority_cluster> <ingress_group_id>`: One ingress group's network desired state and its record's ETag.
- `system membership declare --authority <authority_cluster> <node_id> --if-match <membership_revision> [--idempotency-key <idempotency_key>]`: Declares a storage node a member of the cluster, at the membership record's revision (0 creates the record).
- `system membership drain --authority <authority_cluster> <node_id> --if-match <membership_revision> [--idempotency-key <idempotency_key>]`: Drains an active or joining storage member, at the membership record's revision.
- `system membership remove --authority <authority_cluster> <node_id> --if-match <membership_revision> [--idempotency-key <idempotency_key>]`: Removes a drained, fenced or declared storage member for good (a tombstone), at the membership record's revision.
- `system membership show --authority <authority_cluster>`: The cluster's storage membership: its epoch, protocol floor, members and the record's ETag (r0 before the first declare).
- `system role-bindings grant --authority <authority_cluster> --principal <principal_id> --role <system_role> [--not-after <rfc3339_millis>] [--idempotency-key <idempotency_key>]`: Grants a system-home principal a built-in system role at System scope (a super administrator, or the system root's first grant).
- `system time-policy set --authority <authority_cluster> --file <path> --if-match <time_policy_generation> [--idempotency-key <idempotency_key>]`: Replaces the cluster's trusted-time policy with the file's document (system.super-admin only).
- `system time-policy show --authority <authority_cluster>`: The cluster's trusted-time policy; its ETag "r<generation>" names the generation `set --if-match` takes.
- `tenant create --authority <authority_cluster> <tenant_name> [--idempotency-key <idempotency_key>]`: Creates a tenant and its root principal (a system super administrator only); the IDs are the storage kernel's, and the root has no credential or login yet.
- `tenant limits set --authority <authority_cluster> --tenant <tenant_id> --file <path> --if-match <limits_revision> [--idempotency-key <idempotency_key>]`: Changes a tenant's configured limits with the file's LimitsPatch (a super administrator only).
- `tenant limits show --authority <authority_cluster> --tenant <tenant_id>`: A tenant's configured limits; its etag "r<n>" gives `tenant limits set` its --if-match n.
- `tenant list --authority <authority_cluster>`: The tenants the caller may read.
- `tenant plugin-installations create --authority <authority_cluster> --tenant <tenant_id> <digest> --hooks <hook_names> [--idempotency-key <idempotency_key>]`: Installs an admitted release for the tenant, with the hooks its bindings may subscribe (the tenant root only).
- `tenant plugin-installations disable --authority <authority_cluster> --tenant <tenant_id> <installation_id> [--idempotency-key <idempotency_key>]`: Disables one plugin installation of the tenant; its generation after the change (the tenant root only).
- `tenant plugin-installations enable --authority <authority_cluster> --tenant <tenant_id> <installation_id> [--idempotency-key <idempotency_key>]`: Enables one plugin installation of the tenant; its generation after the change (the tenant root only).
- `tenant plugin-installations list --authority <authority_cluster> --tenant <tenant_id>`: Every plugin installation of the tenant (the tenant root only).
- `tenant plugin-installations show --authority <authority_cluster> --tenant <tenant_id> <installation_id>`: One plugin installation of the tenant, with its generation as the ETag (the tenant root only).
- `tenant show --authority <authority_cluster> --tenant <tenant_id>`: One tenant.
- `user create --authority <authority_cluster> --tenant <tenant_id> --namespace <namespace_id> --secret-out <new_file> [--idempotency-key <idempotency_key>]`: Creates a tenant user with its first S3 credential in a namespace of the tenant (a system super administrator only); the secret goes only to --secret-out, a new 0600 file in the s3 --credentials form, and is never printed.
- `user limits set --authority <authority_cluster> --tenant <tenant_id> --user <principal_id> --file <path> --if-match <grant_revision> [--idempotency-key <idempotency_key>]`: Changes a tenant user's grants in 1 to 64 namespaces with the file's UserLimitsPatch (the tenant root only).
- `user limits show --authority <authority_cluster> --tenant <tenant_id> --user <principal_id>`: A tenant user's per-namespace grants, each with its grant_generation.
- `user list --authority <authority_cluster> --tenant <tenant_id>`: A tenant's users.
- `user s3-credentials create --authority <authority_cluster> --tenant <tenant_id> --user <principal_id> --namespace <namespace_id> --secret-out <new_file> [--idempotency-key <idempotency_key>]`: Adds an S3 credential for a tenant user in a namespace of the tenant (a system super administrator only); the secret goes only to --secret-out, a new 0600 file in the s3 --credentials form, and is never printed.
- `user s3-credentials revoke --authority <authority_cluster> --tenant <tenant_id> --user <principal_id> --namespace <namespace_id> <credential_id> [--idempotency-key <idempotency_key>]`: Revokes one S3 credential of a tenant user (a system super administrator only); the same answer for a credential already revoked.
- `user show --authority <authority_cluster> --tenant <tenant_id> --user <principal_id>`: One user of a tenant.

### Console authority (`--authority console`) (103)

- `console administrators create <login> --role <console_role> [--password-file <secret_file>] [--password-ssm <ssm_parameter>]`: Creates a console administrator; the password only from a 0600 file or the operator host's SSM helper (one of the two is required).
- `console administrators set-role <principal_id> <console_role>`: Changes a console administrator's role.
- `console audit lookup <request_id>`: Whether the console's audit holds a record of one request, and that record's kind, time and index.
- `console authorizations approve <user_code> --fingerprint <fingerprint> --request-nonce-sha256 <hex64> [--actions <action_names>] [--reason <text>]`: Approves the pending authorization under a user code, for the card with that fingerprint and request nonce digest (both from the card's `console register` answer).
- `console authorizations deny <user_code> [--reason <text>]`: Denies the pending authorization under a user code.
- `console authorizations list [--user-code <user_code>]`: Pending device authorizations, or the one under a user code.
- `console authorizations show <authorization_id>`: One device authorization by its ID, pending or decided.
- `console deploy <digest> --targets <node_id> [--action <deploy_action>] [--instance <instance>] [--expected-generation <generation>] [--installation <installation_id>] [--desired <desired_state>] [--if-match <revision>] [--idempotency-key <idempotency_key>] [--wait[=<wait_seconds>]]`: A deployment job on one card: stage, core_upgrade, service_upgrade, or a plugin install, update or set_state.
- `console dev artifacts list <session_id>`: A session's artifact records.
- `console dev artifacts record <session_id> --artifact-digest <digest> --package <package> --artifact-target <target_triple> --abi <abi> [--source-digest <hex64>] [--symbol-digest <hex64>] [--build-seq <seq>]`: Records a development artifact.
- `console dev artifacts show <session_id> <digest>`: One artifact record.
- `console dev builds cancel <session_id> <seq>`: Cancels a build.
- `console dev builds list <session_id>`: A session's builds.
- `console dev builds request <session_id> --build-package <package> --build-profile <build_profile>`: Requests an off-card build.
- `console dev builds show <session_id> <seq>`: One build.
- `console dev bundles create <session_id> --bundle-label <bundle_label> [--bundle-card <node_id>]... [--bundle-artifact <digest>]...`: Requests a reproduction bundle.
- `console dev bundles export <session_id> <seq>`: A captured bundle's document, after the console's canary scan.
- `console dev bundles list <session_id>`: A session's reproduction bundles.
- `console dev bundles restore <session_id> <seq>`: Restore a bundle (planned: unsupported_feature, exit 9).
- `console dev bundles show <session_id> <seq>`: One reproduction bundle.
- `console dev checkpoints create <session_id>`: Checkpoint a session (planned: unsupported_feature, exit 9).
- `console dev checkpoints export <session_id> <dev_checkpoint_id>`: Export a checkpoint (planned: unsupported_feature, exit 9).
- `console dev checkpoints list <session_id>`: A session's checkpoints (planned: unsupported_feature, exit 9).
- `console dev checkpoints restore <session_id> <dev_checkpoint_id>`: Restore a checkpoint (planned: unsupported_feature, exit 9).
- `console dev checkpoints show <session_id> <dev_checkpoint_id>`: One checkpoint (planned: unsupported_feature, exit 9).
- `console dev core-bootstraps list <session_id>`: A session's core-bootstrap records.
- `console dev core-bootstraps record <session_id> --host-key <host_key> --bootstrap-account <account> --bootstrap-artifact <digest> --verification <verification> [--trust-anchor <trust_anchor>]...`: Records an nv-stx-plugin core bootstrap (--trust-anchor with --verification verified only).
- `console dev core-bootstraps show <session_id> <seq>`: One core-bootstrap record.
- `console dev deployments create <session_id> <digest> --target <node_id> [--kind <deployment_kind>] [--instance <instance>] [--idempotency-key <idempotency_key>]`: Deploys a core (a core_upgrade deployment job), or installs a plugin or a provider (--instance, provider only), on one of the session's cards.
- `console dev deployments list <session_id>`: A session's deployments.
- `console dev deployments show <session_id> <job_id>`: One deployment of a session.
- `console dev events query <session_id>`: A session's events (planned: unsupported_feature, exit 9).
- `console dev explain job <session_id> <dev_job_id>`: Explain one job of a session (planned: unsupported_feature, exit 9).
- `console dev explain request <session_id> <request_id>`: Explain one request of a session (planned: unsupported_feature, exit 9).
- `console dev faults create <session_id> --failpoint <failpoint> --fault-card <node_id> --fault-service <service> [--fault-instance <fault_instance>] --fault-action <fault_action> --fault-trigger <fault_trigger> --fault-max-hits <count> --fault-expires <milliseconds> [--fault-cleanup <fault_cleanup>] [--fault-selector-namespace <namespace_id>] [--fault-selector-bucket <bucket_id>] [--fault-selector-key-prefix <key_prefix>]`: Arms a failpoint on a session card; a nv-stx-storage fault takes all three --fault-selector-* options, and no other service's does.
- `console dev faults list <session_id>`: A session's fault records.
- `console dev faults remove <session_id> <seq>`: Disarms and removes a fault.
- `console dev faults show <session_id> <seq>`: One fault record.
- `console dev logs query <session_id>`: A session's logs (planned: unsupported_feature, exit 9).
- `console dev os-actions list <session_id>`: A session's OS-action records.
- `console dev os-actions report <session_id> --card <node_id> --action <os_action> --unit <unit>`: Records an OS action taken on a session card.
- `console dev runs cancel <session_id> <seq>`: Cancels a scenario run.
- `console dev runs list <session_id>`: A session's scenario runs.
- `console dev runs show <session_id> <seq>`: One scenario run.
- `console dev runs submit <session_id> --scenario <scenario> --seed <count> [--run-card <node_id>]... [--heartbeat <heartbeat>] [--heartbeat-timeout <run_seconds>] [--run-cap <run_seconds>]`: Submits a scenario run.
- `console dev sessions capabilities <session_id> <node_id>`: A session card's development capabilities, relayed from the card.
- `console dev sessions create --card <node_id>... --workspace <workspace> --operations <dev_operations> [--endpoint-allow <test_endpoint>]... [--ttl <seconds>] [--ssh-recovery-card <node_id>] [--ssh-recovery-host-key <host_key>] [--ssh-recovery-account <account>] [--ssh-recovery-actions <os_actions>]`: Creates a development session over the given cards (the --ssh-recovery-* options go together: host key, account and actions, and an optional card).
- `console dev sessions dumps capture <session_id> <node_id> --installation <installation_id>`: Captures a controlled core dump of an installation's provider process on a session card.
- `console dev sessions dumps fetch <session_id> <node_id> <capture_id> --out <new_file>`: Fetches a controlled dump's core file into a new 0600 file, checked against the card's recorded SHA-256.
- `console dev sessions dumps list <session_id> <node_id>`: A session card's controlled dumps, relayed from the card.
- `console dev sessions list`: The caller's development sessions.
- `console dev sessions processes <session_id> <node_id>`: A session card's hosted provider processes (providers only in this build), relayed from the card.
- `console dev sessions profiles start <session_id> <node_id> --installation <installation_id> --seconds <profile_seconds> [--hz <hz>]`: Takes a CPU profile (perf.data) of an installation's provider process on a session card; fetch it with dumps fetch.
- `console dev sessions readiness <session_id>`: A development session's per-card readiness.
- `console dev sessions reseed <session_id>`: Reseeds a development session's workspace.
- `console dev sessions reset <session_id>`: Resets a development session's workspace.
- `console dev sessions show <session_id>`: One development session.
- `console dev sessions start <session_id>`: Starts a development session (pins each card's development epoch).
- `console dev sessions state <session_id> <node_id>`: A session card's development state snapshot, relayed from the card.
- `console dev sessions stop <session_id>`: Stops a development session.
- `console dev traces query <session_id>`: A session's traces (planned: unsupported_feature, exit 9).
- `console devices desired-state apply <node_id> --file <path> [--dry-run] [--idempotency-key <idempotency_key>]`: Replaces a card's desired state declaratively: reads it first and compares the canonical documents; nothing is sent when they are equal (result.changed false); else one PUT with If-Match = the revision read and an Idempotency-Key (the caller's or generated, echoed). --dry-run: no write; the RFC 6902 diff with validated_by none (the console has no validate route).
- `console devices desired-state get <node_id>`: A card's desired state and its ETag.
- `console devices desired-state put <node_id> --if-match <revision> --file <path>`: Replaces a card's whole desired state.
- `console devices list [--label <label_filter>]... [--group <group_id>]...`: The console's registered cards, filtered by label and group (ANDed).
- `console devices remove <node_id>`: Removes a card from the console's registry.
- `console devices revoke <node_id> [--reason <text>]`: Revokes a card's console credentials.
- `console devices set <node_id> --if-match <revision> [--label <label>]... [--no-labels] [--group <group_id>]... [--no-groups] [--actions <action_groups>]`: Replaces a card's labels, groups or delegated actions (each given set whole; at least one).
- `console devices show <node_id>`: One registered card.
- `console grants create --fingerprint <fingerprint>... [--actions <action_names>] --ttl <seconds> --out <new_file>`: Mints an unattended enrollment grant; its signed bytes go only to a new 0600 file.
- `console grants list`: The unattended enrollment grants' metadata.
- `console grants revoke <grant_id> [--reason <text>]`: Revokes an enrollment grant.
- `console grants show <grant_id>`: One enrollment grant's metadata.
- `console groups create <group_name>`: Creates a device group.
- `console groups delete <group_id> --if-match <revision>`: Deletes a device group.
- `console groups list`: The console's device groups.
- `console groups rename <group_id> <group_name> --if-match <revision>`: Renames a device group.
- `console groups show <group_id>`: One device group.
- `console jobs devices <job_id>`: A deployment job's per-card rollout states.
- `console jobs list`: The console's deployment jobs.
- `console jobs show <job_id>`: One deployment job.
- `console me login-credentials set [--current-password-file <secret_file>] [--current-password-ssm <ssm_parameter>] [--new-password-file <secret_file>] [--new-password-ssm <ssm_parameter>]`: Changes the caller's own console password, each password only from a 0600 file or the operator host's SSM helper (one source each); the console then ends every session of this administrator.
- `console me show`: The console administrator the token belongs to: principal, login, role and session.
- `console metrics`: The console's system-scope metrics (Prometheus text).
- `console operations show <op_id>`: One of the caller's console operations.
- `console packages cache`: The console's package cache.
- `console packages cache evict <digest>`: Evicts one cached package.
- `console packages import --source <source_id> --reference <package_reference> --digest <digest> [--size <bytes>] [--timeout <import_timeout>]`: Imports a package by reference from a registered source and waits until it is cached.
- `console packages import-dir <path>`: Stages a profile bundle directory into the console's package cache: its pinned .nvx files, then the profile; installs nothing.
- `console packages upload <path> [--resume <upload_id>]`: Uploads a .nvx package into the console's package cache.
- `console packages uploads delete <upload_id>`: Aborts one of the caller's open package uploads; its received bytes are discarded.
- `console profile deploy --device <node_id> --install <profile_install>... [--idempotency-key <idempotency_key>]`: A profile deployment: pinned provider digests installed on one card in dependency order.
- `console profile list`: The console's profile deployments.
- `console profile show <job_id>`: One profile deployment.
- `console sources create --file <path>`: Registers a package source from a JSON document.
- `console sources delete <source_id> --if-match <revision>`: Deletes a package source.
- `console sources list`: The console's package sources.
- `console sources show <source_id>`: One package source.
- `console sources update <source_id> --file <path> --if-match <revision>`: Changes a package source.
- `console trust set --file <path> --if-match <generation> [--timestamp <path>]`: Replaces the console's package trust policy.
- `console trust show`: The console's package trust policy.
- `login --username <login> [--password-file <secret_file>] [--password-ssm <ssm_parameter>] [--password-prompt]`: A console administrator's session; the access token goes to the token file (0600). The password comes from exactly one of a 0600 file, the operator host's SSM helper or, only when asked for, a terminal prompt.
- `logout`: Ends the console session; the token file is removed whatever the answer.

### Local sockets (on the card) (21)

- `console renew <binding_id> [--recovery] [--socket <socket_path>]`: Renews the card's console credential with a fresh device authorization; --recovery after an MK recovery rotation (root on the card).
- `console unregister <binding_id> [--socket <socket_path>]`: Removes the card's console binding (root on the card).
- `core update --artifact <digest> [--socket <socket_path>]`: Plans and queues a core upgrade to a staged core (root on the card).
- `development disable --reason <text> [--socket <socket_path>]`: Leaves development mode (uid 0 on agent.admin.local only).
- `development enable --data-area <data_area> --reason <text> [--socket <socket_path>]`: Enters development mode (uid 0 on agent.admin.local only).
- `development requalify --reason <text> [--socket <socket_path>]`: Returns the node to production once every requirement is met (uid 0 on agent.admin.local only).
- `development rotate-mk --reason <text> [--socket <socket_path>]`: Rotates a production-ineligible node's MK after a recovery and prints the new fingerprint to approve at the verifier (uid 0 on agent.admin.local only).
- `development status [--socket <socket_path>]`: The node's development mode state.
- `node claim --admin <login> [--password-fd <secret_fd>] [--password-prompt] [--socket <socket_path>]`: Claims an unclaimed node and creates its first administrator (root on the card); the password from --password-fd, or typed twice on the terminal only with --password-prompt.
- `node claim-info [--secret-out <new_file>] [--socket <socket_path>]`: Renews the node's claim secret (root on the card); the secret goes only to --secret-out, a new 0600 file, which every output but table requires.
- `recovery bundles import <digest> [--token-file <secret_file>] [--output <output>] [--socket <socket_path>]`: Imports a staged recovery bundle (exit 0 only when importable).
- `recovery control-state create [--token-file <secret_file>] [--socket <socket_path>]`: Creates the recovery control state (a reserved row, stage D1: the node answers 501).
- `recovery evidence [--token-file <secret_file>] [--output <output>] [--socket <socket_path>]`: The node's recovery evidence.
- `recovery journal rebuild [--apply] [--token-file <secret_file>] [--output <output>] [--socket <socket_path>]`: Plans, or with --apply runs, the in-place host-journal rebuild.
- `recovery login --key-file <secret_file> [--token-file <secret_file>] [--socket <socket_path>]`: A recovery session from the recovery private key; the token goes to the token file (0600).
- `recovery policy set --public-key-file <path>... [--if-match <generation>] [--socket <socket_path>]`: Sets the node's recovery public keys (root on the card).
- `recovery policy show [--output <output>] [--socket <socket_path>]`: The node's recovery public keys.
- `recovery providers install --instance <instance> --release-digest <digest> --expected-generation <generation> [--idempotency-key <idempotency_key>] [--token-file <secret_file>] [--output <output>] [--socket <socket_path>]`: Installs a staged release in recovery.
- `recovery resume [--token-file <secret_file>] [--output <output>] [--socket <socket_path>]`: Asks the node to reconcile and resume.
- `recovery status [--token-file <secret_file>] [--output <output>] [--socket <socket_path>]`: The node's recovery status.
- `trust reprovision --file <path> [--over-unreadable <count>] [--socket <socket_path>]`: Reprovisions the trust policy from a file (root on the card).

### S3 (SigV4 to the node's lb) (32)

- `grant create --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] --bucket <bucket_name> --release <hex64> [--output <output_json>]`: Creates a destination grant on a bucket (its owner only).
- `grant revoke --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] --bucket <bucket_name> --grant <destination_grant_id>`: Revokes a destination grant.
- `s3 bucket create <bucket_name> [--object-lock] --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Creates a bucket, lock-enabled and versioned with --object-lock (the namespace owner only).
- `s3 bucket delete <bucket_name> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Deletes a bucket.
- `s3 bucket limits apply <bucket_name> --file <path> [--dry-run] --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Changes a bucket's limits declaratively: reads them first; nothing is sent when the file's change would leave the configured terms as they are (result.changed false); else one PUT of the file with If-Match = the generation read. --dry-run: no write; the RFC 6902 diff of the configured terms with validated_by none (CP-021 has no validate operation). No Idempotency-Key (CP-021 reads none).
- `s3 bucket limits get <bucket_name> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: A bucket's limits view and its document generation (the owner only).
- `s3 bucket limits put <bucket_name> --file <path> --if-match <limits_generation> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Changes a bucket's limits from a JSON file of at most 4 KiB, conditional on the generation.
- `s3 bucket list --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: The caller's buckets of the endpoint's namespace (S3 ListBuckets).
- `s3 bucket object-lock get <bucket_name> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: A lock-enabled bucket's Object Lock configuration and default retention.
- `s3 bucket object-lock put <bucket_name> [--mode <retention_mode>] [--days <retention_days>] [--years <retention_years>] --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Sets a lock-enabled bucket's default retention (--mode with --days or --years), or clears it (none).
- `s3 bucket policy delete <bucket_name> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Deletes a bucket's policy.
- `s3 bucket policy get <bucket_name> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: A bucket's policy document, as stored.
- `s3 bucket policy put <bucket_name> --file <path> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Sets a bucket's policy from a JSON file of at most 20 KiB.
- `s3 bucket versioning get <bucket_name> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: A bucket's versioning state: Enabled, Suspended or Unversioned.
- `s3 bucket versioning put <bucket_name> --status <versioning_status> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Sets a bucket's versioning to Enabled or Suspended.
- `s3 folder-security delete --bucket <bucket_name> --prefix <key_prefix> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Deletes a folder's security descriptor.
- `s3 folder-security get --bucket <bucket_name> --prefix <key_prefix> --out <new_file> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: A folder's security descriptor, into a new file.
- `s3 folder-security put --bucket <bucket_name> --prefix <key_prefix> --descriptor <path> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Sets a folder's security descriptor (the namespace owner only).
- `s3 identity-mappings delete --subject <mapping_subject> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Deletes an identity mapping.
- `s3 identity-mappings list [--max-keys <max_keys>] [--start-after <mapping_subject>] --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: The namespace's identity mappings, one page.
- `s3 identity-mappings set --subject <mapping_subject> --sid <sid> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Maps a principal or group to a Windows SID (the namespace owner only).
- `s3 identity-mappings show --subject <mapping_subject> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: One identity mapping.
- `s3 lock acquire <bucket_name> <object_key> [--lock-token-out <new_file>] --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Acquires a key's writer lock; prints the lock and its token, or writes the token only to --lock-token-out.
- `s3 lock break <bucket_name> <object_key> --expected-counter <fencing_counter> --reason <lock_reason> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Breaks the writer lock at the given fencing counter, with a reason (a selected evaluator's right, never the owner-only one's).
- `s3 lock heartbeat <bucket_name> <object_key> [--lock-token-file <secret_file>] [--lock-token-ssm <ssm_parameter>] --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Renews a held writer lock with its token.
- `s3 lock reconcile <bucket_name> <object_key> [--lock-token-file <secret_file>] [--lock-token-ssm <ssm_parameter>] [--lock-token-out <new_file>] --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Reconciles a writer lock from its old token; prints the lock and its new token, or writes it only to --lock-token-out.
- `s3 lock release <bucket_name> <object_key> [--lock-token-file <secret_file>] [--lock-token-ssm <ssm_parameter>] --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Releases a held writer lock with its token.
- `s3 object legal-hold get <bucket_name> <object_key> [--version-id <version_id>] --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: An object version's legal hold: ON or OFF.
- `s3 object legal-hold put <bucket_name> <object_key> --status <legal_hold_status> [--version-id <version_id>] --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Sets or clears an object version's legal hold.
- `s3 object retention get <bucket_name> <object_key> [--version-id <version_id>] --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: An object version's retention: its mode and retain-until date.
- `s3 object retention put <bucket_name> <object_key> [--mode <object_retention_mode>] [--until <retain_until>] [--clear] [--bypass-governance] [--version-id <version_id>] --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Sets or changes an object version's retention (--mode with --until), or clears it (--clear, a GOVERNANCE weakening); --bypass-governance asks for the GOVERNANCE bypass.
- `s3 principal create --secret-out <new_file> --endpoint <s3_endpoint> --sni <sni> --ca <path> [--credentials <secret_file>] [--credentials-ssm <ssm_parameter>] [--output <output_json>]`: Creates a tenant principal with one S3 credential (the namespace owner only); the credential goes only to --secret-out, a new 0600 file in the --credentials form, and is never printed.

### Offline (no connection) (8)

- `core disable`: Disables the core's units (root on the card; no route).
- `core enable`: Enables the core's units (root on the card; no route).
- `development explain [--request <request_id>] [--job <processing_job_id>] --mount <path>`: A request's causal explanation (--request), or a processing job's attempts and origin request (--job), read from the local span spools (no route).
- `development traces --mount <path> [--request <request_id>] [--limit <count>] [--after <count>]`: One bounded page (at most 10,000) of the local span spools' lines, optionally of one request (no route).
- `package verify <path> --trust-policy <path> [--trust-timestamp <path>] [--output <output>]`: Verifies a signed .nvx against a trust policy, offline (no node, no route): the signature, provenance, freshness and anti-rollback steps in production mode; steps 5-8 need a target and are left to the card.
- `profile list [--output <output>]`: The profiles in $XDG_CONFIG_HOME/nv-stxctl/config.toml.
- `profile show [<profile>] [--output <output>]`: One profile (the default profile when no name is given).
- `schema [--format <schema_format>]`: Print this document: every command, its arguments, transport and operations (no endpoint, no network); --format skill-index prints the nv-stxctl skill's markdown command index instead.
<!-- /generated:commands -->
