# packaging/

Top-level home for systemd units and slices, `sysusers.d`/`tmpfiles.d` fragments, the core-only `.deb` recipe and
`supervision-profile.json` (SEAM-19 §3.5, §3.15; SEAM-01 §3.1).

The directory itself embodies SEAM-19 OD-DEP-19's recommended default ("add" a top-level `packaging/`), which
SEAM-01 §3.1 confirms for the workspace; the OD stays open until the M0 freeze confirms it (operator decision,
31 October 2026 (D20)). Its content is SEAM-19's. Packaging consumes only what `cargo xtask dist` hands over by digest
(compiled executables, SBOMs and `build-record.v1.json`), never a checkout, a `.crate`, an `.rlib`, a debug file or a
build command (SEAM-01 §3.6; SEAM-19 §3.16).

## core/: the core-only package (SEAM-19 §3.16, 0.21; WP-D0-02 slice A)

| File | Installed as | SEAM-19 |
|---|---|---|
| `systemd/nv-stx-agent.service` | `/usr/lib/systemd/system/` | §3.5 core unit |
| `systemd/nv-stx-{helper,updater}.{path,service}` | `/usr/lib/systemd/system/` | §3.6 path-activated oneshots |
| `systemd/nvstx*.slice` | `/usr/lib/systemd/system/` | §3.5 slice tree |
| `systemd/nv-stx-provider@.socket` | `/usr/lib/systemd/system/` | §3.5, §3.9: one provider instance's `nvpv/1` socket; `SocketUser=`/`SocketGroup=` from the helper-rendered `nv-stx-provider@<instance>.socket.d/50-nv-stx.conf`; no `[Install]`, started only through the helper's UnitControl |
| `systemd/nv-stx-provider@.service` | `/usr/lib/systemd/system/` | §3.5, §3.9: the provider process the socket activates, in `nvstx-prov.slice`, with the common hardening only. `ExecStart=`, `User=` and `Group=` come only from the helper-rendered `nv-stx-provider@<instance>.service.d/50-nv-stx.conf`, so an instance without its drop-in cannot load (fail closed, never root); no `[Install]` |
| `sysusers.d/nv-stx.conf` | `/usr/lib/nv-stx/core/share/sysusers.d/` | §3.4: `nvstx-agent` and the groups the agent joins; applied by `nv-stx-helper prepare` at first enable, never at boot (INV-DEP-01) |
| `tmpfiles.d/nv-stx.conf` | `/usr/lib/nv-stx/core/share/tmpfiles.d/` | §3.9 core directories; applied by `prepare` at first enable, never at boot (INV-DEP-01) |
| `system-preset/90-nv-stx.preset` | `/usr/lib/systemd/system-preset/` | §3.9: `disable nv-stx-*` only, so preset policy never enables a unit (INV-DEP-01) |
| `share/supervision-profile.json` | `/usr/lib/nv-stx/core/share/` | §3.22 |
| `share/node.toml.example` | `/usr/lib/nv-stx/core/share/` | §3.10 |
| `share/presets/empty-core@1.json` | `/usr/lib/nv-stx/core/share/presets/` | §3.27: the first preset (`schema`, `id`, `bom`), bound to the r2 BOM; kept unchanged and still resolvable when `node.toml` names it |
| `share/presets/empty-core@2.json` | `/usr/lib/nv-stx/core/share/presets/` | §3.27, §3.10: the preset `node.toml` selects by default; the same three members, bound to the r3 BOM (a preset revision is immutable, §5, so a new BOM is a new revision) |
| `share/bom/040bc8c1….json` | `/usr/lib/nv-stx/core/share/bom/` | §3.27: the BOM `empty-core@1` binds, byte-identical to `evidence/bom/bf3-b3220-fsp01-dev-r2/bom.json.raw` |
| `share/bom/c2bd9cec….json` | `/usr/lib/nv-stx/core/share/bom/` | §3.27: the BOM `empty-core@2` binds, byte-identical to `evidence/bom/bf3-b3220-fsp01-dev-r3/bom.json.raw` (part number in the DMI form) |

The unit files are the §3.5/§3.6 sketches with each trailing comment on its own line, because systemd reads `#` only at
the start of a line. The units are installed disabled: the package is dormant until `sudo nv-stxctl core enable`.

Build the package from the three dist outputs of one revision, target and deployment profile:

```sh
cargo xtask package-core --agent target/dist/<triple>/nv-stx-agent --helper target/dist/<triple>/nv-stx-helper \
  --ctl target/dist/<triple>/nv-stxctl --out target/package-core/<triple> --source-date-epoch <commit time>
```

It refuses records that disagree or do not bind their bytes, and a budget row over its §3.16 limit, before writing
anything. It writes `nv-stx-core_<version>_<arm64|amd64>.deb` (the `nv_stx_build::deb` dialect: three uncompressed `ar`
members, a `control.tar` holding only `control`, root-owned sorted ustar) and `package-core.json`. It builds no core
`.nvx` until SEAM-19 OD-DEP-34 is decided, and it never signs.

## kms/: the KMS release's unit, account and directories (SEAM-19 §3.2, §3.4, §3.5, §3.9; WP-D3-14 task 0)

The content the KMS release (`artifact_kind` `kms-service`) carries for the helper to install, digest-checked, only
where the KMS role is assigned and selected features need keys: a deployment without key-using features has no
`nv-stx-kms` unit at all (INV-DEP-40). No `.nvx` is assembled here.

| File | Installed as | SEAM-19 |
|---|---|---|
| `systemd/nv-stx-kms.service` | `/usr/local/lib/systemd/system/` | §3.5 role unit: `nvstx-kms`, `nvstx-kms.slice`, no capability, no core dumps; budgets from the rendered `50-nv-stx-preset.conf` drop-in |
| `sysusers.d/nv-stx-kms.conf` | the release's sysusers fragment | §3.4: the `nvstx-kms` account |
| `tmpfiles.d/nv-stx-kms.conf` | the release's tmpfiles fragment | §3.9: `/var/lib/nv-stx/kms`, `/var/lib/nv-stx/keys/kms`, and `/run/nv-stx/supervisor/kms` (`nvstx-kms:nvstx-agent 0750`, §3.7) |

The `dev-combined-kms` profile adds, by its own drop-in and fragments, the development state path
`/var/lib/nv-stx/dev/kms`, the `nvstx-kmsclient` group and the `kms.local` socket directory `/run/nv-stx/kms`; the
base release declares none of them.

**State today.** The unit installs and runs hardened, but it does not reach READY yet:
- Its `ExecStart` keeps the §3.5/§3.10 role contract, `serve --config /var/lib/nv-stx/services/kms/current.json`.
- On main today `nv-stx-kms` is still a placeholder that exits 0 without READY=1. systemd counts that as a failed
  start (`Result=protocol`), and `StartLimitIntervalSec=300`/`StartLimitBurst=10` stop the unit after 10 starts in
  300 s, so it never loops every 5 s for good.
- Once `nv-stx-kms serve` lands, an unknown `--config` exits 64 and `RestartPreventExitStatus` stops at once. That is
  an explicit failure.
- Serve must also gain a sealed start: it binds, sends READY=1 and takes the officer shares over the member-local unseal
  path. Readiness, unsealed or not, is reported over the supervisor channel.
- No unseal secret is ever kept beside the store, so the unit never passes shares itself (SEAM-22).

## verifier/: the verifier release's unit, accounts and directories (SEAM-19 §3.2, §3.4, §3.5, §3.9; S5.4 P2, WP-D4-04 task 1)

What the verifier release (`artifact_kind` `management-service`, `cargo xtask package-service --nvx --role verifier`)
carries for a separate deployment on an admitted BlueField card that is never the card it decides for (INV-DEP-45).
No helper row installs it yet; the unit is the one the release's `units` names.

| File | Installed as | SEAM-19 |
|---|---|---|
| `systemd/nv-stx-verifier.service` | `/usr/local/lib/systemd/system/`, never enabled (no `[Install]`) | §3.5 role unit: `Type=simple` as `nvstx-verifier` in `nvstx-mgmt.slice`, the kms unit's hardening, empty `CapabilityBoundingSet=` (the production serve starts no worker yet, so §3.2's `CAP_SETUID CAP_SETGID` waits for the code that starts one), `LimitCORE=0`, write access only to `verifier/journal` and `verifier/signer`; `ExecStart` is the production serve's flag form (no `--config` exists), `--node` and `--listen` from `/etc/nv-stx/verifier/verifier.env`; `ExecReload` sends SIGHUP (the `--associations` reload) |
| `sysusers.d/nv-stx-verifier.conf` | the release's sysusers fragment | §3.4: `nvstx-verifier` (the signer) and `nvstx-verifier-worker` (no home, no writable state), two system-allocated uids, no group lines |
| `tmpfiles.d/nv-stx-verifier.conf` | the release's tmpfiles fragment | §3.9: `/var/lib/nv-stx/verifier` (`root:root 0755`), `journal/` and `signer/` (`nvstx-verifier 0700`); nothing owned by the worker |

The operator provisions, before the first start: `/etc/nv-stx/verifier/verifier.env` (root 0644, `NVSTX_VERIFIER_NODE`
and `NVSTX_VERIFIER_LISTEN`), `/etc/nv-stx/verifier/associations` (root 0644, the administrator-approved cards) and the
verifier leaf `signer/verifier.pem` with its key `signer/verifier.key` (`nvstx-verifier` 0600, SEAM-13 INV-ID-58); the
first start creates `signer/member.key`. Without the environment file the unit does not start. The binary refuses an
admission request for its own `--node` (`ID_SELF_APPROVAL_FORBIDDEN`) and, in a `generic-host` build, the production
serve (exit 78, §3.28.1), so the unit carries no profile condition. `crates/nv-stx-config/tests/ct_dep_verifier_role_unit.rs`
holds the three files to these rules, and `tools/xtask/src/service_nvx.rs`'s verifier row packs the unit byte for byte.

## meta/: the TiKV and PD members' units, account and directories (SEAM-19 §3.2, §3.4, §3.5, §3.9; OQ-D0-17 (B) slice 2)

What the two `third-party-runtime` releases (`cargo xtask package-runtime --nvx --component tikv|pd`, the pinned
TiKV/PD v8.5.8 binaries of `tests/benchmarks/m0/tikv-pd-METHOD.md` §1.1) carry for `nv-stx-helper` to install,
digest-checked, only where this node is a metadata member. Each release packs its own unit byte for byte; the helper's
`ROLE_UNITS` rows `metadata-tikv` and `metadata-pd` name the same units, entrypoints and account.

| File | Installed as | SEAM-19 |
|---|---|---|
| `systemd/nv-stx-tikv.service` | `/usr/local/lib/systemd/system/` by the helper's InstallRelease (its compiled copy), installed disabled; enabled (`[Install]` `WantedBy=multi-user.target`) only by the helper after its role's generation is activated | §3.5 role unit: `Type=simple` as `nvstx-tikv` in `nvstx-meta.slice`, the kms unit's hardening, empty `CapabilityBoundingSet=`, `LimitCORE=0`, `OOMScoreAdjust=1000`, write access only to `/var/lib/nv-stx/tikv`; `ExecStart` is `roles/metadata-tikv/active/bin/tikv-server --config /var/lib/nv-stx/services/metadata-tikv/tikv.toml`; budgets (and `LimitNOFILE`) only from the preset drop-in |
| `systemd/nv-stx-pd.service` | the same | the same for `pd-server`, `roles/metadata-pd/`, `/var/lib/nv-stx/pd` and `pd.toml` |
| `sysusers.d/nv-stx-tikv.conf` | the releases' sysusers fragment (packed as `share/sysusers.d/nv-stx-role.conf`; no home directory, the helper's grammar) | §3.4: `nvstx-tikv`, shared by TiKV and PD, system-allocated id, no group lines |
| `tmpfiles.d/nv-stx-meta.conf` | the releases' tmpfiles fragment (packed as `share/tmpfiles.d/nv-stx-role.conf`) | §3.9: `tikv/`, `pd/` and `keys/tikv/` (`nvstx-tikv 0700`), and `services/metadata-{tikv,pd}/` (`nvstx-agent:nvstx-tikv 2750`) |

A development card keeps its TiKV/PD data on the data disk beside the pool root (§3.9 `nv-stx-meta/{tikv,pd}/`, D24); that
placement is its rendered configuration's `data-dir` plus a drop-in adding the path to `ReadWritePaths=`, never another
unit text. `crates/nv-stx-config/tests/ct_dep_meta_role_units.rs` holds the four files to these rules, reading the
account and slice from SEAM-19's own tables. Nothing here starts a member: the roll is OQ-D0-17 (B) slice 3, and the
first install (TPR first install) lays the unit and applies both fragments at InstallRelease and enables the unit only
after a successful ActivateGeneration of its role.

## providers/: a provider release's own account (SEAM-19 §3.2 account rule, §3.4; F1 of the EX-D0-04 generic-host run)

| File | Packed as | SEAM-19 |
|---|---|---|
| `cp-023/sysusers.d/nv-stx-provider.conf` | `data/sysusers.d/nv-stx-provider.conf` in the cp-023 `.nvx` | §3.4: `nvstx-cp023`, member of `nvstx-mdadmin` |
| `authn-reference/sysusers.d/nv-stx-provider.conf` | the same path in the authn-reference `.nvx` | §3.4: `nvstx-authnreference`, no other group |
| `cp-006/sysusers.d/nv-stx-provider.conf` | the same path in the cp-006 `.nvx` | §3.4: `nvstx-cp006`, no other group |

`cargo xtask package-provider` packs the file (0444) for those three instances. `nv-stx-helper`'s InstallRelease checks it
against the account the verified manifest's entrypoint names (`core_layout::parse_release_sysusers`: one `u` line, no
pinned id, no home, `m` lines only into the groups §3.4 allows that account, no `g` line). It then runs
`systemd-sysusers` on the installed file. cp-020's release carries none, and a helper refuses one: an older helper has
no cp-020 account and refuses a cp-020 fragment, so the release must not need one. The helper creates `nvstx-cp020`
itself at every cp-020 Start instead (`systemd-sysusers --inline` with its compiled line, no group; idempotent), then
checks the account as it checks any provider's.

cp-020 is hosted by nv-stx-lb on `nv-stx-provider@cp-020.socket` (the core template, socket group `nvstx-lb`) and serves
nv-stx-agent on a second socket, `nv-stx-provider-mgmt@cp-020.socket`. That unit is not in any package: the core `.deb`
ships only `nv-stx-provider@.socket`, because an installed older helper checks every new core `.deb` against its own
unit list. `nv-stx-helper`'s UnitControl Start of `nv-stx-provider@cp-020.socket` writes the unit file
`/usr/local/lib/systemd/system/nv-stx-provider-mgmt@cp-020.socket` itself (SEAM-19 §3.5: `SocketUser=nvstx-cp020`,
`SocketGroup=nvstx-agent`, 0660, `RemoveOnStop=yes`), renders the service drop-in with `Sockets=` naming both sockets,
`Requires=`/`After=` of the management socket, `NVSTX_PROVIDER_HOST_UID` (nv-stx-lb's uid) and
`NVSTX_PROVIDER_AGENT_UID` (nv-stx-agent's), both read from the installed accounts, then starts the management socket
before the `nvpv/1` socket. A request naming the management socket itself is refused.

## console/: the console management-service package (WP-D3-29 task 8 slice 1)

The production `nv-stx-console` runs off card on the x86_64 Linux `mgmt-host` (SEAM-19 §3.2, OD-DEP-16, operator
decision D29 (4)). The mgmt-host runs no agent, so the package has no dependency on the core package and nothing on the
host renders drop-ins for it.

| File | Installed as | Notes |
|---|---|---|
| `systemd/nv-stx-console.service` | `/usr/lib/systemd/system/` | `Type=simple` as `nvstx-console` in `nvstx-mgmt.slice`; `CAP_NET_BIND_SERVICE` only; the agent unit's hardening; `LimitCORE=0` (the key store holds the device-management CA key) |
| `sysusers.d/nv-stx-console.conf` | `/usr/lib/nv-stx/console/share/sysusers.d/` | the `nvstx-console` account (SEAM-19 §3.4), home `/var/lib/nv-stx/console` |
| `tmpfiles.d/nv-stx-console.conf` | `/usr/lib/nv-stx/console/share/tmpfiles.d/` | `/var/lib/nv-stx/console`, 0700 `nvstx-console`, the unit's `StateDirectory` |
| `system-preset/90-nv-stx-console.preset` | `/usr/lib/systemd/system-preset/` | `disable nv-stx-console.service` only (INV-DEP-01) |
| `../core/systemd/nvstx.slice`, `../core/systemd/nvstx-mgmt.slice` | `/usr/lib/systemd/system/` | read byte for byte from `core/`, never copied here, so the slices exist with `IPAccounting=yes` on a host without the core; installing both packages on one host is refused by dpkg (the same files), which fails closed |

The binary is installed as `/usr/lib/nv-stx/console/bin/nv-stx-console` (0555), with its build record and SBOM under
`/usr/lib/nv-stx/console/share/`; there is no `/usr/bin` link. Build the package from one dist output of a clean
revision, a `card` artifact for the `generic-host` profile on x86_64 (aarch64, `bluefield` and the `ws` PDK build are
refused):

```sh
cargo xtask dist -p nv-stx-console --target x86_64-unknown-linux-gnu --profile release --builder-kind x86_64-native \
  --artifact-class card --deployment-profile generic-host
cargo xtask package-console --console target/dist/x86_64-unknown-linux-gnu/nv-stx-console \
  --out target/package-console --source-date-epoch "$(git log -1 --format=%ct)"
```

It refuses a record that does not bind its bytes, a packaging tree (`console/` and the two core slices) that differs
from the record's revision, and a budget row over its limit (binary 16 MiB, share 2 MiB, total 22 MiB), before writing
anything. It writes `nv-stx-console_<version>_amd64.deb` (the `nv_stx_build::deb` dialect) and `package-console.json`.
It builds no `.nvx` yet and never signs: no SEAM-19 verifier accepts a management-service artifact for the mgmt-host
today.

The package has no maintainer scripts and puts nothing in a boot-scanned directory, so the operator installs it in
these steps (`init` reads the first administrator's password from stdin, so one manual step is unavoidable):

```sh
sudo dpkg -i nv-stx-console_<version>_amd64.deb
sudo systemd-sysusers /usr/lib/nv-stx/console/share/sysusers.d/nv-stx-console.conf
sudo systemd-tmpfiles --create /usr/lib/nv-stx/console/share/tmpfiles.d/nv-stx-console.conf
sudo -u nvstx-console /usr/lib/nv-stx/console/bin/nv-stx-console init --state-dir /var/lib/nv-stx/console --admin <login>
sudo systemctl edit nv-stx-console.service
sudo systemctl enable --now nv-stx-console.service
```

The shipped `ExecStart` serves `console.api` on `127.0.0.1:443` with the default `--name`. The console has no
configuration file, so the `systemctl edit` drop-in (`/etc/systemd/system/nv-stx-console.service.d/`) sets the real
address and name by clearing and replacing `ExecStart`:

```ini
[Service]
ExecStart=
ExecStart=/usr/lib/nv-stx/console/bin/nv-stx-console serve --state-dir /var/lib/nv-stx/console --listen <addr>:443 --name <host>
```

After the first start, `sudo -u nvstx-console /usr/lib/nv-stx/console/bin/nv-stx-console pin --state-dir
/var/lib/nv-stx/console` prints the `ca_sha256` cards register.

## storage/: the worker slots' records and polkit rule (SEAM-19 §3.4, §3.5, §3.8; OD-DEP-06)

What the storage release carries so that nv-stx-storage, which holds no capability, can run plugin and preview workers
as `nvstx-worker@<uid>.service` (SEAM-16 §12.2, qualified on fsp01 by kit `wp-m0-15-tierp2`). The slot range is
1,024 uids, [1000000, 1001023], for a §3.8 pool of at most 8 workers.

| File | Installed as | SEAM-19 |
|---|---|---|
| `libexec/nv-stx-worker-slots-userdb` | `/usr/lib/nv-stx/storage/libexec/`, root:root 0755 | §3.4: the root generator of each slot's static userdb records (`nvstx-w-<uid>.user`/`.group` and the `<uid>.user`/`.group` symlinks in `/run/userdb`; uid = gid, home `/`, shell nologin, no membership). systemd 255 needs them to resolve `User=<uid>` (217/USER otherwise) |
| `systemd/nv-stx-worker-slots.service` | `/usr/local/lib/systemd/system/`, enabled with the release | §3.4: the root oneshot that runs the generator for the storage pool only (`... storage`) at boot (multi-user, before `nv-stx-storage`; 0.16 s on the fleet box with the links made in one process, 3.6 s on the BF3 before that), no capability, `/run/userdb` its only writable path. Nothing else writes a record: not storage, not a launcher, and releasing a slot removes nothing |
| `polkit-1/rules.d/50-nv-stx-worker.rules` | `/usr/share/polkit-1/rules.d/` | §3.5: `nvstx-storage` may start, stop and kill an in-range `nvstx-worker@<uid>.service`, and nothing else. Since S4.23 task 5 storage no longer calls systemctl itself (the worker-ctl rows below), so the rule is off its path; it stays shipped |
| `systemd/nv-stx-worker-ctl-storage.socket` | `/usr/local/lib/systemd/system/`, root:root 0444, never enabled (no `[Install]`; `nv-stx-storage.service` carries `Wants=`/`After=` on it, so it listens whenever storage runs, with no operator step and no listener in a dormant package, INV-DEP-01) | S4.23 task 5: storage's one path to its worker units on every polkit version (polkit 0.105, Ubuntu 22.04, runs no JavaScript rule). `/run/nv-stx/worker-ctl/storage.sock`, `SOCK_SEQPACKET`, `Accept=yes`, `root:nvstx-storage 0660`, directory root 0755 made by systemd, at most 16 connections |
| `systemd/nv-stx-worker-ctl-storage@.service` | `/usr/local/lib/systemd/system/`, root:root 0444, never enabled | one instance per connection (fd 0): root with an empty `CapabilityBoundingSet=` (PID 1 authorises uid 0 on its private bus without polkit), `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateNetwork`, `RestrictAddressFamilies=AF_UNIX`, `RuntimeMaxSec=45s`; runs `roles/storage/active/bin/nv-stx-worker-ctl serve` |
| bin `nv-stx-worker-ctl` (a bin of nv-stx-storage, `xtask dist -p nv-stx-storage --bin nv-stx-worker-ctl`) | `roles/storage/active/bin/`, beside `nv-stx-storage` | the helper (`nv_stx_extension::sandbox::unit_launch::worker_ctl`): one fixed request (version 1, verb start 1/stop 2/kill 3, slot uid u32 LE) and one fixed reply (status, systemctl exit code i32 LE). Before any child: the `SO_PEERCRED` uid must be `nvstx-storage` (from `/etc/passwd`; root refused), the request exact, the slot a storage slot (`SlotUid`); then `/usr/bin/systemctl --no-ask-password <verb> nvstx-worker@<uid>.service` (kill: `--kill-whom=all --signal=SIGKILL`), cleared environment, 30 s bound. Host test: `tests/scenarios/dep/worker-ctl-host-test.sh` |
| `systemd/nvstx-worker@.service` | `/usr/local/lib/systemd/system/`, never enabled (no `[Install]`) | §3.5: the worker template (SEAM-16 §12.2). `User=`/`Group=` are the slot, `ExecStart` is the trusted launcher `nv-stx-worker-launch --slot-uid %i` (a second bin of nv-stx-storage, installed beside it under `roles/storage/active/bin/`), an empty root with the runtime libraries, the launcher and the slot's own socket `/run/nv-stx/workers/<uid>.sock` bound in. The per-worker limits are the §3.8 defaults until the agent renders the preset drop-in. `/run/nv-stx/workers` (`nvstx-storage:nvstx-storage 0711`, R-21) is created by `tmpfiles.d/nv-stx-storage.conf` below |
| `systemd/nv-stx-storage.service` | `/usr/local/lib/systemd/system/`, never enabled (no `[Install]`; started where the role is assigned) | §3.5: the storage role unit, the §3.5 sketch (q115, WP-D0-04 task 6 slice 1): `Type=notify`, `nvstx-storage`, `nvstx-data.slice`, empty `CapabilityBoundingSet=` (INV-DEP-55), `Requires=`/`After=` this release's `nv-stx-worker-slots.service`, no budget (the preset drop-in, §3.8), no `[Install]`. It is the supervision profile's `nv-stx-storage.service` role unit, the one the agent's data-stack readiness reads. `crates/nv-stx-config/tests/ct_dep_storage_role_unit.rs` holds it to the §3.5 sketch read from the seam document |
| `sysusers.d/nv-stx-storage.conf` | the release's sysusers fragment | §3.4: the `nvstx-storage` account, with a system-allocated id, and nothing else |
| bin `nv-stx-worker-launch` (a second bin of nv-stx-storage, `xtask dist -p nv-stx-storage --bin nv-stx-worker-launch`) | `roles/storage/active/bin/`, beside `nv-stx-storage` | the trusted launcher the worker template execs (R-20): storage slots only (`SlotUid`). S2.7 3e: a shipped storage's binding resolver starts every bound plugin worker through it, so a storage release without it runs no plugin (every bound request refuses, fail closed) |
| `tmpfiles.d/nv-stx-storage.conf` | the release's tmpfiles fragment | §3.9: every `ReadWritePaths=` entry of the unit, in order: the pool parent, state, keys and producer directories (0700/0750, `nvstx-storage`), `/run/nv-stx/storage` (group `nvstx-lb`), `/run/nv-stx/mdbroker` (group `nvstx-mdadmin`), `/run/nv-stx/supervisor/storage` (group `nvstx-agent`) and `/run/nv-stx/workers` (0711) |

The two range checks are independent: the polkit regex and storage's `nv_stx_config::worker_slots::SlotUid::parse`.
`crates/nv-stx-testkit/tests/worker_slot_polkit.rs` holds both to the numeric range, and
`crates/nv-stx-config/tests/worker_slot_records.rs` holds the generator's whole output to it, per pool. Since S2.7 the
same generator, shipped by the lb release, writes the lb slots' records (`nvstx-lw-<uid>`, [1065536, 1069631]) with
`lb`; each release writes its own range only (the SEAM-19 owner's ruling, 10 November 2026; `lb/` below).

## lb/: the lb's worker template, nested slice and polkit rule (S2.7, SEAM-16 OD-EXT-04 (a))

What the lb release carries so that nv-stx-lb (only `CAP_NET_BIND_SERVICE`) can run its own `put.admit` plugin workers,
with the values the SEAM-19 owner ruled: 4,096 lb slot uids [1065536, 1069631] (records written by the lb release's own
oneshot, below), at most 4 workers of 64 MiB in a 256 MiB nested slice.

| File | Installed as | Rule |
|---|---|---|
| `polkit-1/rules.d/51-nv-stx-lbworker.rules` | `/usr/share/polkit-1/rules.d/` | `nvstx-lb` may start, stop and kill an in-range `nvstx-lbworker@<uid>.service`, and nothing else (no transient unit, no storage worker). Off the lb's path since S4.23 task 5 (the worker-ctl rows below); it stays shipped |
| `systemd/nv-stx-worker-ctl-lb.socket`, `systemd/nv-stx-worker-ctl-lb@.service` | `/usr/local/lib/systemd/system/`, root:root 0444, never enabled (`nv-stx-lb.service` carries `Wants=`/`After=` on the socket) | storage's worker-ctl pair with the lb's own socket `/run/nv-stx/worker-ctl/lb.sock` (`root:nvstx-lb 0660`) and the lb's bin `roles/lb/active/bin/nv-stx-worker-ctl` |
| bin `nv-stx-worker-ctl` (a bin of nv-stx-lb, cargo name `nv-stx-lb-worker-ctl`: `xtask dist -p nv-stx-lb --bin nv-stx-lb-worker-ctl`, installed under the name `nv-stx-worker-ctl`) | `roles/lb/active/bin/nv-stx-worker-ctl`, beside `nv-stx-lb` | the lb's helper: peer `nvstx-lb` only, lb slots only (`LbSlotUid`), `nvstx-lbworker@<uid>.service`; storage's helper serves storage's pool only |
| `systemd/nvstx-lbworker@.service` | `/usr/local/lib/systemd/system/`, root:root 0444, never enabled | storage's `nvstx-worker@.service` with `PartOf=nv-stx-lb.service`, `Slice=nvstx-data-workers-lb.slice`, `MemoryMax=64M`, the lb's launcher under `roles/lb/active/bin/` and the socket `/run/nv-stx/lbworkers/<uid>.sock`, bound at the launcher's fixed path `/run/nv-stx/workers/<uid>.sock` inside the unit |
| `systemd/nvstx-data-workers-lb.slice` | `/usr/local/lib/systemd/system/` | the child of `nvstx-data-workers.slice` (by name), `MemoryMax=256M` |
| `../storage/libexec/nv-stx-worker-slots-userdb` (the same source) | `/usr/lib/nv-stx/lb/libexec/`, root:root 0755 | §3.4: the lb release's copy of the generator, run for the lb pool only |
| `systemd/nv-stx-lbworker-slots.service` | `/usr/local/lib/systemd/system/`, enabled with the release | §3.4: storage's oneshot for the lb pool (`... lb`), `Before=nv-stx-lb.service`; nv-stx-lb.service carries `Requires=` and `After=` on it (SEAM-19). Disjoint from storage's records, so a combined card needs no cross-ordering |
| `tmpfiles.d/nv-stx-lb.conf` | the release's tmpfiles fragment | §3.9: `/run/nv-stx/lbworkers` (`nvstx-lb:nvstx-lb 0711`, R-21), the lb's per-slot broker sockets |
| bin `nv-stx-worker-launch` (a second bin of nv-stx-lb, cargo name `nv-stx-lb-worker-launch`: `xtask dist -p nv-stx-lb --bin nv-stx-lb-worker-launch`, installed under the name `nv-stx-worker-launch`; no two workspace bins share an output name, cargo #6313, xtask test `no_two_workspace_bins_share_an_output_name`) | `roles/lb/active/bin/nv-stx-worker-launch`, beside `nv-stx-lb` | the lb's trusted launcher (R-20): lb slots only (`LbSlotUid`); storage's launcher takes storage slots only. Both run `nv_stx_extension::sandbox::unit_launch::launcher` |

`crates/nv-stx-testkit/tests/worker_slot_polkit.rs` holds the rule and `LbSlotUid::parse` to the numeric range, and
`crates/nv-stx-config/tests/lb_worker_units.rs` holds the template to storage's with the ruled differences only and the
fragment to its one directory. Not yet: the lb's launcher cap (at most 4 workers; one worker key exists today) and
storage's 7-worker ceiling with lb gates on (no storage pool ceiling exists in code yet).

## Upgrade order

- Writer-lock multipart (S5.12 step 2b, #3493): upgrade every storage node before any lb. An lb at or after #3493
  forwards a lock holder's token on CreateMultipartUpload, UploadPart and CompleteMultipartUpload; a storage built before
  it refuses those steps at admission (`LK_TOKEN_INVALID`), and cannot decode the held writer-fence pin (`0x03`) that
  a newer storage writes into an upload record (an integrity error on that upload). Both fail closed: nothing is
  published unguarded, but a lock holder's multipart fails until every storage node is upgraded.

Created by WP-M0-02; `core/` added by WP-D0-02; `kms/` added by WP-D3-14; `verifier/` added by WP-D4-04; `console/` added by WP-D3-29; `storage/` added for OD-DEP-06; `lb/` added for S2.7.
