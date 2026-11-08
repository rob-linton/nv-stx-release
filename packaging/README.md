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

Created by WP-M0-02; `core/` added by WP-D0-02; `kms/` added by WP-D3-14.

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

Created by WP-M0-02; `core/` added by WP-D0-02; `kms/` added by WP-D3-14; `console/` added by WP-D3-29.
