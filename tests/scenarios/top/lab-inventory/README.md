# lab-inventory: one card's read-only inventory record (WP-D4-01 task 3)

The runbook for the `lab-inventory` run record that `PLANS/implementation/DEV-4-CONTINUING-QUALIFICATION.md` asks for
per card (WP-D4-01 task 3; §6.2 step 0; EX-D4-22): fsp01 now, and each card that arrives at a release gate. It has
three steps: probe the card (read-only, under card-guard), redact the probe files, then judge them off card and write
one `nv-stx.evidence.run.v1` record.

| File | What |
|---|---|
| [`probes.sh`](probes.sh) | The read-only probe set: `probes.sh card`, `probes.sh layout` (on the card) and `probes.sh host` (on its host). Each prints `## <section>` headers followed by command output. No sudo: a root-only fact prints `UNAVAILABLE: ...` or `NEEDS_SUDO`. |
| `tests/scenarios/src/lab_inventory.rs` | `nv-stx-scenarios lab-inventory record`: parses the probes, runs the CT-DEP-43 preflight (`nv_stx_config::bom::preflight`) against the card's BOM, checks the D24 layout and writes the record. |
| `tests/scenarios/fixtures/lab-inventory/` | The unit tests' inputs: the 9 November 2026 fsp01 set (NoData: it lacks six facts) and a complete hand-written set. |

## Where each preflight fact comes from (no sudo)

| BOM path | Section and source | Note |
|---|---|---|
| `card.part_number` | `card part number (DMI product_sku)` | The VPD `[PN]` (`lspci -vv`, `/sys/bus/pci/devices/*/vpd`) and mlxconfig are root-only. The SMBIOS SKU is world-readable and is the OPN on the BF3 (EX-D0-02: `900-9D3B6-00CV-AA0`, BOM r5's value). |
| `card.psid`, `firmware` | `NIC firmware`: `board_id`, `fw_ver` of every `mlx5_N` | Every function must agree; functions that disagree read as `a\|b`, which no BOM matches. |
| `card.generation` | `card generation (hca_type)`: `MT41692` is `bf3` | Fallback for older sets: the host probe's `card PCIe` naming BlueField-3. Any other `hca_type` is unknown, never guessed. |
| `card.execution_mode` | `execution mode`: host-PF representors (`phys_port_name` `c<N>pf<M>`) mean `dpu` | `INTERNAL_CPU_MODEL` itself needs mlxconfig (root). With no representor visible, the section prints `NEEDS_SUDO` and the mode is unknown, not "not DPU". This is the agent's own rule (EX-D0-02). |
| `os.bsp` | `BSP (DMI bios_version)` | No fallback: an older set without this section reads it as unknown (NoData). The `doca-runtime` package version names what the package was built for, never what the card runs (the agent's probe reads DMI only, INV-DEP-12). |
| `doca.release` | `DOCA release (/opt/mellanox/doca/VERSION)` | No fallback: unknown without the VERSION file (NoData), as in the agent's probe. |
| `os.kernel`, `os.glibc` | `uname -r`; `ldd` (last word) | |
| `os.systemd` | `systemctl --version` (second word) | |
| `os.cgroup_mode` | `cgroup (stat -fc %T /sys/fs/cgroup)` | |

## 1. Probe the card (card steps under card-guard only)

The probes change nothing, but every card step still runs inside `card-guard` (D40; skills `nv-stx-dev-session` and
`nv-stx-dev-test`). Never run a card step as a raw `ssh bf3 bash -s`. Read the card's current state first: IPs, card
state and counts written in any doc are point-in-time. Before you run anything, follow the session contract for the
card's register row. DEV-4 §6.3 lists no approver for read-only probes; the 9 November set needed none.

Each card step is one runner plan (`nv-stx.m0.runner.plan.v1`): `lab-inventory-card` and `lab-inventory-layout`. Copy
the shape of `tests/benchmarks/m0/runs/w2-userns-probe.json`:
- purpose `qualification`, `qualifies: ["WP-D4-01"]`, level `real-card`;
- `artifacts`: the off-card-built `card-guard` and this `probes.sh`;
- `guard.workload`: `["/bin/bash", "<scratch_dir>/probes.sh", "card"]` (or `"layout"`);
- that file's thermal rules and `heartbeat_timeout_s`, and a `max_duration_s` of 60;
- one assertion: `stdout-contains` `## date -u`.

```sh
nv-stx-scenarios run --plan lab-inventory-card.plan.json   --ssh-config <cfg> --out .nv-stx-dev/labinv/card
nv-stx-scenarios run --plan lab-inventory-layout.plan.json --ssh-config <cfg> --out .nv-stx-dev/labinv/layout
mkdir -p .nv-stx-dev/labinv/raw
cp .nv-stx-dev/labinv/card/workload.stdout   .nv-stx-dev/labinv/raw/card-probe.txt
cp .nv-stx-dev/labinv/layout/workload.stdout .nv-stx-dev/labinv/raw/layout-probe.txt
```

The host probe runs on the host (fsp01), not on the card, so it needs no guard. Pass the script on stdin, never on
argv: `ssh fsp01 'bash -s host' < probes.sh > .nv-stx-dev/labinv/raw/host-probe.txt`. It is optional; the record step
uses it only as the 9 November generation fallback.

Take the probes in one window: the record step marks a probe dated before the card probe, or more than an hour after
it, as an unhealthy health probe (NoData).

## 2. Redact, and check for instance IDs

The raw captures stay in `.nv-stx-dev/` (gitignored). Run the redactor with a canary from the same session. Then grep
the redacted copies for instance IDs, which `check-secrets` does not catch:

```sh
python3 -I tests/benchmarks/m0/probe/redact.py canary .nv-stx-dev/labinv/raw .nv-stx-dev/labinv/canary.literal
python3 -I tests/benchmarks/m0/probe/redact.py scan --require-canary \
  --secret-file .nv-stx-dev/labinv/canary.literal .nv-stx-dev/labinv/raw .nv-stx-dev/labinv/redacted
# exit 0 and "canary_detected": true; the MAC-derived IPv6 interface IDs come out as [REDACTED:eui64-ipv6]
rm .nv-stx-dev/labinv/redacted/zz-canary.txt .nv-stx-dev/labinv/redacted/redaction-report.json
grep -nP '(?<![a-z])i-[0-9a-f]{8,}' .nv-stx-dev/labinv/redacted/*.txt   # must print nothing (exit 1)
```

The record step refuses a probe file that still carries a secret, an EC2 instance ID (the shared pattern and this
grep) or a MAC address, and writes nothing. That check backs up the redaction. It does not replace it.

## 3. Record and validate (off card)

```sh
nv-stx-scenarios lab-inventory record --probes .nv-stx-dev/labinv/redacted \
  --bom evidence/bom/bf3-b3220-fsp01-dev-r5/bom.json.raw --card fsp01-bf3 \
  --source-revision "$(git rev-parse HEAD)" --out evidence/runs
tools/build-train/remote-cargo --lane <lane> -- cargo xtask evidence validate evidence/runs/<run_id>
```

Build the binary through `remote-cargo` (`--fetch target/debug/nv-stx-scenarios`); nothing is built on the card or
the fleet box. `--out` is the runs directory. The record step makes `<out>/<run_id>/`, with `run_id` set to
`lab-inventory-<card>-<card probe date, compact>`. It writes the probe files there, then `lab-inventory.json.raw`,
then `run-record.json`, and never replaces a file. Exit codes: 0 Pass, 1 ProductFailure, 2 usage or refused input
(nothing written), 3 NoData or a failed write. The `--bom` is the BOM the card's preset binds. For fsp01 that is r5
or later.

What the record holds:
- purpose `qualification`, `qualifies: ["WP-D4-01"]`, no CT;
- level `real-card`, topology `[{card, role: "lab-inventory"}]`;
- `dev_limitations`: `single-card`, `no-bf4`, `data-disk-nvme-of-host-exported`, `clock-set-from-host`;
- one positive assertion per check:
  - `bom-preflight`;
  - `layout-root-ext4-boot-ssd`;
  - `layout-data-xfs-nvme1n1`;
  - `layout-emmc-unmounted`;
  - `layout-no-tikv-pd-on-boot-ssd`;
- `health_pre`:
  - `card-reachable`;
  - `host-reachable` (with a host probe);
  - `inventory-facts-read`;
- `health_post`: `card-layout-reachable`;
- the driver clock: the probes' first and last `date -u`;
- `raw_results`: the raw result (every fact with its source, every check with expected and observed values) and
  the three probe files, each pinned by its SHA-256.

How the outcome is decided:
- **NoData:** a fact the probes could not read is unknown. Its assertion is not passed, `inventory-facts-read` names
  it, and the run is NoData, never Pass. A set with unread facts stays NoData even when another fact also differs.
- **ProductFailure:** a fact was read and differs from the BOM, or a layout check failed.
- **Pass:** every fact was read and matches the BOM, and every layout check passed.

## What the record proves, and what it does not

It proves, for one card at probe time and as an unprivileged user could see it:
- the card matches its BOM on every CT-DEP-43 preflight dimension, compared by the agent's own `preflight`;
- the D24 layout held: `/` was ext4 on the boot SSD and `/mnt/kingston1tb` XFS on `nvme1n1`; nothing on the eMMC was
  mounted; no TiKV or PD directory existed under `/var/lib` on the boot SSD.

It is single-card development evidence only. It is not:
- multi-card, BF4, durability, DPU-owned-disk, failure-domain or independence evidence (INV-TOP-07, INV-TOP-48);
- a CT-DEP-43 run of the agent itself;
- a `NodeInventoryReport`.

It does not show that the eMMC was never written, only that nothing on it was mounted. The execution mode is the
representor inference, not `INTERNAL_CPU_MODEL` read through mlxconfig.
