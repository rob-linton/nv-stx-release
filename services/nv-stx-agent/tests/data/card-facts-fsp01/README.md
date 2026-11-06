# fsp01 card-facts probe root (EX-D0-02)

A probe root for `lifecycle::tests_probe`: the sysfs files the agent's card-fact probes read, at their paths, with
the values fsp01 gave unprivileged (uid 1000, no sudo) on 6 November 2026 at 17:39Z (lane nv-stx2). Each file holds one
line copied from the redacted capture `card-facts-unpriv.txt`, committed as
[`evidence/runs/ex-d0-02-card-facts-fsp01-20261106/`](../../../../../evidence/runs/ex-d0-02-card-facts-fsp01-20261106/README.md),
with the newline sysfs puts after every attribute. No other source was used, and the raw capture was not read.

| Path below this directory | Capture lines |
|---|---|
| `sys/class/infiniband/mlx5_{0,1,2,3}/{fw_ver,board_id,hca_type}` | the `== /sys/class/infiniband/mlx5_N` blocks (`32.50.1002`, `MT_0000000884`, `MT41692`) |
| `sys/class/net/<netdev>/phys_port_name` | the `/sys/class/net/...` lines' `phys_port_name=` values |
| `sys/devices/virtual/dmi/id/{bios_version,product_name,product_sku}` | the `== dmi` block |

Differences from the card, all of them:

- On the card `/sys/class/infiniband/*` and `/sys/class/net/*` are symlinks into `/sys/devices`; here they are plain
  directories. `/sys/class/dmi/id` is a symlink to `/sys/devices/virtual/dmi/id`, the path the probes read.
- `enp3s0f0s0`, `enp3s0f1s0`, `oob_net0` and `tmfifo_net0` are not here: their `phys_port_name` read failed with
  "Operation not supported", which a plain file cannot reproduce, and git keeps no empty directory. The probe counts
  an unreadable port name as no representor, so their absence changes nothing.
- No other attribute (GUIDs, VPD, serials) is copied.
