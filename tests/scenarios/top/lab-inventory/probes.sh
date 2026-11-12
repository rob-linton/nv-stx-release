#!/usr/bin/env bash
# WP-D4-01 task 3 (DEV-4 §6.2 step 0): the read-only lab-inventory probe set.
#
#   probes.sh card     > card-probe.txt      # on the card, as the unprivileged user
#   probes.sh layout   > layout-probe.txt    # on the card, as the unprivileged user
#   probes.sh host     > host-probe.txt      # on the card's host (fsp01)
#
# Each section is a `## <name>` line followed by the command's output; `nv-stx-scenarios lab-inventory record` parses
# them by name, so a section is renamed only together with tests/scenarios/src/lab_inventory.rs. The section names of
# the 9 November 2026 set are kept unchanged.
#
# Read-only and unprivileged: no sudo, no write, no service, mount, module or sysctl change. A fact only root can read
# is printed as unavailable (`UNAVAILABLE:` or `NEEDS_SUDO`), never read some other way. stderr is folded into stdout
# so a refusal is part of the record.
set -u
export LC_ALL=C

sec() { printf '## %s\n' "$1"; }

# A one-line sysfs or plain file, or `UNAVAILABLE: <why>`.
one() {
    local v=''
    [ -r "$1" ] && v=$(head -n 1 "$1")
    if [ -n "$v" ]; then
        echo "$v"
    else
        echo "UNAVAILABLE: $1 is absent, empty or not readable without root"
    fi
}

# Every RDMA device, or one UNAVAILABLE line (an unmatched glob is never read as a device).
ib_devices() {
    local d found=0
    for d in /sys/class/infiniband/*; do
        [ -e "$d" ] || continue
        echo "$d"
        found=1
    done
    [ "$found" = 1 ] || echo 'UNAVAILABLE'
}

card() {
    sec 'date -u'
    date -u +%Y-%m-%dT%H:%M:%SZ
    sec 'uname -r'
    uname -r
    sec 'os-release'
    grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release
    sec 'ldd'
    ldd --version 2>&1 | head -n 1
    sec 'nproc / cpus'
    nproc
    echo "possible $(cat /sys/devices/system/cpu/possible) online $(cat /sys/devices/system/cpu/online)"
    grep -o 'nr_cpus=[0-9]*' /proc/cmdline || echo 'nr_cpus not set'
    sec 'memory'
    free -b | head -n 2
    sec 'ulimit -l'
    ulimit -l
    sec 'bf-bundle / DOCA'
    one /etc/mlnx-release
    dpkg-query -W -f='${Package} ${Version}\n' doca-runtime mlnx-ofed-kernel-utils nv-stx-core 2>&1
    sec 'NIC firmware'
    for d in $(ib_devices); do
        [ "$d" = UNAVAILABLE ] && { echo 'UNAVAILABLE: no /sys/class/infiniband device'; continue; }
        echo "$(basename "$d") fw $(cat "$d/fw_ver") board $(cat "$d/board_id")"
    done
    # CT-DEP-43 preflight facts the 9 November 2026 set lacked. The sources are the agent's own unprivileged card-fact
    # probes (EX-D0-02, evidence/runs/ex-d0-02-card-facts-fsp01-20261106/README.md).
    sec 'card part number (DMI product_sku)'
    # The VPD `[PN]` (lspci -vv, /sys/bus/pci/devices/*/vpd) and mlxconfig are root-only; the SMBIOS SKU is not, and
    # on the BF3 it is the card's OPN.
    one /sys/class/dmi/id/product_sku
    sec 'card generation (hca_type)'
    for d in $(ib_devices); do
        [ "$d" = UNAVAILABLE ] && { echo 'UNAVAILABLE: no /sys/class/infiniband device'; continue; }
        echo "$(basename "$d") hca_type $(cat "$d/hca_type")"
    done
    echo "product_name $(one /sys/class/dmi/id/product_name)"
    sec 'BSP (DMI bios_version)'
    one /sys/class/dmi/id/bios_version
    sec 'DOCA release (/opt/mellanox/doca/VERSION)'
    one /opt/mellanox/doca/VERSION
    sec 'execution mode'
    # INTERNAL_CPU_MODEL itself needs mlxconfig (root). The unprivileged equivalent is the agent's: host-PF
    # representors (phys_port_name c<N>pf<M>) exist only when the Arm cores own the eSwitch (DPU mode).
    n=0
    for d in /sys/class/net/*; do
        [ -e "$d" ] || continue
        p=$(cat "$d/phys_port_name" 2>/dev/null) || continue
        case "$p" in
        c[0-9]*pf[0-9]*)
            echo "$(basename "$d") $p"
            n=$((n + 1))
            ;;
        esac
    done
    [ "$n" -gt 0 ] || echo 'NEEDS_SUDO: no host-PF representor visible; INTERNAL_CPU_MODEL needs mlxconfig as root'
    sec 'systemctl --version'
    systemctl --version | head -n 1
    sec 'cgroup (stat -fc %T /sys/fs/cgroup)'
    stat -fc %T /sys/fs/cgroup
    sec 'block devices'
    lsblk -d -o NAME,SIZE,MODEL,TRAN,TYPE
    sec 'mounts (D24 layout)'
    df -h / /mnt/kingston1tb 2>&1 | tail -n +2
    sec 'eMMC untouched (read-only listing)'
    lsblk -o NAME,SIZE,MOUNTPOINTS /dev/mmcblk0 2>&1
    sec 'networks'
    ip -br addr
    sec 'routes'
    ip route
    sec 'nv-stx units'
    systemctl list-units 'nv-stx-*' --all --no-pager 2>&1 | head -n 12
    sec 'time sync'
    timedatectl show -p Timezone -p NTPSynchronized 2>&1
    sec 'thermal (C)'
    for z in /sys/class/thermal/thermal_zone*/temp; do
        echo $(($(cat "$z") / 1000))
    done | tr '\n' ' '
    echo
}

layout() {
    sec 'date -u'
    date -u +%Y-%m-%dT%H:%M:%SZ
    sec 'filesystems (D24 layout)'
    findmnt -n -o SOURCE,TARGET,FSTYPE /
    findmnt -n -o SOURCE,TARGET,FSTYPE,OPTIONS /mnt/kingston1tb
    sec 'data disk top level'
    ls -A /mnt/kingston1tb 2>&1
    sec 'data disk nv-stx tree (2 levels)'
    find /mnt/kingston1tb -mindepth 1 -maxdepth 2 2>&1 | head -n 50
    sec 'boot SSD nv-stx state'
    du -sh /var/lib/nv-stx /etc/nv-stx /var/log/nv-stx 2>&1
    sec 'boot SSD: any tikv/pd data dir'
    # One line per path found, or ls's "cannot access ... No such file or directory" per pattern.
    ls -d /var/lib/tikv* /var/lib/pd* /var/lib/nv-stx/tikv* /var/lib/nv-stx/pd* 2>&1
    sec 'eMMC partitions and mounts'
    lsblk -n -o NAME,SIZE,MOUNTPOINTS /dev/mmcblk0 2>&1
}

host() {
    sec 'date -u'
    date -u +%Y-%m-%dT%H:%M:%SZ
    sec 'host'
    hostname
    grep -E '^PRETTY_NAME=' /etc/os-release
    nproc
    free -g | head -n 2
    sec 'addresses'
    ip -br addr
    ip route
    sec 'card PCIe'
    lspci -nn -d 15b3:
    sec 'host NVMe'
    lsblk -d -n -o NAME,SIZE,MODEL,TRAN -e 7 | grep nvme
}

case "${1:-}" in
card) card ;;
layout) layout ;;
host) host ;;
*)
    echo 'usage: probes.sh card|layout|host' >&2
    exit 2
    ;;
esac
