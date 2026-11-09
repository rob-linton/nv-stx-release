#!/usr/bin/env python3
"""Independent reference for SEAM-26 §3.13 `PlatformMatrixRow` (crates/nv-stx-platform/src/matrix.rs): the canonical
CBOR of a row's `dimensions` and its `row_id` (SHA-256 over those bytes), with the first row instance, row A of
`evidence/bom/sku-os-bsp-matrix.md` (the fsp01 BF3 development row).

Written from the key table (integer keys 1..=31 in the §3.13 field order; an absent optional omits its key; enum
variants are text tags; a variant with data is the map {1: tag, 2..: fields}; crypto_providers and integrations are
sorted sets) with a hand CBOR encoder (RFC 8949 §4.2.1 deterministic: shortest heads, map keys sorted bytewise by
their encoding), not from the Rust code. Standard library only.

Run: python3 -I tools/fixture-ref/nvp_matrix_row.py --print-json | --print-hex | --check <dir> | --row-id <row.json>
"""
import hashlib
import json
import sys

KEYS = ["client_system", "gpu", "client_nic", "cuda", "cuobject_client", "cuobject_server", "nixl", "ucx",
        "bf_generation", "bf_sku", "execution_mode", "firmware", "bfb", "bf_release", "doca", "os", "kernel", "glibc",
        "xfs", "metadata", "crypto_providers", "switch_config", "fabric", "placement_profile", "storage_topology",
        "deployment_mode", "nv_stx_release", "plugin_bundle", "integrations", "vendor_pins_profile",
        "resource_preset"]


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError("too large")


def enc(v):
    if isinstance(v, bool):
        return bytes([0xF5 if v else 0xF4])
    if isinstance(v, int):
        if v < 0:
            raise ValueError("negative")
        return head(0, v)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted(((enc(k), enc(x)) for k, x in v.items()), key=lambda kv: kv[0])
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(type(v))


def tagged(tag, *fields):
    m = {1: tag}
    for i, f in enumerate(fields):
        m[2 + i] = f
    return m


def dims_value(d):
    """The CBOR value of `dimensions` (the JSON object), by the key table."""
    out = {}
    key = {name: i + 1 for i, name in enumerate(KEYS)}
    for name in ("gpu", "client_nic", "cuda", "cuobject_client", "cuobject_server", "nixl", "ucx"):
        if d.get(name) is not None:
            out[key[name]] = d[name]
    if d.get("client_system") is not None:
        c = d["client_system"]
        out[key["client_system"]] = {1: c["system"], 2: c["cpu"], 3: c["os"]}
    out[key["bf_generation"]] = d["bf_generation"]
    out[key["bf_sku"]] = {1: d["bf_sku"]["part_number"], 2: d["bf_sku"]["psid"]}
    em = d["execution_mode"]
    out[key["execution_mode"]] = tagged("other", em["name"]) if em["kind"] == "other" else tagged(em["kind"])
    for name in ("firmware", "bfb", "bf_release", "doca", "os", "kernel", "glibc", "xfs", "placement_profile",
                 "vendor_pins_profile", "resource_preset", "fabric"):
        out[key[name]] = d[name]
    m = d["metadata"]
    out[key["metadata"]] = {1: m["tikv"], 2: m["pd"], 3: m["client"]}
    out[key["crypto_providers"]] = sorted(d["crypto_providers"])
    if d.get("switch_config") is not None:
        s = d["switch_config"]
        out[key["switch_config"]] = {1: s["model"], 2: s["os"], 3: s["fabric_profile"]}
    st = d["storage_topology"]
    out[key["storage_topology"]] = {
        "dpu_owned_nvme": lambda: tagged("dpu_owned_nvme", st.get("model"), st.get("count")),
        "host_exported_dev_only": lambda: tagged("host_exported_dev_only", st.get("transport"), st.get("capacity")),
        "none": lambda: tagged("none"),
    }[st["kind"]]()
    dm = d["deployment_mode"]
    out[key["deployment_mode"]] = tagged("dpf", dm["version"]) if dm["kind"] == "dpf" else tagged("systemd")
    for name in ("nv_stx_release", "plugin_bundle"):
        if d.get(name) is not None:
            out[key[name]] = d[name]
    out[key["integrations"]] = [[i["id"], i["descriptor_version"]]
                                for i in sorted(d["integrations"], key=lambda i: (i["id"], i["descriptor_version"]))]
    return out


ROW_A_DIMENSIONS = {
    # Sources: evidence/bom/bf3-b3220-fsp01-dev-r3/bom.json.raw (card, firmware, os, doca, storage), the matrix's row A,
    # native/nvidia-shim/vendor-pins.toml (cuobject_server, nixl, ucx), tests/benchmarks/m0/tikv-pd-METHOD.md and
    # Cargo.lock (metadata, crypto providers), SEAM-19 §3.3 `dev-combined`, packaging preset `empty-core@2`.
    "client_system": None, "gpu": None, "client_nic": None, "cuda": None, "cuobject_client": None,
    "cuobject_server": "2.0.0.109", "nixl": "v1.5.2", "ucx": "1.22.0",
    "bf_generation": "bf3",
    "bf_sku": {"part_number": "900-9D3B6-00CV-AA0", "psid": "MT_0000000884"},
    "execution_mode": {"kind": "dpu"},
    "firmware": "32.50.1002", "bfb": "bf-bundle-3.5.0-89_26.07_ubuntu-24.04_prod", "bf_release": "4.16.0.14075",
    "doca": "3.5.0098", "os": "Ubuntu 24.04.4", "kernel": "6.8.0-1030-bluefield", "glibc": "2.39",
    "xfs": "xfsprogs version not recorded",
    "metadata": {"tikv": "v8.5.8", "pd": "v8.5.8", "client": "tikv-client 0.4.0"},
    "crypto_providers": ["aws-lc-rs 1.18.2", "rustls 0.23.46"],
    "switch_config": None, "fabric": "none", "placement_profile": "dev-combined",
    "storage_topology": {"kind": "host_exported_dev_only", "transport": "nvme-of-rdma", "capacity": "1 TB"},
    "deployment_mode": {"kind": "systemd"},
    "nv_stx_release": None, "plugin_bundle": None, "integrations": [],
    "vendor_pins_profile": "dev-bf3-b3220-doca-3_5_0098", "resource_preset": "empty-core@2",
}

DCR13 = "evidence/runs/dcr-13-fsp01-baseline-20261104/run-record.v1.json"


def row_a():
    cbor = enc(dims_value(ROW_A_DIMENSIONS))
    return cbor, {
        "schema": "nv-stx.platform.matrix-row/1",
        "row_id": hashlib.sha256(cbor).hexdigest(),
        "slug": "dev-bf3-b3220-doca3.5",
        "version": 1,
        "class": "development",
        "dimensions": ROW_A_DIMENSIONS,
        "claims": ["development-bf3-access"],
        "status": {"state": "measured"},
        "evidence": [{
            "claim": "development-bf3-access",
            # SHA-256 of the committed run record file (sha256sum, 8 November 2026)
            "run_record": "a0d210c2ed439a7d3b1430ca7dadf3075ed67926f97002bd53af361f15d12d28",
            "scenarios": ["dcr-13-fsp01-baseline"],
            "uri": DCR13,
            "date": "2026-11-04",
            "physical": True,
        }],
        "limitations": [
            "single card",
            "host-exported data disk: never durability or DPU-owned-disk evidence",
            "same-card loopback only for RDMA",
            "card clock set from the host",
            "development mode only",
        ],
        "approved_by": [],
    }


def main(argv):
    cbor, row = row_a()
    if argv[1:] == ["--print-json"]:
        sys.stdout.write(json.dumps(row, indent=2) + "\n")
    elif argv[1:] == ["--print-hex"]:
        sys.stdout.write(cbor.hex() + "\n")
    elif len(argv) == 3 and argv[1] == "--row-id":
        # any row instance (evidence/bom/matrix/*.json): its dimensions' row_id, by this encoder
        with open(argv[2], encoding="utf-8") as f:
            dims = json.load(f)["dimensions"]
        sys.stdout.write(hashlib.sha256(enc(dims_value(dims))).hexdigest() + "\n")
    elif len(argv) == 3 and argv[1] == "--check":
        d = argv[2]
        ok = (open(f"{d}/dev-bf3-b3220-doca3.5.json").read() == json.dumps(row, indent=2) + "\n"
              and open(f"{d}/dev-bf3-b3220-doca3.5.cbor.hex").read() == cbor.hex() + "\n")
        print("nvp_matrix_row: fixtures " + ("match" if ok else "DIFFER"))
        return 0 if ok else 1
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
