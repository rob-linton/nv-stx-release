#!/usr/bin/env python3
"""Independent reference for SEAM-22 0.9: `EscrowRecord` 0x2205 v1, `UnsealManifest` 0x22A0 v1 (§3.14 "Canonical
encodings") and `ArrCommitContext` (NXK1 kind 0x0102, §3.6). Golden vectors for crates/nv-stx-kms-core.

Written from the seam text, not from the Rust code. DM-CBE/1 (SEAM-02 §3.16): struct = code u16 ‖ schema version
u16 ‖ fields; integers big-endian; Option = 0x00 | 0x01 ‖ value; name8 = u8 length ‖ bytes; bytes16 = u16 length ‖
bytes; IDs are 16 bytes.

EscrowRecord 0x2205 v1: scope (u16: 0x0001 Authority; 0x0002 Namespace ‖ tenant(16) ‖ namespace(16)) ‖ secret_kind
u16 (1 SEK, 2 NSK, 3 canary) ‖ recovery_generation u64 ‖ secret_generation Option<u32 non-zero> ‖ wrapped(40) ‖
commitment(32). SEK <=> Authority and Some; canary => Authority and None; NSK => Namespace and None.

UnsealManifest 0x22A0 v1: authority_id(16) ‖ epoch u32 ‖ recovery_generation u64 ‖ threshold u8 ‖ share_count u8 ‖
officers (u32 count = share_count; officer_id(16) ‖ principal_id(16) ‖ share_x u8, share_x strictly ascending in
1..=share_count, officer_id distinct) ‖ arr_commitment(32) ‖ sek_escrows (u32 count 1..=64; EscrowRecord with header;
SEK, Authority, the manifest's recovery_generation, secret_generation strictly ascending) ‖ canary_escrow (EscrowRecord
with header; canary, Authority, same recovery_generation) ‖ min_software (artifact_name name8 [a-z0-9-]{1,64} ‖
security_version u32) ‖ store_format u16 (non-zero) ‖ signatures (u32 count 1..=2; sig_alg u16 in {1, 2}, each at
most once ‖ signer_key_id(16) ‖ signature bytes16 non-empty). 1 <= threshold <= share_count <= 16. Zero IDs refused
(authority_id, officer_id, principal_id, signer_key_id).

Signing input: b"nvstx-kms-unseal-manifest-v1" ‖ the manifest bytes from the struct header up to, not including,
the signatures count.

ArrCommitContext (34 B): b"NXK1" ‖ 0x0102 ‖ authority_id ‖ authority_epoch u32 ‖ recovery_generation u64.
arr_commitment = HMAC-SHA-256(ARR, b"nvstx-kms-commit-v1" ‖ ArrCommitContext).

Lines:
  escrow <name> <hex>                 valid EscrowRecord
  manifest <name> <hex>               valid UnsealManifest
  signing-input <name> <body_len>     the signing input of manifest <name> is
                                      b"nvstx-kms-unseal-manifest-v1" ‖ manifest[:body_len]
  summary <name> <text>               field summary of a valid value (key=value;...)
  arr-context <name> <hex>            ArrCommitContext bytes
  arr-commitment <name> <arr hex> <commitment hex>
  refuse <type> <name> <class> <base> <patch>   bytes = base value with a patch applied:
        patch = "@<offset>:<hex>" (overwrite) | "+<hex>" (append) | "-<n>" (drop last n) |
                "^<offset>:<deleted>:<hex>" (splice: delete <deleted> bytes at <offset>, insert <hex>)
        Whole-value variants are stored as the minimal splice against their base (common prefix and suffix kept).
Run: python3 -I tools/fixture-ref/escrow_manifest_ref.py [--print | --check]
"""

import hashlib
import hmac
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-kms-core", "tests", "vectors", "escrow-manifest-v1.txt")

ESCROW_CODE, MANIFEST_CODE = 0x2205, 0x22A0
PREFIX_SIG = b"nvstx-kms-unseal-manifest-v1"
PREFIX_COMMIT = b"nvstx-kms-commit-v1"


def idv(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()[:16]


def u8(v): return struct.pack(">B", v)
def u16(v): return struct.pack(">H", v)
def u32(v): return struct.pack(">I", v)
def u64(v): return struct.pack(">Q", v)


def escrow(scope, kind, gen, sgen, wrapped, commit):
    """scope: None for Authority, (tenant, namespace) for Namespace."""
    b = u16(ESCROW_CODE) + u16(1)
    b += u16(1) if scope is None else u16(2) + scope[0] + scope[1]
    b += u16(kind) + u64(gen)
    b += b"\x00" if sgen is None else b"\x01" + u32(sgen)
    assert len(wrapped) == 40 and len(commit) == 32
    return b + wrapped + commit


def body(auth, epoch, gen, k, n, officers, arr_c, seks, canary, name, secv, store_format):
    b = u16(MANIFEST_CODE) + u16(1) + auth + u32(epoch) + u64(gen) + u8(k) + u8(n)
    b += u32(len(officers)) + b"".join(o + p + u8(x) for (o, p, x) in officers)
    b += arr_c + u32(len(seks)) + b"".join(seks) + canary
    b += u8(len(name)) + name + u32(secv) + u16(store_format)
    return b


def sigs(entries):
    return u32(len(entries)) + b"".join(u16(a) + kid + u16(len(s)) + s for (a, kid, s) in entries)


def arr_context(auth, epoch, gen):
    return b"NXK1" + u16(0x0102) + auth + u32(epoch) + u64(gen)


def arr_commitment(arr, ctx):
    return hmac.new(arr, PREFIX_COMMIT + ctx, hashlib.sha256).digest()


def opaque(label, n):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"{label}/{i}".encode()).digest()
        i += 1
    return out[:n]


def render() -> str:
    L = ["# escrow-manifest-v1: golden vectors for SEAM-22 0.9 EscrowRecord, UnsealManifest and ArrCommitContext.",
         "# Generated by tools/fixture-ref/escrow_manifest_ref.py (independent of the Rust code). Do not edit by hand."]
    auth = idv("authority-1")
    tenant, ns = idv("tenant-1"), idv("namespace-1")
    # --- escrows
    e_sek1 = escrow(None, 1, 7, 1, opaque("w-sek1", 40), opaque("c-sek1", 32))
    e_sek2 = escrow(None, 1, 7, 2, opaque("w-sek2", 40), opaque("c-sek2", 32))
    e_can = escrow(None, 3, 7, None, opaque("w-can", 40), opaque("c-can", 32))
    e_nsk = escrow((tenant, ns), 2, 7, None, opaque("w-nsk", 40), opaque("c-nsk", 32))
    e_can1 = escrow(None, 3, 1, None, opaque("w-can-dev", 40), opaque("c-can-dev", 32))
    e_sek_dev = escrow(None, 1, 1, 1, opaque("w-sek-dev", 40), opaque("c-sek-dev", 32))
    for name, v, summ in (("sek-g1", e_sek1, "scope=authority;kind=sek;gen=7;sgen=1"),
                          ("sek-g2", e_sek2, "scope=authority;kind=sek;gen=7;sgen=2"),
                          ("canary", e_can, "scope=authority;kind=canary;gen=7;sgen=none"),
                          ("nsk", e_nsk, f"scope=namespace:{tenant.hex()}/{ns.hex()};kind=nsk;gen=7;sgen=none")):
        L.append(f"escrow {name} {v.hex()}")
        L.append(f"summary {name} {summ}")
    # --- arr commitment contexts (published test ARR values only)
    arr_a = bytes(range(32))
    arr_b = bytes(range(32, 64))
    for name, a, ep, g in (("dev", arr_a, 1, 1), ("prod", arr_b, 3, 7)):
        ctx = arr_context(auth, ep, g)
        L.append(f"arr-context {name} {ctx.hex()}")
        L.append(f"arr-commitment {name} {a.hex()} {arr_commitment(a, ctx).hex()}")
    # --- manifests
    rel = b"nv-stx-kms"
    dev_off = [(idv("officer-dev"), idv("principal-dev"), 1)]
    dev_body = body(auth, 1, 1, 1, 1, dev_off, arr_commitment(arr_a, arr_context(auth, 1, 1)), [e_sek_dev], e_can1,
                    rel, 1, 1)
    dev = dev_body + sigs([(1, idv("ausk-1"), opaque("sig-dev", 103))])
    prod_off = [(idv(f"officer-{i}"), idv(f"principal-{i}"), i) for i in (1, 2, 3)]
    prod_body = body(auth, 3, 7, 2, 3, prod_off, arr_commitment(arr_b, arr_context(auth, 3, 7)), [e_sek1, e_sek2],
                     e_can, rel, 42, 1)
    prod1 = prod_body + sigs([(1, idv("ausk-1"), opaque("sig-p384", 104))])
    prod2 = prod_body + sigs([(1, idv("ausk-1"), opaque("sig-p384", 104)), (2, idv("ausk-2"), opaque("sig-mldsa", 64))])  # opaque: lengths are not checked per algorithm
    for name, b, full, summ in (
            ("dev-1of1", dev_body, dev, "epoch=1;gen=1;k=1;n=1;officers=1;seks=1;release=nv-stx-kms@1;store=1;sigs=1"),
            ("prod-2of3", prod_body, prod1, "epoch=3;gen=7;k=2;n=3;officers=3;seks=2;release=nv-stx-kms@42;store=1;sigs=1"),
            ("prod-2of3-2sig", prod_body, prod2, "epoch=3;gen=7;k=2;n=3;officers=3;seks=2;release=nv-stx-kms@42;store=1;sigs=2")):
        L.append(f"manifest {name} {full.hex()}")
        L.append(f"summary {name} {summ}")
        assert full.startswith(b)
        L.append(f"signing-input {name} {len(b)}")

    # --- refused escrows (patches of valid ones); offsets: header 4, scope 2 (authority)
    R = []
    R.append(("escrow", "struct-code", "StructCode", "sek-g1", "@0:2206"))
    R.append(("escrow", "schema-version", "SchemaVersion", "sek-g1", "@2:0002"))
    R.append(("escrow", "truncated", "Malformed", "sek-g1", "-1"))
    R.append(("escrow", "trailing", "Malformed", "sek-g1", "+00"))
    R.append(("escrow", "scope-unknown", "UnknownVariant", "sek-g1", "@4:0003"))
    R.append(("escrow", "kind-unknown", "UnknownVariant", "sek-g1", "@6:0004"))
    R.append(("escrow", "option-tag-2", "Malformed", "sek-g1", "@16:02"))
    R.append(("escrow", "sek-gen-zero", "Invalid", "sek-g1", "@17:00000000"))
    # SEK without a generation: rebuild whole value
    R.append(("escrow", "sek-without-gen", "Invalid", "sek-g1",
              "=" + escrow(None, 1, 7, None, opaque("w-sek1", 40), opaque("c-sek1", 32)).hex()))
    R.append(("escrow", "canary-with-gen", "Invalid", "canary",
              "=" + escrow(None, 3, 7, 5, opaque("w-can", 40), opaque("c-can", 32)).hex()))
    R.append(("escrow", "nsk-authority-scope", "Invalid", "nsk",
              "=" + escrow(None, 2, 7, None, opaque("w-nsk", 40), opaque("c-nsk", 32)).hex()))
    R.append(("escrow", "sek-namespace-scope", "Invalid", "sek-g1",
              "=" + escrow((tenant, ns), 1, 7, 1, opaque("w-sek1", 40), opaque("c-sek1", 32)).hex()))
    R.append(("escrow", "canary-namespace-scope", "Invalid", "canary",
              "=" + escrow((tenant, ns), 3, 7, None, opaque("w-can", 40), opaque("c-can", 32)).hex()))

    # --- refused manifests
    def mb(**kw):
        a = dict(auth=auth, epoch=3, gen=7, k=2, n=3, officers=prod_off, arr_c=arr_commitment(arr_b, arr_context(auth, 3, 7)),
                 seks=[e_sek1, e_sek2], canary=e_can, name=rel, secv=42, store=1,
                 sigs=[(1, idv("ausk-1"), opaque("sig-p384", 104))])
        a.update(kw)
        return (body(a["auth"], a["epoch"], a["gen"], a["k"], a["n"], a["officers"], a["arr_c"], a["seks"], a["canary"],
                     a["name"], a["secv"], a["store"]) + sigs(a["sigs"])).hex()

    R.append(("manifest", "struct-code", "StructCode", "prod-2of3", "@0:2205"))
    R.append(("manifest", "schema-version", "SchemaVersion", "prod-2of3", "@2:0002"))
    R.append(("manifest", "truncated", "Malformed", "prod-2of3", "-1"))
    R.append(("manifest", "trailing", "Malformed", "prod-2of3", "+00"))
    R.append(("manifest", "zero-authority", "Invalid", "prod-2of3", "=" + mb(auth=bytes(16))))
    R.append(("manifest", "threshold-zero", "Invalid", "prod-2of3", "=" + mb(k=0)))
    R.append(("manifest", "threshold-above-n", "Invalid", "prod-2of3", "=" + mb(k=4)))
    R.append(("manifest", "share-count-17", "Invalid", "prod-2of3",
              "=" + mb(n=17, officers=[(idv(f"o{i}"), idv(f"p{i}"), i) for i in range(1, 18)])))
    R.append(("manifest", "officer-count-mismatch", "Invalid", "prod-2of3", "=" + mb(officers=prod_off[:2])))
    R.append(("manifest", "officers-unsorted", "Invalid", "prod-2of3",
              "=" + mb(officers=[prod_off[1], prod_off[0], prod_off[2]])))
    R.append(("manifest", "share-x-duplicate", "Invalid", "prod-2of3",
              "=" + mb(officers=[prod_off[0], (idv("o-dup"), idv("p-dup"), 1), prod_off[2]])))
    R.append(("manifest", "share-x-above-n", "Invalid", "prod-2of3",
              "=" + mb(officers=[prod_off[0], prod_off[1], (idv("officer-3"), idv("principal-3"), 4)])))
    R.append(("manifest", "officer-id-duplicate", "Invalid", "prod-2of3",
              "=" + mb(officers=[prod_off[0], (idv("officer-1"), idv("principal-2"), 2), prod_off[2]])))
    R.append(("manifest", "zero-officer-id", "Invalid", "prod-2of3",
              "=" + mb(officers=[(bytes(16), idv("principal-1"), 1), prod_off[1], prod_off[2]])))
    R.append(("manifest", "zero-principal-id", "Invalid", "prod-2of3",
              "=" + mb(officers=[(idv("officer-1"), bytes(16), 1), prod_off[1], prod_off[2]])))
    R.append(("manifest", "officer-count-huge", "ItemCount", "prod-2of3",
              "@{}:ffffffff".format(4 + 16 + 4 + 8 + 1 + 1)))
    R.append(("manifest", "no-sek-escrow", "ItemCount", "prod-2of3", "=" + mb(seks=[])))
    # the sek_escrows count field set to 65 (above the bound of 64, refused before the bytes are read)
    sek_count_at = 4 + 16 + 4 + 8 + 1 + 1 + 4 + 3 * 33 + 32
    R.append(("manifest", "sek-escrows-65", "ItemCount", "prod-2of3", "@{}:00000041".format(sek_count_at)))
    R.append(("manifest", "sek-escrows-unsorted", "Invalid", "prod-2of3", "=" + mb(seks=[e_sek2, e_sek1])))
    R.append(("manifest", "sek-escrows-duplicate-gen", "Invalid", "prod-2of3", "=" + mb(seks=[e_sek1, e_sek1])))
    R.append(("manifest", "sek-escrow-is-canary", "Invalid", "prod-2of3", "=" + mb(seks=[e_can])))
    R.append(("manifest", "sek-escrow-other-gen", "Invalid", "prod-2of3",
              "=" + mb(seks=[escrow(None, 1, 6, 1, opaque("w-sek1", 40), opaque("c-sek1", 32))])))
    R.append(("manifest", "canary-is-sek", "Invalid", "prod-2of3", "=" + mb(canary=e_sek1)))
    R.append(("manifest", "canary-other-gen", "Invalid", "prod-2of3", "=" + mb(canary=e_can1)))
    R.append(("manifest", "release-name-empty", "Invalid", "prod-2of3", "=" + mb(name=b"")))
    R.append(("manifest", "release-name-upper", "Invalid", "prod-2of3", "=" + mb(name=b"NV-stx-kms")))
    R.append(("manifest", "release-name-65", "Invalid", "prod-2of3", "=" + mb(name=b"a" * 65)))
    R.append(("manifest", "store-format-zero", "Invalid", "prod-2of3", "=" + mb(store=0)))
    R.append(("manifest", "no-signature", "ItemCount", "prod-2of3", "=" + mb(sigs=[])))
    R.append(("manifest", "three-signatures", "ItemCount", "prod-2of3",
              "=" + mb(sigs=[(1, idv("a1"), b"x"), (2, idv("a2"), b"y"), (1, idv("a3"), b"z")])))
    R.append(("manifest", "sig-alg-unknown", "UnknownVariant", "prod-2of3",
              "=" + mb(sigs=[(3, idv("ausk-1"), opaque("sig-p384", 104))])))
    R.append(("manifest", "sig-alg-twice", "Invalid", "prod-2of3",
              "=" + mb(sigs=[(1, idv("a1"), b"x"), (1, idv("a2"), b"y")])))
    R.append(("manifest", "signature-empty", "Invalid", "prod-2of3", "=" + mb(sigs=[(1, idv("ausk-1"), b"")])))
    R.append(("manifest", "zero-signer", "Invalid", "prod-2of3", "=" + mb(sigs=[(1, bytes(16), b"x")])))
    bases = {"sek-g1": e_sek1, "canary": e_can, "nsk": e_nsk, "prod-2of3": prod1}

    def minimal(base: bytes, variant: bytes) -> str:
        p = 0
        while p < min(len(base), len(variant)) and base[p] == variant[p]:
            p += 1
        s = 0
        while (s < min(len(base), len(variant)) - p and base[len(base) - 1 - s] == variant[len(variant) - 1 - s]):
            s += 1
        return f"^{p}:{len(base) - p - s}:{variant[p:len(variant) - s].hex()}"

    for (t, name, cls, base, patch) in R:
        if patch.startswith("="):
            patch = minimal(bases[base], bytes.fromhex(patch[1:]))
        L.append(f"refuse {t} {name} {cls} {base} {patch}")
    return "\n".join(L) + "\n"


def main() -> int:
    text = render()
    if "--print" in sys.argv[1:]:
        sys.stdout.write(text)
        return 0
    if "--check" in sys.argv[1:]:
        with open(OUT, encoding="utf-8") as f:
            if f.read() != text:
                sys.stderr.write("escrow-manifest-v1.txt differs from the reference output\n")
                return 1
        print(f"ok: {OUT} matches the reference ({text.count(chr(10))} lines)")
        return 0
    sys.stderr.write("use --print or --check\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
