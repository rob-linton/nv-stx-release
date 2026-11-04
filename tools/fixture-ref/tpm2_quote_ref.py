#!/usr/bin/env python3
"""Independent reference for SEAM-13 `Tpm20QuoteV1` (§3.27.1 item 1, 0.13): golden vectors for CT-ID-58
(providers/attest-tpm, feature `verify`; moved from crates/nv-stx-identity in SEAM-13 0.25, vectors byte-identical).

Written from the TPM 2.0 Library Specification Part 2 structure layouts and the SEAM-13 §3.27.1 container text, not
from the Rust code:
- TPMS_ATTEST = magic u32 (TPM_GENERATED_VALUE 0xFF544347) | type u16 (TPM_ST_ATTEST_QUOTE 0x8018) |
  qualifiedSigner TPM2B_NAME (u16 size + bytes, size <= 68) | extraData TPM2B_DATA (here exactly the 32-byte nonce) |
  clockInfo TPMS_CLOCK_INFO (clock u64, resetCount u32, restartCount u32, safe u8 in {0,1}) | firmwareVersion u64 |
  attested TPMS_QUOTE_INFO = pcrSelect TPML_PCR_SELECTION (count u32 = 1; hash u16 = TPM_ALG_SHA256 0x000B;
  sizeofSelect u8 = 3; pcrSelect[3], bit j of byte i = PCR 8i+j) | pcrDigest TPM2B_DIGEST (32 bytes = SHA-256 of the
  selected PCR values concatenated in ascending index order).
- TPMT_SIGNATURE = sigAlg u16 (TPM_ALG_ECDSA 0x0018) | hash u16 (TPM_ALG_SHA256) | signatureR TPM2B_ECC_PARAMETER |
  signatureS TPM2B_ECC_PARAMETER; the AK signs SHA-256(TPMS_ATTEST) with ECDSA P-256.
- Container v1 = u16 len | TPMS_ATTEST | u16 len | TPMT_SIGNATURE | u8 count | count x (u8 PCR index | 32-byte value).

The AK is a fixed, published TEST-ONLY P-256 key derived from a public label; it is not a secret and guards nothing.
ECDSA is randomised, so `--print` signs afresh; `--check` re-derives every case from the committed signatures
(recovered from the committed containers), verifies each with the AK, and compares the whole file byte for byte.
The AK public area v1 vectors (CT-ID-60, SEAM-13 0.15) are deterministic: `--print-ak` writes them and `--check` also
compares that file byte for byte. Any other argument list is a usage error (exit 2) and writes nothing.
Run: python3 -I tools/fixture-ref/tpm2_quote_ref.py [--print | --print-ak | --check]
"""
import hashlib
import os
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "providers", "attest-tpm", "tests", "vectors", "tpm2-quote-v1.txt")

GENERATED, ST_QUOTE, ST_CERTIFY = 0xFF544347, 0x8018, 0x8017
ALG_SHA256, ALG_SHA1, ALG_SHA384, ALG_ECDSA, ALG_RSASSA = 0x000B, 0x0004, 0x000C, 0x0018, 0x0014
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

# TEST-ONLY attestation key: scalar = SHA-256 of a public label, reduced into the P-256 group. Not a secret.
TEST_AK_LABEL = b"nv-stx CT-ID-58 Tpm20QuoteV1 test AK (public, test-only)"
TEST_AK_SCALAR = int.from_bytes(hashlib.sha256(TEST_AK_LABEL).digest(), "big") % (P256_N - 1) + 1
AK = ec.derive_private_key(TEST_AK_SCALAR, ec.SECP256R1())
AK_PUB = AK.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def b2(x: bytes) -> bytes:
    return struct.pack(">H", len(x)) + x


def nonce(tag: int) -> bytes:
    return hashlib.sha256(b"nonce-%d" % tag).digest()


def pcr_value(i: int) -> bytes:
    return hashlib.sha256(b"pcr-%d" % i).digest()


def bitmap(sel) -> bytes:
    m = bytearray(3)
    for i in sel:
        m[i // 8] |= 1 << (i % 8)
    return bytes(m)


def attest(sel, nonce_bytes, fw=0x0001000200030004, signer=b"\x00\x0b" + b"\x5a" * 32, magic=GENERATED,
           st=ST_QUOTE, safe=1, count=1, bank=ALG_SHA256, size_sel=3, bmap=None, digest=None, extra_tail=b""):
    values = b"".join(pcr_value(i) for i in sorted(sel))
    pcr_digest = hashlib.sha256(values).digest() if digest is None else digest
    out = struct.pack(">IH", magic, st) + b2(signer) + b2(nonce_bytes)
    out += struct.pack(">QIIB", 0x0000_0001_0000_0000, 7, 3, safe) + struct.pack(">Q", fw)
    out += struct.pack(">IHB", count, bank, size_sel) + (bitmap(sel) if bmap is None else bmap)
    out += b2(pcr_digest) + extra_tail
    return out


def tpmt(r: bytes, s: bytes, alg=ALG_ECDSA, hash_alg=ALG_SHA256, tail=b"") -> bytes:
    return struct.pack(">HH", alg, hash_alg) + b2(r) + b2(s) + tail


def container(att: bytes, sig: bytes, pcrs, tail=b"", count=None) -> bytes:
    n = len(pcrs) if count is None else count
    return b2(att) + b2(sig) + bytes([n]) + b"".join(bytes([i]) + v for i, v in pcrs) + tail


class Signer:
    """Fresh signatures (--print) or the committed ones (--check), keyed by case name."""

    def __init__(self, committed=None):
        self.committed = committed

    def rs(self, name, att, want=lambda r, s: True):
        if self.committed is not None:
            r, s = self.committed[name]
        else:
            for _ in range(20000):
                r, s = decode_dss_signature(AK.sign(att, ec.ECDSA(hashes.SHA256())))
                if want(r, s):
                    break
            else:
                raise SystemExit(f"{name}: no signature met the constraint")
        # every committed or fresh signature must verify over the attest bytes with the test AK
        AK.public_key().verify(encode_dss_signature(r, s), att, ec.ECDSA(hashes.SHA256()))
        return r, s


def be(x: int, n: int) -> bytes:
    return x.to_bytes(n, "big")


def cases(signer: Signer):
    out = []

    def valid(name, sel, tag, signer_name=b"\x00\x0b" + b"\x5a" * 32, fw=0x0001000200030004, enc="pad32",
              want=lambda r, s: True):
        n = nonce(tag)
        att = attest(sel, n, fw=fw, signer=signer_name)
        r, s = signer.rs(name, att, want)
        if enc == "pad32":
            rb, sb = be(r, 32), be(s, 32)
        elif enc == "short":  # minimal big-endian, as some TPMs emit
            rb, sb = be(r, (r.bit_length() + 7) // 8), be(s, (s.bit_length() + 7) // 8)
        else:
            raise ValueError(enc)
        pcrs = [(i, pcr_value(i)) for i in sorted(sel)]
        nonce_offset = 4 + 2 + 2 + len(signer_name) + 2
        expect = (f"ok nonce_offset={nonce_offset} fw={fw} task=sha256:{','.join(str(i) for i in sorted(sel))} "
                  f"nonce={n.hex()} pcrs={','.join(f'{i}:{v.hex()}' for i, v in pcrs)}")
        out.append((name, container(att, tpmt(rb, sb), pcrs), expect, (r, s)))
        return att, (rb, sb), pcrs

    # PRESERVE
    att8, rs8, pcrs8 = valid("v-eight-pcrs", range(8), 1)
    valid("v-one-pcr", [0], 2)
    valid("v-sparse", [0, 7, 8, 23], 3, fw=0xFFFF_FFFF_FFFF_FFFF)
    valid("v-long-signer", [0, 1, 2], 4, signer_name=b"\x00\x0d" + b"\x77" * 66)  # 68 bytes, the maximum
    valid("v-empty-signer", [4], 5, signer_name=b"")
    valid("v-r-highbit", [0, 1], 6, want=lambda r, s: r >> 255 == 1)  # DER needs a 0x00 sign pad
    valid("v-r-leading-zero-pad32", [0, 1], 7, want=lambda r, s: r >> 248 == 0)  # TPM pads, DER strips
    valid("v-r-short", [0, 1], 8, enc="short", want=lambda r, s: r >> 248 == 0)  # a 31-byte (or shorter) TPM2B

    def bad(name, raw):
        out.append((name, raw, "err Malformed", None))

    good = container(att8, tpmt(*rs8), pcrs8)
    n1 = nonce(1)
    sig8 = tpmt(*rs8)
    sel8 = list(range(8))

    def with_att(att):
        return container(att, sig8, pcrs8)

    # DENY: TPMS_ATTEST structure
    bad("x-magic", with_att(attest(sel8, n1, magic=0xFF544348)))
    bad("x-type-certify", with_att(attest(sel8, n1, st=ST_CERTIFY)))
    bad("x-extradata-31", with_att(attest(sel8, n1[:31])))
    bad("x-extradata-33", with_att(attest(sel8, n1 + b"\x00")))
    bad("x-signer-69", with_att(attest(sel8, n1, signer=b"\x00" * 69)))
    bad("x-safe-2", with_att(attest(sel8, n1, safe=2)))
    bad("x-two-banks", with_att(attest(sel8, n1, count=2)))
    bad("x-sha1-bank", with_att(attest(sel8, n1, bank=ALG_SHA1)))
    bad("x-sizeofselect-4", with_att(attest(sel8, n1, size_sel=4, bmap=bitmap(sel8) + b"\x00")))
    bad("x-empty-selection", container(attest([], n1), sig8, []))
    bad("x-pcrdigest-31", with_att(attest(sel8, n1, digest=hashlib.sha256(b"x").digest()[:31])))
    bad("x-attest-trailing", with_att(attest(sel8, n1, extra_tail=b"\x00")))
    # DENY: TPMT_SIGNATURE
    bad("x-sig-rsa", container(att8, tpmt(*rs8, alg=ALG_RSASSA), pcrs8))
    bad("x-sig-sha384", container(att8, tpmt(*rs8, hash_alg=ALG_SHA384), pcrs8))
    bad("x-r-33", container(att8, tpmt(b"\x00" + rs8[0], rs8[1]), pcrs8))
    bad("x-r-empty", container(att8, tpmt(b"", rs8[1]), pcrs8))
    bad("x-sig-trailing", container(att8, tpmt(*rs8, tail=b"\x00"), pcrs8))
    # DENY: the PCR value list against the signed selection and digest
    bad("x-pcr-missing", container(att8, sig8, pcrs8[:-1]))
    bad("x-pcr-extra", container(att8, sig8, pcrs8 + [(8, pcr_value(8))]))
    bad("x-pcr-unsorted", container(att8, sig8, [pcrs8[1], pcrs8[0]] + pcrs8[2:]))
    bad("x-pcr-duplicate", container(att8, sig8, pcrs8[:-1] + [pcrs8[-2]]))
    changed = list(pcrs8)
    changed[3] = (3, bytes([pcrs8[3][1][0] ^ 1]) + pcrs8[3][1][1:])
    bad("x-pcr-value-changed", container(att8, sig8, changed))
    # DENY: container framing
    bad("x-empty", b"")
    bad("x-container-trailing", good + b"\x00")
    bad("x-attest-len-overrun", struct.pack(">H", len(att8) + 1) + good[2:])
    bad("x-count-overrun", container(att8, sig8, pcrs8, count=len(pcrs8) + 1))
    return out


def render(signer: Signer) -> str:
    lines = ["# SEAM-13 Tpm20QuoteV1 container v1 golden vectors (CT-ID-58), generated by tools/fixture-ref/tpm2_quote_ref.py",
             "# from the TPM 2.0 Part 2 layouts, independent of the Rust parser. `ak` is the TEST-ONLY attestation key",
             "# (SEC1 uncompressed P-256); `v-*` parse with `expect`, `x-*` are refused as Malformed.",
             f"ak={AK_PUB.hex()}"]
    seen = set()
    for name, raw, expect, _ in cases(signer):
        assert name not in seen, name
        seen.add(name)
        lines += [f"[case {name}]", f"container={raw.hex()}", f"expect={expect}"]
    return "\n".join(lines) + "\n"


def committed_signatures(text: str):
    """(r, s) of each valid committed case, read back from its container's TPMT_SIGNATURE."""
    sigs, name = {}, None
    for line in text.splitlines():
        if line.startswith("[case "):
            name = line[6:-1]
        elif line.startswith("container=") and name and name.startswith("v-"):
            raw = bytes.fromhex(line[len("container="):])
            alen = struct.unpack(">H", raw[:2])[0]
            sig = raw[2 + alen + 2:]
            rlen = struct.unpack(">H", sig[4:6])[0]
            r = int.from_bytes(sig[6:6 + rlen], "big")
            slen = struct.unpack(">H", sig[6 + rlen:8 + rlen])[0]
            s = int.from_bytes(sig[8 + rlen:8 + rlen + slen], "big")
            sigs[name] = (r, s)
    return sigs


# ---- AK public area v1 (SEAM-13 §3.27.1 item 1, 0.15; CT-ID-60) ------------------------------------------------
# TPMT_PUBLIC (Part 2): type u16 | nameAlg u16 | objectAttributes u32 | authPolicy TPM2B_DIGEST |
# TPMS_ECC_PARMS (symmetric u16 [NULL] | scheme u16 + hashAlg u16 | curveID u16 | kdf u16 [NULL]) |
# unique TPMS_ECC_POINT (x TPM2B, y TPM2B). Name = nameAlg (u16) || H_nameAlg(TPMT_PUBLIC bytes).
AK_OUT = os.path.join(ROOT, "providers", "attest-tpm", "tests", "vectors", "tpm2-ak-public-v1.txt")
ALG_ECC, ALG_RSA, ALG_NULL, ALG_AES, ALG_ECDAA, ALG_KDF1_SP800_56A = 0x0023, 0x0001, 0x0010, 0x0006, 0x001A, 0x0020
ECC_NIST_P256, ECC_NIST_P384 = 0x0003, 0x0004
FIXED_TPM, FIXED_PARENT, SENSITIVE_DATA_ORIGIN, USER_WITH_AUTH = 1 << 1, 1 << 4, 1 << 5, 1 << 6
RESTRICTED, DECRYPT, SIGN = 1 << 16, 1 << 17, 1 << 18
AK_ATTRS = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | RESTRICTED | SIGN


def tpmt_public(x: bytes, y: bytes, typ=ALG_ECC, name_alg=ALG_SHA256, attrs=AK_ATTRS, policy=b"", sym=ALG_NULL,
                scheme=ALG_ECDSA, scheme_hash=ALG_SHA256, curve=ECC_NIST_P256, kdf=ALG_NULL, tail=b"") -> bytes:
    out = struct.pack(">HHI", typ, name_alg, attrs) + b2(policy)
    out += struct.pack(">HHHHH", sym, scheme, scheme_hash, curve, kdf)
    return out + b2(x) + b2(y) + tail


def xy(pub_key) -> tuple:
    raw = pub_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return raw[1:33], raw[33:65]


def short_x_key():
    """The first deterministic test key (label + counter) whose x coordinate has a leading zero byte."""
    for i in range(100000):
        k = ec.derive_private_key(int.from_bytes(hashlib.sha256(b"ak-short-x-%d" % i).digest(), "big") % (P256_N - 1) + 1,
                                  ec.SECP256R1())
        x, y = xy(k.public_key())
        if x[0] == 0:
            return x, y
    raise SystemExit("no short-x key found")


def ak_cases():
    x, y = xy(AK.public_key())
    sx, sy = short_x_key()
    out = []

    def ok(name, public, point_x, point_y):
        point = b"\x04" + point_x.rjust(32, b"\x00") + point_y.rjust(32, b"\x00")
        nm = struct.pack(">H", ALG_SHA256) + hashlib.sha256(public).digest()
        out.append((name, public, f"ok name={nm.hex()} point={point.hex()}"))

    def bad(name, public):
        out.append((name, public, "err Malformed"))

    ok("v-ak", tpmt_public(x, y), x, y)
    ok("v-ak-policy", tpmt_public(x, y, policy=hashlib.sha256(b"policy").digest()), x, y)
    ok("v-ak-no-user-with-auth", tpmt_public(x, y, attrs=AK_ATTRS & ~USER_WITH_AUTH), x, y)
    ok("v-ak-short-x", tpmt_public(sx[1:], sy), sx[1:], sy)  # a 31-byte x, left-padded in the SEC 1 point
    bad("x-type-rsa", tpmt_public(x, y, typ=ALG_RSA))
    bad("x-name-alg-sha1", tpmt_public(x, y, name_alg=ALG_SHA1))
    for attr, label in ((FIXED_TPM, "fixed-tpm"), (FIXED_PARENT, "fixed-parent"),
                        (SENSITIVE_DATA_ORIGIN, "sensitive-data-origin"), (RESTRICTED, "restricted"), (SIGN, "sign")):
        bad(f"x-no-{label}", tpmt_public(x, y, attrs=AK_ATTRS & ~attr))
    bad("x-decrypt-set", tpmt_public(x, y, attrs=AK_ATTRS | DECRYPT))
    bad("x-policy-31", tpmt_public(x, y, policy=b"\x00" * 31))
    bad("x-symmetric-aes", tpmt_public(x, y, sym=ALG_AES))
    bad("x-scheme-ecdaa", tpmt_public(x, y, scheme=ALG_ECDAA))
    bad("x-scheme-hash-sha384", tpmt_public(x, y, scheme_hash=ALG_SHA384))
    bad("x-curve-p384", tpmt_public(x, y, curve=ECC_NIST_P384))
    bad("x-kdf-set", tpmt_public(x, y, kdf=ALG_KDF1_SP800_56A))
    bad("x-x-empty", tpmt_public(b"", y))
    bad("x-y-33", tpmt_public(x, b"\x00" + y))
    bad("x-trailing", tpmt_public(x, y, tail=b"\x00"))
    bad("x-truncated", tpmt_public(x, y)[:-1])
    bad("x-empty", b"")
    return out


def render_ak() -> str:
    lines = ["# SEAM-13 AK public area v1 golden vectors (CT-ID-60), generated by tools/fixture-ref/tpm2_quote_ref.py from",
             "# the TPM 2.0 Part 2 TPMT_PUBLIC layout, independent of the Rust parser. `v-*` parse to their TPM name",
             "# (nameAlg || SHA-256(TPMT_PUBLIC)) and SEC1 point; `x-*` are refused as Malformed. Test-only keys."]
    seen = set()
    for name, public, expect in ak_cases():
        assert name not in seen, name
        seen.add(name)
        lines += [f"[case {name}]", f"public={public.hex()}", f"expect={expect}"]
    return "\n".join(lines) + "\n"


def main() -> int:
    args = sys.argv[1:]
    if args == ["--print"]:
        sys.stdout.write(render(Signer()))
        return 0
    if args == ["--print-ak"]:
        sys.stdout.write(render_ak())
        return 0
    if args == ["--check"]:
        for path in (OUT, AK_OUT):
            if not os.path.exists(path):
                print(f"{path} missing", file=sys.stderr)
                return 1
        text = open(OUT, encoding="utf-8").read()
        if render(Signer(committed_signatures(text))) != text:
            print(f"{OUT} differs from the reference", file=sys.stderr)
            return 1
        ak_text = open(AK_OUT, encoding="utf-8").read()
        if render_ak() != ak_text:
            print(f"{AK_OUT} differs from the reference", file=sys.stderr)
            return 1
        print(f"ok: {text.count('[case ')} quote cases match the reference and every valid signature verifies with "
              f"the test AK; {ak_text.count('[case ')} AK public area cases match")
        return 0
    print("usage: tpm2_quote_ref.py --print | --print-ak | --check", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
