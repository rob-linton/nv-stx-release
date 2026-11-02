#!/usr/bin/env python3
"""Independent reference for SEAM-13 `Tpm20QuoteV1` (§3.27.1 item 1, 0.13): golden vectors for CT-ID-58
(crates/nv-stx-identity, feature verify-tpm).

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
Run: python3 -I tools/fixture-ref/tpm2_quote_ref.py [--print | --check]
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
OUT = os.path.join(ROOT, "crates", "nv-stx-identity", "tests", "vectors", "tpm2-quote-v1.txt")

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


def main() -> int:
    if "--print" in sys.argv[1:]:
        sys.stdout.write(render(Signer()))
        return 0
    if "--check" in sys.argv[1:]:
        if not os.path.exists(OUT):
            print(f"{OUT} missing", file=sys.stderr)
            return 1
        text = open(OUT, encoding="utf-8").read()
        if render(Signer(committed_signatures(text))) != text:
            print(f"{OUT} differs from the reference", file=sys.stderr)
            return 1
        print(f"ok: {text.count('[case ')} cases match the reference; every valid signature verifies with the test AK")
        return 0
    print("use --print or --check", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
