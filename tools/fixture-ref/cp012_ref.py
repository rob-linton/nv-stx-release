#!/usr/bin/env python3
"""Independent reference for CP-012 erasure-coding vectors (D35 item 3c; SEAM-16 §3.32 interchangeable outputs, R-J).

Built from the arithmetic alone, with the standard library and never with nv-stx code, so the Rust software engine and
the future DOCA engine are checked against an oracle that shares no implementation with either:

- GF(2^8) multiplication is carry-less shift-and-xor with reduction by 0x11D (x^8 + x^4 + x^3 + x^2 + 1), and the
  inverse is a^254 by repeated multiplication. The Rust engine uses log/exp tables and a pivot inverse instead.
- A systematic code keeps the k data fragments and computes parity_i = sum_j c_ij * data_j. Reconstruction solves the
  k x k system of the first k present rows of [I_k; P] by Gaussian elimination on an augmented matrix, one byte column
  at a time (the Rust engine inverts the matrix once and multiplies).
- No scheme is chosen (SEAM-04 OD-PF-14): every case carries its explicit coefficients. The test matrices come from
  `cauchy_example` (c_ij = 1 / (x_i + y_j), x_i = k + i, y_j = j), a construction used here only to get MDS examples.

Two external anchors, so the field is not only checked against this file:

- the GF(2^8)/0x11D powers that QR codes publish (ISO/IEC 18004 log table): a^8 = 0x1D, a^12 = 0xCD, a^13 = 0x87,
  a^14 = 0x13, a^255 = 1;
- the ISO/IEC 18004 Annex I example ("01234567", version 1-M): 16 data codewords whose 10 Reed-Solomon codewords are
  published as A5 24 D4 C1 ED 36 C7 87 2C 55. The reference derives that code's systematic parity matrix by polynomial
  division with the generator prod_{i<10} (x - a^i), checks the published codewords, and writes the case
  `qr-1m-annex-i` (16 one-byte data fragments, 10 parity fragments), which every engine must reproduce.

Data bytes are derived from SHA-256 of fixed labels, so the file is reproducible.

  cp012_ref.py            write schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt
  cp012_ref.py --check    re-derive every vector and every reconstruction and compare with the committed file
"""

import hashlib
import itertools
import os
import struct
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
OUT = os.path.join(ROOT, "schemas", "records", "fixtures", "ext", "cp-012", "gf256-rs-records.v1.txt")

POLY = 0x11D


def gmul(a, b):
    """Carry-less multiply with reduction by 0x11D."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= POLY
    return r


def gpow(a, n):
    r = 1
    for _ in range(n):
        r = gmul(r, a)
    return r


def ginv(a):
    assert a != 0
    r = gpow(a, 254)
    assert gmul(a, r) == 1
    return r


# The QR-code anchors (ISO/IEC 18004 log/antilog table for 0x11D, alpha = 2).
assert gpow(2, 8) == 0x1D and gpow(2, 12) == 0xCD and gpow(2, 13) == 0x87 and gpow(2, 14) == 0x13
assert gpow(2, 255) == 1 and all(gpow(2, n) != 1 for n in range(1, 255))


def h(label, n):
    """n deterministic bytes from a label (SHA-256 counter mode)."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(label.encode() + struct.pack("<I", i)).digest()
        i += 1
    return out[:n]


def cauchy_example(k, m):
    """A test-only MDS parity matrix: c_ij = 1 / (x_i + y_j), x_i = k + i, y_j = j. Never a scheme."""
    return [[ginv((k + i) ^ j) for j in range(k)] for i in range(m)]


def encode(p, data):
    n = len(data[0])
    parity = []
    for row in p:
        out = bytearray(n)
        for c, d in zip(row, data):
            for t in range(n):
                out[t] ^= gmul(c, d[t])
        parity.append(bytes(out))
    return parity


def generator_row(p, k, r):
    return [1 if c == r else 0 for c in range(k)] if r < k else list(p[r - k])


def solve(p, k, fragments):
    """Recovers the data from the first k present fragments, or None when their system is singular."""
    present = [(r, f) for r, f in enumerate(fragments) if f is not None][:k]
    if len(present) < k:
        return None
    n = len(present[0][1])
    data = [bytearray(n) for _ in range(k)]
    for t in range(n):
        # augmented system  G_sub * d = y  for byte column t
        a = [generator_row(p, k, r) + [f[t]] for r, f in present]
        for col in range(k):
            piv = next((r for r in range(col, k) if a[r][col] != 0), None)
            if piv is None:
                return None
            a[col], a[piv] = a[piv], a[col]
            iv = ginv(a[col][col])
            a[col] = [gmul(v, iv) for v in a[col]]
            for r in range(k):
                if r != col and a[r][col] != 0:
                    f = a[r][col]
                    a[r] = [x ^ gmul(f, y) for x, y in zip(a[r], a[col])]
        for j in range(k):
            data[j][t] = a[j][k]
    return [bytes(d) for d in data]


def erase(fragments, lost):
    return [None if i in lost else f for i, f in enumerate(fragments)]


def qr_annex_matrix():
    """The systematic parity matrix of the QR 1-M code (k = 16, m = 10) by polynomial division."""
    g = [1]  # generator, highest degree first
    for i in range(10):
        nxt = g + [0]
        for j, c in enumerate(g):
            nxt[j + 1] ^= gmul(c, gpow(2, i))
        g = nxt

    def rs_parity(msg):
        rem = list(msg) + [0] * 10
        for i in range(len(msg)):
            coef = rem[i]
            if coef:
                for j in range(1, len(g)):
                    rem[i + j] ^= gmul(g[j], coef)
        return rem[len(msg):]

    cols = [rs_parity([1 if j == c else 0 for j in range(16)]) for c in range(16)]
    p = [[cols[c][i] for c in range(16)] for i in range(10)]
    data = bytes.fromhex("10200c56618 0ec11ec11ec11ec11ec11".replace(" ", ""))
    published = bytes.fromhex("a524d4c1ed36c7872c55")
    assert bytes(rs_parity(list(data))) == published, "the Annex I codewords are not reproduced"
    return p, [bytes([b]) for b in data], [bytes([b]) for b in published]


# (case, k, m, fragment length, matrix kind)
CASES = [
    ("cauchy-4+2", 4, 2, 100, "cauchy"),
    ("cauchy-2+1", 2, 1, 33, "cauchy"),
    ("cauchy-8+3", 8, 3, 64, "cauchy"),
    ("cauchy-1+1", 1, 1, 16, "cauchy"),
    ("one-byte-4+2", 4, 2, 1, "cauchy"),
    ("page-4+2", 4, 2, 4096, "cauchy"),
    ("non-mds-4+2", 4, 2, 24, "non-mds"),
    ("qr-1m-annex-i", 16, 10, 1, "qr"),
]

# The non-MDS example: every coefficient non-zero, but columns 0 and 1 of P are equal, so losing data 0 and 1 leaves a
# singular system; losing data 0 and 2 does not.
NON_MDS = [[0x01, 0x01, 0x01, 0x01], [0x01, 0x01, 0x02, 0x03]]
NON_MDS_SINGULAR = (0, 1)
NON_MDS_RECOVERABLE = (0, 2)


def vectors():
    out = []
    for case, k, m, n, kind in CASES:
        extra = []
        if kind == "qr":
            p, data, parity = qr_annex_matrix()
            assert encode(p, data) == parity
        else:
            p = cauchy_example(k, m) if kind == "cauchy" else NON_MDS
            data = [h(f"{case}/data/{j}", n) for j in range(k)]
            parity = encode(p, data)
        assert all(c != 0 for row in p for c in row)
        frags = data + parity
        if kind == "non-mds":
            assert solve(p, k, erase(frags, NON_MDS_SINGULAR)) is None
            assert solve(p, k, erase(frags, NON_MDS_RECOVERABLE)) == data
            extra = [
                ("singular_erasures", ",".join(map(str, NON_MDS_SINGULAR))),
                ("recoverable_erasures", ",".join(map(str, NON_MDS_RECOVERABLE))),
            ]
        elif k + m <= 11:
            # MDS: every pattern of at most m losses recovers the data
            for lost_n in range(m + 1):
                for lost in itertools.combinations(range(k + m), lost_n):
                    assert solve(p, k, erase(frags, lost)) == data, (case, lost)
        else:
            # qr-1m-annex-i: C(26, 10) patterns is too many to walk here; check every single and double loss and the
            # loss of the first 10 data fragments
            for lost_n in (1, 2):
                for lost in itertools.combinations(range(k + m), lost_n):
                    assert solve(p, k, erase(frags, lost)) == data, (case, lost)
            assert solve(p, k, erase(frags, tuple(range(10)))) == data
        out.append(
            [
                ("case", case),
                ("field", "gf256-0x11d"),
                ("k", str(k)),
                ("m", str(m)),
                ("coefficients", ",".join(bytes(row).hex() for row in p)),
                ("data", ",".join(d.hex() for d in data)),
                ("parity", ",".join(q.hex() for q in parity)),
            ]
            + extra
        )
    return out


HEADER = """# CP-012 GF(2^8)/0x11D systematic erasure-coding vectors v1 (SEAM-16 §3.32 interchangeable outputs; D35 item 3c).
# Written by tools/fixture-ref/cp012_ref.py (carry-less GF arithmetic, standard library only); never edited by hand.
# For each case every engine must compute `parity` from (field, k, m, coefficients, data) byte for byte and recover
# `data` from any k fragments of an MDS case. `coefficients` are the m rows of P (row i gives parity fragment i), hex,
# comma-separated; `data` and `parity` are fragments, hex, comma-separated. No case is a coding scheme (SEAM-04
# OD-PF-14 registers schemes): the Cauchy matrices are test examples, non-mds-4+2 is refused for its singular erasure
# pattern, and qr-1m-annex-i is the ISO/IEC 18004 Annex I Reed-Solomon example with its published codewords.
"""


def render(vs):
    blocks = ["\n".join(f"{k} = {v}" for k, v in block) for block in vs]
    return HEADER + "\n" + "\n\n".join(blocks) + "\n"


def main():
    text = render(vectors())
    if sys.argv[1:] == ["--check"]:
        with open(OUT) as f:
            committed = f.read()
        if committed != text:
            print("cp012_ref: committed vectors differ from the reference", file=sys.stderr)
            return 1
        print(f"cp012_ref: {len(CASES)} vectors match")
        return 0
    if sys.argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        f.write(text)
    print(f"cp012_ref: wrote {len(CASES)} vectors to {os.path.relpath(OUT, ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
