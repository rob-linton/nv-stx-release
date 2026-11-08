#!/usr/bin/env python3
"""Independent reference for SEAM-23's nvcc/1 channel: the frame header (§3.9.1, §3.9.2), the body rules (§3.9.3) and
the HELLO / HELLO_ACK bodies (§3.10.1, §3.10.2, §3.10.3, §3.14.6). Golden vectors for crates/nv-stx-console-proto
(`frame`, `cbor`, `hello`), written from the seam text with its own stdlib encoder (struct for the header; RFC 8949
§4.2.1 shortest heads, definite lengths, map keys sorted by their encoded bytes, as in dcbor_ref.py), never from the
Rust code.

Header: 24 bytes, big-endian: magic "NVCC", frame_version 1, frame_type, flags u16, stream_id u64, body_len u32,
reserved u32 = 0. Refusals, checked in field order: BadMagic, BadVersion, UnknownType (codes 0x01, 0x02, 0x10-0x13,
0x20, 0x21, 0x30, 0x31, 0x40, 0x41 only), UndefinedFlags (only 0x0001 END_STREAM and 0x0002 BODY_FOLLOWS defined),
NonZeroReserved, BodyTooLarge (body_len above the negotiated max_body or above the 1 MiB hard cap, whichever is lower).

Stream placement (§3.9.2 Direction and Stream columns; stream 0 = session, console streams odd, card streams even),
checked in this order: WrongDirection (HELLO and EVENT only from the card, HELLO_ACK only from the console);
SessionStreamOnly (HELLO, HELLO_ACK, EVENT, PING, PONG, GOAWAY, SESSION_ERROR on a non-zero stream); StreamRequired
(REQUEST, RESPONSE, DATA, CANCEL on stream 0); WrongParity (a REQUEST opens a stream of the sender's own parity; a
CANCEL comes from the request sender, so the stream has the sender's parity). WINDOW_UPDATE may use any stream.

Feature sets (§3.10.3) are bstr .size 16: the 128-bit set as a big-endian unsigned integer, bit n = 2**n. Bits 0-8 are
named; the helper returns required & ~known.

Bodies (§3.9.3): one nvstx-dcbor-v1 map with unsigned-integer keys. Key 0, when present, is a non-empty, strictly
ascending array of uints; a listed key that is not a field of the message is UnknownCriticalKey; unlisted unknown keys
are ignored (the "ignore" lines: the decoded value re-encodes to the canonical bytes without them). A top-level key
that is not an unsigned integer is Rule. Nested maps (readiness, its roles, pending operations, resume, limits) follow
the top level (SEAM-23 owner ruling R-C1, 7 November 2026, §5 minor-version window): an unlisted unsigned-integer key
above the table is ignored, while key 0 (nested maps have no critical list) and a key that is not an unsigned integer
are UnknownKey. Missing required keys and wrong types are Rule.

HELLO (§3.10.1) keys: 1 proto [1, minor]; 2, 3 feature sets; 4 "node"; 5 node_id, 6 binding_id, 7 console_id (16-byte
IDs, never all-zero); 8 binding_generation >= 1, 9 credential_generation >= 1, 10 delegation_revision, 11 key_epoch;
12 mode 0..4; 13 development_epoch >= 1; 14 [boot_id bstr 16 (any bytes), start_counter]; 15 loaded_core bstr 32;
16 core_generation; 17 journal_high_seq; 18 capabilities_digest bstr 32; 19 inventory_revision; 20 {1 bool, 2 bool,
3 [* {1 role tstr, 2 state uint}]}; 21 [* {1 op_id (16-byte ID), 2 idempotency_key tstr of 16-128 bytes, 3 state}]
with at most 64 entries; ? 22 {1 last_session_id (16-byte ID), 2 uint}; 23 limits; ? 24 uint.
HELLO_ACK (§3.10.2) keys: 1 proto [1, minor]; 2 features_required; 3 console_id; 4 console_role 0 | 1; 5 session_id;
6 binding_generation >= 1; 7 credential_status 0..2; 8 limits; 9 heartbeat_ms >= 1; 10 renew_nonce bstr 32;
11 console_time_ms.
Limits (§3.14.6, keys in the table's row order; this file's choice, the seam gives no key numbers): 1 max_frame_body
16 KiB..1 MiB (§3.26 range), 2 inline body 1..64 KiB, 3 console streams 1..64, 4 card streams 1..8, 5 stream window
1..4 MiB, 6 session window 1..32 MiB, 7 request ttl_ms 1..900 000, 8 handshake ms 1..30 000, 9 GOAWAY drain ms
1..120 000. All nine are required.

The pending_operations size boundary (64 entries accepted, 65 refused as Rule), whose bodies run to about 5 KB each, is
not a line here: the console-proto test ct_con_41 builds both from nv-stx-dcbor values (never the hello encoder), as
ct_con_44 does for the host-journal size boundaries.

Lines:
  frame-ok <label> <max_body> type=<hh>;flags=<n>;stream=<n>;len=<n> <24-byte hex>   decodes and re-encodes
  frame-refuse <label> <max_body> <class> <24-byte hex>
  stream <label> <type hh> <stream_id> card|console ok|<class>
  features <label> <required hex> <known hex> <unknown hex>
  accept hello|ack <label> <expect> <hex>        decodes to <expect>, re-encodes byte-identically
  ignore hello|ack <label> <canonical hex> <hex>  decodes; its re-encoding is <canonical hex>
  refuse hello|ack <label> <class> <hex>          class: Malformed (not nvstx-dcbor-v1), UnknownCriticalKey, UnknownKey,
                                                  Rule
  refuse-patch hello|ack <label> <class> <base> <key hex>:<value hex>|-[,...]
      the body is the <base> accept vector with each top-level key (its CBOR encoding) set to the value (its CBOR
      encoding) or removed (-), re-encoded deterministically; refused with <class>. The test applies the patch with
      nv-stx-dcbor map operations, never the hello codec. Bodies nvstx-dcbor-v1 cannot hold (a float, a non-map,
      non-canonical bytes) are refuse lines with their full bytes.
<expect> is ";"-joined name=value fields; see hello_expect and ack_expect below.

--check also holds schemas/rpc/console/v1/frame-types.toml and features.toml to this file's tables.

The §3.11 envelope and §3.6.1 renew vectors (S1.9 C2a) go to two sibling files, channel-envelope-con-v1.txt here and
crates/nv-stx-identity/tests/vectors/con-renew-v1.txt; their rules are in the comment block above render_envelope.

The §3.15.3 desired-state receipt vectors (CT-CON-51, card half) go to desired-state-receipt-con-v1.txt here; their
rules are in the comment block above render_receipt. Only that block imports `cryptography` (RFC 6979 deterministic
ES256 with published test-only scalars, as dcbor_ref.py), so the other outputs stay standard library only.

Run: python3 -I tools/fixture-ref/con_channel_ref.py [--print | --print-envelope | --print-renew | --print-receipt |
     --check]
"""

import hashlib
import os
import struct
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-console-proto", "tests", "vectors", "channel-con-v1.txt")
FRAME_TYPES_TOML = os.path.join(ROOT, "schemas", "rpc", "console", "v1", "frame-types.toml")
FEATURES_TOML = os.path.join(ROOT, "schemas", "rpc", "console", "v1", "features.toml")

# ---- §3.9.2 frame types: code, name, direction, stream
FRAME_TYPES = [
    (0x01, "HELLO", "card-to-console", "session"),
    (0x02, "HELLO_ACK", "console-to-card", "session"),
    (0x10, "REQUEST", "either", "new"),
    (0x11, "RESPONSE", "either", "existing"),
    (0x12, "DATA", "either", "existing"),
    (0x13, "EVENT", "card-to-console", "session"),
    (0x20, "CANCEL", "request-sender", "existing"),
    (0x21, "WINDOW_UPDATE", "either", "existing-or-session"),
    (0x30, "PING", "either", "session"),
    (0x31, "PONG", "either", "session"),
    (0x40, "GOAWAY", "either", "session"),
    (0x41, "SESSION_ERROR", "either", "session"),
]
CODE = {name: code for code, name, _, _ in FRAME_TYPES}

# ---- §3.10.3 feature bits
FEATURES = [
    (0, "channel.core", "M0"),
    (1, "channel.data", "M0"),
    (2, "channel.events", "M0"),
    (3, "channel.card-requests", "M0"),
    (4, "channel.dev", "DEV-1"),
    (5, "channel.desired-state-receipt", "M1"),
    (6, "channel.transfer", "M1"),
    (7, "transport.pull", "M1"),
    (8, "transport.direct", "M3"),
]

DEFAULT_MAX = 256 * 1024
HARD_MAX = 1024 * 1024
U64_MAX = (1 << 64) - 1
U32_MAX = (1 << 32) - 1


def header(ftype, flags=0, stream=0, length=0, reserved=0, magic=b"NVCC", version=1) -> bytes:
    return struct.pack(">4sBBHQII", magic, version, ftype, flags, stream, length, reserved)


def frame_ok_cases():
    cases = []
    for code, name, _, placement in FRAME_TYPES:
        stream = 0 if placement == "session" else 5
        cases.append((f"type-{name.lower().replace('_', '-')}", DEFAULT_MAX, code, 0, stream, 64))
    cases += [
        ("data-end-stream", DEFAULT_MAX, CODE["DATA"], 0x0001, 7, 1000),
        ("request-body-follows", DEFAULT_MAX, CODE["REQUEST"], 0x0002, 9, 512),
        ("both-flags", DEFAULT_MAX, CODE["RESPONSE"], 0x0003, 2, 0),
        ("body-at-default-limit", DEFAULT_MAX, CODE["DATA"], 0, 4, DEFAULT_MAX),
        ("body-at-hard-cap", HARD_MAX, CODE["DATA"], 0, 4, HARD_MAX),
        ("max-body-above-hard-cap-clamped", 2 * HARD_MAX, CODE["DATA"], 0, 4, HARD_MAX),
        ("negotiated-smaller-limit", 16384, CODE["DATA"], 0, 4, 16384),
        ("largest-stream-id", DEFAULT_MAX, CODE["DATA"], 0x0001, U64_MAX, 0),
        ("empty-ping", DEFAULT_MAX, CODE["PING"], 0, 0, 0),
    ]
    return cases


def frame_refuse_cases():
    good = dict(ftype=CODE["HELLO"], length=100)
    return [
        ("magic-nvcx", DEFAULT_MAX, "BadMagic", header(**good, magic=b"NVCX")),
        ("magic-lowercase", DEFAULT_MAX, "BadMagic", header(**good, magic=b"nvcc")),
        ("magic-zero", DEFAULT_MAX, "BadMagic", header(**good, magic=bytes(4))),
        ("version-0", DEFAULT_MAX, "BadVersion", header(**good, version=0)),
        ("version-2", DEFAULT_MAX, "BadVersion", header(**good, version=2)),
        ("version-255", DEFAULT_MAX, "BadVersion", header(**good, version=255)),
        ("type-0x00", DEFAULT_MAX, "UnknownType", header(0x00, length=100)),
        ("type-0x03", DEFAULT_MAX, "UnknownType", header(0x03, length=100)),
        ("type-0x14", DEFAULT_MAX, "UnknownType", header(0x14, length=100)),
        ("type-0x22", DEFAULT_MAX, "UnknownType", header(0x22, length=100)),
        ("type-0x32", DEFAULT_MAX, "UnknownType", header(0x32, length=100)),
        ("type-0x42", DEFAULT_MAX, "UnknownType", header(0x42, length=100)),
        ("type-0xff", DEFAULT_MAX, "UnknownType", header(0xFF, length=100)),
        ("flag-0x0004", DEFAULT_MAX, "UndefinedFlags", header(**good, flags=0x0004)),
        ("flag-0x8000", DEFAULT_MAX, "UndefinedFlags", header(**good, flags=0x8000)),
        ("flags-0x0007", DEFAULT_MAX, "UndefinedFlags", header(**good, flags=0x0007)),
        ("reserved-1", DEFAULT_MAX, "NonZeroReserved", header(**good, reserved=1)),
        ("reserved-high-bit", DEFAULT_MAX, "NonZeroReserved", header(**good, reserved=0x80000000)),
        ("body-default-plus-1", DEFAULT_MAX, "BodyTooLarge", header(CODE["DATA"], stream=4, length=DEFAULT_MAX + 1)),
        ("body-hard-cap-plus-1", 2 * HARD_MAX, "BodyTooLarge", header(CODE["DATA"], stream=4, length=HARD_MAX + 1)),
        ("body-u32-max", DEFAULT_MAX, "BodyTooLarge", header(CODE["DATA"], stream=4, length=U32_MAX)),
        ("body-over-negotiated", 999, "BodyTooLarge", header(CODE["DATA"], stream=4, length=1000)),
        ("body-over-zero-limit", 0, "BodyTooLarge", header(CODE["PING"], length=1)),
        # field order decides which refusal a header with two faults gets
        ("order-magic-before-version", DEFAULT_MAX, "BadMagic", header(**good, magic=b"NVRX", version=9)),
        ("order-version-before-type", DEFAULT_MAX, "BadVersion", header(0x99, version=2)),
        ("order-type-before-flags", DEFAULT_MAX, "UnknownType", header(0x99, flags=0x0100)),
        ("order-flags-before-reserved", DEFAULT_MAX, "UndefinedFlags", header(**good, flags=0x0100, reserved=1)),
        ("order-reserved-before-length", DEFAULT_MAX, "NonZeroReserved",
         header(CODE["DATA"], stream=4, length=U32_MAX, reserved=1)),
    ]


def stream_cases():
    s = CODE
    return [
        ("hello-card", s["HELLO"], 0, "card", "ok"),
        ("hello-from-console", s["HELLO"], 0, "console", "WrongDirection"),
        ("hello-on-stream-2", s["HELLO"], 2, "card", "SessionStreamOnly"),
        ("hello-ack-console", s["HELLO_ACK"], 0, "console", "ok"),
        ("hello-ack-from-card", s["HELLO_ACK"], 0, "card", "WrongDirection"),
        ("hello-ack-on-stream-1", s["HELLO_ACK"], 1, "console", "SessionStreamOnly"),
        ("request-console-odd", s["REQUEST"], 1, "console", "ok"),
        ("request-card-even", s["REQUEST"], 2, "card", "ok"),
        ("request-console-even", s["REQUEST"], 2, "console", "WrongParity"),
        ("request-card-odd", s["REQUEST"], 1, "card", "WrongParity"),
        ("request-stream-0", s["REQUEST"], 0, "card", "StreamRequired"),
        ("request-largest-odd", s["REQUEST"], U64_MAX, "console", "ok"),
        ("response-card-on-console-stream", s["RESPONSE"], 1, "card", "ok"),
        ("response-console-on-card-stream", s["RESPONSE"], 2, "console", "ok"),
        ("response-stream-0", s["RESPONSE"], 0, "card", "StreamRequired"),
        ("data-console", s["DATA"], 3, "console", "ok"),
        ("data-card-on-console-stream", s["DATA"], 3, "card", "ok"),
        ("data-stream-0", s["DATA"], 0, "console", "StreamRequired"),
        ("event-card", s["EVENT"], 0, "card", "ok"),
        ("event-from-console", s["EVENT"], 0, "console", "WrongDirection"),
        ("event-on-stream-4", s["EVENT"], 4, "card", "SessionStreamOnly"),
        ("order-direction-before-stream", s["EVENT"], 2, "console", "WrongDirection"),
        ("cancel-console-own-stream", s["CANCEL"], 1, "console", "ok"),
        ("cancel-card-own-stream", s["CANCEL"], 4, "card", "ok"),
        ("cancel-card-on-console-stream", s["CANCEL"], 1, "card", "WrongParity"),
        ("cancel-console-on-card-stream", s["CANCEL"], 4, "console", "WrongParity"),
        ("cancel-stream-0", s["CANCEL"], 0, "console", "StreamRequired"),
        ("window-update-session", s["WINDOW_UPDATE"], 0, "card", "ok"),
        ("window-update-stream", s["WINDOW_UPDATE"], 5, "card", "ok"),
        ("window-update-console-stream-6", s["WINDOW_UPDATE"], 6, "console", "ok"),
        ("ping-console", s["PING"], 0, "console", "ok"),
        ("ping-card", s["PING"], 0, "card", "ok"),
        ("ping-stream-1", s["PING"], 1, "console", "SessionStreamOnly"),
        ("pong-stream-0", s["PONG"], 0, "card", "ok"),
        ("pong-stream-2", s["PONG"], 2, "card", "SessionStreamOnly"),
        ("goaway-console", s["GOAWAY"], 0, "console", "ok"),
        ("goaway-stream-2", s["GOAWAY"], 2, "card", "SessionStreamOnly"),
        ("session-error-card", s["SESSION_ERROR"], 0, "card", "ok"),
        ("session-error-console", s["SESSION_ERROR"], 0, "console", "ok"),
        ("session-error-stream-3", s["SESSION_ERROR"], 3, "console", "SessionStreamOnly"),
    ]


def fs(*bits) -> bytes:
    return sum(1 << b for b in set(bits)).to_bytes(16, "big")


KNOWN = fs(*range(9))


def features_cases():
    def unknown(req, known):
        return (int.from_bytes(req, "big") & ~int.from_bytes(known, "big")).to_bytes(16, "big")

    cases = [
        ("none-required", fs(), KNOWN),
        ("core-only", fs(0), KNOWN),
        ("all-named", fs(*range(9)), KNOWN),
        ("bit-9-unknown", fs(0, 9), KNOWN),
        ("bit-63-unknown", fs(63), KNOWN),
        ("bit-64-confidential", fs(1, 64), KNOWN),
        ("bit-127", fs(127), KNOWN),
        ("dev-not-supported", fs(0, 4), fs(0, 1, 2, 3)),
        ("all-bits", bytes([0xFF]) * 16, KNOWN),
    ]
    return [(label, req, known, unknown(req, known)) for label, req, known in cases]


# ---- deterministic CBOR hand-encoder (RFC 8949 §4.2.1)


def head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 0x100:
        return bytes([(major << 5) | 24, n])
    if n < 0x10000:
        return bytes([(major << 5) | 25]) + struct.pack(">H", n)
    if n < 0x100000000:
        return bytes([(major << 5) | 26]) + struct.pack(">I", n)
    return bytes([(major << 5) | 27]) + struct.pack(">Q", n)


class Raw:
    """Bytes inserted verbatim (a float, to prove the decoder refuses it)."""

    def __init__(self, b: bytes):
        self.b = b


def enc(v) -> bytes:
    if isinstance(v, Raw):
        return v.b
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return head(3, len(b)) + b
    if isinstance(v, (list, tuple)):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted(((enc(k), enc(x)) for k, x in v.items()), key=lambda kv: kv[0])
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(v)


def id16(tag: int) -> bytes:
    return bytes([0x40]) + bytes(14) + bytes([tag])


NODE = id16(0x10)
BINDING = id16(0x1A)
CONSOLE = id16(0xC0)
SESSION = id16(0xC5)
LAST_SESSION = id16(0xC7)
OP1 = id16(0x17)
OP2 = id16(0x18)
BOOT = bytes(range(0x10, 0x20))
CORE = hashlib.sha256(b"nv-stx core").digest()
CAPS = hashlib.sha256(b"capabilities").digest()
NONCE = hashlib.sha256(b"renew nonce").digest()
KEY1 = "op-key-0000000001"
KEY2 = "op-key-0000000002"

DEFAULT_LIMITS = [262144, 65536, 16, 4, 1 << 20, 8 << 20, 60000, 10000, 30000]
HARD_LIMITS = [HARD_MAX, 65536, 64, 8, 4 << 20, 32 << 20, 900000, 30000, 120000]
SMALLEST_LIMITS = [16384, 1, 1, 1, 1, 1, 1, 1, 1]


def limits(values=None, over=None):
    m = {i + 1: v for i, v in enumerate(values or DEFAULT_LIMITS)}
    for k, v in (over or {}).items():
        if v is None:
            m.pop(k, None)
        else:
            m[k] = v
    return m


def apply(base: dict, over) -> dict:
    m = dict(base)
    for k, v in (over or {}).items():
        if v is None:
            m.pop(k, None)
        else:
            m[k] = v
    return m


def hello(over=None) -> dict:
    """The minimal HELLO: every required key, no optional key, empty lists."""
    base = {
        1: [1, 0], 2: fs(0), 3: fs(0), 4: "node", 5: NODE, 6: BINDING, 7: CONSOLE, 8: 1, 9: 1, 10: 0, 11: 0,
        12: 0, 13: 1, 14: [BOOT, 0], 15: CORE, 16: 0, 17: 0, 18: CAPS, 19: 0, 20: {1: False, 2: False, 3: []},
        21: [], 23: limits(),
    }
    return apply(base, over)


def op(op_id=OP1, key=KEY1, state=1, extra=None):
    return apply({1: op_id, 2: key, 3: state}, extra)


FULL_HELLO = hello({
    2: fs(0, 1, 2, 3), 3: fs(0, 1, 2, 3, 4), 8: 3, 9: 2, 10: 5, 11: 7, 12: 2, 13: 4, 14: [BOOT, 9], 16: 12,
    17: 4096, 19: 33,
    20: {1: True, 2: True, 3: [{1: "lb", 2: 2}, {1: "storage", 2: 1}]},
    21: [op(OP1, KEY1, 1), op(OP2, KEY2, 3)],
    22: {1: LAST_SESSION, 2: 41},
    24: 17,
})


def ack(over=None) -> dict:
    base = {1: [1, 0], 2: fs(), 3: CONSOLE, 4: 0, 5: SESSION, 6: 1, 7: 0, 8: limits(), 9: 30000, 10: NONCE, 11: 0}
    return apply(base, over)


FULL_ACK = ack({1: [1, 3], 2: fs(0, 1, 2, 3), 4: 1, 6: 9, 7: 2, 8: limits(SMALLEST_LIMITS), 9: 15000,
                11: 1762500000000})


def b(v: bool) -> str:
    return "1" if v else "0"


def crit(m: dict) -> str:
    return ",".join(str(k) for k in m[0]) if 0 in m else "-"


def hello_expect(m: dict) -> str:
    rd = m[20]
    roles = ",".join(f"{r[1]}:{r[2]}" for r in rd[3]) or "-"
    ops = ",".join(f"{o[1].hex()}/{o[2]}/{o[3]}" for o in m[21]) or "-"
    resume = f"{m[22][1].hex()}/{m[22][2]}" if 22 in m else "-"
    return ";".join([
        f"proto=1.{m[1][1]}", f"freq={m[2].hex()}", f"fsup={m[3].hex()}", f"node={m[5].hex()}",
        f"bind={m[6].hex()}", f"cons={m[7].hex()}", f"bg={m[8]}", f"cg={m[9]}", f"dr={m[10]}", f"ke={m[11]}",
        f"mode={m[12]}", f"de={m[13]}", f"boot={m[14][0].hex()}", f"sc={m[14][1]}", f"core={m[15].hex()}",
        f"cgen={m[16]}", f"jhs={m[17]}", f"caps={m[18].hex()}", f"inv={m[19]}", f"mready={b(rd[1])}",
        f"dready={b(rd[2])}", f"roles={roles}", f"ops={ops}", f"resume={resume}",
        "limits=" + ",".join(str(m[23][i]) for i in range(1, 10)), f"dsr={m[24] if 24 in m else '-'}",
        f"crit={crit(m)}",
    ])


def ack_expect(m: dict) -> str:
    return ";".join([
        f"proto=1.{m[1][1]}", f"freq={m[2].hex()}", f"cons={m[3].hex()}", f"role={m[4]}", f"sess={m[5].hex()}",
        f"bg={m[6]}", f"cs={m[7]}", "limits=" + ",".join(str(m[8][i]) for i in range(1, 10)), f"hb={m[9]}",
        f"nonce={m[10].hex()}", f"time={m[11]}", f"crit={crit(m)}",
    ])


def ops_n(n: int):
    assert n <= 0x80
    return [op(id16(0x41 + i), f"op-key-{i:010d}", i) for i in range(n)]


HELLO_ACCEPT = [
    ("minimal", hello()),
    ("full", FULL_HELLO),
    ("pending-operations-3", hello({21: ops_n(3)})),
    ("idempotency-key-16-and-128", hello({21: [op(OP1, "k" * 16), op(OP2, "k" * 128)]})),
    ("newer-minor", hello({1: [1, 7]})),
    ("mode-entering-development", hello({12: 1})),
    ("mode-disabling", hello({12: 3})),
    ("mode-production-ineligible", hello({12: 4})),
    ("boot-id-all-zero", hello({14: [bytes(16), 1]})),
    ("no-features", hello({2: fs(), 3: fs()})),
    ("unknown-supported-bits", hello({3: fs(0, 1, 9, 64, 127)})),
    ("largest-values", hello({8: U64_MAX, 9: U64_MAX, 10: U64_MAX, 11: U64_MAX, 13: U64_MAX,
                              14: [BOOT, U64_MAX], 16: U64_MAX, 17: U64_MAX, 19: U64_MAX, 24: U64_MAX,
                              22: {1: LAST_SESSION, 2: U64_MAX}})),
    ("limits-at-hard-caps", hello({23: limits(HARD_LIMITS)})),
    ("limits-smallest", hello({23: limits(SMALLEST_LIMITS)})),
    ("critical-known-keys", hello({0: [5, 12, 23]})),
    ("critical-optional-present", hello({0: [22], 22: {1: LAST_SESSION, 2: 0}})),
    ("empty-role-name", hello({20: {1: True, 2: False, 3: [{1: "", 2: 0}]}})),
]

HELLO_IGNORE = [
    ("unknown-key-25", hello(), hello({25: 1})),
    ("unknown-key-1000-map", hello(), hello({1000: {1: "x"}})),
    ("unknown-key-unlisted-with-critical", hello({0: [12]}), hello({0: [12], 30: b"\x00"})),
    ("unknown-keys-in-full", FULL_HELLO, apply(FULL_HELLO, {25: [1, 2], 64: "future", U64_MAX: 0})),
    # R-C1: nested maps ignore unlisted unknown keys like the top level
    ("readiness-unknown-key-4", hello(), hello({20: {1: False, 2: False, 3: [], 4: 0}})),
    ("readiness-role-unknown-key", hello({20: {1: True, 2: True, 3: [{1: "lb", 2: 1}]}}),
     hello({20: {1: True, 2: True, 3: [{1: "lb", 2: 1, 3: 0}]}})),
    ("pending-operation-unknown-key", hello({21: [op()]}), hello({21: [op(extra={4: 0})]})),
    ("resume-unknown-key", hello({22: {1: LAST_SESSION, 2: 0}}), hello({22: {1: LAST_SESSION, 2: 0, 3: 0}})),
    ("limits-unknown-key-10", hello(), hello({23: limits(over={10: 1})})),
    ("limits-unknown-key-u64-max", hello(), hello({23: limits(over={U64_MAX: "future"})})),
]


def missing(base_fn, keys, what):
    return [(f"missing-key-{k}", "Rule", base_fn({k: None})) for k in keys]


HELLO_REFUSE = [
    ("critical-unknown-25", "UnknownCriticalKey", hello({0: [25], 25: 1})),
    ("critical-unknown-absent", "UnknownCriticalKey", hello({0: [99]})),
    ("critical-unknown-after-known", "UnknownCriticalKey", hello({0: [5, 40]})),
    ("critical-lists-key-0", "UnknownCriticalKey", hello({0: [0]})),
    ("critical-not-array", "Rule", hello({0: 5})),
    ("critical-empty", "Rule", hello({0: []})),
    ("critical-unsorted", "Rule", hello({0: [12, 5]})),
    ("critical-duplicate", "Rule", hello({0: [5, 5]})),
    ("critical-text", "Rule", hello({0: ["node_id"]})),
    ("text-key", "Rule", hello({"a": 1})),
    ("negative-key", "Rule", hello({-1: 1})),
    ("not-a-map", "Rule", [1, 0]),
    ("proto-major-2", "Rule", hello({1: [2, 0]})),
    ("proto-major-0", "Rule", hello({1: [0, 9]})),
    ("proto-one-element", "Rule", hello({1: [1]})),
    ("proto-three-elements", "Rule", hello({1: [1, 0, 0]})),
    ("proto-not-array", "Rule", hello({1: 1})),
    ("features-required-15-bytes", "Rule", hello({2: bytes(15)})),
    ("features-supported-17-bytes", "Rule", hello({3: bytes(17)})),
    ("features-as-uint", "Rule", hello({2: 1})),
    ("authority-scope-cluster", "Rule", hello({4: "cluster"})),
    ("authority-scope-uppercase", "Rule", hello({4: "NODE"})),
    ("node-id-all-zero", "Rule", hello({5: bytes(16)})),
    ("node-id-15-bytes", "Rule", hello({5: NODE[:15]})),
    ("binding-id-all-zero", "Rule", hello({6: bytes(16)})),
    ("console-id-17-bytes", "Rule", hello({7: CONSOLE + b"\x01"})),
    ("binding-generation-0", "Rule", hello({8: 0})),
    ("credential-generation-0", "Rule", hello({9: 0})),
    ("delegation-revision-negative", "Rule", hello({10: -1})),
    ("key-epoch-text", "Rule", hello({11: "1"})),
    ("mode-5", "Rule", hello({12: 5})),
    ("development-epoch-0", "Rule", hello({13: 0})),
    ("process-boot-15-bytes", "Rule", hello({14: [BOOT[:15], 0]})),
    ("process-one-element", "Rule", hello({14: [BOOT]})),
    ("process-counter-text", "Rule", hello({14: [BOOT, "0"]})),
    ("loaded-core-31-bytes", "Rule", hello({15: CORE[:31]})),
    ("capabilities-digest-33-bytes", "Rule", hello({18: CAPS + b"\x00"})),
    ("readiness-key-0", "UnknownKey", hello({20: {0: [1], 1: True, 2: True, 3: []}})),
    ("readiness-text-key", "UnknownKey", hello({20: {1: True, 2: True, 3: [], "x": 0}})),
    ("readiness-missing-3", "Rule", hello({20: {1: True, 2: True}})),
    ("readiness-bool-as-uint", "Rule", hello({20: {1: 1, 2: True, 3: []}})),
    ("readiness-role-key-0", "UnknownKey", hello({20: {1: True, 2: True, 3: [{0: 0, 1: "lb", 2: 1}]}})),
    ("readiness-role-state-text", "Rule", hello({20: {1: True, 2: True, 3: [{1: "lb", 2: "ready"}]}})),
    ("readiness-role-name-bytes", "Rule", hello({20: {1: True, 2: True, 3: [{1: b"lb", 2: 1}]}})),
    ("pending-operation-id-all-zero", "Rule", hello({21: [op(bytes(16))]})),
    ("idempotency-key-15-bytes", "Rule", hello({21: [op(OP1, "k" * 15)]})),
    ("idempotency-key-129-bytes", "Rule", hello({21: [op(OP1, "k" * 129)]})),
    ("pending-operation-negative-key", "UnknownKey", hello({21: [op(extra={-1: 0})]})),
    ("pending-operation-missing-state", "Rule", hello({21: [op(extra={3: None})]})),
    ("pending-operations-not-array", "Rule", hello({21: {}})),
    ("resume-session-all-zero", "Rule", hello({22: {1: bytes(16), 2: 0}})),
    ("resume-key-0", "UnknownKey", hello({22: {0: 0, 1: LAST_SESSION, 2: 0}})),
    ("resume-null", "Rule", hello({22: Raw(b"\xf6")})),
    ("desired-state-revision-text", "Rule", hello({24: "1"})),
    ("limits-max-frame-body-0", "Rule", hello({23: limits(over={1: 0})})),
    ("limits-max-frame-body-16383", "Rule", hello({23: limits(over={1: 16383})})),
    ("limits-max-frame-body-over-hard-cap", "Rule", hello({23: limits(over={1: HARD_MAX + 1})})),
    ("limits-inline-over-64k", "Rule", hello({23: limits(over={2: 65537})})),
    ("limits-console-streams-65", "Rule", hello({23: limits(over={3: 65})})),
    ("limits-card-streams-9", "Rule", hello({23: limits(over={4: 9})})),
    ("limits-stream-window-over-4m", "Rule", hello({23: limits(over={5: (4 << 20) + 1})})),
    ("limits-session-window-over-32m", "Rule", hello({23: limits(over={6: (32 << 20) + 1})})),
    ("limits-ttl-over-900s", "Rule", hello({23: limits(over={7: 900001})})),
    ("limits-handshake-over-30s", "Rule", hello({23: limits(over={8: 30001})})),
    ("limits-goaway-over-120s", "Rule", hello({23: limits(over={9: 120001})})),
    ("limits-card-streams-0", "Rule", hello({23: limits(over={4: 0})})),
    ("limits-u64-max", "Rule", hello({23: limits(over={6: U64_MAX})})),
    ("limits-missing-9", "Rule", hello({23: limits(over={9: None})})),
    ("limits-key-0", "UnknownKey", hello({23: limits(over={0: 1})})),
    ("float-value", "Malformed", hello({17: Raw(b"\xf9\x3c\x00")})),
] + missing(hello, [k for k in range(1, 24) if k != 22], "HELLO")


def hello_noncanonical():
    good = enc(hello())
    i = good.index(enc(17) + enc(0))
    return [
        ("journal-seq-non-shortest", "Malformed", good[:i] + enc(17) + bytes([0x18, 0x00]) + good[i + 2:]),
        ("trailing-byte", "Malformed", good + b"\x00"),
        ("truncated", "Malformed", good[:-1]),
        # swap the first two entries (keys 1 and 2) so the map is out of order
        ("keys-out-of-order", "Malformed", swapped_first_two(hello())),
        ("duplicate-key", "Malformed", duplicate_first(hello())),
    ]


def entries(m: dict):
    return sorted(((enc(k), enc(v)) for k, v in m.items()), key=lambda kv: kv[0])


def swapped_first_two(m: dict) -> bytes:
    items = entries(m)
    items[0], items[1] = items[1], items[0]
    return head(5, len(items)) + b"".join(k + v for k, v in items)


def duplicate_first(m: dict) -> bytes:
    items = entries(m)
    items = [items[0]] + items
    return head(5, len(items)) + b"".join(k + v for k, v in items)


ACK_ACCEPT = [
    ("minimal", ack()),
    ("full", FULL_ACK),
    ("requires-unknown-bit-9", ack({2: fs(0, 9)})),
    ("requires-bit-127", ack({2: fs(127)})),
    ("credential-renew-now", ack({7: 1})),
    ("limits-at-hard-caps", ack({8: limits(HARD_LIMITS)})),
    ("largest-values", ack({1: [1, U64_MAX], 6: U64_MAX, 9: U64_MAX, 11: U64_MAX})),
    ("critical-known-keys", ack({0: [2, 10]})),
]

ACK_IGNORE = [
    ("unknown-key-12", ack(), ack({12: 1})),
    ("unknown-key-unlisted-with-critical", ack({0: [5]}), ack({0: [5], 99: [b"x"]})),
    # R-C1: the nested limits map ignores an unlisted unknown key like the top level
    ("limits-unknown-key-10", ack(), ack({8: limits(over={10: [1, 2]})})),
]

ACK_REFUSE = [
    ("critical-unknown-12", "UnknownCriticalKey", ack({0: [12], 12: 1})),
    ("critical-unsorted", "Rule", ack({0: [10, 2]})),
    ("proto-major-0", "Rule", ack({1: [0, 0]})),
    ("features-required-text", "Rule", ack({2: "0" * 16})),
    ("console-id-all-zero", "Rule", ack({3: bytes(16)})),
    ("console-role-2", "Rule", ack({4: 2})),
    ("session-id-all-zero", "Rule", ack({5: bytes(16)})),
    ("session-id-15-bytes", "Rule", ack({5: SESSION[:15]})),
    ("binding-generation-0", "Rule", ack({6: 0})),
    ("credential-status-3", "Rule", ack({7: 3})),
    ("limits-max-frame-body-over-hard-cap", "Rule", ack({8: limits(over={1: HARD_MAX + 1})})),
    ("limits-unknown-key-0", "UnknownKey", ack({8: limits(over={0: 1})})),
    ("heartbeat-0", "Rule", ack({9: 0})),
    ("renew-nonce-31-bytes", "Rule", ack({10: NONCE[:31]})),
    ("renew-nonce-33-bytes", "Rule", ack({10: NONCE + b"\x00"})),
    ("renew-nonce-text", "Rule", ack({10: "nonce"})),
    ("console-time-negative", "Rule", ack({11: -5})),
    ("text-key", "Rule", ack({"time": 1})),
    ("not-a-map", "Rule", [CONSOLE]),
] + missing(ack, range(1, 12), "HELLO_ACK")


def ack_noncanonical():
    good = enc(ack())
    return [
        ("trailing-byte", "Malformed", good + b"\x00"),
        ("keys-out-of-order", "Malformed", swapped_first_two(ack())),
        ("duplicate-key", "Malformed", duplicate_first(ack())),
    ]


def refusal(msg: str, label: str, cls: str, base: dict, m) -> str:
    """A refuse-patch line against the "minimal" accept vector when the body is a map of items nvstx-dcbor-v1 can
    hold, else a refuse line with the full bytes."""
    full = f"refuse {msg} {label} {cls} {enc(m).hex()}"
    if not isinstance(m, dict) or any(isinstance(v, Raw) and v.b[:1] != b"\xf6" for v in m.values()):
        return full
    parts = []
    for k in sorted(set(base) | set(m), key=enc):
        if k not in m:
            parts.append(f"{enc(k).hex()}:-")
        elif k not in base or enc(base[k]) != enc(m[k]):
            parts.append(f"{enc(k).hex()}:{enc(m[k]).hex()}")
    assert parts, label
    return f"refuse-patch {msg} {label} {cls} minimal {','.join(parts)}"


# ---- §3.11 envelopes and the §3.6.1 renew bodies (S1.9 C2a; owner rulings RN-1..RN-3, 7 November 2026)
#
# channel-request (§3.11.1) keys: 1 request_id (16-byte ID, never all-zero); 2 seq >= 1; 3 target (ID);
# 4 binding_generation >= 1; 5 credential_generation >= 1; 6 delegation_revision; 7 action_group 1..8 (§3.5.3);
# 8 op = {1 method, 2 path, ? 3 query} | {4 name}; ? 9 operation_key; ? 10 expected_revision; 11 headers;
# 12 ttl_ms 1 000..900 000; 16 body. Keys 13, 14, 15 are refused when present (Rule) and when key 0 lists them
# (UnknownCriticalKey): RN-1. channel-response (§3.11.2): 1 request_id; 2 http_status 100..599; ? 3 error; 4 headers;
# ? 5 operation_id (ID); 6 body.
# This file's rules where the seam text gives none (the seam owes these rows):
# - method codes 1 GET, 2 HEAD, 3 POST, 4 PUT, 5 PATCH, 6 DELETE;
# - path: <= 2048 bytes, starts with "/v1/", bytes 0x21..0x7e, no "?" or "#", no "." or ".." segment; query: 1..2048
#   bytes 0x21..0x7e, no "#"; name: 1..64 bytes of [a-z0-9._-]; a map holding key 4 and any of 1..3 is refused;
# - operation_key: 16..128 bytes of [A-Za-z0-9._~-] (SEAM-20 §3.16); expected_revision: non-empty, bytes 0x20..0x7e or
#   tab;
# - headers: required, an array of at most 8 [name tstr, value tstr] pairs, names on the direction's allowlist
#   (request: content-type, accept, if-none-match, nv-stx-chunk-sha256; response: etag, location,
#   idempotent-replayed, retry-after, content-type), lowercase, each at most once; values bytes 0x20..0x7e or tab;
# - body: required; {1: bstr <= 65 536}, where h'' is "no body"; a map holding key 2 or 3 (the streamed form) is refused
#   (RN-1); the whole envelope is at most 64 KiB (R-C2; the size boundary is built by ct_con_45, not a line here);
# - error (SEAM-20 ErrorStatus, proto field numbers): {1 code u32 != 0, 2 kind u32, 3 retry u32, 4 effect u32,
#   ? 5 guard tstr 1..64 visible ASCII, ? 6 retry_after_ms u32 >= 1, ? 7 {1 kind 1..9, 2 id bstr 8 | 16,
#   ? 3 part u32 >= 1, ? 4 digest bstr 32, ? 5 attempt u32 >= 1}}; keys above 7 are ignored; only with http_status >= 400.
# Renew request (RN-3): {1 binding_generation >= 1, 2 credential_generation >= 1, 3 key_epoch, 4 renew_nonce bstr 32,
# 5 pop_sig bstr 1..72}. Renew response: {1 credential_generation >= 1, 2 [+ bstr non-empty], 3 credential_not_after}.
# RN-2: operation_key = "con-renew-" + hex(SHA-256(binding_id(16) || be64(credential_generation)))[:32].
# RN-3: renew digest = SHA-256("nv-stx/con/renew/v1" || 0x00 || node_id(16) || session_id(16) || renew_nonce(32) ||
# be64(credential_generation)).
#
# Lines (envelope file):
#   accept request|response|renew-req|renew-resp <label> <expect> <hex>   decodes to <expect>, re-encodes identically
#   ignore <msg> <label> <canonical hex> <hex>                              decodes; re-encodes to <canonical hex>
#   refuse <msg> <label> <class> <hex>                                      refused with <class>
# Lines (renew file): renew-digest <node> <session> <nonce> <generation> <digest>; renew-okey <binding> <generation> <key>

ENVELOPE_OUT = os.path.join(ROOT, "crates", "nv-stx-console-proto", "tests", "vectors", "channel-envelope-con-v1.txt")
RENEW_OUT = os.path.join(ROOT, "crates", "nv-stx-identity", "tests", "vectors", "con-renew-v1.txt")

REQ_ID = id16(0x16)
TARGET = NODE
OPID = id16(0x17)
SIG = bytes([0x30, 0x44]) + hashlib.sha256(b"pop r").digest() + hashlib.sha256(b"pop s").digest()[:34]
CERT1 = bytes([0x30, 0x82, 0x01, 0x00]) + hashlib.sha256(b"leaf").digest()
CERT2 = bytes([0x30, 0x82, 0x01, 0x00]) + hashlib.sha256(b"device-management CA").digest()
STATUS = {1: 0x0017000A, 2: 3, 3: 1, 4: 0}
RECON = {1: 1, 2: id16(0x2C), 3: 2, 4: hashlib.sha256(b"artifact").digest(), 5: 3}


def renew_okey(binding: bytes, gen: int) -> str:
    return "con-renew-" + hashlib.sha256(binding + struct.pack(">Q", gen)).hexdigest()[:32]


def renew_digest(node: bytes, session: bytes, nonce: bytes, gen: int) -> bytes:
    return hashlib.sha256(b"nv-stx/con/renew/v1\x00" + node + session + nonce + struct.pack(">Q", gen)).digest()


def renew_req(over=None) -> dict:
    return apply({1: 3, 2: 2, 3: 0, 4: NONCE, 5: SIG}, over)


def renew_resp(over=None) -> dict:
    return apply({1: 3, 2: [CERT1, CERT2], 3: 1790000000}, over)


def request(over=None) -> dict:
    return apply({1: REQ_ID, 2: 1, 3: TARGET, 4: 1, 5: 1, 6: 0, 7: 1, 8: {1: 1, 2: "/v1/system/info"}, 11: [],
                  12: 30000, 16: {1: b""}}, over)


def response(over=None) -> dict:
    return apply({1: REQ_ID, 2: 200, 4: [], 6: {1: b""}}, over)


RENEW_ENVELOPE = request({2: 1, 4: 3, 5: 2, 6: 5, 7: 1, 8: {4: "con.credential.renew"}, 9: renew_okey(BINDING, 2),
                          16: {1: enc(renew_req())}})

FULL_REQUEST = request({
    2: 7, 4: 4, 5: 9, 6: 12, 7: 2, 8: {1: 3, 2: "/v1/packages", 3: "a=b&c=d"}, 9: KEY1, 10: '"rev-1"',
    11: [["content-type", "application/json"], ["accept", "application/json"], ["if-none-match", "*"],
         ["nv-stx-chunk-sha256", "ab" * 32]],
    12: 900000, 16: {1: b'{"a":1}'}})


def hx(b: bytes) -> str:
    return b.hex() if b else "-"


def opt(v) -> str:
    return "-" if v is None else str(v)


def op_expect(o: dict) -> str:
    if 4 in o:
        return f"name:{o[4]}"
    return f"{o[1]}:{o[2]}" + (f"?{o[3]}" if 3 in o else "")


def headers_expect(h) -> str:
    return ",".join(f"{n}={v}" for n, v in h) or "-"


def request_expect(m: dict) -> str:
    return ";".join([
        f"rid={m[1].hex()}", f"seq={m[2]}", f"target={m[3].hex()}", f"bg={m[4]}", f"cg={m[5]}", f"dr={m[6]}",
        f"group={m[7]}", f"op={op_expect(m[8])}", f"okey={opt(m.get(9))}", f"rev={opt(m.get(10))}",
        f"headers={headers_expect(m[11])}", f"ttl={m[12]}", f"body={hx(m[16][1])}", f"crit={crit(m)}"])


def status_expect(s) -> str:
    if s is None:
        return "-"
    r = s.get(7)
    rec = "-" if r is None else f"{r[1]}/{r[2].hex()}/{r.get(3, 0)}/{hx(r.get(4, b''))}/{r.get(5, 0)}"
    return f"{s[1]}/{s[2]}/{s[3]}/{s[4]}/{s.get(5) or '-'}/{s.get(6, 0)}/{rec}"


def response_expect(m: dict) -> str:
    return ";".join([
        f"rid={m[1].hex()}", f"status={m[2]}", f"error={status_expect(m.get(3))}", f"headers={headers_expect(m[4])}",
        f"opid={hx(m.get(5, b''))}", f"body={hx(m[6][1])}", f"crit={crit(m)}"])


def renew_req_expect(m: dict) -> str:
    return f"bg={m[1]};cg={m[2]};ke={m[3]};nonce={m[4].hex()};sig={m[5].hex()};crit={crit(m)}"


def renew_resp_expect(m: dict) -> str:
    return f"cg={m[1]};chain={','.join(c.hex() for c in m[2])};na={m[3]};crit={crit(m)}"


def req_op(o: dict) -> dict:
    return request({8: o})


REQUEST_ACCEPT = [
    ("minimal", request()),
    ("full", FULL_REQUEST),
    ("renew", RENEW_ENVELOPE),
    ("critical-known-keys", request({0: [1, 16]})),
    ("largest-values", request({2: U64_MAX, 4: U64_MAX, 5: U64_MAX, 6: U64_MAX})),
    ("ttl-min", request({12: 1000})),
    ("ttl-max", request({12: 900000})),
    ("method-head", req_op({1: 2, 2: "/v1/system/info"})),
    ("method-put", req_op({1: 4, 2: "/v1/x"})),
    ("method-patch", req_op({1: 5, 2: "/v1/x"})),
    ("method-delete", req_op({1: 6, 2: "/v1/packages/p1"})),
    # the path and query 2048/2049-byte boundaries are built by ct_con_45 from nv-stx-dcbor values, like the size cap
    ("name-64-bytes", req_op({4: "dev." + "a" * 60})),
    ("group-transfer", request({7: 8})),
    ("okey-16-bytes", request({9: "a" * 16})),
    ("okey-128-bytes", request({9: "A-._~" + "z" * 123})),
    ("headers-subset", request({11: [["accept", "a"]] + [["content-type", "b"]] + [["if-none-match", "c"]]})),
    ("binary-body", request({16: {1: bytes(range(0, 256, 17))}})),
]

REQUEST_IGNORE = [
    ("unknown-key-17", request(), request({17: 1})),
    ("unknown-key-unlisted-with-critical", request({0: [8]}), request({0: [8], 99: [b"x"]})),
    ("op-unknown-key-5", request(), request({8: {1: 1, 2: "/v1/system/info", 5: "x"}})),
    ("body-unknown-key-4", request(), request({16: {1: b"", 4: 1}})),
]

REQUEST_REFUSE = [
    ("critical-unknown-17", "UnknownCriticalKey", request({0: [17], 17: 1})),
    ("critical-lists-13", "UnknownCriticalKey", request({0: [13], 13: {1: REQ_ID, 2: "x"}})),
    ("critical-lists-14-absent", "UnknownCriticalKey", request({0: [14]})),
    ("critical-lists-15", "UnknownCriticalKey", request({0: [15], 15: {1: b"t"}})),
    ("key-13-present", "Rule", request({13: {1: REQ_ID, 2: "ops"}})),
    ("key-14-present", "Rule", request({14: {1: 1}})),
    ("key-15-present", "Rule", request({15: {1: b"t"}})),
    ("body-streamed", "Rule", request({16: {2: 10}})),
    ("body-streamed-with-sha256", "Rule", request({16: {2: 10, 3: CORE}})),
    ("body-inline-and-streamed", "Rule", request({16: {1: b"x", 2: 1}})),
    ("body-no-key-1", "Rule", request({16: {}})),
    ("body-text", "Rule", request({16: {1: "x"}})),
    ("body-key-0", "UnknownKey", request({16: {0: 1, 1: b""}})),
    ("op-path-local", "Rule", req_op({1: 1, 2: "/local/v1/x"})),
    ("op-path-v2", "Rule", req_op({1: 1, 2: "/v2/x"})),
    ("op-path-v1-bare", "Rule", req_op({1: 1, 2: "/v1"})),
    ("op-path-dot-dot", "Rule", req_op({1: 1, 2: "/v1/../local/v1/x"})),
    ("op-path-dot", "Rule", req_op({1: 1, 2: "/v1/./x"})),
    ("op-path-question-mark", "Rule", req_op({1: 1, 2: "/v1/x?y=1"})),
    ("op-path-space", "Rule", req_op({1: 1, 2: "/v1/a b"})),
    ("op-query-empty", "Rule", req_op({1: 1, 2: "/v1/x", 3: ""})),
    ("op-name-65-bytes", "Rule", req_op({4: "dev." + "a" * 61})),
    ("op-name-empty", "Rule", req_op({4: ""})),
    ("op-name-uppercase", "Rule", req_op({4: "con.Credential.renew"})),
    ("op-mixed-forms", "Rule", req_op({1: 1, 2: "/v1/x", 4: "con.credential.renew"})),
    ("op-method-0", "Rule", req_op({1: 0, 2: "/v1/x"})),
    ("op-method-7", "Rule", req_op({1: 7, 2: "/v1/x"})),
    ("op-no-path", "Rule", req_op({1: 1})),
    ("op-key-0", "UnknownKey", req_op({0: 1, 1: 1, 2: "/v1/x"})),
    ("ttl-999", "Rule", request({12: 999})),
    ("ttl-900001", "Rule", request({12: 900001})),
    ("ttl-0", "Rule", request({12: 0})),
    ("headers-9", "Rule", request({11: [["accept", "a"]] * 9})),
    ("header-not-allowlisted", "Rule", request({11: [["authorization", "Bearer x"]]})),
    ("header-response-only", "Rule", request({11: [["etag", '"e"']]})),
    ("header-uppercase", "Rule", request({11: [["Content-Type", "a"]]})),
    ("header-twice", "Rule", request({11: [["accept", "a"], ["accept", "b"]]})),
    ("header-value-crlf", "Rule", request({11: [["accept", "a\r\nx-evil: 1"]]})),
    ("header-not-a-pair", "Rule", request({11: [["accept"]]})),
    ("headers-not-array", "Rule", request({11: {1: "accept"}})),
    ("okey-15-bytes", "Rule", request({9: "a" * 15})),
    ("okey-129-bytes", "Rule", request({9: "a" * 129})),
    ("okey-slash", "Rule", request({9: "op-key/000000001"})),
    ("revision-empty", "Rule", request({10: ""})),
    ("revision-newline", "Rule", request({10: "a\nb"})),
    ("seq-0", "Rule", request({2: 0})),
    ("binding-generation-0", "Rule", request({4: 0})),
    ("credential-generation-0", "Rule", request({5: 0})),
    ("request-id-all-zero", "Rule", request({1: bytes(16)})),
    ("target-all-zero", "Rule", request({3: bytes(16)})),
    ("target-15-bytes", "Rule", request({3: TARGET[:15]})),
    ("group-0", "Rule", request({7: 0})),
    ("group-9", "Rule", request({7: 9})),
    ("text-key", "Rule", request({"seq": 1})),
    ("not-a-map", "Rule", [REQ_ID]),
] + [(f"missing-key-{k}", "Rule", request({k: None})) for k in (1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 16)]

RESPONSE_ACCEPT = [
    ("minimal", response()),
    ("full-error", response({
        2: 409, 3: apply(STATUS, {5: "g1", 6: 1500, 7: RECON}),
        4: [["etag", '"e1"'], ["location", "/v1/packages/p1"], ["idempotent-replayed", "true"], ["retry-after", "2"],
            ["content-type", "application/problem+json"]],
        5: OPID, 6: {1: b'{"type":"about:blank"}'}})),
    ("renew-ok", response({6: {1: enc(renew_resp())}})),
    ("error-minimal", response({2: 403, 3: STATUS})),
    ("reconcile-8-byte-id", response({2: 409, 3: apply(STATUS, {7: {1: 4, 2: bytes(range(1, 9))}})})),
    ("status-100", response({2: 100})),
    ("status-599", response({2: 599})),
    ("critical-known-keys", response({0: [2, 6]})),
]

RESPONSE_IGNORE = [
    ("unknown-key-7", response(), response({7: 1})),
    ("error-field-8", response({2: 500, 3: STATUS}), response({2: 500, 3: apply(STATUS, {8: [1]})})),
    ("reconcile-unknown-key-6", response({2: 409, 3: apply(STATUS, {7: RECON})}),
     response({2: 409, 3: apply(STATUS, {7: apply(RECON, {6: 1})})})),
]

RESPONSE_REFUSE = [
    ("critical-unknown-7", "UnknownCriticalKey", response({0: [7], 7: 1})),
    ("status-99", "Rule", response({2: 99})),
    ("status-600", "Rule", response({2: 600})),
    ("status-over-u16", "Rule", response({2: 70000})),
    ("error-with-200", "Rule", response({3: STATUS})),
    ("error-code-0", "Rule", response({2: 500, 3: apply(STATUS, {1: 0})})),
    ("error-code-over-u32", "Rule", response({2: 500, 3: apply(STATUS, {1: U32_MAX + 1})})),
    ("error-no-kind", "Rule", response({2: 500, 3: apply(STATUS, {2: None})})),
    ("error-guard-empty", "Rule", response({2: 500, 3: apply(STATUS, {5: ""})})),
    ("error-guard-65-bytes", "Rule", response({2: 500, 3: apply(STATUS, {5: "g" * 65})})),
    ("error-retry-after-0", "Rule", response({2: 503, 3: apply(STATUS, {6: 0})})),
    ("error-key-0", "UnknownKey", response({2: 500, 3: apply(STATUS, {0: 1})})),
    ("reconcile-kind-0", "Rule", response({2: 409, 3: apply(STATUS, {7: apply(RECON, {1: 0})})})),
    ("reconcile-kind-10", "Rule", response({2: 409, 3: apply(STATUS, {7: apply(RECON, {1: 10})})})),
    ("reconcile-id-15-bytes", "Rule", response({2: 409, 3: apply(STATUS, {7: apply(RECON, {2: bytes(range(1, 16))})})})),
    ("reconcile-digest-31-bytes", "Rule", response({2: 409, 3: apply(STATUS, {7: apply(RECON, {4: CORE[:31]})})})),
    ("reconcile-part-0", "Rule", response({2: 409, 3: apply(STATUS, {7: apply(RECON, {3: 0})})})),
    ("header-request-only", "Rule", response({4: [["accept", "a"]]})),
    ("headers-9", "Rule", response({4: [["etag", "a"]] * 9})),
    ("operation-id-all-zero", "Rule", response({5: bytes(16)})),
    ("body-streamed", "Rule", response({6: {2: 10}})),
    ("not-a-map", "Rule", [REQ_ID]),
] + [(f"missing-key-{k}", "Rule", response({k: None})) for k in (1, 2, 4, 6)]

RENEW_REQ_ACCEPT = [
    ("minimal", renew_req()),
    ("largest-values", renew_req({1: U64_MAX, 2: U64_MAX, 3: U64_MAX})),
    ("pop-sig-72-bytes", renew_req({5: bytes(range(72))})),
    ("pop-sig-1-byte", renew_req({5: b"\x30"})),
    ("critical-known-keys", renew_req({0: [4, 5]})),
]
RENEW_REQ_IGNORE = [("unknown-key-6", renew_req(), renew_req({6: "x"}))]
RENEW_REQ_REFUSE = [
    ("critical-unknown-6", "UnknownCriticalKey", renew_req({0: [6], 6: 1})),
    ("nonce-31-bytes", "Rule", renew_req({4: NONCE[:31]})),
    ("nonce-33-bytes", "Rule", renew_req({4: NONCE + b"\x00"})),
    ("nonce-text", "Rule", renew_req({4: "nonce"})),
    ("binding-generation-0", "Rule", renew_req({1: 0})),
    ("credential-generation-0", "Rule", renew_req({2: 0})),
    ("pop-sig-empty", "Rule", renew_req({5: b""})),
    ("pop-sig-73-bytes", "Rule", renew_req({5: bytes(73)})),
    ("pop-sig-text", "Rule", renew_req({5: "sig"})),
    ("key-epoch-negative", "Rule", renew_req({3: -1})),
] + [(f"missing-key-{k}", "Rule", renew_req({k: None})) for k in range(1, 6)]

RENEW_RESP_ACCEPT = [
    ("minimal", renew_resp()),
    ("leaf-only", renew_resp({2: [CERT1]})),
    ("largest-values", renew_resp({1: U64_MAX, 3: U64_MAX})),
]
RENEW_RESP_IGNORE = [("unknown-key-4", renew_resp(), renew_resp({4: 1}))]
RENEW_RESP_REFUSE = [
    ("critical-unknown-4", "UnknownCriticalKey", renew_resp({0: [4], 4: 1})),
    ("chain-empty", "Rule", renew_resp({2: []})),
    ("chain-entry-text", "Rule", renew_resp({2: ["cert"]})),
    ("chain-entry-empty", "Rule", renew_resp({2: [CERT1, b""]})),
    ("chain-not-array", "Rule", renew_resp({2: CERT1})),
    ("credential-generation-0", "Rule", renew_resp({1: 0})),
] + [(f"missing-key-{k}", "Rule", renew_resp({k: None})) for k in range(1, 4)]

ENVELOPE_SETS = [
    ("request", request, request_expect, REQUEST_ACCEPT, REQUEST_IGNORE, REQUEST_REFUSE),
    ("response", response, response_expect, RESPONSE_ACCEPT, RESPONSE_IGNORE, RESPONSE_REFUSE),
    ("renew-req", renew_req, renew_req_expect, RENEW_REQ_ACCEPT, RENEW_REQ_IGNORE, RENEW_REQ_REFUSE),
    ("renew-resp", renew_resp, renew_resp_expect, RENEW_RESP_ACCEPT, RENEW_RESP_IGNORE, RENEW_RESP_REFUSE),
]


def render_envelope() -> str:
    lines = ["# SEAM-23 §3.11 channel-request / channel-response envelopes and the §3.6.1 renew bodies (owner rulings "
             "RN-1..RN-3): generated by tools/fixture-ref/con_channel_ref.py --print-envelope"]
    for msg, base_fn, expect, acc, ign, ref in ENVELOPE_SETS:
        for label, m in acc:
            lines.append(f"accept {msg} {label} {expect(m)} {enc(m).hex()}")
        for label, canonical, m in ign:
            lines.append(f"ignore {msg} {label} {enc(canonical).hex()} {enc(m).hex()}")
        for label, cls, m in ref:
            lines.append(f"refuse {msg} {label} {cls} {enc(m).hex()}")
        good = enc(base_fn())
        trailing = good + bytes(1)
        lines.append(f"refuse {msg} trailing-byte Malformed {trailing.hex()}")
        lines.append(f"refuse {msg} keys-out-of-order Malformed {swapped_first_two(base_fn()).hex()}")
        lines.append(f"refuse {msg} duplicate-key Malformed {duplicate_first(base_fn()).hex()}")
    keys = [tuple(ln.split(" ")[:3]) for ln in lines[1:]]
    assert len(set(keys)) == len(keys), "duplicate envelope vector label"
    return "\n".join(lines) + "\n"


def render_renew() -> str:
    lines = ["# SEAM-23 §3.6.1 renew digest (RN-3) and renew operation_key (RN-2): generated by "
             "tools/fixture-ref/con_channel_ref.py --print-renew with hashlib"]
    for node, session, nonce, gen in [
        (NODE, SESSION, NONCE, 1),
        (NODE, SESSION, NONCE, 2),
        (id16(0xD7), LAST_SESSION, bytes(range(32)), U64_MAX),
        (bytes(range(1, 17)), bytes(range(17, 33)), hashlib.sha256(b"other nonce").digest(), 0x0102030405060708),
    ]:
        lines.append(f"renew-digest {node.hex()} {session.hex()} {nonce.hex()} {gen} "
                     f"{renew_digest(node, session, nonce, gen).hex()}")
    for binding, gen in [(BINDING, 1), (BINDING, 2), (bytes(range(1, 17)), U64_MAX)]:
        lines.append(f"renew-okey {binding.hex()} {gen} {renew_okey(binding, gen)}")
    return "\n".join(lines) + "\n"


# ---- the §3.15.3 desired-state receipt (CT-CON-51, card half; nv-stx3's rulings D1-D4, 9 November 2026)
#
# con.desired_state.put body (D1): {1: bstr COSE_Sign1 receipt, 2: bstr DeviceDesiredState}, the §3.9.3 body rules (key
# 0 critical-checked, unlisted unknown keys ignored); both keys required. Key 2 is hashed only, never decoded.
# Receipt payload (D2), strict: every key required, no other key (key 0 included) and nothing else is accepted:
# {1 console_id bstr 16, 2 node_id bstr 16 (never all-zero), 3 binding_generation >= 1, 4 revision >= 1, 5 issued_at_ms
# uint (informational, never checked), 6 digest bstr 32 = SHA-256(put key 2), 7 alg int (a COSE alg)}.
# COSE (D3): the SEAM-02 §3.16b COSE_Sign1 profile, external_aad "nv-stx/con/desired-state/v1"; the protected alg must
# be ES256 (-7), and so must payload key 7.
# Classes: Malformed (not the profile: shape, tag, header label, unprotected entry, a DER or wrong-length signature, or a
# payload that is not a strict receipt; the card answers ERR_MALFORMED_MESSAGE) and Signature (the signature under the
# pinned key, the protected alg, the AAD, or payload key 7 != -7; the card answers ID_KEY_POSSESSION_FAILED). The
# digest compare needs SHA-256, which the codec crate does not hold, so the `state` line pins the hash for the card.
#
# Lines (receipt file):
#   key <spki hex>                                    the receipt key's P-256 SubjectPublicKeyInfo (published test scalar)
#   state <state hex> <sha256 hex>
#   accept <label> <expect> <payload hex> <sig_structure hex> <sig hex> <cose hex>
#   refuse <label> <class> <ok tbs hex|-> <ok sig hex|-> <cose hex>
#       ok tbs / ok sig: the one Sig_structure and r || s the receipt key signed while building the object ("-" when it
#       signed none); a verifier that accepts exactly that pair stands in for the pinned key.
#   put-accept <label> <receipt hex> <state hex> <crit> <body hex>
#   put-ignore <label> <canonical hex> <hex>
#   put-refuse <label> <class> <hex>                  class as the envelope file's (Malformed, UnknownCriticalKey, Rule)

RECEIPT_OUT = os.path.join(ROOT, "crates", "nv-stx-console-proto", "tests", "vectors",
                           "desired-state-receipt-con-v1.txt")
RECEIPT_AAD = b"nv-stx/con/desired-state/v1"
RECEIPT_SCALAR = 0x0DE51DED5747E0001        # published test-only scalars; never a real key
STRANGER_SCALAR = 0x57A4E6E4000000002
P384_SCALAR = 0x384000000000000003
DS_STATE = enc({1: "nv-stx.device-desired-state.v1", 2: [{1: "pkg_a", 2: bytes(range(32))}], 3: 7})
DS_DIGEST = hashlib.sha256(DS_STATE).digest()
ES256, ES384 = -7, -35


def receipt(over=None) -> dict:
    return apply({1: CONSOLE, 2: NODE, 3: 3, 4: 7, 5: 1_793_000_000_123, 6: DS_DIGEST, 7: ES256}, over)


def receipt_sign1(payload, scalar=RECEIPT_SCALAR, p384=False, prot=None, aad=RECEIPT_AAD, tamper=None):
    """(cose bytes, (tbs, r || s) the receipt key signed or None). `payload` is a value, or Raw for verbatim bytes."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    curve, h, n = (ec.SECP384R1(), hashes.SHA384(), 48) if p384 else (ec.SECP256R1(), hashes.SHA256(), 32)
    k = ec.derive_private_key(scalar, curve)
    prot_b = enc(prot if prot is not None else {1: ES256})
    payload_b = payload.b if isinstance(payload, Raw) else enc(payload)
    tbs = enc(["Signature1", prot_b, aad, payload_b])
    der = k.sign(tbs, ec.ECDSA(h, deterministic_signing=True))
    r, s = decode_dss_signature(der)
    raw = r.to_bytes(n, "big") + s.to_bytes(n, "big")
    sig = {"der": der, "flip": raw[:-1] + bytes([raw[-1] ^ 1])}.get(tamper, raw)
    unprotected = {4: b"kid"} if tamper == "unprotected" else {}
    cose = enc([prot_b, unprotected, payload_b, sig])
    if tamper == "tagged":
        cose = bytes([0xD2]) + cose
    if tamper == "trailing":
        cose = cose + bytes(1)
    honest = scalar == RECEIPT_SCALAR and not p384
    return cose, ((tbs, raw) if honest else None)


def receipt_spki() -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    pub = ec.derive_private_key(RECEIPT_SCALAR, ec.SECP256R1()).public_key()
    return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def receipt_expect(m: dict) -> str:
    return (f"console={m[1].hex()};node={m[2].hex()};bg={m[3]};rev={m[4]};issued={m[5]};digest={m[6].hex()};"
            f"alg={m[7]}")


RECEIPT_ACCEPT = [
    ("rev-7", receipt()),
    ("rev-1-issued-0", receipt({4: 1, 5: 0})),
    ("largest-values", receipt({3: U64_MAX, 4: U64_MAX, 5: U64_MAX})),
]

# (label, class, sign1 keyword arguments); payload defaults to receipt()
RECEIPT_REFUSE = [
    ("flipped-signature", "Signature", {"tamper": "flip"}),
    ("stranger-key", "Signature", {"scalar": STRANGER_SCALAR}),
    ("es384-header", "Signature", {"p384": True, "scalar": P384_SCALAR, "prot": {1: ES384}}),
    ("payload-alg-es384", "Signature", {"payload": receipt({7: ES384})}),
    ("payload-alg-plus-7", "Signature", {"payload": receipt({7: 7})}),
    ("wrong-aad", "Signature", {"aad": b"nv-stx/con/redeem/v1"}),
    ("empty-aad", "Signature", {"aad": b""}),
    ("der-signature", "Malformed", {"tamper": "der"}),
    ("tagged", "Malformed", {"tamper": "tagged"}),
    ("trailing-byte", "Malformed", {"tamper": "trailing"}),
    ("unprotected-entry", "Malformed", {"tamper": "unprotected"}),
    ("protected-kid", "Malformed", {"prot": {1: ES256, 4: b"kid"}}),
    ("protected-no-alg", "Malformed", {"prot": {3: "application/cbor"}}),
    ("payload-unknown-key-8", "Malformed", {"payload": receipt({8: 1})}),
    ("payload-key-0", "Malformed", {"payload": receipt({0: [1]})}),
    ("payload-missing-6", "Malformed", {"payload": receipt({6: None})}),
    ("payload-missing-7", "Malformed", {"payload": receipt({7: None})}),
    ("payload-digest-31", "Malformed", {"payload": receipt({6: DS_DIGEST[:31]})}),
    ("payload-revision-0", "Malformed", {"payload": receipt({4: 0})}),
    ("payload-bg-0", "Malformed", {"payload": receipt({3: 0})}),
    ("payload-console-zero", "Malformed", {"payload": receipt({1: bytes(16)})}),
    ("payload-node-15-bytes", "Malformed", {"payload": receipt({2: NODE[:15]})}),
    ("payload-issued-negative", "Malformed", {"payload": receipt({5: -1})}),
    ("payload-alg-text", "Malformed", {"payload": receipt({7: "ES256"})}),
    ("payload-not-a-map", "Malformed", {"payload": [1, 2]}),
    ("payload-not-dcbor", "Malformed", {"payload": Raw(bytes([0xA1, 0x18, 0x01, 0x01]))}),
]


def put(over=None) -> dict:
    return apply({1: receipt_sign1(receipt())[0], 2: DS_STATE}, over)


def render_receipt() -> str:
    lines = ["# SEAM-23 §3.15.3 con.desired_state.put body and desired-state receipt (CT-CON-51, card half; nv-stx3's "
             "rulings D1-D4): generated by tools/fixture-ref/con_channel_ref.py --print-receipt (hand encoder; Python "
             "cryptography, RFC 6979 deterministic ES256; published test-only scalars)"]
    lines.append(f"key {receipt_spki().hex()}")
    lines.append(f"state {DS_STATE.hex()} {DS_DIGEST.hex()}")
    for label, m in RECEIPT_ACCEPT:
        cose, honest = receipt_sign1(m)
        assert honest is not None
        tbs, sig = honest
        lines.append(f"accept {label} {receipt_expect(m)} {enc(m).hex()} {tbs.hex()} {sig.hex()} {cose.hex()}")
    for label, cls, kw in RECEIPT_REFUSE:
        kw = dict(kw)
        cose, honest = receipt_sign1(kw.pop("payload", receipt()), **kw)
        ok_tbs, ok_sig = (hx(honest[0]), hx(honest[1])) if honest else ("-", "-")
        lines.append(f"refuse {label} {cls} {ok_tbs} {ok_sig} {cose.hex()}")
    for label, m in [("receipt-and-state", put()), ("critical-known-keys", put({0: [1, 2]})),
                     ("empty-state", put({2: b""}))]:
        lines.append(f"put-accept {label} {m[1].hex()} {hx(m[2])} {crit(m)} {enc(m).hex()}")
    lines.append(f"put-ignore unknown-key-3 {enc(put()).hex()} {enc(put({3: 1})).hex()}")
    for label, cls, raw in [
        ("critical-unknown-3", "UnknownCriticalKey", enc(put({0: [3]}))),
        ("missing-receipt", "Rule", enc(put({1: None}))),
        ("missing-state", "Rule", enc(put({2: None}))),
        ("receipt-not-bstr", "Rule", enc(put({1: "cose"}))),
        ("state-not-bstr", "Rule", enc(put({2: [1]}))),
        ("not-a-map", "Rule", enc([1, 2])),
        ("trailing-byte", "Malformed", enc(put()) + bytes(1)),
    ]:
        lines.append(f"put-refuse {label} {cls} {raw.hex()}")
    keys = [tuple(ln.split(" ")[:2]) for ln in lines[1:]]
    assert len(set(keys)) == len(keys), "duplicate receipt vector label"
    return "\n".join(lines) + "\n"


def render() -> str:
    lines = ["# SEAM-23 §3.9 nvcc/1 frame header, stream placement, §3.10.3 feature sets and the §3.10.1 HELLO / "
             "§3.10.2 HELLO_ACK bodies: generated by tools/fixture-ref/con_channel_ref.py"]
    for label, max_body, code, flags, stream, length in frame_ok_cases():
        raw = header(code, flags, stream, length)
        lines.append(f"frame-ok {label} {max_body} type={code:02x};flags={flags};stream={stream};len={length} "
                     f"{raw.hex()}")
    for label, max_body, cls, raw in frame_refuse_cases():
        assert len(raw) == 24
        lines.append(f"frame-refuse {label} {max_body} {cls} {raw.hex()}")
    for label, code, stream, sender, result in stream_cases():
        lines.append(f"stream {label} {code:02x} {stream} {sender} {result}")
    for label, req, known, unk in features_cases():
        lines.append(f"features {label} {req.hex()} {known.hex()} {unk.hex()}")
    for label, m in HELLO_ACCEPT:
        lines.append(f"accept hello {label} {hello_expect(m)} {enc(m).hex()}")
    for label, canonical, m in HELLO_IGNORE:
        lines.append(f"ignore hello {label} {enc(canonical).hex()} {enc(m).hex()}")
    for label, cls, m in HELLO_REFUSE:
        lines.append(refusal("hello", label, cls, hello(), m))
    for label, cls, raw in hello_noncanonical():
        lines.append(f"refuse hello {label} {cls} {raw.hex()}")
    for label, m in ACK_ACCEPT:
        lines.append(f"accept ack {label} {ack_expect(m)} {enc(m).hex()}")
    for label, canonical, m in ACK_IGNORE:
        lines.append(f"ignore ack {label} {enc(canonical).hex()} {enc(m).hex()}")
    for label, cls, m in ACK_REFUSE:
        lines.append(refusal("ack", label, cls, ack(), m))
    for label, cls, raw in ack_noncanonical():
        lines.append(f"refuse ack {label} {cls} {raw.hex()}")
    labels = [ln.split(" ")[1] if ln.startswith(("frame", "stream", "features")) else " ".join(ln.split(" ")[1:3])
              for ln in lines[1:]]
    kinds = [ln.split(" ")[0] for ln in lines[1:]]
    assert len(set(zip(kinds, labels))) == len(labels), "duplicate vector label"
    return "\n".join(lines) + "\n"


def check_tomls() -> list:
    """The two schema files against this file's tables, which come from the seam text."""
    problems = []
    with open(FRAME_TYPES_TOML, "rb") as f:
        ft = tomllib.load(f)
    got = [(e["code"], e["name"], e["direction"], e["stream"]) for e in ft.get("frame-type", [])]
    if got != FRAME_TYPES:
        problems.append(f"{FRAME_TYPES_TOML} differs from §3.9.2: {got}")
    if ft.get("x-nv-stx-seam") != "SEAM-23":
        problems.append(f"{FRAME_TYPES_TOML}: x-nv-stx-seam is not SEAM-23")
    with open(FEATURES_TOML, "rb") as f:
        fe = tomllib.load(f)
    got = [(e["bit"], e["name"], e["first_stage"]) for e in fe.get("feature", [])]
    if got != FEATURES:
        problems.append(f"{FEATURES_TOML} differs from §3.10.3: {got}")
    if fe.get("x-nv-stx-seam") != "SEAM-23":
        problems.append(f"{FEATURES_TOML}: x-nv-stx-seam is not SEAM-23")
    return problems


def main() -> int:
    text = render()
    outputs = [(OUT, text, "con channel vectors"), (ENVELOPE_OUT, render_envelope(), "con envelope vectors"),
               (RENEW_OUT, render_renew(), "con renew vectors"),
               (RECEIPT_OUT, render_receipt(), "con desired-state receipt vectors")]
    if "--print-receipt" in sys.argv:
        sys.stdout.write(outputs[3][1])
        return 0
    if "--print-envelope" in sys.argv:
        sys.stdout.write(outputs[1][1])
        return 0
    if "--print-renew" in sys.argv:
        sys.stdout.write(outputs[2][1])
        return 0
    if "--print" in sys.argv:
        sys.stdout.write(text)
        return 0
    if "--check" in sys.argv:
        ok = True
        for path, want, what in outputs:
            same = os.path.exists(path) and open(path).read() == want
            ok = ok and same
            print(f"{what} up to date" if same else f"{what} differ from {path}")
        problems = check_tomls()
        for p in problems:
            print(p)
        if not problems:
            print("frame-types.toml and features.toml match the seam tables")
        return 0 if ok and not problems else 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
