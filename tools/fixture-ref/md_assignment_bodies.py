# SEAM-03 §3.6 infrastructure ServiceAssignment 0x0E (schema_id 0x0343) and TelemetryAssignment 0x11 (schema_id
# 0x0344) bodies v1 (S4.21 task 5, slice 5a): golden body fixtures laid from schemas/records/md/service-assignment.v1.proto
# and telemetry-assignment.v1.proto by hand, without a protobuf library, so the Rust codecs
# (crates/nv-stx-metadata/src/records/{service_assignment,telemetry_assignment}.rs) are held to an independent encoder.
# Names starting `ok-` must decode and re-encode byte for byte; every other name must be refused (MD_VALUE_MALFORMED).
#
#   python3 -I tools/fixture-ref/md_assignment_bodies.py --print   print each fixture's name and hex, write nothing
#   python3 -I tools/fixture-ref/md_assignment_bodies.py --write   write the fixtures
#   python3 -I tools/fixture-ref/md_assignment_bodies.py --check   fail if a committed fixture differs
import os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, "schemas/records/md/fixtures/assignment-bodies/v1")


def varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def f_varint(tag, v):
    # proto3: a zero scalar is not written
    return b"" if v == 0 else varint(tag << 3) + varint(v)


def f_bytes(tag, b):
    return b"" if len(b) == 0 else varint((tag << 3) | 2) + varint(len(b)) + b


def f_msg(tag, b):
    # a present message is written even when empty
    return varint((tag << 3) | 2) + varint(len(b)) + b


def sa(revision, state):
    return f_varint(1, revision) + f_varint(2, state)


LB_NODE, STORAGE_NODE = bytes([0x4C] * 16), bytes([0x3A] * 16)
LB_PRODUCER, WORKER_PRODUCER = bytes([0x4D] * 16), bytes([0x5E] * 16)


def producer(node, kind, index, pid):
    return f_bytes(1, node) + f_varint(2, kind) + f_varint(3, index) + f_bytes(4, pid)


def ta(generation, producers):
    return f_varint(1, generation) + b"".join(f_msg(2, p) for p in producers)


# the method-7 golden's producer: lb node 0x4C, LbRelay (1), index 7, ProducerId 0x4D
LB7 = producer(LB_NODE, 1, 7, LB_PRODUCER)
WORKER0 = producer(STORAGE_NODE, 2, 0, WORKER_PRODUCER)

FIXTURES = {
    # ServiceAssignment
    "ok-sa-active-r3.hex": sa(3, 1),
    "ok-sa-draining-r1.hex": sa(1, 2),
    "sa-revision-0.hex": sa(0, 1),
    "sa-state-absent.hex": sa(1, 0),
    "sa-state-3.hex": sa(1, 3),
    "sa-unknown-field.hex": sa(1, 1) + f_varint(3, 1),
    "sa-repeated-revision.hex": sa(1, 1) + f_varint(1, 1),
    # TelemetryAssignment
    "ok-ta-lb-index-7.hex": ta(1, [LB7]),
    "ok-ta-lb-and-worker-g4.hex": ta(4, [LB7, WORKER0]),
    "ok-ta-no-producers.hex": ta(2, []),
    "ta-generation-0.hex": ta(0, [LB7]),
    "ta-kind-0.hex": ta(1, [producer(LB_NODE, 0, 7, LB_PRODUCER)]),
    "ta-kind-3.hex": ta(1, [producer(LB_NODE, 3, 7, LB_PRODUCER)]),
    "ta-index-65536.hex": ta(1, [producer(LB_NODE, 1, 65536, LB_PRODUCER)]),
    "ta-node-zero.hex": ta(1, [producer(bytes(16), 1, 7, LB_PRODUCER)]),
    "ta-node-15-bytes.hex": ta(1, [producer(bytes([0x4C] * 15), 1, 7, LB_PRODUCER)]),
    "ta-producer-id-absent.hex": ta(1, [producer(LB_NODE, 1, 7, b"")]),
    "ta-same-node-kind-index-twice.hex": ta(1, [LB7, producer(LB_NODE, 1, 7, WORKER_PRODUCER)]),
    "ta-same-producer-id-twice.hex": ta(1, [LB7, producer(LB_NODE, 1, 8, LB_PRODUCER)]),
    "ta-unknown-producer-field.hex": ta(1, [LB7 + f_varint(5, 1)]),
}


def main(argv):
    mode = argv[1] if len(argv) > 1 else "--check"
    bad = 0
    for name, body in FIXTURES.items():
        path = os.path.join(FIX, name)
        text = body.hex() + "\n"
        if mode == "--print":
            print(name, text, end="")
            continue
        if mode == "--write":
            os.makedirs(FIX, exist_ok=True)
            with open(path, "w", encoding="ascii") as f:
                f.write(text)
        else:
            try:
                same = open(path, encoding="ascii").read() == text
            except OSError:
                same = False
            if not same:
                print(f"DIFFERS: {path}")
                bad += 1
    if mode == "--check":
        have = set(os.listdir(FIX)) if os.path.isdir(FIX) else set()
        for extra in sorted(have - set(FIXTURES)):
            print(f"UNEXPECTED: {extra}")
            bad += 1
    if mode != "--print":
        print("md_assignment_bodies:", "FAIL" if bad else "ok")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
