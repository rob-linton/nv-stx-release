# Builds a seed corpus for the fuzz targets from the committed golden fixtures (SEAM-04 CT-PF-05, SEAM-03 codecs).
# Writes only below the directory given; nothing is committed (the corpus is regenerated for every smoke run).
#   python3 -I fuzz/seeds.py <repo-root> <out-dir>
# Each seed starts with the target's mode byte (see the fuzz_targets/*.rs headers), then the fixture bytes.
import os, struct, sys

root, out = sys.argv[1], sys.argv[2]

def load(path):
    meta, data = {}, bytearray()
    with open(path) as f:
        for line in f:
            if line.startswith("# "):
                k, _, v = line[2:].rstrip("\n").partition(": ")
                if v:
                    meta[k] = v
            else:
                # space-separated byte pairs (pf fixtures) or contiguous hex (SEAM-03 publication bodies, #357); a lone
                # "-" is an empty body (ct_md_04_publication_bodies). Identical bytes for every older fixture.
                body = line.split("#")[0].strip()
                if body != "-":
                    data += bytes.fromhex("".join(body.split()))
    return meta, bytes(data)

def fixtures(rel):
    d = os.path.join(root, rel)
    return [os.path.join(d, n) for n in sorted(os.listdir(d)) if n.endswith(".hex")]

counts = {}
def seed(target, name, data):
    d = os.path.join(out, target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)
    counts[target] = counts.get(target, 0) + 1

pf = "schemas/formats/fixtures/pf"
_, trailer = load(os.path.join(root, pf, "record-trailer/v1/raw-data-chunk.hex"))
for p in fixtures(f"{pf}/record-prefix/v1"):
    m, b = load(p)
    payload = bytes.fromhex(m.get("payload", ""))
    seed("pf-record", os.path.basename(p), b"\x00" + b + payload + trailer)
for sel, sub in [(0, "pool-desc"), (1, "alloc-desc"), (2, "segment-header"), (3, "seal-block")]:
    for p in fixtures(f"{pf}/{sub}/v1"):
        seed("pf-images", f"{sub}-{os.path.basename(p)}", bytes([sel]) + load(p)[1])
for p in fixtures(f"{pf}/manifest-page/v1"):
    m, b = load(p)
    mode = 0x08 if m.get("policy") == "required" else 0x00
    seed("pf-manifest-locator", "page-" + os.path.basename(p), bytes([mode]) + b)
for p in fixtures(f"{pf}/record-locator/v1"):
    seed("pf-manifest-locator", "locator-" + os.path.basename(p), b"\x01" + load(p)[1])
for p in fixtures(f"{pf}/seal-index/v1"):
    seed("pf-manifest-locator", "seal-" + os.path.basename(p), b"\x02" + load(p)[1])

md = "schemas/records/md/fixtures"
for sub in sorted(os.listdir(os.path.join(root, md))):
    for p in fixtures(f"{md}/{sub}/v1"):
        m, b = load(p)
        if "key" in m:  # a value fixture: its key comes from the meta line
            key = bytes(int(t, 16) for t in m["key"].split())
            seed("md-key-value", f"{sub}-{os.path.basename(p)}", struct.pack(">H", len(key)) + key + b)
        else:           # a key fixture
            seed("md-key-value", f"{sub}-{os.path.basename(p)}", struct.pack(">H", len(b)) + b)

# SEAM-16 CT-EXT-19 (WP-M0-15 T1-03): ext-worker-session, worker messages `[c u8][len u24 BE][bytes]`, c 0 = the
# expected peer, 2 = another pid, 3 = no credentials. One seed per rejection class plus the valid sequences; the same
# classes, by the same names, are asserted with their errors in crates/nv-stx-extension/tests/
# ct_ext_19_session_fuzz_classes.rs. The broker offer knows feature 1, which the golden HELLO requires.
xw = "schemas/rpc/fixtures/ext-worker"
_, hello = load(os.path.join(root, xw, "messages.v1/hello.hex"))
_, deny = load(os.path.join(root, xw, "messages.v1/invoke-result-deny.hex"))
_, launch = load(os.path.join(root, xw, "messages.v1/launch.hex"))
cont = bytes.fromhex("0A04 0A02 0801")          # InvokeResult { outcome: Decision { kind: CONTINUE } }
crit = bytes.fromhex("A206 07 0A0178 12020801")  # extensions entry "x" with critical = true (tag 100)

def frame(t, stream, body, body_len=None):
    n = len(body) if body_len is None else body_len
    return b"NVWK" + bytes([1, t]) + b"\0\0" + struct.pack(">QII", stream, n, 0) + body

def msgs(*ms):
    return b"".join(bytes([c]) + struct.pack(">I", len(m))[1:] + m for c, m in ms)

H, R, PING, LAUNCH = 0x01, 0x11, 0x30, 0x03
xs = {
    "valid-hello-eof": msgs((0, frame(H, 0, hello))),
    "valid-hello-deny": msgs((0, frame(H, 0, hello)), (0, frame(R, 1, deny))),
    "valid-hello-ping-deny": msgs((0, frame(H, 0, hello)), (0, frame(PING, 0, b"")), (0, frame(R, 1, deny))),
    "valid-three-continues": msgs((0, frame(H, 0, hello)), (0, frame(R, 1, cont)), (0, frame(R, 3, cont)),
                                  (0, frame(R, 5, cont))),
    "truncated-message": msgs((0, frame(H, 0, hello[:10], body_len=len(hello)))),
    "first-frame-not-hello": msgs((0, frame(R, 1, deny))),
    "worker-sends-launch": msgs((0, frame(H, 0, hello)), (0, frame(LAUNCH, 0, launch))),
    "hello-on-stream-1": msgs((0, frame(H, 1, hello))),
    "result-on-wrong-stream": msgs((0, frame(H, 0, hello)), (0, frame(R, 3, deny))),
    "undecodable-result": msgs((0, frame(H, 0, hello)), (0, frame(R, 1, bytes.fromhex("0A7F08")))),
    "hello-critical-extension": msgs((0, frame(H, 0, hello + crit))),
    "result-critical-extension": msgs((0, frame(H, 0, hello)), (0, frame(R, 1, deny + crit))),
    "foreign-sender": msgs((2, frame(H, 0, hello))),
    "no-credentials": msgs((3, frame(H, 0, hello))),
}
for name, data in xs.items():
    seed("ext-worker-session", name, data)
# the header rejection classes, each as the worker's first message (header fixtures, with their declared body)
for p in fixtures(f"{xw}/frame-header.v1"):
    m, b = load(p)
    if len(b) >= 24:  # a header fixture holds the header (and maybe a body): pad a short declared body with zeros
        n, have = struct.unpack(">I", b[16:20])[0], len(b) - 24
        if have < n <= 65536:
            b += bytes(n - have)
    seed("ext-worker-session", f"header-{os.path.basename(p)}", msgs((0, b)))

for t in sorted(counts):
    print(f"{t}: {counts[t]} seeds")
