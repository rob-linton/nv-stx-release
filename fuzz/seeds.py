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

# SEAM-16 0.13 (CT-EXT-84): the extensions cap through the session, and body-mode seeds `[0xFF][t][body]` for the
# reader's differential oracle O5 (t: 0 HELLO, 1 INVOKE_RESULT, 2 PING, 3 SESSION_ERROR), one per decoding rule the
# reader copies from prost.
_, h16 = load(os.path.join(root, xw, "messages.v1/hello-16-extensions.hex"))
_, h17 = load(os.path.join(root, xw, "messages.v1/hello-17-extensions.hex"))
seed("ext-worker-session", "hello-at-the-extensions-cap", msgs((0, frame(H, 0, h16)), (0, frame(R, 1, deny))))
seed("ext-worker-session", "hello-over-the-extensions-cap", msgs((0, frame(H, 0, h17))))
for p in fixtures(f"{xw}/messages.v1"):
    m, b = load(p)
    t = {"Hello": 0, "InvokeResult": 1}.get(m.get("message"))
    if t is not None:
        seed("ext-worker-session", f"body-{os.path.basename(p)}", bytes([0xFF, t]) + b)
entry = lambda k, crit: (b"\xA2\x06" + bytes([3 + (4 if crit else 0)]) + b"\x0A\x01" + k
                         + (b"\x12\x02\x08\x01" if crit else b""))
rules = {
    "duplicate-key-critical-then-not": (0, hello + entry(b"k", True) + entry(b"k", False)),
    "duplicate-key-not-then-critical": (0, hello + entry(b"k", False) + entry(b"k", True)),
    "map-key-not-utf8": (0, hello + b"\xA2\x06\x03\x0A\x01\xFF"),
    "map-entry-without-key": (0, hello + b"\xA2\x06\x04\x12\x02\x08\x01"),
    "map-field-wire-type-0": (0, hello + b"\xA0\x06\x03\x0A\x01z"),
    "value-critical-then-cleared": (0, hello + b"\xA2\x06\x09\x0A\x01k\x12\x04\x08\x01\x08\x00"),
    "unknown-group": (0, hello + b"\x4B\x08\x01\x4C"),
    "group-wrong-end": (0, hello + b"\x4B\x08\x01\x54"),
    "groups-deep": (0, hello + b"\x4B" * 120 + b"\x4C" * 120),
    "field-number-0": (0, hello + b"\x00\x01"),
    "wrong-wire-type": (0, hello + b"\x08\x01"),
    "string-not-utf8": (0, hello + b"\x0A\x01\xFF"),
    "varint-10th-byte-2": (0, hello + b"\x48" + b"\xFF" * 9 + b"\x02"),
    "decision-merged": (1, b"\x0A\x08\x0A\x06\x08\x02\x12\x02ab" + b"\x0A\x04\x0A\x02\x08\x01"),
    "oneof-replaced": (1, b"\x0A\x0B\x7A\x03\x12\x01e\x0A\x04\x08\x01\x12\x00"),
    "ping-with-entries": (2, b"\x08\x07" + entry(b"a", False) + entry(b"b", False)),
    "session-error": (3, b"\x0A\x02ok\x12\x03bye"),
}
for name, (t, b) in rules.items():
    seed("ext-worker-session", f"body-{name}", bytes([0xFF, t]) + b)

# SEAM-07 CT-S3-09 (CP-021 S3 parsers). Mode byte: even = arbitrary bytes, odd = the target's generated valid half.
heads = {
    "valid-get": b"GET /b/k?list-type=2 HTTP/1.1\r\nHost: h.example\r\nx-amz-date: 20130524T000000Z\r\n\r\n",
    "valid-put-length": b"PUT /b/k HTTP/1.1\r\nHost: h.example\r\nContent-Length: 5\r\n\r\nhello",
    "incomplete": b"GET / HTTP/1.1\r\nHost: h",
    "bare-lf": b"GET / HTTP/1.1\nHost: h\n\n",
    "obs-fold": b"GET / HTTP/1.1\r\nHost: h\r\nx-a: b\r\n c\r\n\r\n",
    "no-host": b"GET / HTTP/1.1\r\n\r\n",
    "two-hosts": b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
    "cl-and-te": b"PUT / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
    "dup-cl": b"PUT / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
    "http10": b"GET / HTTP/1.0\r\nHost: h\r\n\r\n",
    "expect-other": b"PUT / HTTP/1.1\r\nHost: h\r\nExpect: 200-ok\r\n\r\n",
    "te-gzip": b"PUT / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\n\r\n",
}
for name, b in heads.items():
    seed("s3-http-head", name, b"\x00" + b)
seed("s3-http-head", "generated", b"\x01" + bytes(range(64)))

for name, b in {"plain": b"/b/key.txt", "escapes": b"/b/%41%2f%2F%7e+x", "double": b"%252F",
                "bad-1": b"%4", "bad-2": b"%zz", "trailing": b"a%", "utf8": "/b/ü%C3%BC".encode()}.items():
    seed("s3-pct-decode", name, b"\x00" + b)
seed("s3-pct-decode", "round-trip", b"\x01\x55" + bytes(range(256)))

sig = b"ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648"
chunked = b"a;chunk-signature=" + sig + b"\r\n" + b"0123456789\r\n0;chunk-signature=" + sig + b"\r\n\r\n"
seed("s3-aws-chunked", "valid-10", b"\x00" + struct.pack("<Q", 10) + b"\x05" + chunked)
seed("s3-aws-chunked", "trailing-bytes", b"\x00" + struct.pack("<Q", 10) + b"\x03" + chunked + b"x")
seed("s3-aws-chunked", "too-long-for-declared", b"\x00" + struct.pack("<Q", 4) + b"\x07" + chunked)
seed("s3-aws-chunked", "upper-sig", b"\x00" + struct.pack("<Q", 10) + b"\x02" + chunked.replace(b"ad80", b"AD80"))
seed("s3-aws-chunked", "generated", b"\x01" + bytes(range(1, 200)))

aws_auth = (b"Authorization:AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,"
            b"SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;"
            b"x-amz-decoded-content-length;x-amz-storage-class,"
            b"Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9")
head_lines = b"PUT\n/examplebucket/chunkObject.txt\n\nHost:s3.amazonaws.com\nx-amz-date:20130524T000000Z\n" + aws_auth
seed("s3-sigv4-parse-authorization", "aws-example", b"\x00" + head_lines)
seed("s3-sigv4-parse-authorization", "unsigned-nvstx-header", b"\x00" + head_lines + b"\nx-nv-stx-lock-token:t")
seed("s3-sigv4-parse-authorization", "presigned", b"\x00GET\n/b/k\nX-Amz-Algorithm=AWS4-HMAC-SHA256\nHost:h")
seed("s3-sigv4-parse-authorization", "generated", b"\x01" + bytes(range(100)))

seed("s3-sigv4-verify", "unedited", b"\x00")
seed("s3-sigv4-verify", "edit-signature", b"\x00" + bytes([5, 0, 90, 7]))
seed("s3-sigv4-verify", "edit-path", b"\x00" + bytes([1, 0, 3, 9]))
seed("s3-sigv4-verify", "arbitrary-aws-head", b"\x01" + head_lines)

# SEAM-16 CT-EXT-87 (0.22): nvpv-frame, the provider's bytes to the host (no mode byte; `[0xFF][header]` is header
# mode). The target's ProviderExpectation matches hello.hex (digest 0x07 x 32, nv-stx.test.echo.v1 major 1, at index 1),
# so the valid sequence passes the handshake and its DISPATCH_RESULT (stream 1, the host's first stream) answers the
# first dispatch. The provider sends HELLO and the host answers HELLO_ACK, so provider bytes never start with HELLO_ACK.
xp = "schemas/rpc/fixtures/ext-provider"
_, phello = load(os.path.join(root, xp, "messages.v1/hello.hex"))
_, presult = load(os.path.join(root, xp, "messages.v1/dispatch-result.hex"))

def pframe(t, stream, body):
    return b"NVPV" + bytes([1, t]) + b"\0\0" + struct.pack(">QII", stream, len(body), 0) + body

perr = bytes.fromhex("0A 12") + b"protocol_violation" + bytes.fromhex("12 04") + b"test"  # SessionError{status, detail}
PH, PR, PE = 0x01, 0x11, 0x41
for name, data in {
    "valid-hello-result": pframe(PH, 0, phello) + pframe(PR, 1, presult),
    "valid-hello-three-results": pframe(PH, 0, phello) + pframe(PR, 1, presult) + pframe(PR, 3, presult)
                                 + pframe(PR, 5, presult),
    "hello-eof": pframe(PH, 0, phello),
    "hello-session-error": pframe(PH, 0, phello) + pframe(PE, 0, perr),
    "hello-result-wrong-stream": pframe(PH, 0, phello) + pframe(PR, 3, presult),
}.items():
    seed("nvpv-frame", name, data)
for p in fixtures(f"{xp}/frame-header.v1"):
    _, b = load(p)
    seed("nvpv-frame", f"header-{os.path.basename(p)}", b)          # as the provider's first frame
    seed("nvpv-frame", f"unread-{os.path.basename(p)}", b + b"\0")  # plus a byte the host never reads (ECONNRESET)
    seed("nvpv-frame", f"oracle-{os.path.basename(p)}", b"\xff" + b)  # header mode, O4 alone

for t in sorted(counts):
    print(f"{t}: {counts[t]} seeds")
