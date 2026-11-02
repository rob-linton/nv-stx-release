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

for t in sorted(counts):
    print(f"{t}: {counts[t]} seeds")
