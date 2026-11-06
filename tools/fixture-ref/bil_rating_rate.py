#!/usr/bin/env python3
"""Reference vectors for SEAM-25 rating-v1 `rate()` over RatingInputs (§3.16.1-§3.16.3), independent of the Rust engine:
written from the seam text with Python's fractions module, no float.

Usage: python3 -I tools/fixture-ref/bil_rating_rate.py > schemas/records/bil/fixtures/rating/v1-rate.txt

The algorithm, step by step (§3.16.2): segments cover the period; q_i = usage + corrections per (meter, interval), a
negative net interval refuses the run (`refused BIL_UNRESOLVED_GAP`, owner ruling, INV-BIL-39); an interval in a segment whose version has no component for the meter is not charged and
consumes neither the allowance nor tier position; the allowance (sum of entitlements) is consumed in interval order on
priced intervals; PerUnit prices
at one price; Graduated splits each interval across tiers (tier k covers cumulative (prev bound, bound] in base
units, bound = up_to_pricing_units x base units per pricing unit), position carried across segments; Volume takes the
index k of the first tier whose bound >= the period total (every priced quantity of the period, whatever the mode),
under the last segment whose version prices the meter Volume, and prices each Volume segment's quantity at its own
version's tier k (clamped to that version's highest tier); a meter may change mode between segments, each segment
priced in its own version's mode (owner rulings, nv-stx3, 7 November 2026);
one exact amount per (meter, segment, tier), rounded once with that segment version's line rounding; the first
segment's recurring fees; money adjustments by ID; lines ordered (kind, meter id, segment start, tier index), stable.

Line forms (space-separated):
  rcase <name> <currency>
  period <start_ms> <end_ms>
  segment <start_ms> <end_ms> <version tag 1..255> <line rounding code>
  comp <tag> <meter> per <price> | grad|vol <price>:<bound or ->[,<price>:<bound or ->...]
  fee <tag> <name> <amount>
  usage <meter> <interval_start_ms> <quantity>
  corr <meter> <interval_start_ms> <delta> <id byte>
  ent <meter> <included> <id byte>
  adj <id byte> <amount>
  line <kind 1|2|4> <meter or -> <segment start or -> <tier or -> <quantity or -> <amount>
  sums <subtotal> <adjustments total> <total>
  refused <code>   (instead of the line and sums lines: the run is refused)
  end
"""
import random
import sys
from fractions import Fraction

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from bil_rating import BASIS, EXP, IDS, fmt, price_str, round_minor  # noqa: E402  (the shared §3.6 table and rounding)

H = 3_600_000
METERS = [0x0001, 0x0010, 0x0020]


def rate(case):
    cur, segs, comps, fees, usage, corr, ents, adjs = (case[k] for k in
        ("cur", "segs", "comps", "fees", "usage", "corr", "ents", "adjs"))
    exp = EXP[cur]
    q = {}
    for m, t, n in usage:
        q[(m, t)] = q.get((m, t), 0) + n
    for m, t, d, _ in corr:
        q[(m, t)] = q.get((m, t), 0) + d
    if any(n < 0 for n in q.values()):
        return "BIL_UNRESOLVED_GAP"  # owner ruling: a negative net interval refuses the run (INV-BIL-39)
    allow = {}
    for m, n, _ in ents:
        allow[m] = allow.get(m, 0) + n

    def seg_of(t):
        return next(k for k, s in enumerate(segs) if s[0] <= t < s[1])

    lines = []
    for m in sorted({m for (tag, m) in comps}):
        basis = BASIS[m]
        left = allow.get(m, 0)
        pos = 0
        acc = {}
        kinds = [comps.get((s[2], m)) for s in segs]
        volume = any(k and k[0] == "vol" for k in kinds)
        for t in sorted(t for (mm, t) in q if mm == m):
            qi = q[(m, t)]
            seg = seg_of(t)
            comp = kinds[seg]
            if comp is None:
                continue  # owner ruling: an unpriced interval consumes neither allowance nor tier position
            take = min(qi, left)
            left -= take
            rest = qi - take
            if rest == 0:
                continue
            if comp[0] in ("per", "vol"):
                acc[(seg, 0)] = acc.get((seg, 0), 0) + rest
                pos += rest
            else:
                for k, (_, up) in enumerate(comp[1]):
                    if up is not None and pos >= up * basis:
                        continue
                    room = rest if up is None else up * basis - pos
                    part = min(rest, room)
                    acc[(seg, k)] = acc.get((seg, k), 0) + part
                    pos += part
                    rest -= part
                    if rest == 0:
                        break
        if volume and pos > 0:
            # owner rulings: k from the period's whole priced quantity under the last version pricing the meter Volume;
            # each Volume segment at its own version's tier k, clamped to its highest tier; other modes unchanged
            seg = max(k for k, c in enumerate(kinds) if c and c[0] == "vol")
            tiers = kinds[seg][1]
            k = next(k for k, (_, up) in enumerate(tiers) if up is None or pos <= up * basis)
            per = {}
            for (s, t), n in acc.items():
                key = (s, min(k, len(kinds[s][1]) - 1)) if kinds[s][0] == "vol" else (s, t)
                per[key] = per.get(key, 0) + n
            acc = per
        for (seg, k), n in sorted(acc.items()):
            comp = kinds[seg]
            value, scale = comp[1] if comp[0] == "per" else comp[1][k][0]
            amount = round_minor(Fraction(n * value, basis * 10**scale), exp, segs[seg][3])
            lines.append((1, m, segs[seg][0], k, n, amount))
    for name, amount in fees.get(segs[0][2], []):
        lines.append((2, None, segs[0][0], None, None, amount))
    for idb, amount in sorted(adjs):
        lines.append((4, None, None, None, None, amount))
    lines.sort(key=lambda l: (l[0], IDS[l[1]] if l[1] else "", l[2] if l[2] is not None else -1,
                              l[3] if l[3] is not None else -1))
    sub = sum(l[5] for l in lines if l[0] != 4)
    adj = sum(l[5] for l in lines if l[0] == 4)
    return lines, sub, adj, sub + adj


def rand_price(rng):
    scale = rng.randint(0, 8)
    return (rng.randint(0, 10 ** rng.randint(1, 6)), scale)


def rand_case(rng, name, mixed=False):
    cur = rng.choice(list(EXP))
    n = rng.randint(1, 8)
    p0 = 491_000 * H
    cuts = sorted(rng.sample(range(1, n), rng.randint(0, min(2, n - 1)))) if n > 1 else []
    bounds = [0] + cuts + [n]
    segs = [(p0 + a * H, p0 + b * H, k + 1, rng.randint(1, 4)) for k, (a, b) in enumerate(zip(bounds, bounds[1:]))]
    kind_of = {m: "mixed" if mixed else rng.choice(["vol", "other"]) for m in METERS}
    comps, fees = {}, {}
    for (_, _, tag, _) in segs:
        for m in METERS:
            if rng.random() < 0.25:
                continue
            if kind_of[m] == "vol":
                kind = "vol"
            elif kind_of[m] == "mixed":
                kind = rng.choice(["per", "grad", "vol"])
            else:
                kind = rng.choice(["per", "grad"])
            if kind == "per":
                comps[(tag, m)] = ("per", rand_price(rng))
            else:
                ups = sorted(rng.sample(range(1, 40), rng.randint(0, 3)))
                tiers = [(rand_price(rng), u) for u in ups] + [(rand_price(rng), None)]
                comps[(tag, m)] = (kind, tiers)
        if rng.random() < 0.5:
            fees[tag] = [(f"fee{j}", rng.randint(0, 10**5)) for j in range(rng.randint(1, 2))]
    scale_q = {0x0001: BASIS[0x0001] * 2, 0x0010: 25_000, 0x0020: BASIS[0x0020] * 3}
    usage = [(m, p0 + rng.randrange(n) * H, rng.randint(0, scale_q[m])) for m in METERS for _ in range(rng.randint(0, 6))]
    corr = [(m, p0 + rng.randrange(n) * H, rng.randint(-scale_q[m] // 4, scale_q[m] // 4), 1 + j)
            for j, m in enumerate(rng.choices(METERS, k=rng.randint(0, 3)))]
    ents = [(m, rng.randint(0, scale_q[m] * 2), 1 + j) for j, m in enumerate(rng.sample(METERS, rng.randint(0, 2)))]
    adjs = [(1 + j, rng.randint(-10**4, 10**4)) for j in range(rng.randint(0, 2))]
    return dict(name=name, cur=cur, p=(p0, p0 + n * H), segs=segs, comps=comps, fees=fees, usage=usage, corr=corr,
                ents=ents, adjs=adjs)


def main():
    rng = random.Random(20261107)
    print("# x-nv-stx-seam: SEAM-25")
    print("# x-nv-stx-seam-version: 1.0")
    print("# GENERATED by tools/fixture-ref/bil_rating_rate.py (independent Python reference); never edit by hand.")
    # 120 single-mode cases, then 40 whose meters change tier mode between segments (owner ruling, nv-stx3,
    # 7 November 2026), from their own seed so the first 120 stay as they were
    rng_mixed = random.Random(20261108)
    for k in range(160):
        c = rand_case(rng, f"rate-{k}") if k < 120 else rand_case(rng_mixed, f"mixed-{k - 120}", mixed=True)
        exp = EXP[c["cur"]]
        r = rate(c)
        print(f"rcase {c['name']} {c['cur']}")
        print(f"period {c['p'][0]} {c['p'][1]}")
        for s in c["segs"]:
            print(f"segment {s[0]} {s[1]} {s[2]} {s[3]}")
        for (tag, m), comp in sorted(c["comps"].items()):
            if comp[0] == "per":
                print(f"comp {tag} {m} per {price_str(*comp[1])}")
            else:
                ts = ",".join(f"{price_str(*p)}:{'-' if u is None else u}" for p, u in comp[1])
                print(f"comp {tag} {m} {comp[0]} {ts}")
        for tag, fs in sorted(c["fees"].items()):
            for name, amount in fs:
                print(f"fee {tag} {name} {fmt(amount, exp)}")
        for m, t, n in c["usage"]:
            print(f"usage {m} {t} {n}")
        for m, t, d, i in c["corr"]:
            print(f"corr {m} {t} {d} {i}")
        for m, n, i in c["ents"]:
            print(f"ent {m} {n} {i}")
        for i, a in c["adjs"]:
            print(f"adj {i} {fmt(a, exp)}")
        if isinstance(r, str):
            print(f"refused {r}")
            print("end")
            continue
        lines, sub, adj, tot = r
        for kind, m, s, t, n, a in lines:
            d = lambda v: "-" if v is None else str(v)
            print(f"line {kind} {d(m)} {d(s)} {d(t)} {d(n)} {fmt(a, exp)}")
        print(f"sums {fmt(sub, exp)} {fmt(adj, exp)} {fmt(tot, exp)}")
        print("end")


if __name__ == "__main__":
    main()
