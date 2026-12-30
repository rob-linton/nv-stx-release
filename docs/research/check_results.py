"""Recalculate the paper's published aggregates using only the two adjacent CSV files."""
import csv
from decimal import Decimal
from pathlib import Path


def rows(name):
    with Path(__file__).with_name(name).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def check(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    samples = rows("nv-stx-put.csv")
    index = {(r["series"], r["state"]): r for r in samples}
    check(len(index) == len(samples) == 13, "Expected 13 distinct client windows")
    costs = {}
    for series in ("B1", "B2", "AC"):
        fresh = index[series, "fresh"]
        after = index[series, "after"]
        for entry in (fresh, after):
            check((entry["object_KiB"], entry["concurrency"]) == ("1024", "1"),
                  "The comparison requires a single stream of 1 MiB PUTs")
        rate = Decimal(after["warp_objects_s"]) / Decimal(fresh["warp_objects_s"])
        print(f"{series} throughput change   {(rate - 1) * 100:+.1f}%")
        if series == "B1":
            continue  # No instrumented phase means were published for B1.
        delta = {phase: Decimal(after[phase]) - Decimal(fresh[phase])
                 for phase in ("root_mean_ms", "body_mean_ms", "publish_mean_ms")}
        total, body, publish = (delta[k] for k in
                                ("root_mean_ms", "body_mean_ms", "publish_mean_ms"))
        costs[series] = publish
        print(f"  server {total:+.3f} ms   body {body:+.3f} ms   "
              f"publish {publish:+.3f} ms   remainder {total-body-publish:+.3f} ms")
        if series == "B2":
            check((total, body, publish) == tuple(map(Decimal, ("5.594", "-0.141", "5.580"))),
                  "B2 differs from the published breakdown")
    reduction = (1 - costs["AC"] / costs["B2"]) * 100
    check(costs["AC"] == Decimal("1.533"), "AC publication delta changed")
    print(f"Reduction in publication penalty   {reduction:.1f}%")

    groups = rows("nv-stx-restarts.csv")
    check(len(groups) == len({r["series"] for r in groups}) == 9, "Expected nine groups")
    totals = {k: sum(int(r[k]) for r in groups) for k in groups[0] if k != "series"}
    expected = {"restarts": 53, "puts": 11376, "multipart_completions": 150, "deletes": 1635,
                "any_failed_key": 0, "http_503": 40, "segments_scanned": 0,
                "final_unanswered_write_match": 7}
    for key, value in expected.items():
        check(totals[key] == value, f"Check {key} against the restart table")
        print(f"{key:32} {totals[key]:>6,}")
    print("These aggregates cannot measure replay cost with outstanding publications.")


if __name__ == "__main__":
    main()
