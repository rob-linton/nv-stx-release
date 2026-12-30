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
    # Only B2 has a second post-idle observation after collection.
    rates = {"B1": "-24.6", "B2": "-23.6", "AC": "-9.4"}
    windows = {(series, state) for series in rates
               for state in ("fresh", "conditioning", "after", "idle")}
    windows.add(("B2", "gc"))
    check(len(index) == len(samples) and set(index) == windows,
          "Expected 13 distinct client windows in the published sequences")
    for (series, state), entry in index.items():
        workload = ("64", "32") if state == "conditioning" else ("1024", "1")
        check((entry["object_KiB"], entry["concurrency"]) == workload,
              f"{series} {state} has the wrong object size or concurrency")
    costs = {}
    for series, published in rates.items():
        fresh = index[series, "fresh"]
        after = index[series, "after"]
        rate = Decimal(after["warp_objects_s"]) / Decimal(fresh["warp_objects_s"])
        change = (rate - 1) * 100
        check(f"{change:.1f}" == published, f"{series} throughput differs from the paper")
        print(f"{series} throughput change   {change:+.1f}%")
        if series == "B1":
            continue  # No instrumented phase means were published for B1.
        delta = {phase: Decimal(after[phase]) - Decimal(fresh[phase])
                 for phase in ("root_mean_ms", "body_mean_ms", "publish_mean_ms")}
        total, body, publish = (delta[k] for k in
                                ("root_mean_ms", "body_mean_ms", "publish_mean_ms"))
        costs[series] = publish
        print(f"  server {total:+.3f} ms   body {body:+.3f} ms   "
              f"publish {publish:+.3f} ms   remainder {total-body-publish:+.3f} ms")
        # Differences of the fresh and after-load means in Table 1.
        expected = {"B2": ("5.594", "-0.141", "5.580"), "AC": ("1.820", "0.136", "1.533")}
        check((total, body, publish) == tuple(map(Decimal, expected[series])),
              f"{series} differs from the published breakdown")
    reduction = (1 - costs["AC"] / costs["B2"]) * 100
    check(f"{reduction:.1f}" == "72.5", "Publication penalty reduction differs from the paper")
    print(f"Reduction in publication penalty   {reduction:.1f}%")

    groups = rows("nv-stx-restarts.csv")
    names = {"deletes", "hard_stop", "fresh_delay", "filled_pause", "filled_short_delay",
             "filled_long_delay", "large_rehearsal", "multipart", "large_put"}
    check(len(groups) == len(names) and {r["series"] for r in groups} == names,
          "Expected the nine published restart groups")
    check(all(int(value) >= 0 for r in groups for k, value in r.items() if k != "series"),
          "Restart counts cannot be negative")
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
