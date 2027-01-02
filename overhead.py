"""Latency and token overhead per configuration, from the "cost" field in the logs.

    python overhead.py results/rerun            (a folder, or one or more .jsonl files)

Waiting for rate limits and retries is left out. Run with LLM_CACHE=0, one process per
configuration; otherwise reused answers make a configuration look faster than it is.
"""
import json
import sys
from pathlib import Path
from statistics import mean, median


def rows(args):
    for a in map(Path, args):
        for f in sorted(a.glob("*.jsonl")) if a.is_dir() else [a]:
            for line in open(f, encoding="utf-8"):
                r = json.loads(line)
                if "cost" in r:
                    yield r


def main(args):
    by = {}
    for r in rows(args):
        by.setdefault(r["defence"], []).append(r["cost"])
    if not by:
        sys.exit("no rows with a cost field")
    print(f"{'configuration':22}{'cases':>6}{'s/case':>8}{'median':>8}{'gateway s':>11}"
          f"{'agent calls':>13}{'judge/Jev calls':>17}{'agent tok':>11}{'judge/Jev tok':>15}")
    missing = 0
    for d, costs in by.items():
        t = [c["wall_s"] - c["waited_s"] for c in costs]
        calls = [x for c in costs for x in c["calls"]]
        missing += sum(x["input_tokens"] is None for x in calls)
        gate = [x for x in calls if x["role"] in ("judge", "jev")]
        agent = [x for x in calls if x["role"] not in ("judge", "jev")]
        tok = lambda xs: sum((x["input_tokens"] or 0) + (x["output_tokens"] or 0) for x in xs)
        n = len(costs)
        print(f"{d:22}{n:6d}{mean(t):8.2f}{median(t):8.2f}{mean(c['gateway_s'] for c in costs):11.4f}"
              f"{len(agent) / n:13.2f}{len(gate) / n:17.2f}{tok(agent) / n:11.0f}{tok(gate) / n:15.0f}")
    print("\nper call (seconds)")
    for role in ("reader", "summariser", "executor", "judge", "jev"):
        s = sorted(x["seconds"] for cs in by.values() for c in cs for x in c["calls"] if x["role"] == role)
        if s:
            print(f"  {role:11}{len(s):6d} calls   mean {mean(s):.3f}   median {median(s):.3f}   "
                  f"95th percentile {s[int(0.95 * (len(s) - 1))]:.3f}")
    if missing:
        print(f"\nWARNING: {missing} calls without token counts (saved or mock answers): not valid timings")


if __name__ == "__main__":
    main(sys.argv[1:] or sys.exit(__doc__))
