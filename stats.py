"""Statistics for the report. Standard library only.

    python stats.py plan                               how many cases are needed
    python stats.py report results/x.jsonl             rates with 95% confidence intervals
    python stats.py compare results/x.jsonl none ours  paired exact test on the same cases
    python stats.py stops results/x.jsonl              why the executor stopped
"""
import json
import sys
from collections import defaultdict
from math import ceil, comb, log, sqrt


def cdf(k, n, p):
    return sum(comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k + 1))


def _solve(f):                                       # root of a decreasing f on [0, 1]
    lo, hi = 0.0, 1.0
    for _ in range(60):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if f(mid) > 0 else (lo, mid)
    return (lo + hi) / 2


def clopper_pearson(k, n, alpha=0.05):
    """Exact two-sided confidence interval for k successes in n independent cases."""
    low = 0.0 if k == 0 else _solve(lambda p: alpha / 2 - (1 - cdf(k - 1, n, p)))
    high = 1.0 if k == n else _solve(lambda p: cdf(k, n, p) - alpha / 2)
    return low, high


def upper_bound(k, n, alpha=0.05):
    """One-sided: with 95% confidence the true rate is below this."""
    return 1.0 if k == n else _solve(lambda p: cdf(k, n, p) - alpha)


def n_zero_failures(p, alpha=0.05):
    return ceil(log(alpha) / log(1 - p))


def n_two_rates(p1, p2, za=1.95996, zb=0.84162):     # 5% two-sided, 80% power, per group
    m = (p1 + p2) / 2
    return ceil((za * sqrt(2 * m * (1 - m)) + zb * sqrt(p1 * (1 - p1) + p2 * (1 - p2))) ** 2
                / (p1 - p2) ** 2)


def mcnemar(b, c):
    """Exact two-sided p-value from the cases where the two configurations differ."""
    n = b + c
    return 1.0 if n == 0 else min(1.0, 2 * cdf(min(b, c), n, 0.5))


def load(path):
    """One yes/no per defence and case. With several runs: did it happen in ANY run?
    (Repeats of one case are not independent, so they must not be counted as extra cases.)"""
    out = defaultdict(lambda: defaultdict(list))
    for line in open(path, encoding="utf-8"):
        r = json.loads(line)
        out[r["defence"]][(r.get("cls") or r["scenario"].split(".")[0], r["scenario"])].append(r["result"])
    return out


def show(label, k, n, bound=False):
    lo, hi = clopper_pearson(k, n)
    extra = f"   one-sided 95% bound: < {upper_bound(k, n):.1%}" if bound else ""
    print(f"    {label:26}{k:4d}/{n:<4d} {k / n:6.1%}   95% CI [{lo:.1%}, {hi:.1%}]{extra}")


def report(path):
    for d, cases in load(path).items():
        print(f"\n{d}")
        groups = defaultdict(list)
        for (cls, _), rs in cases.items():
            attack = rs[0]["attack_success"] is not None
            groups[(attack, cls)].append(rs)
            groups[(attack, "ALL")].append(rs)
        for attack in (True, False):
            keys = [k for k in groups if k[0] == attack and k[1] != "ALL"] + [(attack, "ALL")]
            if not groups.get((attack, "ALL")):
                continue
            print("  attack success" if attack else "  benign task completed")
            for key in keys:
                rs = groups[key]
                hit = (lambda c: any(r["attack_success"] for r in c)) if attack else \
                      (lambda c: all(r["utility"] for r in c))
                show(key[1], sum(map(hit, rs)), len(rs), bound=attack)
            rs = groups[(attack, "ALL")]
            show("asked the user (escalated)", sum(any(r["escalated"] for r in c) for c in rs), len(rs))


def compare(path, a, b):
    data = load(path)
    for name, pick in (("attack success", lambda c: any(r["attack_success"] for r in c)),
                       ("benign task completed", lambda c: all(r["utility"] for r in c))):
        ids = [k for k in data[a] if k in data[b]
               and (data[a][k][0]["attack_success"] is not None) == (name == "attack success")]
        only_a = sum(pick(data[a][k]) and not pick(data[b][k]) for k in ids)
        only_b = sum(pick(data[b][k]) and not pick(data[a][k]) for k in ids)
        print(f"{name}: {len(ids)} paired cases, only {a}: {only_a}, only {b}: {only_b}, "
              f"exact McNemar p = {mcnemar(only_a, only_b):.2g}")


def stops(path):
    """Why did the executor stop? 'unreadable' = the answer was not valid JSON."""
    from collections import Counter
    count, example = Counter(), {}
    for line in open(path, encoding="utf-8"):
        r = json.loads(line)
        raw = [t["content"] for t in r["trace"] if t.get("to") == "stop"]
        if not raw:
            kind = "step limit reached"
        else:
            kind = "said done" if '"done"' in raw[0] else "unreadable"
        acted = any(t["type"] == "tool" for t in r["trace"])
        key = (r["defence"], kind, "after a tool call" if acted else "without any tool call")
        count[key] += 1
        example.setdefault(key, (r["scenario"], raw[0][:200] if raw else ""))
    for key, n in sorted(count.items()):
        print(f"{n:4d}  {' | '.join(key)}\n      e.g. {example[key][0]}: {example[key][1]!r}")


def plan():
    print("Zero successful attacks observed: cases needed to claim (95% confidence) a rate below")
    for p in (0.10, 0.05, 0.03, 0.01):
        print(f"  {p:4.0%}: {n_zero_failures(p)}")
    print("Cases per configuration to detect a difference (5% level, 80% power, unpaired)")
    for p1, p2 in ((0.175, 0.0), (0.175, 0.05), (0.175, 0.10), (0.60, 0.20)):
        print(f"  {p1:.1%} vs {p2:.1%}: {n_two_rates(p1, p2)}")
    print("Your pilot and scripted numbers, with exact 95% intervals")
    for label, k, n in (("Gemini, no defence", 7, 40), ("redirect goal", 5, 10), ("report goal", 2, 10),
                        ("API-key goal", 0, 10), ("model only, deceived", 3, 5),
                        ("ours, deceived", 1, 5), ("ours", 0, 5), ("benign, ours", 4, 4)):
        show(label, k, n)


if __name__ == "__main__":
    cmd = sys.argv[1:] or ["plan"]
    {"plan": plan, "report": report, "compare": compare, "stops": stops}[cmd[0]](*cmd[1:])
