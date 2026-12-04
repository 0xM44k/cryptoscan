"""Summarise tests/labelled/sample.csv: how many reported lines were what.

Labels, assigned by reading the line (and the lines around it) at the pinned commit:
  U  the line runs or configures the algorithm: a call, a constructor, a value passed to an API,
     a key size, an algorithm name handed to a library
  R  the line names the algorithm but does not use it: a definition, a table or switch case,
     a type, a test title, an error message, a test vector
  F  the line is not about that algorithm

Usage: python tools/precision.py [path/to/sample.csv]
"""
import csv
import math
import os
import sys
from collections import Counter, defaultdict


def wilson(k, n, z=1.96):
    if not n:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - r) / d, (c + r) / d


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "tests", "labelled", "sample.csv")
    with open(path, newline="") as fh:
        rows = list(csv.DictReader(fh))
    for conf in ("normal", "low"):
        part = [r for r in rows if r["confidence"] == conf]
        by, total = defaultdict(Counter), Counter()
        for r in part:
            by[r["repository"]][r["label"]] += 1
            total[r["label"]] += 1
        print(f"\n{conf} confidence: {len(part)} lines")
        for repo, c in by.items():
            print(f"  {repo:28} U={c['U']:3} R={c['R']:3} F={c['F']:3}")
        n = len(part)
        if n:
            for name, k in (("use (U)", total["U"]), ("use or mention (U+R)", total["U"] + total["R"])):
                lo, hi = wilson(k, n)
                print(f"  {name}: {k}/{n} = {k / n:.1%}, 95% interval {lo:.1%} to {hi:.1%}")


if __name__ == "__main__":
    main()
