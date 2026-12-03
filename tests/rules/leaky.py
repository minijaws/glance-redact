#!/usr/bin/env python3
"""Score betterleaks configs against Plazmaz/leaky-repo's answer key.

Usage: leaky.py <repo dir> <betterleaks binary> <config.toml> [<config.toml> ...]

Each answer-key file is piped through `betterleaks stdin` (as the plugin sees
`cat <file>` output). Counts distinct flagged lines per file against the key's
"risk" count. Prints file names and counts only, never values.
"""
import json, os, subprocess, sys

repo, bin_, cfgs = sys.argv[1], sys.argv[2], sys.argv[3:]
rows = []
for line in open(os.path.join(repo, ".leaky-meta/secrets.csv")):
    line = line.strip()
    if not line or line.startswith("#"): continue
    f, risk, info = line.split(",")[:3]
    rows.append((f, int(risk), int(info)))

def lines_flagged(cfg, path):
    data = open(path, "rb").read()
    if b"\0" in data[:8000]: return None  # binary
    p = subprocess.run([bin_, "stdin", "--config", cfg, "--report-format", "json", "--report-path", "-",
                        "--no-banner", "--no-color", "--log-level", "fatal"],
                       input=data, capture_output=True, timeout=60)
    return len({x.get("StartLine") for x in (json.loads(p.stdout or b"[]") or [])})

names = [c.rsplit('/', 1)[-1].replace('.toml', '')[:14] for c in cfgs]
print(f"{'file':44}{'risk':>5}" + "".join(f"{n:>16}" for n in names))
tot = {c: [0, 0, 0] for c in cfgs}  # flagged lines (capped at risk), files fully missed, files with risk
for f, risk, info in rows:
    path = os.path.join(repo, f)
    if not os.path.isfile(path): continue
    row = f"{f:44}{risk:>5}"
    for c in cfgs:
        n = lines_flagged(c, path)
        if n is None: row += f"{'binary':>16}"; continue
        if risk:
            tot[c][0] += min(n, risk); tot[c][2] += 1
            if n == 0: tot[c][1] += 1
        row += f"{n:>16}"
    print(row)
total_risk = sum(r for _, r, _ in rows)
for c, n in zip(cfgs, names):
    a, missed, files = tot[c]
    print(f"{n}: ~{a}/{total_risk} risk lines flagged; {missed}/{files} risky files with nothing flagged")
