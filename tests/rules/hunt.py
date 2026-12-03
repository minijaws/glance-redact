#!/usr/bin/env python3
"""Scan a source tree with a betterleaks config and show each finding WITHOUT its value.

The code line shows the value as … ; its shape follows on the next line.
Usage: hunt.py <path> <config.toml> [--limit N] [--rule RULE_ID]

The value is replaced by its shape, so the line can be read even through a
redacting tool hook and so nothing secret-looking is echoed:
  ⟨call(…)⟩ ⟨attr.access⟩ ⟨snake_ident⟩ ⟨CONST_IDENT⟩ ⟨camelIdent⟩ ⟨word⟩
  ⟨template⟩ ⟨path⟩ ⟨url⟩ ⟨number⟩ ⟨hex⟩ ⟨b64⟩, else ⟨a+9+A+ len=N H=bits/char⟩
Writes the raw report to <path>.findings.json beside the tree for re-reading.
"""
import collections, json, math, os, re, subprocess, sys

def shape(v):
    v = v.replace('\n', '⏎')
    if '(' in v: return 'call(…)'
    if re.fullmatch(r'[A-Za-z_]\w*(?:\.\w+|\[[^\]]*\])+', v): return 'attr.access'
    if re.fullmatch(r'[a-z][a-z0-9]*(?:_[a-z0-9]+)+', v): return 'snake_ident'
    if re.fullmatch(r'[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+', v): return 'CONST_IDENT'
    if re.fullmatch(r'[a-z]+(?:[A-Z][a-z0-9]*)+', v): return 'camelIdent'
    if re.fullmatch(r'[a-z]+', v): return 'word'
    if re.search(r'\{\{|\$\{|%\(|%s|\{[a-z_]+\}|<%', v): return 'template'
    if re.fullmatch(r'(?:~|\.{1,2})?/[\w.@/-]+', v): return 'path'
    if re.match(r'[a-z]+://', v): return 'url'
    if re.fullmatch(r'[\d.]+', v): return 'number'
    if re.fullmatch(r'[0-9a-f]{16,}', v): return 'hex'
    cls = ''.join('a' if c.islower() else 'A' if c.isupper() else '9' if c.isdigit() else c for c in v)
    cls = re.sub(r'(.)\1+', r'\1+', cls)
    n = len(v); cnt = collections.Counter(v)
    h = -sum(c / n * math.log2(c / n) for c in cnt.values()) if n else 0
    if re.fullmatch(r'[A-Za-z0-9+/]{20,}={0,2}', v): return f'b64 len={n} H={h:.1f}'
    return f'{cls[:24]} len={n} H={h:.1f}'

def main():
    path, cfg = sys.argv[1], sys.argv[2]
    limit = int(sys.argv[sys.argv.index('--limit') + 1]) if '--limit' in sys.argv else 400
    only = sys.argv[sys.argv.index('--rule') + 1] if '--rule' in sys.argv else None
    out = path.rstrip('/') + '.findings.json'
    bl = os.environ.get('BL') or 'betterleaks'
    subprocess.run([bl, 'dir', path, '--config', cfg, '--report-format', 'json', '--report-path', out,
                    '--no-banner', '--no-color', '--log-level', 'fatal', '--max-target-megabytes', '2',
                    '--exit-code', '0'], check=False)
    findings = json.load(open(out)) or []
    by_rule = collections.Counter(f['RuleID'] for f in findings)
    by_shape = collections.Counter((f['RuleID'], shape(f.get('Secret', '')).split(' len=')[0]) for f in findings)
    print(f'{len(findings)} findings in {path}')
    print('by rule:', dict(by_rule.most_common()))
    print('by rule+shape (top 25):')
    for (r, s), n in by_shape.most_common(25): print(f'  {n:5}  {r:28} {s}')
    print()
    shown = 0
    for f in findings:
        if only and f['RuleID'] != only: continue
        if shown >= limit: print(f'… {len(findings) - shown} more (use --rule / --limit)'); break
        sec = f.get('Secret', '')
        try:
            line = open(f['File'], errors='replace').read().splitlines()[f['StartLine'] - 1]
        except Exception:
            line = f.get('Match', '')
        line = line.replace(sec, '…') if sec else line
        rel = os.path.relpath(f['File'], path)
        print(f"{f['RuleID']:26} {rel}:{f['StartLine']}\n    {line.strip()[:170]}\n      value shape: {shape(sec)}")
        shown += 1

main()
