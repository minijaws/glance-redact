# Rule regression suite

Checks for `betterleaks.toml`. Run them after any rule change; each takes the betterleaks
binary and one or more configs, so an old and a new rule set can be compared side by side.
None of them print secret values: findings are shown by rule, count and value *shape*.

| Script | What it checks | Current result |
| --- | --- | --- |
| `synthetic.py <bl> <cfg>...` | 33 discovery snippets carrying random synthetic secrets (env, compose, docker inspect, JSON, k8s, PEM, AWS, WireGuard, HA, age, netrc, pgpass, …) must be **fully** masked; 23 look-alikes (`${VAR}`, `«set»`, paths, secret *names*, prose) must not be flagged | 33/33, 0/23 |
| `leaky.py <leaky-repo> <bl> <cfg>...` | [Plazmaz/leaky-repo](https://github.com/Plazmaz/leaky-repo) answer key: risk lines flagged per file | ~78/96 |
| `probe.py <bl> <cfg>...` | Secrets placed where code-shaped allowlists could release them, plus code that must stay readable | see output |
| `hunt.py <tree> <cfg> [--rule ID]` | Lists a tree's findings with the value replaced by its shape (`call(…)`, `snake_ident`, `b64 len=44 H=5.6`, …), for triaging false positives | — |
| `corpus.sh <workdir> <cfg>...` | Finding counts over 14 real repos (Python, JS/TS, Go, helm, compose, Home Assistant) | v5 rules: 2,575 (shipped 1.0 rules: 8,578) |

`BL` (for `hunt.py` and `corpus.sh`) names the betterleaks binary. Clone leaky-repo into its own
directory first. Cloned code is only scanned, never built or run.

Betterleaks uses RE2: no lookahead or backreferences. A config that fails to load makes the
scanner report nothing, which `synthetic.py` shows as 0/33, so check that score first.
