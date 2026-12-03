# glance-redact

Secret redaction for Claude Code. Every tool result (Bash, Read, Grep, MCP tools, and the tools
subagents call) is scanned with [betterleaks](https://github.com/betterleaks/betterleaks) after the
tool runs and before Claude reads it. Detected secrets are replaced in place:

```
GITHUB_TOKEN=«redacted: 40 chars · env-assignment-secret»
DB_HOST=localhost
API_URL=${API_BASE}/v1
```

Claude still sees the key names, wiring and variable references, which is what config discovery
needs. The masked text is also what gets stored in the session transcript.

## Install

At the prompt of a terminal session:

```
/plugin install glance-redact --marketplace minijaws/glance-redact
```

From a shell:

```
claude plugin install glance-redact --marketplace minijaws/glance-redact
```

In the desktop app: click + next to the prompt box, then Plugins, Add marketplace with
`minijaws/glance-redact`, then Add plugin.

### Requirement

`betterleaks` must be installed and on `PATH` (or set `betterleaks_path`). Without it, results pass
through unscanned with a warning, or are withheld if `on_scanner_error` is `withhold`.

## What it does

- **Masks after the tool runs.** There is no command whitelist and no pipe rewriting, so heredocs,
  `ssh` and shell redirection work as normal.
- **Fails closed on leftovers.** If a detected secret survives the replacement, the whole result is
  withheld. If the redactor itself errors after the tool ran, the result is withheld too.
- **Keeps markers out of masked files.** Once a Read of a file comes back masked, an Edit, MultiEdit,
  Write or NotebookEdit that would put a `«redacted: …»` marker into that file is refused, so a
  masked value can never overwrite the real one. Other files, such as docs that explain the marker,
  are not affected.
- **Adds discovery guidance.** A short system prompt section tells Claude to inspect config by key
  name (`sed 's/=.*/=«set»/' .env`, `docker inspect … Config.Env` names, `kubectl … | jq 'keys'`)
  and to say plainly, and suggest rotation, if a secret reaches the transcript anyway.
- **`/secrets`** shows how many values were masked this session. `/secrets off` and `/secrets on`
  pause and resume it for the session. The status line shows the running count.

Each scan costs roughly 80 ms per tool result.

## Options

Set in `/config` under the plugin:

| Option | Default | Meaning |
| --- | --- | --- |
| `betterleaks_path` | `betterleaks` | Name on `PATH`, or absolute path, of the scanner |
| `on_scanner_error` | `pass` | `pass`: let the result through with a warning to Claude. `withhold`: hide it |
| `guidance` | `true` | Add the key-only discovery section to the system prompt |

## Rules

`betterleaks.toml` extends betterleaks' default rules with ones tuned for compose files, Caddyfiles
and env files (including bcrypt hashes and space-delimited directives). It allowlists variable
references (`${VAR}`, `{env.VAR}`, `$VAR`) and common placeholders (`changeme`, `example`,
`<your-token>`, …) so wiring stays readable.

## Limits

- Detection is only as good as the rules: an unusual secret format can get through.
- A multi-line secret (such as a private key) is replaced by a one-line marker, so line numbers
  after it shift in a masked Read.
- Results over 2 MB are not scanned and are handled by `on_scanner_error`.
- The list of masked files starts over when the plugin reloads or a new session starts.

## License

MIT
