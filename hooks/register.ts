import type { EngineInterface as Engine, Register } from 'claude-code'

// Tool results too small, or from tools that never echo outside data, are not scanned.
const SKIP_TOOLS = new Set([
  'TodoWrite', 'AskUserQuestion', 'Skill', 'ToolSearch',
  'EnterPlanMode', 'ExitPlanMode', 'ScheduleWakeup', 'ReportFindings',
])
const EDIT_TOOLS = new Set(['Edit', 'MultiEdit', 'Write', 'NotebookEdit'])
const MIN_CHARS = 8
const MAX_CHARS = 2 * 1024 * 1024
const MARKER = '«redacted:'

const GUIDANCE = `# Secrets during discovery

When inspecting configuration (containers, compose stacks, .env files, k8s), you need key names and wiring, not values. Use key-only forms by default; this is a substitution, not an extra step:
- .env files: \`sed 's/=.*/=«set»/' .env\` or \`grep -o '^[A-Za-z0-9_]*'\`
- container env: \`docker inspect <c> --format '{{range .Config.Env}}{{println (index (split . "=") 0)}}{{end}}'\`
- k8s secrets: \`kubectl get secret <name> -o jsonpath='{.data}' | jq 'keys'\`

The glance-redact plugin scans every tool result and replaces detected secrets with \`«redacted: N chars · rule»\`. Variable references and placeholders are left intact. The scanner is a backstop, not a licence to cat secrets. A redaction marker is not file content: never put one in an Edit or Write. If you need a real value, ask the user.

Well-known vendor and placeholder defaults (changeme, raspberry, ubnt, admin, …) are left visible with a note, and a masked value that matches a common-password list is marked "common password". When either appears in live configuration rather than an example or template, tell the user it is a weak credential.

If a secret does reach the transcript, say so plainly and recommend rotating it. Don't quote it back, write it into a file, or paste it into a command.`

type Hit = { secret: string; rule: string; isCommon?: boolean }

// Vendor, product and placeholder defaults: public knowledge, so masking them protects
// nothing. They are left visible and named in a note, so Claude can point them out.
// Case-sensitive: a UI label such as "Password" is not the default "password".
const DEFAULTS = new Set([
  'admin', 'Admin', 'ADMIN', 'administrator', 'password', 'changeme', 'change_me', 'CHANGEME',
  'changeit', 'default', 'secret', 'root', 'toor', 'guest', 'postgres', 'mysql', 'redis', 'mongo',
  'raspberry', 'dietpi', 'osmc', 'libreelec', 'openmediavault', 'ubnt', 'alpine', 'vagrant',
  'ubuntu', 'pfsense', 'opnsense', 'minioadmin', 'habopen', 'calvin', 'PASSW0RD', 'tomcat',
  's3cret', 'manager', 'cisco', '1234', '12345', '0000',
])

// Passwords people choose that sit at the top of breach lists. Still a real credential, so
// they stay masked; the marker says they are common. Compared lowercased.
const COMMON = new Set([
  '123456', '1234567', '12345678', '123456789', '1234567890', '111111', '000000', '123123', '654321',
  'password1', 'password12', 'password123', 'passw0rd', 'p@ssw0rd', 'p@ssword', 'qwerty', 'qwerty123',
  'qwertyuiop', '1qaz2wsx', 'zaq12wsx', 'asdfgh', 'asdfghjkl', 'letmein', 'welcome', 'welcome1',
  'welcome123', 'iloveyou', 'monkey', 'dragon', 'sunshine', 'princess', 'football', 'baseball',
  'superman', 'batman', 'trustno1', 'master', 'shadow', 'michael', 'abc123', 'abcd1234', 'hunter2',
  'starwars', 'admin123', 'admin1234', 'root123', 'test123', 'changeme123', 'secret123', 'default123',
])
const COMMON_SHAPES = [
  /^(?:spring|summer|autumn|fall|winter)\d{2,4}[!@#$]?$/i,
  /^(?:password|welcome|letmein|admin|changeme|qwerty)\d{1,4}[!@#$]{0,2}$/i,
]
const bare = (s: string) => s.replace(/^["'`]+|["'`]+$/g, '')
const isDefault = (s: string) => DEFAULTS.has(bare(s))
const isCommon = (s: string) => COMMON.has(bare(s).toLowerCase()) || COMMON_SHAPES.some(re => re.test(bare(s)))

// Secret-ish keys holding a default, including ones too short for the scanner (`ubnt`, `1234`).
const DEFAULT_ASSIGN =
  /\b([A-Za-z0-9_.-]*(?:password|passwd|pass|pwd|secret|credentials?|token)[A-Za-z0-9_.-]*)["'`]?[ \t]*[:=][ \t]*["'`]?([^\s"'`,;)}]+)/gi
const NOT_A_PASSWORD_KEY = /(?:by|low|high|band|all|com)pass$/i

function findDefaults(text: string): string[] {
  const found = new Set<string>()
  for (const m of text.matchAll(DEFAULT_ASSIGN)) {
    if (found.size >= 5) break
    const [, key = "", value = ""] = m
    if (!NOT_A_PASSWORD_KEY.test(key) && isDefault(value)) found.add(`${key} = ${value}`)
  }
  return [...found]
}

function defaultsNote(found: readonly string[]): string {
  return `Well-known default or placeholder password(s) left visible: ${found.join('; ')}. ` +
    `If this is live configuration rather than an example or template, point it out to the user as a risk.`
}

function stringsOf(v: unknown): string[] {
  if (typeof v === 'string') return [v]
  if (Array.isArray(v)) return v.flatMap(stringsOf)
  if (v && typeof v === 'object') return Object.values(v).flatMap(stringsOf)
  return []
}

function replaceDeep(v: unknown, hits: readonly Hit[]): unknown {
  if (typeof v === 'string') {
    let s = v
    for (const h of hits) {
      s = s.split(h.secret).join(`«redacted: ${h.secret.length} chars · ${h.rule}${h.isCommon ? ' · common password' : ''}»`)
    }
    return s
  }
  if (Array.isArray(v)) return v.map(x => replaceDeep(x, hits))
  if (v && typeof v === 'object') {
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, replaceDeep(x, hits)]))
  }
  return v
}

// Session tallies; a reload starts them over.
let total = 0
let calls = 0
let paused = false
let lastError: string | undefined
// Files whose Read came back masked; edits to them may not carry markers.
const maskedPaths = new Set<string>()

function pathOf(e: object): string | undefined {
  const { file_path, notebook_path } = e as { file_path?: unknown; notebook_path?: unknown }
  const p = file_path ?? notebook_path
  return typeof p === 'string' ? p : undefined
}

// Returns hits longest-first, or null when the scanner could not run.
async function scan($: Engine, bin: string, text: string): Promise<Hit[] | null> {
  try {
    const r = await $.process.run(
      [bin, 'stdin', '--config', `${$.plugin.root}/betterleaks.toml`,
        '--report-format', 'json', '--report-path', '-',
        '--no-banner', '--no-color', '--log-level', 'fatal'],
      { stdin: text, timeoutMs: 20_000 },
    )
    const findings = JSON.parse(r.stdout || '[]') as { Secret?: string; RuleID?: string }[]
    const seen = new Map<string, string>()
    for (const f of findings ?? []) {
      if (f.Secret && f.Secret.length >= 4 && !seen.has(f.Secret)) seen.set(f.Secret, f.RuleID ?? 'secret')
    }
    lastError = undefined
    return [...seen].map(([secret, rule]) => ({ secret, rule })).sort((a, b) => b.secret.length - a.secret.length)
  } catch (err) {
    lastError = err instanceof Error ? err.message : String(err)
    return null
  }
}

function showStatus($: Engine) {
  $.ui.status(paused ? 'secrets: paused' : total ? `secrets: ${total} redacted` : undefined)
}

export const register: Register = (on, options) => {
  const bin = String(options.betterleaks_path || 'betterleaks')
  const withholdOnError = options.on_scanner_error === 'withhold'

  on('session.start', async ($, e, next) => {
    await $.command.register({
      name: 'secrets',
      description: 'Secret redactor: show stats, or `off` / `on` to pause for this session',
    })
    return next(e)
  })

  on('command.run', { command: 'secrets' }, async ($, e) => {
    const arg = e.args.trim()
    if (arg === 'off') paused = true
    if (arg === 'on') paused = false
    showStatus($)
    return {
      text: [
        `Secret redactor ${paused ? 'PAUSED' : 'active'} (${bin}).`,
        `${total} value(s) redacted across ${calls} tool result(s) this session.`,
        lastError ? `Last scanner error: ${lastError}` : '',
      ].filter(Boolean).join('\n'),
    }
  })

  if (options.guidance !== false) {
    on('prompt.compose', async ($, e, next) => {
      const r = await next(e)
      return { sections: [...r.sections, { id: `${$.plugin.name}:guidance`, text: GUIDANCE, scope: 'session' as const }] }
    })
  }

  on('tool.call', async ($, e, next) => {
    // Keep redaction markers out of files Claude saw masked: there a marker stands in
    // for a real secret, and writing it back would destroy the value. Claude Code needs
    // a Read before any Edit or Write to an existing file, so masked Reads cover it.
    // Elsewhere (a new file, a doc that explains the marker) it is ordinary text.
    const path = pathOf(e)
    if (EDIT_TOOLS.has(e.tool) && path && maskedPaths.has(path) && JSON.stringify(e).includes(MARKER)) {
      return {
        deny: `${$.plugin.name}: ${path} was read with secrets masked, and this edit contains a ${MARKER} …» ` +
          `marker that stands in for one and is not the file's real text. Edit around it, or ask the user to make this change.`,
      }
    }

    const ran = await next(e)
    if (paused || ran.deny !== undefined || SKIP_TOOLS.has(e.tool)) return ran
    // Scan the strings themselves: JSON.stringify would escape newlines, so a value would run
    // past its line and no longer match the result it has to be masked in.
    const text = ran.text ?? stringsOf(ran.result).join('\n')
    if (!text || text.length < MIN_CHARS) return ran

    const scanned = text.length > MAX_CHARS ? null : await scan($, bin, text)
    if (scanned === null) {
      const why = lastError ?? 'output over 2 MB'
      if (withholdOnError) return { deny: `${$.plugin.name}: the secret scanner could not check this result (${why}), so it was withheld.` }
      $.ui.toast(`${$.plugin.name}: scan skipped (${why.slice(0, 60)})`)
      return { ...ran, context: [...(ran.context ?? []), `This result was NOT scanned for secrets (${why}). Treat it with care.`] }
    }

    // Defaults stay visible (and get a note); common passwords stay masked with a label.
    const defaults = findDefaults(text)
    const hits = scanned
      .filter(h => !isDefault(h.secret))
      .map(h => (isCommon(h.secret) ? { ...h, isCommon: true } : h))
    const notes = defaults.length ? [defaultsNote(defaults)] : []
    if (hits.length === 0) {
      return notes.length ? { ...ran, context: [...(ran.context ?? []), ...notes] } : ran
    }

    if (e.tool === 'Read' && path) maskedPaths.add(path)
    calls += 1
    total += hits.length
    showStatus($)
    const rules = [...new Set(hits.map(h => h.rule))].join(', ')
    const common = hits.filter(h => h.isCommon).length
    const note = `${hits.length} secret value(s) (${rules}) were masked in this result as «redacted: …». ` +
      `They exist but are hidden. Don't copy markers into files; ask the user if you need a real value.` +
      (common ? ` ${common} of them match a common-password list (marked "common password"): worth flagging to the user as weak.` : '')

    if (ran.isError) {
      return { deny: replaceDeep(ran.text ?? String(ran.result ?? ''), hits) as string }
    }

    const result = replaceDeep(ran.result, hits)
    // Backstop: if any secret survived the structured replace, withhold the whole result.
    const after = JSON.stringify(result)
    if (hits.some(h => after.includes(h.secret) || after.includes(JSON.stringify(h.secret).slice(1, -1)))) {
      return { deny: `${$.plugin.name}: a secret could not be masked in this result, so it was withheld. ${note}` }
    }
    return { result, context: [...(ran.context ?? []), note, ...notes] } as typeof ran
  }).catch(($, e, next) =>
    // The redactor itself failed: before the tool ran, let it run unscanned;
    // after, withhold the result rather than hand over something unchecked.
    next.called
      ? { deny: `${$.plugin.name}: the redactor failed on this result, so it was withheld.` }
      : next(e),
  )
}
