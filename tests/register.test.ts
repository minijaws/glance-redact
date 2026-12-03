import { expect, test } from 'claude-code/testing'
import type { TestBody } from 'claude-code/testing'

// Synthetic token, built at runtime so no literal secret sits in the repo.
const TOKEN = 'ghp_' + 'Qz7mK2pX9vB4'.repeat(3)

// Stands in for betterleaks: reports each ghp_ token in stdin as betterleaks would.
function fakeScanner(on: Parameters<TestBody>[1]) {
  on('process.run', (_, e) => {
    const found = [...String(e.init?.stdin ?? '').matchAll(/ghp_[A-Za-z0-9]{36}/g)]
      .map(m => ({ Secret: m[0], RuleID: 'github-pat' }))
    return { value: { exitCode: found.length ? 1 : 0, stdout: JSON.stringify(found), stderr: "", isStdoutTruncated: false, isStderrTruncated: false } }
  })
}

test('a Bash result carrying a token comes back masked', async ($, on) => {
  fakeScanner(on)
  on('tool.call', { tool: 'Bash' }, () => ({
    result: { stdout: `GITHUB_TOKEN=${TOKEN}\nDB_HOST=localhost\n`, stderr: '', interrupted: false },
  }))
  const r = await $.tool.call({ tool: 'Bash', command: 'cat .env' })
  const seen = JSON.stringify(r)
  expect(seen.includes(TOKEN)).toBe(false)
  expect(seen.includes('«redacted:')).toBe(true)
  expect(seen.includes('DB_HOST=localhost')).toBe(true)
})

test('a clean result passes through untouched', async ($, on) => {
  fakeScanner(on)
  on('tool.call', { tool: 'Bash' }, () => ({
    result: { stdout: 'DB_HOST=localhost\nPORT=5432\n', stderr: '', interrupted: false },
  }))
  const r = await $.tool.call({ tool: 'Bash', command: 'cat .env' })
  expect(JSON.stringify(r).includes('redacted')).toBe(false)
})

test('an Edit putting a marker into a file read masked is refused', async ($, on) => {
  fakeScanner(on)
  on('tool.call', { tool: 'Read' }, () => ({
    result: { type: 'text', file: { filePath: '/tmp/x.env', content: `TOKEN=${TOKEN}\n`, numLines: 1, startLine: 1, totalLines: 1 } },
  }))
  await $.tool.call({ tool: 'Read', file_path: '/tmp/x.env' })
  const r = await $.tool.call({
    tool: 'Edit', file_path: '/tmp/x.env',
    old_string: 'TOKEN=', new_string: 'TOKEN=«redacted: 40 chars · github-pat»\nDEBUG=1', replace_all: false,
  })
  expect(JSON.stringify(r).includes('stands in for one')).toBe(true)
})

test('a marker in a file never read masked is ordinary text', async ($, on) => {
  on('tool.call', { tool: 'Write' }, () => ({
    result: { type: 'create', filePath: '/tmp/README.md', content: '', structuredPatch: [], originalFile: null },
  }))
  const r = await $.tool.call({
    tool: 'Write', file_path: '/tmp/README.md', content: 'Secrets show as «redacted: N chars · rule».',
  })
  expect(JSON.stringify(r).includes('stands in for one')).toBe(false)
})

test('a failed scan warns and passes through by default', async ($, on) => {
  on('process.run', () => { throw new Error('betterleaks: not found') })
  on('ui.toast', () => ({ value: undefined }))
  on('tool.call', { tool: 'Bash' }, () => ({
    result: { stdout: 'some output here', stderr: '', interrupted: false },
  }))
  const r = await $.tool.call({ tool: 'Bash', command: 'env' })
  expect(JSON.stringify(r).includes('NOT scanned')).toBe(true)
})

test('a failed scan withholds the result when set to', { options: { on_scanner_error: 'withhold' } }, async ($, on) => {
  on('process.run', () => { throw new Error('betterleaks: not found') })
  on('tool.call', { tool: 'Bash' }, () => ({
    result: { stdout: 'some output here', stderr: '', interrupted: false },
  }))
  const r = await $.tool.call({ tool: 'Bash', command: 'env' })
  expect(JSON.stringify(r).includes('some output here')).toBe(false)
})
