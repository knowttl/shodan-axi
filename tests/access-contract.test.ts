import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { withInvestigation } from './investigation-fixture.ts'
import { draftMutation, isMutation, mutate } from '../dist/mutations.js'
import type { Selection } from '../dist/credentials.js'

const scan = ['scan', 'submit', '192.0.2.0/31', '--allow-operation', 'OP-009', '--scan-credit-budget', '2', '--max-requests', '1']
const remove = ['alert', 'remove', 'alert-a', '--allow-operation', 'OP-015', '--accept-unknown-cost', '--query-credit-budget', '1', '--max-requests', '3']
const journal = async (path: string) => (await readFile(path, 'utf8')).trim().split('\n').map(line => JSON.parse(line) as Record<string, unknown>)

test('a definite 403 to the first write is reported as refused with nothing changed', { timeout: 30000 }, async () => {
  await withInvestigation(async ({ root, run, calls, setMode }) => {
    const log = { SHODAN_AXI_WRITE_LOG: join(root, 'writes.log') }
    const preview = await run(scan, log)
    setMode('denied')
    const result = await run([...scan, '--execute', '--confirm', preview.body.token], log)
    assert.equal(result.code, 1)
    assert.equal(result.body.status, 'REFUSED')
    assert.deepEqual(result.body.refused, { operation: 'OP-009', target: '192.0.2.0/31', status: 'refused', changed: false, upstreamStatus: 403, reason: 'denied' })
    assert.equal(calls.filter(call => call.method === 'POST').length, 1)
    assert.deepEqual((await journal(log.SHODAN_AXI_WRITE_LOG)).map(entry => [entry.phase, entry.status, entry.changed]), [['intent', undefined, undefined], ['result', 'refused', false]])
  })
})

test('a plain-text or HTML 401 or 403 is not claimed as refused and keeps the check-the-result help', { timeout: 30000 }, async () => {
  await withInvestigation(async ({ run, setMode }) => {
    for (const mode of ['write-denied-text', 'write-denied-html']) {
      setMode('normal')
      const preview = await run(remove)
      setMode(mode)
      const result = await run([...remove, '--execute', '--confirm', preview.body.token])
      assert.equal(result.body.status, 'OUTCOME_UNKNOWN', result.stdout)
      assert.equal(Object.hasOwn(result.body, 'refused'), false)
      assert.match(result.body.uncertain.recovery, /before retrying/)
      assert.doesNotMatch(result.stdout, /fake-secret/)
    }
  })
})

test('a refusal after an earlier change stays an unknown outcome', { timeout: 30000 }, async () => {
  await withInvestigation(async ({ root, run, setMode }) => {
    const path = join(root, 'import.json')
    await writeFile(path, JSON.stringify([{ name: 'Imported', filters: { ip: ['192.0.2.0/24'] }, triggers: {}, notifiers: [{ id: 'old', provider: 'email', args: { to: 'person@example.test' } }] }]), { mode: 0o600 })
    const options = ['--allow-operation', 'OP-027,OP-013,OP-023', '--accept-unknown-cost', '--query-credit-budget', '3', '--max-requests', '8']
    const preview = await run(['alert', 'import', path, ...options])
    setMode('second-write-denied')
    const result = await run(['alert', 'import', path, ...options, '--execute', '--confirm', preview.body.token])
    assert.equal(result.body.status, 'OUTCOME_UNKNOWN', result.stdout)
    assert.deepEqual(result.body.completed.map((item: { operation: string }) => item.operation), ['OP-027'])
    assert.equal(result.body.uncertain.status, 'failed')
    assert.equal(Object.hasOwn(result.body, 'refused'), false)
  })
})

test('a write that fails before it is handed to the network is reported and journaled as not sent', async () => {
  const root = await mkdtemp(join(tmpdir(), 'shodan-axi-not-sent-'))
  const saved = { state: process.env.XDG_STATE_HOME, log: process.env.SHODAN_AXI_WRITE_LOG }
  try {
    process.env.XDG_STATE_HOME = root; process.env.SHODAN_AXI_WRITE_LOG = join(root, 'writes.log')
    const flags = new Map<string, string | boolean>([['--allow-operation', 'OP-009'], ['--scan-credit-budget', '2'], ['--max-requests', '1']])
    const draft = await draftMutation(['scan', 'submit', '192.0.2.0/31'], flags)
    const selection = { name: 'broken', source: 'file', profile: { auth: 'api-key', origin: 'https://not a host', apiKey: { env: 'UNUSED' } } } as Selection
    const preview = await mutate(draft, flags, selection, 'fake-secret') as { token: string }
    const result = await mutate(draft, new Map([...flags, ['--execute', true], ['--confirm', preview.token]]), selection, 'fake-secret') as { status: string; notSent: unknown }
    assert.equal(result.status, 'NOT_SENT')
    assert.deepEqual(result.notSent, { operation: 'OP-009', target: '192.0.2.0/31', status: 'not-sent', changed: false, reason: 'The request failed before it was sent' })
    assert.deepEqual((await journal(process.env.SHODAN_AXI_WRITE_LOG)).at(-1)?.status, 'not-sent')
  } finally {
    for (const [name, value] of [['XDG_STATE_HOME', saved.state], ['SHODAN_AXI_WRITE_LOG', saved.log]] as const) if (value === undefined) delete process.env[name]; else process.env[name] = value
    await rm(root, { recursive: true, force: true })
  }
})

test('notifier arguments follow the secrets switch, and hosted runs keep them hidden unless it is set', { timeout: 60000 }, async () => {
  await withInvestigation(async ({ root, run, runHosted, config }) => {
    const args = { to: 'person@example.test', token: 'private-value' }
    const shown = async (overrides: Record<string, string>) => {
      const list = await run(['notifier', 'list'], overrides); const detail = await run(['notifier', 'get', 'notifier-a'], overrides)
      assert.equal(list.code, 0, list.stdout); assert.equal(detail.code, 0, detail.stdout)
      return [list.body.items[0].args, detail.body.args]
    }
    const plain = await run(['notifier', 'list'])
    const baseline = plain.stdout
    const notice = 'notice: Notifier arguments are hidden. The showSecrets setting shows them.\n'
    assert.equal(plain.stderr, notice)
    assert.equal((await run(['notifier', 'get', 'notifier-a'])).stderr, notice)
    assert.equal((await run(['notifier', 'list'], { SHODAN_AXI_SHOW_SECRETS: '1' })).stderr, '')
    assert.deepEqual(await shown({}), [undefined, undefined])
    assert.doesNotMatch(baseline, /private-value|person@example|REDACTED/)
    assert.deepEqual(await shown({ SHODAN_AXI_SHOW_SECRETS: '' }), [undefined, undefined])
    assert.deepEqual(await shown({ SHODAN_AXI_SHOW_SECRETS: 'false' }), [undefined, undefined])
    assert.deepEqual(await shown({ SHODAN_AXI_SHOW_SECRETS: '1' }), [args, args])
    const profile = JSON.parse(await readFile(config, 'utf8'))
    profile.profiles.selected.showSecrets = true
    const showing = join(root, 'showing.json')
    await writeFile(showing, JSON.stringify(profile), { mode: 0o600 })
    assert.deepEqual(await shown({ SHODAN_AXI_CONFIG: showing }), [args, args])
    assert.deepEqual(await shown({ SHODAN_AXI_CONFIG: showing, SHODAN_AXI_SHOW_SECRETS: '0' }), [undefined, undefined])
    const invalid = await run(['notifier', 'list'], { SHODAN_AXI_SHOW_SECRETS: 'yes' })
    assert.equal(invalid.body.error, 'CONFIG_INVALID')
    const hosted = await runHosted(['notifier', 'list'])
    assert.equal(hosted.stdout, baseline)
    assert.equal(Object.hasOwn(hosted.body.items[0], 'args'), false)
  })
})

test('every shipped command carries a read or write label and every mutation is a write', async () => {
  const { commands } = JSON.parse(await readFile(new URL('../command-inventory.json', import.meta.url), 'utf8')) as { commands: { command: string; effect?: string }[] }
  const source = await readFile(new URL('../src/cli.ts', import.meta.url), 'utf8')
  const shipped = /Commands: ([^']+)'/.exec(source)?.[1]?.split(', ') ?? []
  assert.ok(shipped.length > 50)
  const labels = new Map(commands.map(entry => [entry.command, entry.effect]))
  for (const command of shipped) assert.ok(['read', 'write', 'active', 'stream', 'local'].includes(labels.get(command) ?? ''), `${command} has no effect label`)
  for (const command of shipped) if (isMutation(command.split(' '))) assert.equal(labels.get(command), 'write', command)
})

test('a 5xx answer to a write has an unknown outcome', { timeout: 30000 }, async () => {
  await withInvestigation(async ({ run, setMode }) => {
    const preview = await run(remove)
    setMode('write-5xx')
    const result = await run([...remove, '--execute', '--confirm', preview.body.token])
    assert.equal(result.body.status, 'OUTCOME_UNKNOWN')
    assert.equal(result.body.uncertain.status, 'failed')
  })
})

test('notifier values the caller sent stay hidden when the vendor echoes them, whatever the switch says', { timeout: 30000 }, async () => {
  await withInvestigation(async ({ root, run, setMode }) => {
    const body = join(root, 'notifier.json')
    await writeFile(body, JSON.stringify({ provider: 'webhook', args: { url: 'https://hooks.example.test/caller-secret-value' } }), { mode: 0o600 })
    const options = ['--body-file', body, '--allow-operation', 'OP-027', '--accept-unknown-cost', '--query-credit-budget', '1', '--max-requests', '3']
    const preview = await run(['notifier', 'create', ...options], { SHODAN_AXI_SHOW_SECRETS: '1' })
    setMode('echo-notifier')
    const result = await run(['notifier', 'create', ...options, '--execute', '--confirm', preview.body.token], { SHODAN_AXI_SHOW_SECRETS: '1' })
    assert.equal(result.body.status, 'OUTCOME_UNKNOWN', result.stdout)
    assert.match(result.body.uncertain.vendorError.message, /HTTP 400: Invalid notifier url \[REDACTED\] in \d+xhttps:\/\/hooks\.example\.test\/caller-secret-value/)
    assert.doesNotMatch(result.stdout.replace(/\d+xhttps:\/\/hooks\.example\.test\/caller-secret-value/g, ''), /caller-secret-value/)
  })
})

test('an invalid read-only or secrets switch stops every command, also with a file profile', { timeout: 60000 }, async () => {
  await withInvestigation(async ({ run }) => {
    for (const name of ['SHODAN_AXI_READ_ONLY', 'SHODAN_AXI_SHOW_SECRETS']) for (const args of [['--help'], [], ['info'], remove]) {
      const result = await run(args, { [name]: 'maybe' })
      assert.equal(result.code, 1, `${name} ${args.join(' ')}: ${result.stdout}`)
      assert.match(result.stdout, new RegExp(name))
    }
  })
})
