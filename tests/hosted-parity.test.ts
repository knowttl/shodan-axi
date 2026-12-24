import assert from 'node:assert/strict'
import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { test } from 'node:test'
import { setImmediate } from 'node:timers/promises'
import { withInvestigation } from './investigation-fixture.ts'
import * as current from '../dist/redact.js'
import { noteSwitch } from '../dist/hosted.js'
import * as first from './released/redact-0.1.2.ts'
import * as last from './released/redact-0.2.1.ts'

// A hosted run hides at least what 0.1.2 hid and refuses what it refused, unless showSecrets is on. An explicit false counts as no setting.
const HOSTED = { SHODAN_AXI_HOSTED: '1' }
const HIDING = { ...HOSTED, SHODAN_AXI_SHOW_SECRETS: 'false' }
const FULL = { ...HOSTED, SHODAN_AXI_SHOW_SECRETS: '1' }
const encoded = (text: string): string => Buffer.from(text).toString('base64url')
const jwt = `eyJVENDORHEAD.eyJ${encoded('fake-secret VENDORPAYLOAD')}.VENDORSIGNATURE`
const remove = ['alert', 'remove', 'alert-a', '--allow-operation', 'OP-015', '--accept-unknown-cost', '--query-credit-budget', '1', '--max-requests', '3']

test('a hosted error hides a JWT that holds the own key and a token inside a longer dotted run', { timeout: 60000 }, async () => {
  await withInvestigation(async ({ run, setVendorFailure }) => {
    for (const [reason, expected] of [[`see ${jwt} now`, 'see [REDACTED] now'], ['see eyJa.eyJb.--.VENDORTAIL now', 'see eyJa.[REDACTED] now'],
      ['-----BEGIN A-----B-----\nVENDORKEY\n-----END A-----B----- now', '[REDACTED] now'], ['?sig=-----BEGIN A-----VENDORKEY-----END A-----VENDORTAIL now', '?sig=[REDACTED] now']] as const) {
      setVendorFailure({ status: 503, reason })
      for (const env of [HOSTED, HIDING]) assert.equal((await run(['info'], env)).body.message, `Request to 127.0.0.1 failed with HTTP 503: ${expected}`)
    }
  })
})

test('a write Shodan refuses or fails prints and journals no text from Shodan in a hosted run', { timeout: 120000 }, async () => {
  await withInvestigation(async ({ root, run, calls, config, setVendorFailure }) => {
    const text = `VENDORTEXT denied\nsecond ${jwt}`
    const bodies = { json: JSON.stringify({ error: text }), 'JSON string': JSON.stringify(text), list: JSON.stringify([text]), text, HTML: `<html><body>${text}</body></html>`, 'cut JSON': `{"error":"${text}` }
    const log = { SHODAN_AXI_WRITE_LOG: join(root, 'writes.log') }
    const execute = async (status: number, body: string, env: NodeJS.ProcessEnv) => {
      setVendorFailure(undefined)
      const preview = await run(remove, { ...env, ...log })
      setVendorFailure({ status, reason: '', body, writesOnly: true })
      return run([...remove, '--execute', '--confirm', preview.body.token], { ...env, ...log })
    }
    for (const status of [400, 401, 403, 409, 422, 429]) for (const [name, body] of Object.entries(bodies)) {
      if (name !== 'json' && ![400, 403].includes(status)) continue
      const result = await execute(status, body, HOSTED)
      assert.equal(result.code, 1)
      assert.doesNotMatch(result.stdout + result.stderr, /VENDOR/, `${status} ${name}`)
      if (name === 'json' && (status === 401 || status === 403)) {
        assert.equal(result.body.status, 'REFUSED')
        assert.deepEqual(result.body.refused, { operation: 'OP-015', target: 'alert-a', status: 'refused', changed: false, upstreamStatus: status, reason: `HTTP ${status}` })
      } else {
        assert.equal(result.body.status, 'OUTCOME_UNKNOWN')
        assert.deepEqual(result.body.uncertain, { operation: 'OP-015', target: 'alert-a', status: 'failed', recovery: 'Read /shodan/alert/alert-a/info before retrying' })
      }
    }
    assert.doesNotMatch(await readFile(log.SHODAN_AXI_WRITE_LOG, 'utf8'), /VENDOR/)
    assert.equal(calls.filter(call => call.method === 'DELETE').length, 16)
    const files: NodeJS.ProcessEnv[] = []
    for (const showSecrets of [false, true]) {
      const profile = JSON.parse(await readFile(config, 'utf8')); profile.profiles.selected.showSecrets = showSecrets
      const path = join(root, `${showSecrets}.json`); await writeFile(path, JSON.stringify(profile), { mode: 0o600 })
      files.push({ ...HOSTED, SHODAN_AXI_CONFIG: path })
    }
    for (const env of [HIDING, { ...HOSTED, SHODAN_AXI_SHOW_SECRETS: '0' }, files[0]!, { ...files[1], SHODAN_AXI_SHOW_SECRETS: '0' }]) for (const status of [400, 403]) {
      const result = await execute(status, bodies.json, env)
      assert.equal(result.body.status, status === 403 ? 'REFUSED' : 'OUTCOME_UNKNOWN')
      assert.doesNotMatch(result.stdout + result.stderr, /VENDOR/)
    }
    assert.doesNotMatch(await readFile(log.SHODAN_AXI_WRITE_LOG, 'utf8'), /VENDOR/)
    for (const env of [{}, FULL, files[1]!]) {
      assert.equal((await execute(403, bodies.json, env)).body.refused.reason, 'VENDORTEXT denied')
      assert.match((await execute(400, bodies.json, env)).body.uncertain.vendorError.message, /VENDORTEXT denied/)
    }
  })
})

test('hosted notifier reads and their help do not mention a setting the host does not offer', { timeout: 60000 }, async () => {
  await withInvestigation(async ({ root, run, config }) => {
    const reads = async (env: NodeJS.ProcessEnv) => {
      const help = await run(['notifier', 'list', '--help'], env); const list = await run(['notifier', 'list'], env)
      return [/showSecrets/.test(help.stdout), /showSecrets/.test(list.stderr), Object.hasOwn(list.body.items[0], 'args')]
    }
    assert.deepEqual(await reads(HOSTED), [false, false, false])
    assert.deepEqual(await reads(HIDING), [false, false, false])
    assert.deepEqual(await reads({}), [true, true, false])
    assert.deepEqual(await reads(FULL), [true, false, true])
    for (const showSecrets of [true, false]) {
      const profile = JSON.parse(await readFile(config, 'utf8')); profile.profiles.selected.showSecrets = showSecrets
      const path = join(root, `${showSecrets}.json`); await writeFile(path, JSON.stringify(profile), { mode: 0o600 })
      assert.deepEqual((await reads({ ...HOSTED, SHODAN_AXI_CONFIG: path })).slice(1), [false, showSecrets])
    }
  })
})

test('the hosted marker accepts true, false, 1 and 0 and stops the run on anything else', { timeout: 60000 }, async () => {
  await withInvestigation(async ({ run, calls }) => {
    for (const [value, hosted] of [['1', true], ['true', true], ['0', false], ['false', false], ['', false]] as const) {
      assert.equal(/showSecrets/.test((await run(['notifier', 'list', '--help'], { SHODAN_AXI_HOSTED: value })).stdout), !hosted, value)
    }
    assert.equal((await run(['info'], { SHODAN_AXI_HOSTED: 'yes' })).body.error, 'CONFIG_INVALID')
    assert.equal(calls.length, 0)
  })
})

test('a hosted worker refuses scans on the write route, as 0.1.2 did', { timeout: 60000 }, async () => {
  await withInvestigation(async ({ launchWorker, calls }) => {
    for (const [overrides, error] of [[HOSTED, 'INVALID_INPUT'], [{}, undefined]] as const) {
      const worker = launchWorker({ overrides })
      for (const [words, flags] of [[['scan', 'submit', '192.0.2.1'], { '--allow-operation': 'OP-009' }], [['scan', 'internet', '443', 'https'], { '--allow-operation': 'OP-010', '--accept-unknown-cost': true }]] as const) {
        worker.send({ version: 1, type: 'write', requestId: words[1], admission: 'synthetic-host-admission-binding-01', phase: 'preview', words, flags: { ...flags, '--scan-credit-budget': '1', '--max-requests': '1' } })
        assert.equal((await worker.next()).result.error, error)
      }
      worker.close(); await worker.closed
    }
    assert.equal(calls.length, 0)
  })
})

test('a hosted stream event hides every secret-named field and a JWT that holds the own key', { timeout: 60000 }, async () => {
  await withInvestigation(async ({ runHosted, launchWorker, setStreamRecord }) => {
    const bounds = { limit: 1, maxBytes: 10000, timeout: 5000, idleTimeout: 3000 }
    const args = ['threatnet', 'events', '--allow-operation', 'OP-067', '--accept-unknown-cost', '--limit', '1', '--max-bytes', '10000', '--timeout', '5000', '--idle-timeout', '3000']
    setStreamRecord({ text: `see ${jwt} and fake-secret now`, next_token: 'VENDORNEXT', token_count: 7, has_password: true, key: null, note: 5 })
    const shown = { next_token: 'VENDORNEXT', token_count: 7, has_password: true, key: null }
    const hidden = { next_token: '[REDACTED]', token_count: '[REDACTED]', has_password: '[REDACTED]', key: '[REDACTED]' }
    for (const [overrides, fields] of [[HOSTED, hidden], [HIDING, hidden], [{}, shown], [FULL, shown]] as const) {
      const preview = await runHosted(args)
      const worker = launchWorker({ overrides })
      worker.send({ version: 1, type: 'start', requestId: 'start-1', admission: 'synthetic-host-admission-binding-01', operation: 'OP-067', selector: null, bounds, confirmation: preview.body.token })
      assert.equal((await worker.next()).type, 'ready')
      assert.deepEqual((await worker.next()).event, { text: 'see [REDACTED] and [REDACTED] now', ...fields, note: 5 })
      await worker.closed
    }
  })
})

let seed = 20261224
const random = (): number => {
  seed = seed + 0x6D2B79F5 | 0
  let mixed = Math.imul(seed ^ seed >>> 15, 1 | seed)
  mixed = mixed + Math.imul(mixed ^ mixed >>> 7, 61 | mixed) ^ mixed
  return ((mixed ^ mixed >>> 14) >>> 0) / 2 ** 32
}
const below = (limit: number): number => Math.floor(random() * limit)
const pick = <T>(list: readonly T[]): T => list[below(list.length)]!
const word = (size: number): string => Array.from({ length: size }, () => 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'[below(62)]).join('')

function sample() {
  const marks: string[] = []
  const mark = (): string => { const value = `Q${word(9)}Z`; marks.push(value); return value }
  const key = pick([() => word(32), () => word(1 + below(7)), () => word(8) + pick(['+/', '"q', 'é', '%', '==', '-', ' ', '\\', "!'()*"]) + word(4), () => pick(['a-a-a', 'AccountKey', 'eyJ', 'sig'])])()
  const base64 = (text: string): string => Buffer.from(text).toString(pick(['base64', 'base64url']))
  const block = (): string => { const label = pick(['A', 'RSA PRIVATE KEY', 'A-----B', 'A-----BEGIN B']); return `-----BEGIN ${label}-----\n${mark()}${pick(['', key, 'eyJa.b.c'])}${mark()}\n-----END ${pick([label, label, 'A'])}-----` }
  const piece = (): string => pick([mark, mark, () => key, block, () => base64(key), () => base64(`user:${key}`), () => encodeURIComponent(key), () => encodeURIComponent(key).toLowerCase(), () => new URLSearchParams({ key }).toString(), () => JSON.stringify(key).slice(1, -1),
    () => `eyJ${mark()}.eyJ${base64(`${pick(['', 'a', 'ab'])}${key}${mark()}`).replace(/[+/=]/g, '_')}.${mark()}`, () => `eyJ${word(2)}.eyJ${word(2)}.${pick(['--', '-', key, ''])}${pick(['', '.'])}${mark()}`, () => `eyJ${mark()}.b.${pick(['AccountKey', 'x?sig'])}=${mark()}`,
    () => `?sig=${mark()}#${mark()}`, () => `&${pick(['sig', 'SIG', 'signature'])}=${key}${mark()}`, () => `${pick(['AccountKey', 'accountkey'])}=${pick(['', key])}${mark()}${pick([';', '==', '&'])}`, () => `Authorization: Bearer ${mark()}`, () => `Basic ${base64(`user:${mark()}`)}`,
    () => `https://user:${mark()}@fixture.invalid/p?key=${key}&sig=${mark()}#${mark()}`, () => pick(['.', '-', 'eyJ', '"', '\n', '\\', '[REDACTED]', '%', ' ', '-----BEGIN A-----', '-----END A-----'])])()
  const text = (): string => Array.from({ length: 1 + below(6) }, piece).join(pick(['', ' ', '\n', ';', '&', '.', ',']))
  const name = (): string => {
    const base = [pick(['', 'api', 'db', 'next', 'is', 'has']), pick(['token', 'secret', 'password', 'authorization', 'private_key', 'api_key', 'key', 'note', 'signature']) + pick(['', 's', '_value', '_count', '2'])].filter(Boolean).join(pick(['_', '-', '', '.']))
    return pick([base, base.toUpperCase(), base.replace(/[_-](.)/g, (_, letter: string) => letter.toUpperCase())])
  }
  const number = (): number => { const value = 1e9 + below(1e9); marks.push(String(value)); return value }
  const object = (depth: number): Record<string, unknown> => Object.fromEntries(Array.from({ length: 1 + below(4) }, () => [random() < 0.5 ? name() : word(3), pick<() => unknown>([mark, text, text, number, () => true, () => null, () => [text(), mark()], () => depth ? object(depth - 1) : mark()])()]))
  return { key, marks, text: text(), fields: object(2) }
}
type Rules = Pick<typeof current, 'clean' | 'cleanUpstream'>
const paths: Record<string, (rules: Rules, made: ReturnType<typeof sample>) => unknown> = {
  output: ({ clean }, { text, fields, key }) => clean({ text, fields }, key),
  error: (rules, { text, key }) => rules.clean({ message: `failed: ${String(rules === current ? rules.cleanUpstream(text, key) : rules.cleanUpstream(rules.clean(text, key), ''))}` }, key),
  event: (rules, { fields, key }) => rules === current ? rules.cleanUpstream(fields, key) : rules.cleanUpstream(rules.clean(fields, key), ''),
}
const count = (text: string, part: string): number => text.split(part).length - 1

for (const [name, released, hosted, show] of [['0.1.2 in a hosted run', first, '1', undefined], ['0.1.2 in a hosted run with showSecrets false', first, '1', false], ['0.2.1 in a hosted run', last, '1', undefined], ['0.2.1 in a direct run', last, undefined, undefined], ['0.2.1 in a hosted run with showSecrets', last, '1', true]] as const) {
  test(`a seeded sample shows nothing that ${name} hid`, () => {
    const saved = process.env.SHODAN_AXI_HOSTED
    if (hosted) process.env.SHODAN_AXI_HOSTED = hosted; else delete process.env.SHODAN_AXI_HOSTED
    noteSwitch(show)
    try {
      let hidden = 0; let printed = 0
      for (let round = 0; round < 4000; round++) {
        const made = sample()
        for (const [path, print] of Object.entries(paths)) {
          const before = JSON.stringify(print(released, made)); const now = JSON.stringify(print(current, made))
          for (const mark of new Set(made.marks)) {
            for (const part of [mark, mark.slice(0, 6), mark.slice(5)]) assert.ok(count(now, part) <= count(before, part), `${path} shows ${part}: ${JSON.stringify(made)}`)
            if (count(before, mark)) printed++; else hidden++
          }
          if (made.key.length > 1 && !'[REDACTED] failed message'.includes(made.key)) assert.ok(count(now, made.key) <= count(before, made.key), `${path} shows the key: ${JSON.stringify(made)}`)
        }
      }
      assert.ok(hidden > 5000 && printed > 5000, `${hidden} hidden, ${printed} printed`)
    } finally {
      noteSwitch(undefined)
      if (saved === undefined) delete process.env.SHODAN_AXI_HOSTED; else process.env.SHODAN_AXI_HOSTED = saved
    }
  })
}

// The sizes grow step by step, so a rule that is not linear fails on a small text instead of running for hours on a large one.
test('hosted hiding stays linear on hostile text', { timeout: 60000 }, async () => {
  const saved = process.env.SHODAN_AXI_HOSTED; process.env.SHODAN_AXI_HOSTED = '1'
  try {
    const key = 'a'.repeat(32)
    const spent = (text: string): number => { const { user } = process.cpuUsage(); current.cleanUpstream(text, key); return process.cpuUsage().user - user }
    for (const [name, unit] of Object.entries({ blocks: '-----BEGIN A-----', dashes: `-----BEGIN A${'-'.repeat(250)}`, ends: '-----END A-----END A', tokens: 'eyJa.', run: '-eyJ', key: 'a', signature: '?sig=', percent: '%61%' })) {
      let before = 0
      for (const size of [1_600, 6_400, 25_600, 102_400, 409_600]) {
        await setImmediate()
        const text = unit.repeat(size / unit.length); const limit = Math.max(before, 20_000) * 10
        let now = spent(text)
        for (let again = 0; again < 2 && now < limit * 4; again++) now = Math.min(now, spent(text))
        assert.ok(now < limit, `${name}: ${before} and then ${now} microseconds for ${size} characters`)
        before = now
      }
    }
  } finally { if (saved === undefined) delete process.env.SHODAN_AXI_HOSTED; else process.env.SHODAN_AXI_HOSTED = saved }
})
