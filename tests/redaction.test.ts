import assert from 'node:assert/strict'
import { test } from 'node:test'
import { clean, cleanUpstream, clip, hideWords, keyForms } from '../dist/redact.js'

const key = 'Synthetic+Key/Value=42abcdefXYZ'
const earlier = (text: string): string => text
  .replace(/-----BEGIN ([A-Z0-9][A-Z0-9 -]*)-----[\s\S]*?-----END \1-----/g, '[REDACTED]')
  .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, '[REDACTED]')
  .replace(/\bAccountKey=[^;\s&]+/gi, 'AccountKey=[REDACTED]')
  .replace(/([?&](?:sig|signature)=)[^&#\s]+/gi, '$1[REDACTED]')

test('the own key is hidden in plain, URL, form, JSON, base64 and base64url forms at every alignment', () => {
  const bytes = Buffer.from(key)
  const encoded = [0, 1, 2].flatMap(offset => {
    const text = Buffer.concat([Buffer.from('xyz'.slice(0, offset)), bytes, Buffer.from('tail')]).toString('base64')
    return [text, text.replaceAll('+', '-').replaceAll('/', '_')]
  })
  for (const form of [key, encodeURIComponent(key), new URLSearchParams({ key }).toString().slice(4), JSON.stringify(JSON.stringify(key)), ...encoded]) {
    const output = String(clean(`before ${form} after`, key))
    assert.ok(output.includes('[REDACTED]'), form)
    assert.ok(!output.includes(Buffer.from(key).toString('base64').slice(4, 24)), form)
    assert.ok(!output.includes(key), form)
  }
  assert.deepEqual(clean({ list: [1, true, null, `x${key}`], nested: { value: key } }, key), { list: [1, true, null, 'x[REDACTED]'], nested: { value: '[REDACTED]' } })
  assert.ok(!keyForms('short7x').some(form => form.includes(Buffer.from('short7x').toString('base64').slice(0, 6))))
  assert.equal(clean('nothing here', ''), 'nothing here')
})

test('the form list is cached per key and replaced when the key changes', () => {
  const first = keyForms(key)
  assert.equal(keyForms(key), first)
  assert.notEqual(keyForms(`${key}2`), first)
  assert.ok(keyForms(`${key}2`).includes(`${key}2`))
})

test('private key and JWT redaction matches the earlier patterns on random text', () => {
  const pieces = ['\n-----BEGIN A-----\n', '\n-----END A-----\n', '\n-----BEGIN RSA PRIVATE KEY-----\n', '\n-----END RSA PRIVATE KEY-----\n', '\n-----END B-----\n', 'eyJ', 'abc', '.', '-', '_', ' ', '\n', 'x9', 'AccountKey=zz;', '?sig=q&']
  let seed = 7
  const next = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed >>> 16 }
  for (let round = 0; round < 5000; round++) {
    const text = Array.from({ length: next() % 30 }, () => pieces[next() % pieces.length]).join('')
    assert.equal(cleanUpstream(text, ''), earlier(text), JSON.stringify(text))
  }
  assert.equal(cleanUpstream('-----BEGIN A----------BEGIN B-----x-----END B-----', ''), '-----BEGIN A-----[REDACTED]')
})

test('private key and JWT redaction stays linear on hostile input', () => {
  for (const text of ['-----BEGIN A-----\n'.repeat(20000), Array.from({ length: 20000 }, (_, index) => `-----BEGIN L${index}-----`).join(''), 'eyJ'.repeat(100000), '-eyJ'.repeat(50000), `eyJ${'a-'.repeat(100000)}`, `${'eyJa.'.repeat(50000)}`]) {
    const started = performance.now()
    cleanUpstream(text, '')
    assert.ok(performance.now() - started < 1000, `${text.slice(0, 20)} took too long`)
  }
})

test('clipping never splits a marker', () => {
  const text = `${'x'.repeat(295)}[REDACTED] tail`
  assert.equal(clip(text, 300), 'x'.repeat(295))
  assert.equal(clip(`${'x'.repeat(290)}[REDACTED]`, 300), `${'x'.repeat(290)}[REDACTED]`)
  assert.equal(clip('short', 300), 'short')
})

test('percent escapes of the own key match in lower, upper and mixed case, also right after a percent sign', () => {
  const upper = encodeURIComponent(key)
  const lower = upper.replace(/%([0-9A-F]{2})/g, (_, hex: string) => `%${hex.toLowerCase()}`)
  const mixed = upper.replace('%2B', '%2b').replace('%3D', '%3d')
  for (const form of [upper, lower, mixed]) for (const before of ['', '%', '%2', '%2f', '%%', '100%a']) {
    const output = String(clean(`${before}${form}!`, key))
    assert.equal(output, `${before}[REDACTED]!`, `${before}${form}`)
  }
  const symbols = 'Synthetic??>>key~~'
  const encoded = encodeURIComponent(Buffer.from(symbols).toString('base64'))
  assert.match(encoded, /%2[BF]/)
  assert.equal(String(clean(encoded.replace(/%([0-9A-F]{2})/g, (_, hex: string) => `%${hex.toLowerCase()}`), symbols)), '[REDACTED]')
})

test('numbers are hidden only under a real secret name and a boolean or null never is', () => {
  assert.deepEqual(cleanUpstream({ has_password: true, token_count: 3, max_tokens: 5, api_key: 12, token: true, client_secret: false, secret: null, password: 'x', note: 'ok' }, ''),
    { has_password: true, token_count: 3, max_tokens: 5, api_key: '[REDACTED]', token: true, client_secret: false, secret: null, password: '[REDACTED]', note: 'ok' })
})

test('the own key is hidden with an escaped slash and in its RFC 3986 percent form', () => {
  const own = "Synthetic/Key!(x)'*42"
  for (const form of ['Synthetic\\/Key!(x)\'*42', 'Synthetic%2FKey%21%28x%29%27%2A42', 'Synthetic%2fKey%21%28x%29%27%2a42']) {
    assert.equal(clean(`a ${form} b`, own), 'a [REDACTED] b', form)
  }
  const quoted = 'a/"\\b/c\ndef'
  for (const form of [JSON.stringify(quoted).slice(1, -1), JSON.stringify(quoted).slice(1, -1).replaceAll('/', '\\/')]) {
    assert.equal(clean(`a ${form} b`, quoted), 'a [REDACTED] b', form)
  }
})

test('a describing word clears only the secret word it stands before', () => {
  const hidden = { next_token_secret: 's1', has_password_hash: 's2', secret_next_token: 's3', use_token_password: 's4', nextTokenSecret: 's5', page_token_api_key: 's6' }
  assert.deepEqual(cleanUpstream(hidden, ''), Object.fromEntries(Object.keys(hidden).map(name => [name, '[REDACTED]'])))
  const readable = { nextToken: 'n1', next_page_token: 'n2', 'sync-token': 'n3', total_tokens: 'n4', result_next_token: 'n5' }
  assert.deepEqual(cleanUpstream(readable, ''), readable)
})

test('describing words before the secret word keep a field readable', () => {
  assert.deepEqual(cleanUpstream({ next_token: 'n1', prev_token: 'p1', sync_token: 's1', has_password: 'yes', token: 't1', db_password: 'd1' }, ''),
    { next_token: 'n1', prev_token: 'p1', sync_token: 's1', has_password: 'yes', token: '[REDACTED]', db_password: '[REDACTED]' })
})

test('places where the own key overlaps itself are hidden to the last character', () => {
  for (const hide of [clean, cleanUpstream]) {
    assert.equal(hide('see abcabcabcabcabc now', 'abcabcabcabc'), 'see [REDACTED] now')
    assert.equal(hide('see a+b+a+b+a now', 'a+b+a'), 'see [REDACTED] now')
  }
})

test('a sent value that becomes a whole word only once the value before it is hidden is hidden too', () => {
  assert.equal(hideWords('Invalid webhook-tail', ['webhook', '-tail']), 'Invalid [REDACTED][REDACTED]')
  assert.equal(hideWords('Invalid webhooks-tail', ['webhook', '-tail']), 'Invalid webhooks-tail')
})
