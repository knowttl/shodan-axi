import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { withInvestigation } from './investigation-fixture.ts'

test('CLI preserves retry waits through account and investigation errors', { timeout: 30000 }, async () => {
  await withInvestigation(async ({ run, setVendorFailure }) => {
    for (const [args, status, retry, code, wait] of [
      [['info'], 503, '60', 'UPSTREAM_ERROR', 60],
      [['ports'], 503, '60', 'UPSTREAM_ERROR', 60],
      [['search', 'port:443', '--allow-operation', 'OP-003', '--query-credit-budget', '1'], 503, '60', 'UPSTREAM_ERROR', 60],
      [['info'], 429, 'Wed, 01 Jan 2020 00:00:00 GMT', 'RATE_LIMITED', 0],
      [['query', 'list'], 429, 'Wed, 01 Jan 2020 00:00:00 GMT', 'RATE_LIMITED', 0],
    ] satisfies [unknown, ...unknown[]][]) {
      setVendorFailure({ status, headers: { 'Retry-After': retry }, reason: 'Temporarily unavailable fake-secret AccountKey=private' })
      const result = await run(args)
      assert.equal(result.code, 1)
      assert.equal(result.body.error, code)
      assert.equal(result.body.retryAfterSeconds, wait)
      assert.match(result.body.message, /127\.0\.0\.1.*Temporarily unavailable/)
      assert.doesNotMatch(result.stdout, /fake-secret|AccountKey=private/)
    }
  })
})

const localHost = '127.0.0.1'
const commands = [
  ['query list', ['query', 'list'], localHost],
  ['query search', ['query', 'search', 'TLS'], localHost],
  ['query tags', ['query', 'tags'], localHost],
  ['trends search', ['trends', 'port:443', '--allow-operation', 'OP-054', '--accept-unknown-cost', '--max-requests', '1', '--query-credit-budget', '1'], 'trends.shodan.io'],
  ['trends filters', ['trends', 'filters'], 'trends.shodan.io'],
  ['trends facets', ['trends', 'facets'], 'trends.shodan.io'],
  ['exploits search', ['exploits', 'search', 'TLS', '--allow-operation', 'OP-057', '--accept-unknown-cost', '--max-requests', '1', '--query-credit-budget', '1'], 'exploits.shodan.io'],
  ['exploits count', ['exploits', 'count', 'TLS', '--allow-operation', 'OP-058', '--accept-unknown-cost', '--max-requests', '1', '--query-credit-budget', '1'], 'exploits.shodan.io'],
] satisfies [string, string[], string][]

describe('vendor error translation', { concurrency: 4 }, () => {
  for (const [status, code] of [[301, 'REDIRECT_REFUSED'], [401, 'ACCESS_DENIED'], [403, 'ACCESS_DENIED']] satisfies [unknown, ...unknown[]][]) {
    for (const [label, args, hostname] of commands) {
      test(`${label} translates HTTP ${status} preserving sanitized vendor details and retry waits`, { timeout: 30000 }, async () => {
        await withInvestigation(async ({ run, setVendorFailure }) => {
          setVendorFailure({ status, headers: { 'Retry-After': '60', location: 'https://invalid.example/' }, reason: 'Plan upgrade required fake-secret AccountKey=private' })
          const result = await run(args)
          assert.equal(result.code, 1)
          assert.equal(result.body.error, code)
          assert.equal(result.body.retryAfterSeconds, 60)
          assert.equal(result.body.message, `Request to ${hostname} failed with HTTP ${status}: Plan upgrade required [REDACTED] AccountKey=[REDACTED]`)
          assert.doesNotMatch(result.stdout, /fake-secret|AccountKey=private/)
        })
      })
    }
  }
})

test('investigation translations recover once the vendor failure is cleared', { timeout: 30000 }, async () => {
  await withInvestigation(async ({ run, setVendorFailure }) => {
    setVendorFailure({ status: 403, headers: {}, reason: 'Plan upgrade required' })
    assert.equal((await run(['query', 'list'])).code, 1)
    setVendorFailure(undefined)
    assert.equal((await run(['query', 'list'])).code, 0)
  })
})
