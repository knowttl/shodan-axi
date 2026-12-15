import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

const gatedRegistration = /\bposixTest\b|\bskip:\s*process\.platform|\b(?:test|it|describe)\.(?:skip|todo)\(|\bprocess\.platform\s*[!=]==\s*'win32'\s*\?\s*\(\)\s*=>/
const testsDirectory = import.meta.dirname

test('every test is registered and executed on every platform', () => {
  const offenders = readdirSync(testsDirectory, { recursive: true, encoding: 'utf8' })
    .filter(file => /\.ts$/.test(file) && file !== 'test-registration.test.ts')
    .filter(file => gatedRegistration.test(readFileSync(join(testsDirectory, file), 'utf8')))
  assert.deepEqual(offenders, [])
})

test('interactive stream tests execute their interactive step on every platform', () => {
  const offenders = readdirSync(testsDirectory, { recursive: true, encoding: 'utf8' })
    .filter(file => /\.ts$/.test(file) && file !== 'test-registration.test.ts')
    .filter(file => {
      const source = readFileSync(join(testsDirectory, file), 'utf8')
      return source.includes('runInteractive(') && /\bprocess\.platform\s*[!=]==\s*'win32'\)\s*return\b/.test(source)
    })
  assert.deepEqual(offenders, [])
})
