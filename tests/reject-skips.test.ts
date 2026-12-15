import assert from 'node:assert/strict'
import { test } from 'node:test'
import rejectSkips from '../scripts/reject-skips.ts'

type Event = Parameters<typeof rejectSkips>[0] extends AsyncIterable<infer E> ? E : never

async function* replay(events: Event[]) { yield* events }

async function reject(platform: NodeJS.Platform, events: Event[]) {
  const original = Object.getOwnPropertyDescriptor(process, 'platform')!
  const exitCode = process.exitCode
  Object.defineProperty(process, 'platform', { value: platform })
  try {
    process.exitCode = undefined
    const messages: string[] = []
    for await (const message of rejectSkips(replay(events))) messages.push(message)
    return { messages, failed: process.exitCode === 1 }
  } finally {
    Object.defineProperty(process, 'platform', original)
    process.exitCode = exitCode
  }
}

const skipped: Event = { type: 'test:pass', data: { name: 'seeded skip', file: 'seed.test.ts', skip: true } }
const todo: Event = { type: 'test:fail', data: { name: 'seeded todo', file: 'seed.test.ts', todo: 'later' } }
const passed: Event = { type: 'test:pass', data: { name: 'plain', file: 'seed.test.ts' } }

for (const platform of ['linux', 'win32'] as const) {
  test(`skipped and todo tests fail the run on ${platform}`, async () => {
    const result = await reject(platform, [passed, skipped, todo])
    assert.equal(result.failed, true)
    assert.deepEqual(result.messages, [
      'Skipped or todo test is not allowed: seed.test.ts: seeded skip\n',
      'Skipped or todo test is not allowed: seed.test.ts: seeded todo\n',
    ])
  })

  test(`plain passing tests keep the run green on ${platform}`, async () => {
    const result = await reject(platform, [passed])
    assert.equal(result.failed, false)
    assert.deepEqual(result.messages, [])
  })
}
