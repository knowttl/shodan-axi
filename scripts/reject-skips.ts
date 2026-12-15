type TestEvent = { type: string; data: { name?: string; file?: string; skip?: string | boolean; todo?: string | boolean } }

// node --test exits 0 when tests are skipped, so every platform must register only tests it runs.
export default async function* rejectSkips(source: AsyncIterable<TestEvent>) {
  for await (const { type, data } of source) {
    if (type !== 'test:pass' && type !== 'test:fail') continue
    if (data.skip === undefined && data.todo === undefined) continue
    process.exitCode = 1
    yield `Skipped or todo test is not allowed: ${data.file}: ${data.name}\n`
  }
}
