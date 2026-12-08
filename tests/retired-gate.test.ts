import assert from 'node:assert/strict'
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

const gateName = /(?<![.\w/-])no-mistakes(?![\w-])/i
const rootFiles = ['AGENTS.md', 'CLAUDE.md', 'CONTRIBUTING.md', 'README.md']

function markdownUnder(dir: string): string[] {
  if (!existsSync(dir)) return []
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) return path === join('docs', 'design') ? [] : markdownUnder(path)
    return entry.name.endsWith('.md') && !/^CHANGELOG/i.test(entry.name) ? [path] : []
  })
}

test('retired gate is not described in instruction files or docs', () => {
  const offenders: string[] = []
  for (const file of [...rootFiles.filter(existsSync), ...markdownUnder('docs')]) {
    readFileSync(file, 'utf8').split('\n').forEach((line, index) => {
      if (gateName.test(line)) offenders.push(`${file}:${index + 1}`)
    })
  }
  assert.deepEqual(offenders, [], `retired gate named at: ${offenders.join(', ')}`)
  assert.equal(existsSync('.no-mistakes.yaml'), false, '.no-mistakes.yaml must not exist')
})
