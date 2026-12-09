import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { test } from 'node:test'

const gateName = /(?<![.\w/-])no-mistakes(?![\w-])/i
const rootFiles = ['AGENTS.md', 'CLAUDE.md', 'CONTRIBUTING.md', 'README.md']

function markdownUnder(dir: string, designDir: string): string[] {
  if (!existsSync(dir)) return []
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) return path === designDir ? [] : markdownUnder(path, designDir)
    return /\.(md|markdown)$/i.test(entry.name) && !/^CHANGELOG(\.[^.]+)?$/i.test(entry.name) ? [path] : []
  })
}

function offendersIn(root: string): string[] {
  const offenders: string[] = []
  const files = [...rootFiles.map(file => join(root, file)).filter(existsSync), ...markdownUnder(join(root, 'docs'), join(root, 'docs', 'design'))]
  for (const file of files) {
    readFileSync(file, 'utf8').split('\n').forEach((line, index) => {
      if (gateName.test(line)) offenders.push(`${relative(root, file)}:${index + 1}`)
    })
  }
  return offenders
}

test('retired gate is not described in instruction files or docs', () => {
  const offenders = offendersIn('.')
  assert.deepEqual(offenders, [], `retired gate named at: ${offenders.join(', ')}`)
  assert.equal(existsSync('.no-mistakes.yaml'), false, '.no-mistakes.yaml must not exist')
})

test('retired gate guard scans every markdown extension and skips exclusions', () => {
  const root = mkdtempSync(join(tmpdir(), 'retired-gate-'))
  mkdirSync(join(root, 'docs', 'design'), { recursive: true })
  writeFileSync(join(root, 'docs', 'a.md'), 'x\nuses no-mistakes here\n')
  writeFileSync(join(root, 'docs', 'b.MD'), 'no-mistakes\n')
  writeFileSync(join(root, 'docs', 'c.markdown'), 'no-mistakes\n')
  writeFileSync(join(root, 'docs', 'CHANGELOG.md'), 'no-mistakes\n')
  writeFileSync(join(root, 'docs', 'design', 'd.md'), 'no-mistakes\n')
  writeFileSync(join(root, 'docs', 'e.md'), 'refuses .no-mistakes dirs\n')
  assert.deepEqual(offendersIn(root).sort(), ['docs/a.md:2', 'docs/b.MD:1', 'docs/c.markdown:1', 'docs/e.md:1'])
})

test('retired gate guard reports repo-relative paths from a relative root and scans changelog-like guide names', () => {
  const root = mkdtempSync(join(tmpdir(), 'retired-gate-'))
  mkdirSync(join(root, 'docs'), { recursive: true })
  writeFileSync(join(root, 'README.md'), 'no-mistakes\n')
  writeFileSync(join(root, 'docs', 'changelogging-guide.md'), 'no-mistakes\n')
  const previous = process.cwd()
  process.chdir(root)
  try {
    assert.deepEqual(offendersIn('.').sort(), ['README.md:1', 'docs/changelogging-guide.md:1'])
  } finally {
    process.chdir(previous)
  }
})
