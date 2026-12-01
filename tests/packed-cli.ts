import { execFileSync } from 'node:child_process'
import { cp, mkdtemp, symlink } from 'node:fs/promises'
import { rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const prefix = await mkdtemp(join(tmpdir(), 'shodan-packed-'))
process.once('exit', () => rmSync(prefix, { recursive: true, force: true }))
const [packed]: { filename: string; version: string }[] = JSON.parse(execFileSync('npm', ['pack', '--ignore-scripts', '--pack-destination', prefix, '--json'], { encoding: 'utf8' }))
await cp(new URL('../node_modules/', import.meta.url), join(prefix, 'node_modules'), { recursive: true })
execFileSync('npm', ['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--prefix', prefix, join(prefix, packed!.filename)], { stdio: 'ignore' })

export async function installPackedCli(root: string) {
  await symlink(join(prefix, 'node_modules'), join(root, 'node_modules'), 'dir')
  return packed!
}
