import { execFileSync } from 'node:child_process'
import { cp, mkdtemp, readFile, symlink } from 'node:fs/promises'
import { rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

async function packCli() {
  const root = await mkdtemp(join(tmpdir(), 'shodan-packed-'))
  process.once('exit', () => rmSync(root, { recursive: true, force: true }))
  const [packed]: { filename: string }[] = JSON.parse(execFileSync('npm', ['pack', '--ignore-scripts', '--pack-destination', root, '--json'], { encoding: 'utf8' }))
  await cp(new URL('../node_modules/', import.meta.url), join(root, 'node_modules'), { recursive: true })
  execFileSync('npm', ['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--prefix', root, join(root, packed!.filename)], { stdio: 'ignore' })
  return root
}

const prefix = process.env.SHODAN_TEST_PACKED_PREFIX ?? await packCli()
const packageDetails: { version: string } = JSON.parse(await readFile(join(prefix, 'node_modules', '@knowttl', 'shodan-axi', 'package.json'), 'utf8'))

export function globalSetup() {
  process.env.SHODAN_TEST_PACKED_PREFIX = prefix
}

export async function installPackedCli(root: string) {
  await symlink(join(prefix, 'node_modules'), join(root, 'node_modules'), 'dir')
  return packageDetails
}
