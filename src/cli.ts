import { encode } from '@toon-format/toon'
import { homedir } from 'node:os'
import { readFile } from 'node:fs/promises'
import { sep } from 'node:path'
import { z } from 'zod'
import { configPath, putProfile, readConfig, secret, select, showsSecrets, validateSwitches } from './credentials.js'
import { alertEvidence, validateAlertEvidence } from './alert-evidence.js'
import { listData, storageOrigins, validateDataList } from './bulk.js'
import { alertExportDraft, exportDraft, exportSearch } from './bulk-export.js'
import { transfer, transferDraft } from './bulk-transfer.js'
import { description, nextSteps } from './discovery.js'
import { ToolError } from './errors.js'
import { evidence } from './evidence.js'
import { geonet } from './geonet.js'
import { investigate, planInvestigation } from './investigation.js'
import { confirmedWrite, isMutation, validateMutationFlags } from './mutations.js'
import { readPrivate } from './private-file.js'
import { clean } from './redact.js'
import { read } from './vendor.js'
import { stream, streamDraft } from './stream.js'
import { collectScan } from './scan-collect.js'
import { setup } from './setup.js'

const usage = 'Commands: setup, skill, version, info, account profile, doctor, auth status, profile list, profile set, init, config path, host, count, stats, search, search facets, search filters, search tokens, download, data list, data download, stream, radar, threatnet events, threatnet backscatter, threatnet ssh, ports, domain, dns resolve, dns reverse, tools headers, myip, internetdb host, honeyscore, services, query list, query search, query tags, trends, trends filters, trends facets, exploits search, exploits count, alert info, alert list, alert triggers, alert create, alert update, alert remove, alert enable, alert disable, alert ignore, alert unignore, alert notifier add, alert notifier remove, alert clear, alert domain, alert import, alert export, alert stats, alert download, notifier list, notifier providers, notifier get, notifier create, notifier update, notifier remove, org info, org add, org remove, scan protocols, scan list, scan status, scan submit, scan internet, geonet ping, geonet geoping, geonet dns, geonet geodns, parse, convert'
const help: Record<string, string> = {
  '': usage,
  version: 'version - print the packaged version',
  info: 'info [--profile <name>] [--config <absolute-path>] [--json] - inspect plan and credits',
  'account profile': 'account profile [--profile <name>] [--config <absolute-path>] [--json] - inspect membership',
  doctor: 'doctor [--profile <name>] [--config <absolute-path>] [--json] - make one account information request',
  'auth status': 'auth status [--profile <name>] [--config <absolute-path>] [--json] - inspect the selected profile',
  'profile list': 'profile list [--config <absolute-path>] [--json] - list profiles',
  'profile set': 'profile set <name> (--env <variable> | --file <absolute-path>) [--config <absolute-path>] [--json]',
  init: 'init (--env <variable> | --file <absolute-path>) [--config <absolute-path>] [--json] - configure the default profile',
  'config path': 'config path [--config <absolute-path>] [--json] - show the config path',
}

export async function main(args: string[]): Promise<void> {
  let key = ''
  let json = args.includes('--json')
  try {
    validateSwitches()
    const flags = new Map<string, string | boolean>()
    const words: string[] = []
    const aliases: Record<string, string> = { '-6': '--ipv6', '-H': '--history', '-T': '--type', '-D': '--details', '-S': '--save', '-O': '--filename', '-f': '--filters' }
    const booleanFlags = ['--json', '--help', '--history', '--details', '--save', '--full', '--color', '--no-color', '--ipv6', '--accept-unknown-cost', '--execute', '--silent', '--force', '--resume', '--restart', '--follow', '--quiet', '--verbose']
    const valueFlags = ['--config', '--profile', '--env', '--file', '--output', '--page', '--offset', '--limit', '--max-pages', '--max-bytes', '--timeout', '--max-requests', '--query-credit-budget', '--scan-credit-budget', '--poll-attempts', '--poll-interval-ms', '--allow-operation', '--fields', '--filters', '--facets', '--type', '--minify', '--filename', '--format', '--separator', '--sort', '--order', '--size', '--expired', '--confirm', '--body-file', '--expires', '--vulns', '--triggers', '--dataset', '--alert-id', '--asn', '--countries', '--ports', '--custom-filters', '--alert', '--tags', '--idle-timeout', '--datadir', '--max-file-bytes', '--retain', '--compresslevel', '--chunksize', '--wait']
    for (let index = 0; index < args.length; index++) {
      const input = args[index]
      if (!input) continue
      const arg = aliases[input] ?? input
      if (!arg.startsWith('-')) { words.push(arg); continue }
      if (arg === '--streamer') throw new ToolError('INVALID_INPUT', 'Per-call stream origin overrides are not supported', 'Configure a trusted streamOrigin in the selected standalone profile')
      if (![...booleanFlags, ...valueFlags].includes(arg) || (flags.has(arg) && arg !== '--filters')) {
        const flag = /^--[a-z][a-z0-9-]*$/.test(arg) ? arg : 'flag'
        throw new ToolError('INVALID_INPUT', `Unknown or repeated ${flag}`, 'Valid flags: --help, --json, --config, --profile; profile setup also accepts --env or --file')
      }
      if (booleanFlags.includes(arg)) flags.set(arg, true)
      else {
        const value = args[++index]
        if (!value || value.startsWith('--')) throw new ToolError('INVALID_INPUT', `Missing value for ${arg}`, usage)
        if (arg === '--filters') {
          const previous = flags.get(arg)
          const filters = typeof previous === 'string' ? z.array(z.string()).parse(JSON.parse(previous)) : []
          flags.set(arg, JSON.stringify([...filters, value]))
        } else flags.set(arg, value)
      }
    }
    const outputFormat = flags.get('--output')
    if (outputFormat !== undefined && outputFormat !== 'json' && outputFormat !== 'toon') throw new ToolError('INVALID_INPUT', 'Unknown output format', 'Use --output json or --output toon')
    json = flags.has('--json') || outputFormat === 'json'
    const readOnly = process.env.SHODAN_AXI_READ_ONLY
    if (readOnly && !/^(?:true|false|1|0)$/i.test(readOnly)) throw new ToolError('CONFIG_INVALID', 'Invalid read-only setting', 'Set SHODAN_AXI_READ_ONLY to true or false')
    const option = (flag: string): string | undefined => { const value = flags.get(flag); return typeof value === 'string' ? value : undefined }
    const command = words.join(' ')
    if (words[0] === 'setup' || words[0] === 'skill') {
      if ([...flags.keys()].some(flag => !['--help', '--json', '--output'].includes(flag))) throw new ToolError('INVALID_INPUT', 'Flag is not available for this command', 'Use setup <claude|codex|opencode> or skill')
      if (flags.has('--help')) { output({ command: words[0], help: words[0] === 'setup' ? 'setup <claude|codex|opencode> - install an opt-in session integration' : 'skill - print the generated discovery skill' }, json); return }
      if (words[0] === 'setup' && words.length === 2 && words[1]) { output(await setup(words[1]), json); return }
      if (command === 'skill') {
        const skill = await readFile(new URL('../skills/shodan-axi/SKILL.md', import.meta.url), 'utf8')
        if (json) output({ skill }, true); else process.stdout.write(skill)
        return
      }
      throw new ToolError('INVALID_INPUT', 'Invalid setup or skill command', 'Use setup <claude|codex|opencode> or skill')
    }
    if (words[0] === 'stream' || words[0] === 'threatnet' || words[0] === 'radar') {
      if (flags.has('--help')) { output({ command: words.slice(0, 2).join(' '), help: words[0] === 'radar' ? 'Select a bounded stream, preview and confirm as for stream; press q to stop in a terminal or pass --filename to save the map.' : 'Select one stream, supply its --allow-operation, --accept-unknown-cost, --limit, --max-bytes, --timeout and --idle-timeout, then repeat the preview with --execute --confirm <token>. Follow also requires --json, --datadir, --max-file-bytes and --retain.' }, json); return }
      const draft = streamDraft(words, flags)
      const selected = await select(configPath(option('--config')), option('--profile'))
      key = await secret(selected)
      const result = await stream(draft, flags, selected, key)
      if (result && typeof result === 'object' && 'error' in result) process.exitCode = 1
      const cleaned = clean(result, key)
      if (!json && cleaned && typeof cleaned === 'object' && 'display' in cleaned && typeof cleaned.display === 'string') {
        const { display, ...summary } = cleaned
        process.stdout.write(`${display}\n`)
        output(summary, false)
      } else output(cleaned, json)
      return
    }
    if (words[0] === 'alert' && words[1] === 'download') {
      if (flags.has('--help')) { output({ command: 'alert download', effect: 'write', help: 'alert download [--alert-id <id>] --filename <path> --limit <count> --max-bytes <bytes> --max-requests <count> --allow-operation OP-003 --query-credit-budget <credits>; preview first, then repeat with --execute --confirm <token>' }, json); return }
      const validation = new Map(flags); validation.delete('--alert-id')
      exportDraft(['download', 'selected-alert-networks'], validation)
      const selected = await select(configPath(option('--config')), option('--profile'))
      key = await secret(selected)
      const draft = await alertExportDraft(words, flags, selected, key)
      output(clean(await exportSearch(draft, flags, selected, key), key), json); return
    }
    if (words[0] === 'download') {
      if (flags.has('--help')) { output({ command: 'download', effect: 'write', help: 'download <query> --filename <path> --limit <count> --max-bytes <bytes> --max-requests <count> --allow-operation OP-003 --query-credit-budget <credits>; preview first, then repeat with --execute --confirm <token>' }, json); return }
      const draft = exportDraft(words, flags)
      const selected = await select(configPath(option('--config')), option('--profile'))
      key = await secret(selected)
      output(clean(await exportSearch(draft, flags, selected, key), key), json); return
    }
    if (words[0] === 'data' && words[1] === 'list') {
      const dataset = validateDataList(words, flags)
      if (flags.has('--help')) { output({ command: 'data list', help: 'data list [--dataset <name>]' }, json); return }
      const selected = await select(configPath(option('--config')), option('--profile'))
      key = await secret(selected)
      output(clean(await listData(selected.profile.origin, key, dataset), key), json); return
    }
    if (words[0] === 'data' && words[1] === 'download') {
      if (flags.has('--help')) { output({ command: 'data download', effect: 'write', help: 'data download <dataset> <name> --filename <path> --max-bytes <bytes> --max-requests <count> --allow-operation OP-034,OP-035,OP-071 [--resume|--restart]; preview first, then repeat with --execute --confirm <token>' }, json); return }
      if (storageOrigins.length === 0) throw new ToolError('STORAGE_POLICY_UNAVAILABLE', 'Dataset downloads are disabled pending a reviewed storage-destination policy; host not yet determined', 'Use data list to inspect available datasets')
      const draft = transferDraft(words, flags)
      const selected = await select(configPath(option('--config')), option('--profile'))
      key = await secret(selected)
      output(clean(await transfer(draft, flags, selected, key), key), json); return
    }
    if (words[0] === 'parse' || words[0] === 'convert') {
      const result = await evidence(words, flags)
      if (!json && result && typeof result === 'object' && 'display' in result && typeof result.display === 'string') process.stdout.write(`${result.display}\n`)
      else output(result, json)
      return
    }
    if (words[0] === 'alert' && ['stats', 'export'].includes(words[1] ?? '')) {
      validateAlertEvidence(words, flags)
      if (flags.has('--help')) { output({ command, help: 'Use --filename for a private output. Statistics use free count-facet reads with --facets, --limit and --max-requests; top-facet results are partial.' }, json); return }
      const selection = await select(configPath(option('--config')), option('--profile'))
      key = await secret(selection)
      output(clean(await alertEvidence(words, flags, selection, key), key), json)
      return
    }
    if (words[0] === 'geonet') {
      const result = await geonet(words, flags)
      if (result && typeof result === 'object' && 'error' in result) process.exitCode = 1
      output(result, json)
      return
    }
    if (isMutation(words)) {
      if (words[0] === 'scan' && flags.has('--help')) { output({ command: words.slice(0, 2).join(' '), effect: 'write', help: 'Preview and confirm each scan with exact grants and budgets. Positive --wait adds bounded stream collection; use --filename to save gzip JSONL. Targeted collection also creates and cleans up a temporary alert.' }, json); return }
      const immediate = words[0] === 'scan' && /^-?\d+$/.test(option('--wait') ?? '') && Number(option('--wait')) <= 0
      if (words[0] === 'scan' && flags.has('--wait') && !immediate) {
        const result = await collectScan(words, flags, async () => {
          const selection = await select(configPath(option('--config')), option('--profile'))
          key = await secret(selection)
          return { selection, key }
        })
        if (typeof result === 'object' && result !== null && 'status' in result && result.status === 'partial') process.exitCode = 1
        const cleaned = clean(result, key)
        if (!json && cleaned && typeof cleaned === 'object' && 'display' in cleaned && typeof cleaned.display === 'string') {
          const { display, ...summary } = cleaned
          process.stdout.write(`${display}\n`)
          output(summary, false)
        } else output(cleaned, json)
        return
      }
      if (words[0] === 'scan' && words[1] === 'internet') flags.delete('--quiet')
      if (words[0] === 'scan' && words[1] === 'submit') flags.delete('--verbose')
      if (immediate) flags.delete('--wait')
      validateMutationFlags(flags)
      if (flags.has('--help')) { output({ command: words.slice(0, 2).join(' '), effect: 'write', cost: words[0] === 'scan' && words[1] === 'submit' ? 'scan' : 'unknown', help: words[0] === 'scan' ? 'Preview with --allow-operation, --scan-credit-budget and --max-requests; Internet scans also require --accept-unknown-cost. Repeat with --execute --confirm <token>.' : 'Preview with exact --allow-operation, --accept-unknown-cost, --query-credit-budget and --max-requests; repeat the request with --execute --confirm <token>.' }, json); return }
      const result = await confirmedWrite(words, flags, async () => {
        const selection = await select(configPath(option('--config')), option('--profile'))
        key = await secret(selection)
        return { selection, key }
      })
      if (typeof result === 'object' && result !== null && 'status' in result && ['OUTCOME_UNKNOWN', 'READBACK_UNVERIFIED', 'REFUSED', 'NOT_SENT'].includes(String(result.status))) process.exitCode = 1
      output(clean(result, key), json)
      return
    }
    const investigation = planInvestigation(words, flags)
    if (investigation) {
      if (flags.has('--help')) {
        output({ command: investigation.operation.command, operation: investigation.operation.id, effect: 'read', cost: investigation.operation.cost,
          argument: investigation.operation.argument ?? null, flags: investigation.operation.flags ?? [],
          defaults: { page: 1, maxPages: 1, maxRequests: 1, maxBytes: 1048576, timeoutMs: 30000, queryCreditBudget: 0 },
          example: `shodan-axi ${investigation.operation.command}${investigation.operation.argument ? ` <${investigation.operation.argument}>` : ''}${investigation.operation.cost === 'none' ? '' : ` --allow-operation ${investigation.operation.id} --query-credit-budget 1`}${investigation.operation.cost === 'unknown' ? ' --accept-unknown-cost --max-requests 1' : ''}`,
          help: `Use explicit request and credit budgets when required.${['OP-025', 'OP-029'].includes(investigation.operation.id) ? ' Notifier arguments stay hidden unless the profile sets showSecrets: true or SHODAN_AXI_SHOW_SECRETS=1 is set.' : ''}` }, json)
        return
      }
      if (investigation.operation.id === 'OP-059') {
        const result = await investigate(investigation, undefined, undefined)
        if (Buffer.byteLength(JSON.stringify(result)) > investigation.maxBytes) throw new ToolError('LIMIT_REACHED', 'Output exceeds the byte limit', 'Increase --max-bytes or narrow the selection')
        output(result, json); return
      }
      const chosen = await select(configPath(option('--config')), option('--profile'))
      investigation.showSecrets = showsSecrets(chosen)
      key = await secret(chosen)
      if (investigation.operation.cost !== 'none') {
        const summary = clean({ operation: investigation.operation.id, query: investigation.argument ?? null, maxPages: investigation.maxPages,
          maxRequests: investigation.maxRequests, queryCreditBudget: investigation.queryBudget, cost: investigation.operation.cost }, key)
        process.stderr.write(`cost: ${JSON.stringify(summary)}\n`)
      }
      const result = clean(await investigate(investigation, chosen.profile.origin, key), key)
      if (Buffer.byteLength(JSON.stringify(result)) > investigation.maxBytes) throw new ToolError('LIMIT_REACHED', 'Output exceeds the byte limit', 'Increase --max-bytes or narrow the selection')
      if (!json && result && typeof result === 'object' && 'display' in result && typeof result.display === 'string') process.stdout.write(`${result.display}\n`)
      else output(result, json)
      return
    }
    const allowed = (words[0] === 'profile' && words[1] === 'set') || words[0] === 'init' ? ['--json', '--output', '--help', '--config', '--env', '--file'] : ['--json', '--output', '--help', '--config', '--profile']
    if ([...flags.keys()].some(flag => !allowed.includes(flag))) throw new ToolError('INVALID_INPUT', 'Flag is not available for this command', usage)
    if (flags.has('--help')) {
      const topic = words[0] === 'profile' && words[1] === 'set' && words.length <= 3 ? 'profile set' : command
      const text = help[topic]
      if (!text) throw new ToolError('INVALID_INPUT', 'Unknown command', usage)
      output({ command: topic || 'home', help: text }, json); return
    }
    const path = configPath(option('--config'))
    if (command === 'config path') { output({ path }, json); return }
    if (command === 'profile list') { output({ profiles: Object.keys((await readConfig(path)).profiles) }, json); return }
    if ((words[0] === 'profile' && words[1] === 'set' && words.length === 3) || command === 'init') {
      const env = option('--env'); const file = option('--file')
      const profileName = command === 'init' ? 'default' : words[2]
      if (Boolean(env) === Boolean(file) || !profileName) throw new ToolError('INVALID_INPUT', 'Supply exactly one SecretRef', 'Use profile set <name> --env <variable> or --file <absolute-path>')
      await putProfile(path, profileName, env ? { env } : { file }, command === 'init')
      output({ profile: profileName, status: 'configured' }, json); return
    }
    if (words[0] === 'init') throw new ToolError('INVALID_INPUT', 'Inline API keys are not accepted', 'Use init --env <variable> or --file <absolute-path>')
    if (!['', 'info', 'account profile', 'doctor', 'auth status'].includes(command)) throw new ToolError('INVALID_INPUT', 'Unknown command', usage)
    const selected = await select(path, option('--profile'))
    if (command === 'auth status') {
      if (selected.profile.auth === 'api-key' && 'file' in selected.profile.apiKey) await readPrivate(selected.profile.apiKey.file, true)
      output({ profile: selected.name, source: selected.source, origin: selected.profile.origin, auth: selected.profile.auth, ...(selected.profile.auth === 'api-key' ? { apiKey: selected.profile.apiKey } : {}) }, json); return
    }
    key = await secret(selected)
    const result = await read(selected.profile.origin, command === 'account profile' ? '/account/profile' : '/api-info', key)
    if (!command) {
      const executable = process.argv[1] ?? 'shodan-axi'
      const userHome = homedir()
      const home = userHome.replace(/[\\/]+$/, '')
      const bin = userHome && executable.startsWith(`${home}${sep}`) ? `~${executable.slice(home.length)}` : executable
      output(clean({ bin, description, account: result, help: nextSteps }, key), json)
    } else if (command === 'doctor') output(clean({ status: 'ok', account: result }, key), json)
    else output(clean(result, key), json)
  } catch (error) {
    const failure = error instanceof ToolError ? error : new ToolError('CONFIG_INVALID', 'Unable to use configuration', 'Check profile settings and file permissions')
    output(clean({ error: failure.code, message: failure.message, help: failure.help, ...(failure.retryAfterSeconds === undefined ? {} : { retryAfterSeconds: failure.retryAfterSeconds }) }, key || '\u0000'), json)
    process.exitCode = failure.code === 'INVALID_INPUT' ? 2 : 1
  }
}

function output(value: unknown, json: boolean): void {
  process.stdout.write(`${json ? JSON.stringify(value) : encode(value)}\n`)
}
