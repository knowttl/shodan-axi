import { formerRules } from './hosted.js'

const MARKER = '[REDACTED]'
// Base64 forms of short values match ordinary text too often to be useful.
const MIN_ENCODED = 8
let cached: { key: string; forms: string[] } | undefined

function encodedForms(key: string): string[] {
  if (Buffer.byteLength(key) < MIN_ENCODED) return []
  const bytes = Buffer.from(key)
  return [0, 1, 2].flatMap(offset => {
    const core = Buffer.concat([Buffer.alloc(offset), bytes]).toString('base64').slice(Math.ceil(offset * 8 / 6), Math.floor((offset + bytes.length) * 8 / 6))
    return [core, core.replaceAll('+', '-').replaceAll('/', '_'), encodeURIComponent(core), core.replaceAll('/', '\\/')]
  })
}

export function keyForms(key: string): string[] {
  if (cached?.key !== key) {
    const form = new URLSearchParams({ key }).toString().slice(4)
    const uri = key.isWellFormed() ? [encodeURIComponent(key)] : []
    // RFC 3986 also escapes the characters encodeURIComponent leaves alone.
    const strict = uri.map(item => item.replace(/[!'()*]/g, character => `%${character.charCodeAt(0).toString(16).toUpperCase()}`))
    const forms = [key, ...uri, ...strict, form, JSON.stringify(key).slice(1, -1), key.replaceAll('/', '\\/'), JSON.stringify(key).slice(1, -1).replaceAll('/', '\\/'), ...encodedForms(key)]
    cached = { key, forms: [...new Set(forms.flatMap(item => [item, JSON.stringify(item).slice(1, -1)]))].filter(Boolean).sort((a, b) => b.length - a.length) }
  }
  return cached.forms
}

// A form whose percent escapes match with their hex digits in any case and every other character exactly.
// The search looks for the longest part without such digits, so the text itself is never rewritten to match.
type Form = { text: string; anyCase: Set<number>; anchor: string; offset: number }
const compiled = new Map<string, Form>()

function compileForm(text: string): Form {
  const known = compiled.get(text)
  if (known) return known
  const anyCase = new Set<number>()
  for (const { index } of text.matchAll(/%[0-9a-f]{2}/gi)) for (const at of [index + 1, index + 2]) if (/[a-f]/i.test(text[at] ?? '')) anyCase.add(at)
  let offset = 0; let length = 0
  for (let start = 0, at = 0; at <= text.length; at++) {
    if (at < text.length && !anyCase.has(at)) continue
    if (at - start > length) { offset = start; length = at - start }
    start = at + 1
  }
  const form = { text, anyCase, anchor: text.slice(offset, offset + length), offset }
  compiled.set(text, form)
  return form
}

function formAt(text: string, at: number, form: Form): boolean {
  if (at < 0 || at + form.text.length > text.length) return false
  for (let index = 0; index < form.text.length; index++) {
    const found = text[at + index] ?? ''; const wanted = form.text[index] ?? ''
    if (found !== wanted && !(form.anyCase.has(index) && found.toLowerCase() === wanted.toLowerCase())) return false
  }
  return true
}

function indexOfForm(text: string, form: Form, from: number): number {
  for (let at = text.indexOf(form.anchor, from + form.offset); at !== -1; at = text.indexOf(form.anchor, at + 1)) if (formAt(text, at - form.offset, form)) return at - form.offset
  return -1
}

type Range = [number, number]
type Add = (start: number, end: number) => void
type Rule = (text: string, add: Add) => void

// With step 1 it also reports the places where a form overlaps itself.
const formRule = (item: string, step = item.length, exact = false): Rule => (text, add) => {
  const form = !exact && item.includes('%') ? compileForm(item) : undefined
  const next = (from: number): number => form ? indexOfForm(text, form, from) : text.indexOf(item, from)
  for (let at = next(0); at !== -1; at = next(at + step)) add(at, at + item.length)
}

// Replaces each range once, and overlapping ranges as one.
function replaceRanges(text: string, ranges: Range[], replace: (length: number) => string): string {
  let result = ''; let last = 0; let from = -1; let to = -1
  const flush = (): void => { if (from !== -1) { result += text.slice(last, from) + replace(to - from); last = to } }
  for (const [start, end] of ranges.sort((a, b) => a[0] - b[0])) {
    if (from !== -1 && start < to) { to = Math.max(to, end); continue }
    flush(); from = start; to = end
  }
  flush()
  return result + text.slice(last)
}

// Each rule sees what the earlier ones hid as blanks of the same length, so every place it finds is a place in the original text.
// No pattern matches a blank as a letter, space or delimiter, as none did for the marker.
const BLANK = '\uE000'
function findInOrder(text: string, rules: readonly Rule[], add: Add): void {
  for (const rule of rules) {
    const hits: Range[] = []
    rule(text, (start, end) => { hits.push([start, end]); add(start, end) })
    if (hits.length) text = replaceRanges(text, hits, length => BLANK.repeat(length))
  }
}

// Searches the original text, so hiding one part never uncovers another, and also in turn, because a hidden part can end a word for the next rule.
function hide(text: string, whole: readonly Rule[], inOrder: readonly Rule[], former: readonly Rule[] = []): string {
  const ranges: Range[] = []
  const add: Add = (start, end) => { ranges.push([start, end]) }
  for (const rule of whole) rule(text, add)
  if (ranges.length) findInOrder(text, inOrder, add)
  if (former.length) findInOrder(text, former, add)
  return ranges.length ? replaceRanges(text, ranges, () => MARKER) : text
}

/** Hides each value where it stands as a whole word. */
export function hideWords(text: string, values: readonly string[]): string {
  const rules = [...new Set(values)].filter(Boolean).sort((a, b) => b.length - a.length).map((item): Rule => (source, add) => {
    const pattern = new RegExp(`(?<![\\p{L}\\p{N}_])${item.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\p{L}\\p{N}_])`, 'gu')
    for (const match of source.matchAll(pattern)) add(match.index, match.index + item.length)
  })
  return hide(text, rules, rules)
}

/** Cuts text to at most limit characters without splitting a marker. */
export function clip(text: string, limit: number): string {
  if (text.length <= limit) return text
  const start = text.lastIndexOf(MARKER, limit)
  return text.slice(0, start >= 0 && start + MARKER.length > limit ? start : limit)
}

export function clean(value: unknown, key: string): unknown {
  if (typeof value === 'string') return hide(value, keyForms(key).map(form => formRule(form, 1)), [])
  if (Array.isArray(value)) return value.map(item => clean(item, key))
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([field, item]) => [field, clean(item, key)]))
  return value
}

const label = '[A-Z0-9](?:[A-Z0-9 ]|-(?!----))*'

// Each BEGIN looks for the next END of its own label once, so unclosed blocks cannot make the scan quadratic.
const privateBlocks: Rule = (text, add) => {
  const ends = new Map<string, { at: number[]; next: number }>()
  for (const match of text.matchAll(new RegExp(`(?=-----END (${label})-----)`, 'g'))) {
    const name = match[1] ?? ''
    const entry = ends.get(name) ?? { at: [], next: 0 }
    entry.at.push(match.index); ends.set(name, entry)
  }
  let end = 0
  for (const match of text.matchAll(new RegExp(`(?=-----BEGIN (${label})-----)`, 'g'))) {
    if (match.index < end) continue
    const name = match[1] ?? ''
    const entry = ends.get(name)
    if (!entry) continue
    const body = match.index + name.length + 16
    while (entry.next < entry.at.length && (entry.at[entry.next] ?? 0) < body) entry.next++
    const close = entry.at[entry.next]
    if (close === undefined) continue
    end = close + name.length + 14
    add(match.index, end)
  }
}

// The block pattern of 0.1.2, whose label may hold dashes: -----BEGIN ([A-Z0-9][A-Z0-9 -]*)-----[\s\S]*?-----END \1-----
// It tries the longest label first. A label past the limit counts as equal once its first characters are, which keeps the scan linear.
const LABEL_LIMIT = 256
function labelsAt(text: string, at: number): string[] {
  const run = /^[A-Z0-9][A-Z0-9 -]*/.exec(text.slice(at, at + LABEL_LIMIT + 5))?.[0] ?? ''
  const labels: string[] = run.length === LABEL_LIMIT + 5 ? [run] : []
  for (let end = run.lastIndexOf('-----'); end > 0; end = run.lastIndexOf('-----', end - 1)) labels.push(run.slice(0, end))
  return labels
}
const formerBlocks: Rule = (text, add) => {
  const begin = '-----BEGIN '; const close = '-----END '
  const ends = new Map<string, { at: number[]; next: number }>()
  if (!text.includes(begin)) return
  for (let at = text.indexOf(close); at !== -1; at = text.indexOf(close, at + 1)) for (const name of labelsAt(text, at + close.length)) {
    const entry = ends.get(name) ?? { at: [], next: 0 }
    entry.at.push(at); ends.set(name, entry)
  }
  for (let at = text.indexOf(begin), end = 0; at !== -1; at = text.indexOf(begin, Math.max(end, at + 1))) for (const name of labelsAt(text, at + begin.length)) {
    const entry = ends.get(name)
    if (!entry) continue
    while (entry.next < entry.at.length && (entry.at[entry.next] ?? 0) < at + begin.length + name.length + 5) entry.next++
    const found = entry.at[entry.next]
    if (found === undefined) continue
    end = found + close.length + name.length + 5
    add(at, Math.min(end, text.length)); break
  }
}

// \beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b, with one step per dotted part, so a token inside a longer dotted run is found too.
const jwts: Rule = (text, add) => {
  for (const { 0: run, index } of text.matchAll(/[\w.-]+/g)) {
    if (!run.includes('eyJ')) continue
    const parts = run.split('.')
    for (let part = 0, at = index; part < parts.length; part++) {
      const first = parts[part] ?? ''; const second = parts[part + 1] ?? ''; const third = parts[part + 2] ?? ''
      const start = second && third ? first.search(/\beyJ[\w-]/) : -1
      let size = third.length
      while (size > 0 && third[size - 1] === '-') size--
      if (start !== -1 && size > 0) {
        add(at + start, at + first.length + second.length + size + 2)
        at += first.length + second.length + 2; part += 2
      }
      at += (parts[part] ?? '').length + 1
    }
  }
}

// Hides what a pattern matches after its first group.
const after = (pattern: RegExp): Rule => (text, add) => {
  for (const { 0: match, 1: name = '', index } of text.matchAll(pattern)) add(index + name.length, index + match.length)
}
const accountKey = after(/(\bAccountKey=)[^;\s&]+/gi)
const signature = after(/([?&](?:sig|signature)=)[^&#\s]+/gi)
const patterns = [privateBlocks, jwts, accountKey, signature]

// The rules of 0.1.2 in its order, with the forms of the key it knew. A form that is new since then stays out, because hiding it first can keep a pattern from matching.
function formerOrder(key: string): Rule[] {
  const forms = [key, ...(key.isWellFormed() ? [encodeURIComponent(key)] : []), new URLSearchParams({ key }).toString().slice(4), JSON.stringify(key).slice(1, -1)]
  return [...forms.filter(Boolean).map(form => formRule(form, form.length, true)), formerBlocks, jwts, accountKey, signature]
}

const credentialField = /(?:password|passwd|pass.?phrase|secret|token|api[_-]?key|authorization|credential|private[_-]?key|account[_-]?key|signature)|^key$/i
// A describing word right before a secret word that ends the name, as in next_token or has_password, names a cursor, count or flag.
// The rest of the name must hold no secret word, so next_token_secret and secret_next_token stay hidden.
const describedField = /(?:^|[^a-z])(?:next|prev|previous|sync|page|continuation|cursor|has|is|can|use|allow|ask|show|needs?|requires?|max|min|num|total|count)[_-]?(?:password|passwd|pass.?phrase|secret|token|api[_-]?key|credential|private[_-]?key|account[_-]?key|signature|key)s?$/i
// A number is hidden only under a name that is itself a secret. A boolean or null is never a secret.
const secretName = /^(?:[a-z0-9]+[_-])*(?:password|passwd|pass.?phrase|secret|token|api[_-]?key|authorization|credential|private[_-]?key|account[_-]?key|signature|key)$/i
const hiddenField = (field: string, item: unknown): boolean => {
  if (item === null || typeof item === 'boolean') return false
  return (typeof item === 'number' ? secretName : credentialField).test(field.replace(describedField, ''))
}

/** Text and fields from Shodan with the own key, private key blocks, tokens, signatures and secret fields hidden. */
export function cleanUpstream(value: unknown, key: string): unknown {
  const former = formerRules()
  if (typeof value === 'string') return hide(value, [...keyForms(key).map(form => formRule(form, 1)), ...patterns], [...keyForms(key).map(form => formRule(form)), ...patterns], former ? formerOrder(key) : [])
  if (Array.isArray(value)) return value.map(item => cleanUpstream(item, key))
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([field, item]) => [field, hiddenField(field, item) || (former && credentialField.test(field)) ? MARKER : cleanUpstream(item, key)]))
  return value
}
