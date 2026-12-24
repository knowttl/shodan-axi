// Frozen copy of src/redact.ts in 0.2.1. Do not change it.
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

function replaceForms(text: string, forms: readonly string[]): string {
  for (const item of forms) {
    if (!item.includes('%')) { text = text.split(item).join(MARKER); continue }
    const form = compileForm(item)
    let result = ''; let from = 0
    for (let at = indexOfForm(text, form, 0); at !== -1; at = indexOfForm(text, form, from)) { result += text.slice(from, at) + MARKER; from = at + item.length }
    text = result + text.slice(from)
  }
  return text
}

/** Cuts text to at most limit characters without splitting a marker. */
export function clip(text: string, limit: number): string {
  if (text.length <= limit) return text
  const start = text.lastIndexOf(MARKER, limit)
  return text.slice(0, start >= 0 && start + MARKER.length > limit ? start : limit)
}

export function clean(value: unknown, key: string): unknown {
  if (typeof value === 'string') return replaceForms(value, keyForms(key))
  if (Array.isArray(value)) return value.map(item => clean(item, key))
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([field, item]) => [field, clean(item, key)]))
  return value
}

const label = '[A-Z0-9](?:[A-Z0-9 ]|-(?!----))*'

/** Each BEGIN looks for the next END of its own label once, so unclosed blocks cannot make the scan quadratic. */
export function privateBlocks(text: string): string {
  const ends = new Map<string, { at: number[]; next: number }>()
  for (const match of text.matchAll(new RegExp(`(?=-----END (${label})-----)`, 'g'))) {
    const name = match[1] ?? ''
    const entry = ends.get(name) ?? { at: [], next: 0 }
    entry.at.push(match.index); ends.set(name, entry)
  }
  let result = ''; let end = 0
  for (const match of text.matchAll(new RegExp(`(?=-----BEGIN (${label})-----)`, 'g'))) {
    if (match.index < end) continue
    const name = match[1] ?? ''
    const entry = ends.get(name)
    if (!entry) continue
    const body = match.index + name.length + 16
    while (entry.next < entry.at.length && (entry.at[entry.next] ?? 0) < body) entry.next++
    const close = entry.at[entry.next]
    if (close === undefined) continue
    result += text.slice(end, match.index) + MARKER
    end = close + name.length + 14
  }
  return result + text.slice(end)
}

/** One pass per candidate run, trimming trailing dashes so the result matches the earlier word-boundary pattern. */
export function jwts(text: string): string {
  return text.replace(/\beyJ[\w-]+(?:\.[\w-]+\.[\w-]+)?/g, (run: string) => {
    if (run.split('.').length !== 3) return run
    const token = run.replace(/-+$/, '')
    return token.endsWith('.') ? run : MARKER + run.slice(token.length)
  })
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

export function cleanUpstream(value: unknown): unknown {
  if (typeof value === 'string') return jwts(privateBlocks(value))
    .replace(/\bAccountKey=[^;\s&]+/gi, 'AccountKey=[REDACTED]')
    .replace(/([?&](?:sig|signature)=)[^&#\s]+/gi, '$1[REDACTED]')
  if (Array.isArray(value)) return value.map(cleanUpstream)
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([field, item]) => [field, hiddenField(field, item) ? '[REDACTED]' : cleanUpstream(item)]))
  return value
}
