let counter = 0

export function newId(): string {
  counter += 1
  return `id_${Date.now().toString(36)}_${counter}`
}

export const SIGHASH_OPTIONS = [
  { code: 0x01, short: 'ALL', label: 'ALL (0x01)' },
  { code: 0x02, short: 'NONE', label: 'NONE (0x02)' },
  { code: 0x03, short: 'SINGLE', label: 'SINGLE (0x03)' },
  { code: 0x81, short: 'ALL|ACP', label: 'ALL|ANYONECANPAY (0x81)' },
  { code: 0x82, short: 'NONE|ACP', label: 'NONE|ANYONECANPAY (0x82)' },
  { code: 0x83, short: 'SINGLE|ACP', label: 'SINGLE|ANYONECANPAY (0x83)' },
] as const

export const SIGHASH_OPTIONS_P2TR = [
  { code: 0x00, short: 'DEFAULT', label: 'DEFAULT (0x00)' },
  ...SIGHASH_OPTIONS,
] as const

export const SIG_SYMBOL_OPTIONS = [
  { value: '', label: '默认 (继承)' },
  { value: 'all', label: 'all (ALL)' },
  { value: 'none', label: 'none (NONE)' },
  { value: 'single', label: 'single (SINGLE)' },
  { value: 'allacp', label: 'allacp (ALL|ACP)' },
  { value: 'noneacp', label: 'noneacp (NONE|ACP)' },
  { value: 'singleacp', label: 'singleacp (SINGLE|ACP)' },
] as const

export function isSigPlaceholder(raw: string): boolean {
  return raw.trim().toLowerCase().startsWith('@sig:')
}

export interface ParsedSigSlotUi {
  pubkey: string
  sighashSym: string
  codesep: string
}

export function parseSigPlaceholderUi(raw: string): ParsedSigSlotUi | null {
  const t = raw.trim()
  if (!t.toLowerCase().startsWith('@sig:')) return null
  const parts = t.slice(5).split(':')
  const pubkey = (parts[0] ?? '').trim()
  let sighashSym = ''
  let codesep = ''
  for (let i = 1; i < parts.length; i++) {
    const p = parts[i].trim()
    if (!p) continue
    if (p.toLowerCase().startsWith('cs=')) {
      codesep = p.slice(3).trim()
    } else {
      sighashSym = p.toLowerCase()
    }
  }
  return { pubkey, sighashSym, codesep }
}

export function formatSigPlaceholderUi(
  pubkey: string,
  sighashSym: string,
  codesep = '',
): string {
  let out = `@sig:${pubkey.trim().toLowerCase()}`
  const sym = sighashSym.trim().toLowerCase()
  if (sym) out += `:${sym}`
  const cs = codesep.trim()
  if (cs) out += `:cs=${cs}`
  return out
}

export function defaultSighashForKind(kind?: string | null): number {
  return kind === 'P2TR' ? 0x00 : 0x01
}

export function effectiveSighash(
  sighash: number | null | undefined,
  kind?: string | null,
): number {
  const def = defaultSighashForKind(kind)
  if (sighash === null || sighash === undefined) return def
  if (sighash === 0x00 && kind !== 'P2TR') return 0x01
  return sighash
}

export function isNonAllSighash(code: number): boolean {
  return code !== 0x00 && code !== 0x01
}

export function sighashShortName(code: number): string {
  const found = SIGHASH_OPTIONS_P2TR.find((o) => o.code === code)
  return found ? found.short : `0x${code.toString(16).padStart(2, '0')}`
}

export function formatBtc(sats: number): string {
  const neg = sats < 0
  const abs = Math.abs(Math.trunc(sats))
  const whole = Math.floor(abs / 100_000_000)
  const frac = (abs % 100_000_000).toString().padStart(8, '0')
  return `${neg ? '-' : ''}${whole}.${frac} BTC`
}

export function formatSats(sats: number): string {
  return `${Math.trunc(sats).toLocaleString('en-US')} sat`
}

export function parseUInt(val: string): number | null {
  const s = val.trim()
  if (!/^\d+$/.test(s)) return null
  const n = Number(s)
  if (!Number.isSafeInteger(n) || n < 0) return null
  return n
}

export function parseU32(val: string): number | null {
  const s = val.trim()
  if (!s) return null
  if (/^0x[0-9a-fA-F]+$/.test(s)) {
    const n = Number.parseInt(s.slice(2), 16)
    if (!Number.isSafeInteger(n) || n < 0 || n > 0xffffffff) return null
    return n
  }
  const n = parseUInt(s)
  if (n === null || n > 0xffffffff) return null
  return n
}

export function formatHexU32(n: number): string {
  return `0x${(n >>> 0).toString(16).padStart(8, '0')}`
}

export function describeSequence(seq: number): string {
  const u = seq >>> 0
  if (u === 0xffffffff) return 'Final（禁 RBF / 禁 LockTime）'
  if (u === 0xfffffffe) return '启用 LockTime（禁 RBF）'
  if (u === 0xfffffffd) return '启用 RBF + LockTime'
  if (u === 0x00000000) return 'ZERO（启用 RBF + LockTime）'
  // BIP 68 relative lock-time: disabled when bit 31 is set
  const disableFlag = (u & 0x80000000) !== 0
  if (disableFlag) {
    return '启用 RBF + LockTime（无相对时间锁）'
  }
  const typeFlag = (u & (1 << 22)) !== 0
  const val = u & 0x0000ffff
  if (typeFlag) {
    return `BIP68 相对时间锁：${val * 512} 秒（${val}×512s）`
  }
  return `BIP68 相对时间锁：${val} 区块`
}

/**
 * Safely evaluate a simple arithmetic expression (+ - * / parentheses) into a non-negative
 * integer satoshi value. Returns null if the expression is invalid or evaluates < 0.
 * Examples: "1290084-1000" -> 1289084, "100000 - 141*2" -> 99718, "50000/2" -> 25000.
 */
export function evalSatExpression(raw: string): number | null {
  const src = raw.replace(/[\s,_]+/g, '')
  if (!src) return null
  // Only allow digits, decimal point, + - * / and parentheses
  if (!/^[0-9.+\-*/()]+$/.test(src)) return null

  let pos = 0

  function parseExpr(): number | null {
    let left = parseTerm()
    if (left === null) return null
    while (pos < src.length && (src[pos] === '+' || src[pos] === '-')) {
      const op = src[pos++]
      const right = parseTerm()
      if (right === null) return null
      left = op === '+' ? left + right : left - right
    }
    return left
  }

  function parseTerm(): number | null {
    let left = parseUnary()
    if (left === null) return null
    while (pos < src.length && (src[pos] === '*' || src[pos] === '/')) {
      const op = src[pos++]
      const right = parseUnary()
      if (right === null) return null
      if (op === '/') {
        if (right === 0) return null
        left = left / right
      } else {
        left = left * right
      }
    }
    return left
  }

  function parseUnary(): number | null {
    if (src[pos] === '+') {
      pos++
      return parseUnary()
    }
    if (src[pos] === '-') {
      pos++
      const v = parseUnary()
      return v === null ? null : -v
    }
    return parsePrimary()
  }

  function parsePrimary(): number | null {
    if (src[pos] === '(') {
      pos++
      const v = parseExpr()
      if (v === null || src[pos] !== ')') return null
      pos++
      return v
    }
    const start = pos
    let hasDot = false
    let hasDigit = false
    while (pos < src.length) {
      const ch = src[pos]
      if (ch >= '0' && ch <= '9') {
        hasDigit = true
        pos++
      } else if (ch === '.' && !hasDot) {
        hasDot = true
        pos++
      } else {
        break
      }
    }
    if (!hasDigit) return null
    const n = Number(src.slice(start, pos))
    return Number.isFinite(n) ? n : null
  }

  const result = parseExpr()
  if (result === null || pos !== src.length || !Number.isFinite(result)) return null
  const rounded = Math.round(result)
  if (!Number.isSafeInteger(rounded) || rounded < 0) return null
  return rounded
}

export function isArithmeticExpr(val: string): boolean {
  const s = val.trim()
  return s.length > 0 && !/^\d+$/.test(s) && /[+\-*/()]/.test(s)
}

export function shortHex(s: string, head = 10, tail = 8): string {
  const t = s.trim()
  if (t.length <= head + tail + 3) return t
  return `${t.slice(0, head)}…${t.slice(-tail)}`
}

export interface ParsedOutpoint {
  txid: string
  vout: number
}

export function parseOutpointLines(text: string): ParsedOutpoint[] {
  const out: ParsedOutpoint[] = []
  const lines = text.split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim()
    if (!line || line.startsWith('#')) continue
    const idx = line.lastIndexOf(':')
    if (idx <= 0) {
      throw new Error(`第 ${i + 1} 行格式错误（需要 txid:vout）：${line}`)
    }
    const txid = line.slice(0, idx).trim().toLowerCase()
    const voutStr = line.slice(idx + 1).trim()
    if (!/^[0-9a-f]{64}$/.test(txid)) {
      throw new Error(`第 ${i + 1} 行 txid 无效（需 64 位十六进制）：${txid}`)
    }
    const vout = parseUInt(voutStr)
    if (vout === null || vout > 0xffffffff) {
      throw new Error(`第 ${i + 1} 行 vout 无效：${voutStr}`)
    }
    out.push({ txid, vout })
  }
  return out
}

export async function copyToClipboard(text: string): Promise<void> {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text)
    return
  }
  const ta = document.createElement('textarea')
  ta.value = text
  ta.style.position = 'fixed'
  ta.style.left = '-9999px'
  document.body.appendChild(ta)
  ta.select()
  document.execCommand('copy')
  document.body.removeChild(ta)
}

export function downloadTextFile(filename: string, content: string, mime = 'application/json') {
  const blob = new Blob([content], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}
