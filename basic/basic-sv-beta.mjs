// © 2026 sun-dive — Apache License 2.0.
/**
 * BASIC → Bitcoin Script, version 1.1 beta: basic-sv.mjs (1.0) and the words a covenant states its rules with.
 *
 * A beta isolated from 1.0: 1.0 is never edited, and this file never imports it, so nothing here can change what 1.0
 * emits. It began as 1.0's copy, and for every program 1.0 compiles it gives 1.0's bytes (test/basic-sv-beta.mjs
 * replays 1.0's corpus against it).
 *
 * The language is BRC-173, the one basic-jf.mjs takes.
 *
 * The compiler does the stack: a variable is a named stack slot, and every OP_PICK and OP_ROLL depth is computed
 * from a live model of the stack (`Asm`), never counted by hand. The BASIC never moves the stack itself.
 *
 * THE HARD RULE carries over:
 *   1. the compiled script says what the program says: `x = 2 * 3 + 4` emits a multiply and an add;
 *   2. fold only what Script cannot express: `^`, as there is no power opcode;
 *   3. never improve a released version in place: a new version, proved against the old one.
 *
 * The scripts are for version 2 (Chronicle) transactions: a small number is pushed as `01 01`, not OP_1, as
 * grafverse's 1.0 pushes it, and version 2 takes it.
 */

export const BASIC_SV_VERSION = '1.1 beta'

/** 1.0 in the fixed point FMUL and FDIV use: 2^32. */
export const BASIC_S = 2 ** 32

/** The opcodes this compiler writes, in BSV's numbering (0x7f-0x81 are SPLIT, NUM2BIN, BIN2NUM). */
export const OP = Object.freeze({
  OP_0: 0x00, OP_PUSHDATA1: 0x4c, OP_PUSHDATA2: 0x4d, OP_PUSHDATA4: 0x4e, OP_1: 0x51,
  OP_IF: 0x63, OP_ELSE: 0x67, OP_ENDIF: 0x68, OP_VERIFY: 0x69,
  OP_TOALTSTACK: 0x6b, OP_FROMALTSTACK: 0x6c, OP_2DROP: 0x6d, OP_DROP: 0x75, OP_DUP: 0x76, OP_NIP: 0x77,
  OP_PICK: 0x79, OP_ROLL: 0x7a,
  OP_SWAP: 0x7c, OP_CAT: 0x7e, OP_SPLIT: 0x7f, OP_NUM2BIN: 0x80, OP_BIN2NUM: 0x81, OP_SIZE: 0x82,
  OP_INVERT: 0x83, OP_AND: 0x84, OP_OR: 0x85, OP_XOR: 0x86, OP_EQUAL: 0x87, OP_EQUALVERIFY: 0x88,
  OP_NEGATE: 0x8f, OP_ABS: 0x90, OP_NOT: 0x91, OP_0NOTEQUAL: 0x92, OP_ADD: 0x93, OP_SUB: 0x94, OP_MUL: 0x95,
  OP_DIV: 0x96, OP_MOD: 0x97, OP_LSHIFT: 0x98, OP_RSHIFT: 0x99, OP_BOOLAND: 0x9a, OP_BOOLOR: 0x9b,
  OP_NUMEQUAL: 0x9c, OP_NUMNOTEQUAL: 0x9e, OP_LESSTHAN: 0x9f, OP_GREATERTHAN: 0xa0, OP_LESSTHANOREQUAL: 0xa1,
  OP_GREATERTHANOREQUAL: 0xa2, OP_MIN: 0xa3, OP_MAX: 0xa4, OP_WITHIN: 0xa5, OP_RIPEMD160: 0xa6, OP_SHA1: 0xa7,
  OP_SHA256: 0xa8, OP_HASH160: 0xa9, OP_HASH256: 0xaa, OP_CHECKSIG: 0xac,
})

// ── chunks and bytes ─────────────────────────────────────────────────────────────────────────────────
// A chunk is { op } or { op, data }: a push carries its own opcode (a length 1-75, or OP_PUSHDATA1/2/4).

export const op = (code) => ({ op: code })

/** Script's minimal number encoding: sign-magnitude, little-endian, no leading zero byte. */
export function snum(n) {
  if (n === 0) return []
  const neg = n < 0
  let x = Math.abs(n)
  const out = []
  while (x > 0) { out.push(x & 0xff); x = Math.floor(x / 256) }
  if (out[out.length - 1] & 0x80) out.push(neg ? 0x80 : 0x00)
  else if (neg) out[out.length - 1] |= 0x80
  return out
}

/** Push a number as the compiler does: OP_0 for zero, otherwise a direct push of its bytes. */
export const PN = (n) => {
  const d = snum(n)
  return d.length === 0 ? op(OP.OP_0) : { op: d.length, data: d }
}

/** A script's bytes from its chunks: each opcode, then a push's length (PUSHDATA1/2/4 only) and data. */
export function toBytes(chunks) {
  const out = []
  for (const c of chunks) {
    if (!Number.isInteger(c.op) || c.op < 0 || c.op > 0xff) throw new Error(`BASIC: an opcode with no number (${c.op})`)
    out.push(c.op)
    if (!c.data) continue
    const n = c.data.length
    if (c.op === OP.OP_PUSHDATA1) out.push(n)
    else if (c.op === OP.OP_PUSHDATA2) out.push(n & 0xff, n >> 8)
    else if (c.op === OP.OP_PUSHDATA4) out.push(n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24)
    else if (c.op > 0x4b) throw new Error(`BASIC: a push with opcode ${c.op} cannot be written`)
    for (const b of c.data) out.push(b)
  }
  return Uint8Array.from(out)
}

/**
 * A signed value in exactly `n` bytes, sign-magnitude little-endian: the form state is carried in.
 * ⚠ It truncates without a word, so a caller checks the value fits first (`fieldMax`).
 */
export function fixedField(v, n) {
  const neg = v < 0
  let x = Math.abs(v)
  const b = []
  for (let k = 0; k < n; k++) { b.push(x % 256); x = Math.floor(x / 256) }
  if (neg) b[n - 1] |= 0x80
  return b
}

// ── the stack model ──────────────────────────────────────────────────────────────────────────────────
/**
 * Every value is referenced by name, and an OP_PICK or OP_ROLL depth is computed from this model. A branch's arms
 * start from the same stack: the model is snapshotted at OP_IF, restored at OP_ELSE, and the arms must agree at
 * OP_ENDIF.
 */
export class Asm {
  constructor(names) {
    this.ops = []
    this.st = names.slice()
    this.snap = []
    this.ifEnd = []
  }
  raw(o, pop = 0, push = []) {
    this.ops.push(o)
    for (let i = 0; i < pop; i++) this.st.pop()
    push.forEach(n => this.st.push(n))
    return this
  }
  o(code, pop = 0, push = []) { return this.raw(op(code), pop, push) }
  num(n, as) { return this.raw(PN(n), 0, [as ?? ('#' + n)]) }
  depth(name) {
    const i = this.st.lastIndexOf(name)
    if (i < 0) throw new Error('unknown: ' + name + ' | ' + this.st.join(','))
    return this.st.length - 1 - i
  }
  pick(name, as) {
    const d = this.depth(name)
    this.raw(PN(d), 0, ['_d'])
    return this.raw(op(OP.OP_PICK), 1, [as ?? name + "'"])
  }
  bin(code, as) { return this.o(code, 2, [as]) }
  /** OP_ROLL: the value moves rather than being copied, so the model removes it from where it was. */
  roll(name, as) {
    const d = this.depth(name)
    this.raw(PN(d), 0, ['_d'])
    this.raw(op(OP.OP_ROLL), 1, [])
    const i = this.st.lastIndexOf(name)
    this.st.splice(i, 1)
    this.st.push(as ?? name)
    return this
  }
  drop(n) { for (let i = 0; i < n; i++) this.o(OP.OP_DROP, 1, []); return this }
  /** Rename the top of the model, without an opcode. */
  rename(as) { this.st.pop(); this.st.push(as); return this }
  ifBegin() { this.o(OP.OP_IF, 1, []); this.snap.push(this.st.slice()); return this }
  elseArm() {
    this.raw(op(OP.OP_ELSE), 0, [])
    this.ifEnd.push(this.st.slice())
    this.st = this.snap[this.snap.length - 1].slice()
    return this
  }
  endIf() {
    this.raw(op(OP.OP_ENDIF), 0, [])
    const a = this.ifEnd.pop(), b = this.st
    this.snap.pop()
    if (a.length !== b.length) {
      throw new Error('branch mismatch: if=' + a.length + ' else=' + b.length +
        '\n  if  : ' + a.join(',') + '\n  else: ' + b.join(','))
    }
    return this
  }
  /** Leave exactly these values above the branch's entry, dropping every intermediate, so both arms agree. */
  armReturn(names) {
    names.slice().reverse().forEach(n => { this.pick(n, '_r'); this.raw(op(OP.OP_TOALTSTACK), 1, []) })
    const base = this.snap[this.snap.length - 1].length
    this.drop(this.st.length - base)
    names.forEach(n => this.raw(op(OP.OP_FROMALTSTACK), 0, [n]))
    return this
  }
  /** As armReturn, clearing the whole stack. */
  armReturnFinal(names) {
    names.slice().reverse().forEach(n => { this.pick(n, '_r'); this.raw(op(OP.OP_TOALTSTACK), 1, []) })
    this.drop(this.st.length)
    names.forEach(n => this.raw(op(OP.OP_FROMALTSTACK), 0, [n]))
    return this
  }
  toAlt(n) { for (let i = 0; i < n; i++) this.o(OP.OP_TOALTSTACK, 1, []); return this }
}

// ── tokens ───────────────────────────────────────────────────────────────────────────────────────────
const KEYWORDS = new Set([
  'LET', 'IF', 'THEN', 'ELSE', 'REM', 'AND', 'OR', 'NOT',
  'FOR', 'TO', 'STEP', 'NEXT', 'DIM', 'VERIFY', 'END', 'ENDIF',
])

/**
 * Keywords are case-insensitive, names case-sensitive. A newline is a token: an `IF … THEN … ELSE …` on one line ends
 * with the line. `&H` is hex BYTES (`$` is the DIM sigil). A `'` or REM comments to the end of the line.
 */
function lex(src) {
  const out = []
  let i = 0
  while (i < src.length) {
    const c = src[i]
    if (c === '\n') {
      if (out.length && out[out.length - 1].k !== 'eol') out.push({ k: 'eol', v: '\n' })
      i++; continue
    }
    if (c === ' ' || c === '\t' || c === '\r') { i++; continue }
    if (c === "'") { while (i < src.length && src[i] !== '\n') i++; continue }
    if ((c === '&') && /[Hh]/.test(src[i + 1] ?? '')) {
      let j = i + 2
      while (j < src.length && /[0-9a-fA-F]/.test(src[j])) j++
      const h = src.slice(i + 2, j)
      if (!h.length || h.length % 2) {
        throw new Error(`BASIC: &H${h} — a hex literal is whole BYTES, so it needs an even number of digits`)
      }
      const d = []
      for (let k = 0; k < h.length; k += 2) d.push(parseInt(h.slice(k, k + 2), 16))
      out.push({ k: 'hex', v: h, d }); i = j; continue
    }
    if (/[0-9]/.test(c)) {
      let j = i; while (j < src.length && /[0-9._]/.test(src[j])) j++
      const raw = src.slice(i, j).replace(/_/g, '')
      out.push({ k: 'num', v: raw, n: Number(raw) }); i = j; continue
    }
    if (/[A-Za-z]/.test(c)) {
      let j = i; while (j < src.length && /[A-Za-z0-9_]/.test(src[j])) j++
      const w = src.slice(i, j)
      const up = w.toUpperCase()
      if (up === 'REM') { while (i < src.length && src[i] !== '\n') i++; continue }
      out.push(KEYWORDS.has(up) ? { k: 'kw', v: up } : { k: 'name', v: w })
      i = j; continue
    }
    const two = src.slice(i, i + 2)
    if (two === '<=' || two === '>=' || two === '<>') { out.push({ k: 'op', v: two }); i += 2; continue }
    if ('+-*/()<>=,:%$^'.includes(c)) { out.push({ k: 'op', v: c }); i++; continue }
    throw new Error(`BASIC: what is ${JSON.stringify(c)}? (at ${i})`)
  }
  return out
}

// ── the parser: precedence climbing ──────────────────────────────────────────────────────────────────
/** Binding power: comparisons loosest, then + -, then * /; `^` tightest, compile-time only, right-associative. */
const BP = {
  'OR': 1, 'AND': 2,
  '=': 3, '<>': 3, '<': 3, '>': 3, '<=': 3, '>=': 3,
  '+': 4, '-': 4,
  '*': 5, '/': 5,
  '^': 6,
}
const RIGHT = new Set(['^'])

class Parser {
  /** `cov`: a covenant's program, where the covenant's words are statements (compileCovenant). */
  constructor(t, cov = false) { this.p = 0; this.t = t; this.cov = cov }
  peek() { return this.t[this.p] }
  peekAt(k) { return this.t[this.p + k] }
  next() { return this.t[this.p++] }
  eat(v) {
    const t = this.peek()
    if (t && (t.v === v)) { this.p++; return true }
    return false
  }
  expect(v) { if (!this.eat(v)) throw new Error(`BASIC: expected ${v}, found ${this.peek()?.v ?? 'end'}`) }
  atEnd() { return this.p >= this.t.length }

  expr(min = 0) {
    let left = this.atom()
    for (;;) {
      const t = this.peek()
      if (!t || (t.k !== 'op' && t.k !== 'kw')) break
      const bp = BP[t.v]
      if (bp === undefined || bp < min) break
      this.next()
      const right = this.expr(RIGHT.has(t.v) ? bp : bp + 1)
      left = { t: 'bin', op: t.v, l: left, r: right }
    }
    return left
  }

  atom() {
    const t = this.next()
    if (!t) throw new Error('BASIC: expression ended early')
    if (t.k === 'num') return { t: 'num', v: t.n }
    if (t.k === 'hex') return { t: 'bytes', d: t.d }
    if (t.k === 'kw' && t.v === 'NOT') return { t: 'call', f: 'NOT', a: [this.atom()] }
    if (t.v === '-') return { t: 'neg', e: this.atom() }
    if (t.v === '(') { const e = this.expr(); this.expect(')'); return e }
    if (t.k === 'name') {
      if (this.eat('(')) {
        const args = []
        if (!this.eat(')')) {
          do { args.push(this.expr()) } while (this.eat(','))
          this.expect(')')
        }
        return { t: 'call', f: t.v.toUpperCase(), a: args }
      }
      return { t: 'var', v: t.v }
    }
    throw new Error(`BASIC: ${t.v} cannot start an expression`)
  }
}

// ── statements ───────────────────────────────────────────────────────────────────────────────────────
// A field ({ name, width, bytes }) is a layout: `DIM v%5` is five bytes of the script read as a number, `t$20`
// twenty raw bytes.

/** `lineScoped`: an IF's arms end at the end of the line. A leading number is a line number, and is dropped. */
function parseStmts(p, stopAt, lineScoped = false) {
  const out = []
  for (;;) {
    p.eat(':')
    let t = p.peek()
    if (t && t.k === 'eol') {
      if (lineScoped) break
      while (p.peek()?.k === 'eol') p.next()
      t = p.peek()
    }
    if (!t) break
    if (t.k === 'kw' && stopAt.includes(t.v)) break
    if (!lineScoped && t.k === 'num') { p.next(); continue }
    if (t.k === 'kw' && t.v === 'LET') { p.next(); out.push(letStmt(p)); continue }
    if (t.k === 'kw' && t.v === 'IF') { p.next(); out.push(ifStmt(p)); continue }
    if (t.k === 'kw' && t.v === 'FOR') {
      if (lineScoped) {
        throw new Error('BASIC: a FOR cannot open inside an IF arm — an IF is line-scoped, so its arms ' +
          'end where the line does, and a FOR does not. Put the FOR on its own line.')
      }
      p.next(); out.push(forStmt(p)); continue
    }
    if (t.k === 'kw' && t.v === 'NEXT') throw new Error('BASIC: a NEXT with no FOR to close')
    if (t.k === 'kw' && t.v === 'VERIFY') { p.next(); out.push({ t: 'verify', e: p.expr() }); continue }
    if (t.k === 'kw' && (t.v === 'END' || t.v === 'ENDIF')) {
      throw new Error(`BASIC: ${t.v === 'END' ? 'END IF' : 'ENDIF'} with no open IF block to close` +
        (p.cov ? ' (an ELSE IF chain is closed by one END IF)' : ''))
    }
    if (t.k === 'kw' && t.v === 'DIM') {
      if (lineScoped) throw new Error('BASIC: DIM declares the script\'s layout — it cannot sit inside an IF')
      p.next(); out.push(dimStmt(p)); continue
    }
    if (p.cov) { const s = covenantStmt(p, t, lineScoped); if (s) { out.push(s); continue } }
    if (t.k === 'name') { out.push(letStmt(p)); continue }
    throw new Error(`BASIC: ${t.v} cannot start a statement`)
  }
  return out
}

/** `x = …`, or `left, right = SPLIT(bytes, at)`: SPLIT is the one word that gives two values. */
function letStmt(p) {
  const n = p.next()
  if (!n || n.k !== 'name') throw new Error('BASIC: LET wants a variable name')
  if (p.eat(',')) {
    const n2 = p.next()
    if (!n2 || n2.k !== 'name') throw new Error('BASIC: two names on the left, and the second is missing')
    if (n2.v === n.v) throw new Error(`BASIC: ${n.v}, ${n.v} = SPLIT(…) — the halves need different names`)
    p.expect('=')
    const e = p.expr()
    if (e.t !== 'call' || e.f !== 'SPLIT' || e.a.length !== 2) {
      throw new Error(`BASIC: ${n.v}, ${n2.v} = … needs SPLIT(bytes, at) on the right — it is the only ` +
        'word that produces two values, a left half and a right half')
    }
    return { t: 'split', left: n.v, right: n2.v, of: e.a[0], at: e.a[1] }
  }
  p.expect('=')
  return { t: 'let', name: n.v, e: p.expr() }
}

/** `IF c THEN … ELSE …` on one line, or a block closed by END IF when nothing follows THEN. */
function ifStmt(p) {
  const cond = p.expr()
  p.expect('THEN')
  if (p.peek()?.k === 'eol' || !p.peek()) {
    const node = ifBlockArms(p, cond)
    if (!p.eat('ENDIF')) {
      if (!p.eat('END')) throw new Error('BASIC: an IF written as a block has to be closed by END IF')
      if (!p.eat('IF')) throw new Error('BASIC: END on its own — did you mean END IF?')
    }
    return node
  }
  const thn = parseStmts(p, ['ELSE'], true)
  const els = p.eat('ELSE') ? parseStmts(p, [], true) : []
  return { t: 'if', cond, then: thn, else: els }
}

/**
 * A block IF's arms, up to the END IF that closes them. In a covenant, `ELSE IF c THEN` ending its line goes on the
 * chain, and the chain's one END IF closes it; it is the IF nested in the ELSE arm, so the Script is the same.
 */
function ifBlockArms(p, cond) {
  const thn = parseStmts(p, ['ELSE', 'END', 'ENDIF'])
  if (!p.eat('ELSE')) return { t: 'if', cond, then: thn, else: [] }
  if (p.cov && p.peek()?.k === 'kw' && p.peek().v === 'IF') {
    const at = p.p
    p.next()
    const c = p.expr()
    if (p.eat('THEN') && (p.peek()?.k === 'eol' || !p.peek())) return { t: 'if', cond, then: thn, else: [ifBlockArms(p, c)] }
    p.p = at                                                 // a one-line IF in the ELSE arm
  }
  return { t: 'if', cond, then: thn, else: parseStmts(p, ['END', 'ENDIF']) }
}

/** `DIM v%5, tag$20`: widths in bytes, 1 to 75, so each field is a one-byte-length push and the offsets hold. */
function dimStmt(p) {
  const fields = []
  do {
    const n = p.next()
    if (!n || n.k !== 'name') throw new Error('BASIC: DIM wants a name — DIM v%5')
    const sig = p.next()
    if (!sig || (sig.v !== '%' && sig.v !== '$')) {
      throw new Error(`BASIC: DIM ${n.v} needs a WIDTH — ${n.v}%5 for a five-byte number, ${n.v}$20 for ` +
        'twenty raw bytes. A field is a layout, and a layout has a size.')
    }
    const w = p.next()
    if (!w || w.k !== 'num' || !Number.isInteger(w.n) || w.n < 1 || w.n > 75) {
      throw new Error(`BASIC: DIM ${n.v} — the width must be a whole number of bytes from 1 to 75 ` +
        '(above 75 a push needs OP_PUSHDATA1, which moves every offset after it)')
    }
    fields.push({ name: n.v, width: w.n, bytes: sig.v === '$' })
  } while (p.eat(','))
  return { t: 'dim', fields }
}

/** `FOR i = <from> TO <to> [STEP <s>] … NEXT [i]`: unrolled at compile time, so the bounds must be known. */
function forStmt(p) {
  const n = p.next()
  if (!n || n.k !== 'name') throw new Error('BASIC: FOR wants a counter name — FOR i = 0 TO 9')
  p.expect('=')
  const from = p.expr()
  p.expect('TO')
  const to = p.expr()
  const step = p.eat('STEP') ? p.expr() : null
  const body = parseStmts(p, ['NEXT'])
  if (!p.eat('NEXT')) throw new Error(`BASIC: FOR ${n.v} is never closed by a NEXT`)
  const after = p.peek()
  if (after && after.k === 'name' && p.peekAt(1)?.v !== '=') {
    p.next()
    if (after.v !== n.v) throw new Error(`BASIC: NEXT ${after.v} closes a FOR ${after.v}, but the open loop is ${n.v}`)
  }
  return { t: 'for', name: n.v, from, to, step, body }
}

// ── emission ─────────────────────────────────────────────────────────────────────────────────────────
// Comparisons are numbers (OP_NUMEQUAL, not OP_EQUAL): `0`, `-0` and a padded zero are one number.
const CMP = {
  '=': OP.OP_NUMEQUAL, '<>': OP.OP_NUMNOTEQUAL,
  '<': OP.OP_LESSTHAN, '>': OP.OP_GREATERTHAN,
  '<=': OP.OP_LESSTHANOREQUAL, '>=': OP.OP_GREATERTHANOREQUAL,
}
const ARITH = {
  '+': OP.OP_ADD, '-': OP.OP_SUB, '*': OP.OP_MUL, '/': OP.OP_DIV,
  'AND': OP.OP_BOOLAND, 'OR': OP.OP_BOOLOR,
}

/** The machine's own words: one opcode each. `SAMEBYTES` is OP_EQUAL, comparing byte strings, not `=`. */
const WORD1 = {
  ABS: OP.OP_ABS, NOT: OP.OP_NOT, NEGATE: OP.OP_NEGATE, ISTRUE: OP.OP_0NOTEQUAL,
  BIN2NUM: OP.OP_BIN2NUM, INVERT: OP.OP_INVERT,
  HASH256: OP.OP_HASH256, HASH160: OP.OP_HASH160,
  SHA256: OP.OP_SHA256, SHA1: OP.OP_SHA1, RIPEMD160: OP.OP_RIPEMD160,
}
const WORD2 = {
  MIN: OP.OP_MIN, MAX: OP.OP_MAX,
  CAT: OP.OP_CAT, NUM2BIN: OP.OP_NUM2BIN, MOD: OP.OP_MOD,
  BITAND: OP.OP_AND, BITOR: OP.OP_OR, BITXOR: OP.OP_XOR,
  LSHIFT: OP.OP_LSHIFT, RSHIFT: OP.OP_RSHIFT,
  SAMEBYTES: OP.OP_EQUAL, CHECKSIG: OP.OP_CHECKSIG,
}

/** Compile statements onto `a`, a stack model that already exists. */
function emitProgram(prog, a, consts, maxOps) {
  const assigned = []
  /** FOR counters: inside their body a compile-time constant, never a stack slot. */
  const loopVars = new Map()
  let unrolled = 0
  let branchDepth = 0

  /** trunc(x·y / 2^32) */
  const fmul = () => { a.o(OP.OP_MUL, 2, ['_p']); a.num(BASIC_S); a.o(OP.OP_DIV, 2, ['_q']) }

  /** Folding is in BigInt: its division truncates toward zero as OP_DIV does; a double does not past 2^53. */
  const divz = (l, r) => {
    if (r === 0n) throw new Error('BASIC: a division by zero the compiler can already see — the spend would fail')
    return l / r
  }
  const SAFE = BigInt(Number.MAX_SAFE_INTEGER)
  const SB = BigInt(BASIC_S)

  /** An expression's value if knowable now, else undefined. Only for `^`, FOR bounds and FOR counters. */
  function constEval(e) {
    switch (e.t) {
      case 'num': return BigInt(Math.round(e.v))
      case 'bytes': return undefined
      case 'var': {
        const lv = loopVars.get(e.v)
        if (lv !== undefined) return lv
        if (Object.prototype.hasOwnProperty.call(consts, e.v)) return BigInt(Math.round(consts[e.v]))
        return undefined
      }
      case 'neg': { const x = constEval(e.e); return x === undefined ? undefined : -x }
      case 'bin': {
        const l = constEval(e.l), r = constEval(e.r)
        if (l === undefined || r === undefined) return undefined
        switch (e.op) {
          case '+': return l + r
          case '-': return l - r
          case '*': return l * r
          case '/': return divz(l, r)
          case '^': {
            if (r < 0n) throw new Error(`BASIC: ${l} ^ ${r} — a negative power is not a whole number`)
            if (r > 4096n) throw new Error(`BASIC: ${l} ^ ${r} — that exponent would build a number ` +
              'nobody can carry in a script')
            return l ** r
          }
          case 'AND': return (l !== 0n && r !== 0n) ? 1n : 0n
          case 'OR': return (l !== 0n || r !== 0n) ? 1n : 0n
          case '=': return l === r ? 1n : 0n
          case '<>': return l !== r ? 1n : 0n
          case '<': return l < r ? 1n : 0n
          case '>': return l > r ? 1n : 0n
          case '<=': return l <= r ? 1n : 0n
          case '>=': return l >= r ? 1n : 0n
        }
        return undefined
      }
      case 'call': {
        const v = e.a.map(constEval)
        if (v.some(x => x === undefined)) return undefined
        switch (e.f) {
          case 'MIN': return v.length === 2 ? (v[0] < v[1] ? v[0] : v[1]) : undefined
          case 'MAX': return v.length === 2 ? (v[0] > v[1] ? v[0] : v[1]) : undefined
          case 'ABS': return v.length === 1 ? (v[0] < 0n ? -v[0] : v[0]) : undefined
          case 'NOT': return v.length === 1 ? (v[0] === 0n ? 1n : 0n) : undefined
          case 'FMUL': return v.length === 2 ? divz(v[0] * v[1], SB) : undefined
          case 'FDIV': return v.length === 2 ? divz(v[0] * SB, v[1]) : undefined
          case 'MOD': return v.length === 2 ? (divz(v[0], v[1]), v[0] % v[1]) : undefined
          case 'WITHIN': return v.length === 3 ? ((v[0] >= v[1] && v[0] < v[2]) ? 1n : 0n) : undefined
        }
        return undefined
      }
    }
  }

  /** No constant folding here: the script says what the program says. */
  function emit(e) {
    switch (e.t) {
      case 'num': a.num(Math.round(e.v)); return
      case 'var': {
        const lv = loopVars.get(e.v)
        if (lv !== undefined) {
          if (lv > SAFE || lv < -SAFE) {
            throw new Error(`BASIC: the FOR counter ${e.v} has reached ${lv}, which is past what this ` +
              'compiler will push as a literal')
          }
          a.num(Number(lv)); return
        }
        if (Object.prototype.hasOwnProperty.call(consts, e.v)) { a.num(Math.round(consts[e.v])); return }
        a.pick(e.v, '_t')
        return
      }
      case 'neg': a.num(0); emit(e.e); a.bin(OP.OP_SUB, '_t'); return
      case 'bin': {
        if (e.op === '^') {                                // no power opcode: the one thing worked out here
          const k = constEval(e)
          if (k === undefined) {
            throw new Error('BASIC: ^ is worked out at COMPILE time, and one side of this one is not ' +
              'known until the script runs. Script has no power opcode, so there is nothing to emit — ' +
              'use a FOR whose counter supplies the exponent.')
          }
          if (k > SAFE || k < -SAFE) {
            throw new Error(`BASIC: ${k} is past what this compiler will push as a literal — beyond ` +
              'the safe-integer range `snum` counts in doubles, and the script would carry a number ' +
              'that is close to the answer rather than the answer')
          }
          a.num(Number(k)); return
        }
        emit(e.l); emit(e.r)
        if (ARITH[e.op] !== undefined) { a.bin(ARITH[e.op], '_t'); return }
        if (CMP[e.op] !== undefined) { a.bin(CMP[e.op], '_t'); return }
        throw new Error(`BASIC: no opcode for ${e.op}`)
      }
      case 'call': {
        const f = e.f
        const need = (n) => {
          if (e.a.length !== n) throw new Error(`BASIC: ${f} takes ${n} argument(s), got ${e.a.length}`)
        }
        if (f === 'FMUL') { need(2); emit(e.a[0]); emit(e.a[1]); fmul(); a.rename('_t'); return }
        if (f === 'FDIV') { need(2); emit(e.a[0]); fdiv0(e.a[1]); return }
        // OP_SIZE keeps its argument, so as a function it is OP_SIZE then OP_NIP
        if (f === 'SIZE') {
          need(1); emit(e.a[0]); a.o(OP.OP_SIZE, 0, ['_sz'])
          a.raw(op(OP.OP_NIP), 0, []); a.st.splice(a.st.length - 2, 1); a.rename('_t'); return
        }
        if (WORD1[f] !== undefined) { need(1); emit(e.a[0]); a.o(WORD1[f], 1, ['_t']); return }
        if (WORD2[f] !== undefined) { need(2); emit(e.a[0]); emit(e.a[1]); a.bin(WORD2[f], '_t'); return }
        if (f === 'WITHIN') {
          need(3); emit(e.a[0]); emit(e.a[1]); emit(e.a[2]); a.o(OP.OP_WITHIN, 3, ['_t']); return
        }
        if (f === 'SPLIT') {
          throw new Error('BASIC: SPLIT gives back TWO values — a left half and a right half — so it ' +
            'needs two names: left, right = SPLIT(bytes, at)')
        }
        throw new Error(`BASIC: no such word — ${f}`)
      }
      case 'bytes': {
        a.raw(e.d.length <= 75 ? { op: e.d.length, data: e.d }
          : { op: OP.OP_PUSHDATA1, data: e.d }, 0, ['_h'])
        return
      }
    }
  }
  /** FDIV(x, y) = trunc(x·2^32 / y): x is scaled before y arrives. */
  function fdiv0(divisor) {
    a.num(BASIC_S); a.o(OP.OP_MUL, 2, ['_p'])
    emit(divisor)
    a.o(OP.OP_DIV, 2, ['_t'])
  }

  /** Which variables a block assigns: needed before either arm is emitted, to balance them. */
  function assignedBy(ss, into) {
    for (const s of ss) {
      if (s.t === 'let') into.add(s.name)
      else if (s.t === 'split') { into.add(s.left); into.add(s.right) }
      else if (s.t === 'for') assignedBy(s.body, into)
      else if (s.t === 'dim' || s.t === 'verify') continue
      else { assignedBy(s.then, into); assignedBy(s.else, into) }
    }
  }

  /**
   * A re-assigned variable's old slot is rolled out and dropped (OP_NIP when it is just below), so the stack does
   * not grow with each assignment. Only outside a branch: armReturn drops by length above the arm's entry.
   */
  function coalesce(name) {
    if (branchDepth > 0) return
    for (;;) {
      const stale = a.st.indexOf(name)
      if (stale < 0 || stale === a.st.lastIndexOf(name)) return
      if (a.st.length - 1 - stale === 1) { a.raw(op(OP.OP_NIP), 0, []); a.st.splice(stale, 1); continue }
      a.raw(PN(a.st.length - 1 - stale), 0, ['_d'])
      a.raw(op(OP.OP_ROLL), 1, [])
      a.st.splice(stale, 1); a.st.push('_stale')
      a.o(OP.OP_DROP, 1, [])
    }
  }

  function run(ss) {
    for (const s of ss) {
      if (s.t === 'let') {
        if (Object.prototype.hasOwnProperty.call(consts, s.name)) {
          throw new Error(`BASIC: ${s.name} is a compile-time constant and cannot be assigned`)
        }
        if (loopVars.has(s.name)) {
          throw new Error(`BASIC: ${s.name} is a FOR counter — it is a constant inside the loop body, ` +
            'because the loop is laid down at compile time and there is nothing left to increment')
        }
        emit(s.e)
        a.rename(s.name)
        coalesce(s.name)
        if (!assigned.includes(s.name)) assigned.push(s.name)
        continue
      }
      if (s.t === 'verify') { emit(s.e); a.o(OP.OP_VERIFY, 1, []); continue }
      if (s.t === 'split') {
        emit(s.of); emit(s.at)
        a.o(OP.OP_SPLIT, 2, [s.left, s.right])
        coalesce(s.left); coalesce(s.right)
        for (const n of [s.left, s.right]) if (!assigned.includes(n)) assigned.push(n)
        continue
      }
      if (s.t === 'for') { unrollFor(s); continue }
      if (s.t === 'dim') {
        throw new Error('BASIC: every DIM must come before the first statement that runs — the layout is ' +
          'fixed before anything can read it, because the offsets it sets are baked into the script')
      }
      // the branch: both arms return the union of what either assigns, in one order, so the stack agrees after
      const names = new Set()
      assignedBy(s.then, names); assignedBy(s.else, names)
      const list = [...names]
      for (const n of list) {
        if (!a.st.includes(n)) {
          throw new Error(`BASIC: ${n} is assigned inside an IF but does not exist before it — ` +
            'give it a value first, or both arms have nothing to agree about')
        }
      }
      emit(s.cond)
      a.ifBegin()
      branchDepth++
      run(s.then)
      if (list.length) a.armReturn(list)
      a.elseArm()
      run(s.else)
      if (list.length) a.armReturn(list)
      branchDepth--
      a.endIf()
      for (const n of list) if (!assigned.includes(n)) assigned.push(n)
      for (const n of list) coalesce(n)
    }
  }

  /** FOR … NEXT, laid down once per trip with the counter substituted; the trips are counted before any opcode. */
  function unrollFor(s) {
    const what = `FOR ${s.name}`
    if (loopVars.has(s.name)) throw new Error(`BASIC: ${what} is already open — a nested loop needs its own counter`)
    const clash = Object.prototype.hasOwnProperty.call(consts, s.name) ? 'constant'
      : a.st.includes(s.name) ? 'variable' : ''
    if (clash) {
      throw new Error(`BASIC: ${what} would shadow the ${clash} ${s.name} that already exists — a counter ` +
        'quietly hiding a real value is how a name comes to read the wrong thing. Pick another letter.')
    }
    const bound = (e, which) => {
      const v = constEval(e)
      if (v === undefined) {
        throw new Error(`BASIC: ${what} — the ${which} has to be known at COMPILE time. Script has no ` +
          'runtime loop, so the body is laid down trip by trip and the count must be a number now, not ' +
          'a value that will only exist while the script runs.')
      }
      return v
    }
    const from = bound(s.from, 'start'), to = bound(s.to, 'end')
    const step = s.step ? bound(s.step, 'STEP') : 1n
    if (step === 0n) throw new Error(`BASIC: ${what} STEP 0 — a counter that never advances has no trip count`)

    const inner = new Set()
    assignedBy(s.body, inner)
    if (inner.has(s.name)) {
      throw new Error(`BASIC: ${s.name} is the ${what} counter and the loop is unrolled, so inside the ` +
        'body it is a constant. Assigning it would change nothing at all — use another variable.')
    }

    const span = to - from
    const trips = (step > 0n ? span >= 0n : span <= 0n) ? span / step + 1n : 0n
    if (trips > BigInt(maxOps)) {
      throw new Error(`BASIC: ${what} unrolls ${trips} times, past the fuse of ${maxOps}. Script grows ` +
        'linearly with the work — raise env.maxOps only once you have priced what comes out.')
    }
    for (let i = from; step > 0n ? i <= to : i >= to; i += step) {
      loopVars.set(s.name, i)
      run(s.body)
      unrolled++
      if (a.ops.length > maxOps) {
        loopVars.delete(s.name)
        throw new Error(`BASIC: ${what} has laid down ${a.ops.length} opcodes, past the fuse of ${maxOps}`)
      }
    }
    loopVars.delete(s.name)
  }

  run(prog)
  return { assigned, unrolled }
}

function parseProgram(src, cov = false) {
  const p = new Parser(lex(src), cov)
  const prog = parseStmts(p, [])
  if (!p.atEnd()) throw new Error(`BASIC: stopped making sense at ${p.peek()?.v}`)
  return prog
}

/**
 * Compile a program against a stack that already exists.
 * env: { stack: names bottom first, consts?: { name: number }, maxOps?: the unroll fuse (500,000) }
 * → { ops: chunks, stack, assigned, unrolled }; `toBytes(ops)` is the script.
 */
export function compileBasic(src, env) {
  const prog = parseProgram(src)
  if (prog.some(s => s.t === 'dim')) {
    throw new Error('BASIC: DIM declares a state LAYOUT inside a covenant\'s own script, which needs ' +
      'the field offset and the peel and rebuild around it — compile it with compileState, not compileBasic')
  }
  const a = new Asm(env.stack.slice())
  const r = emitProgram(prog, a, env.consts ?? {}, env.maxOps ?? 500_000)
  return { ops: a.ops, stack: a.st, assigned: r.assigned, unrolled: r.unrolled }
}

// ── DIM: the state layer ─────────────────────────────────────────────────────────────────────────────
// A covenant carries its state in its own locking script, PRE ‖ <w0>f0 ‖ … ‖ <wN>fN ‖ SUF, and reads it back by
// splitting its scriptCode at constant offsets. PRE runs to the first field's DATA (its push opcode included); SUF
// is the rest, the code itself.

/** The varint BIP143 puts in front of a scriptCode of this length. */
export const scriptCodeVarIntSize = (len) => (len < 253 ? 1 : len < 65536 ? 3 : 5)

/** The largest magnitude a `%width` field holds: sign-magnitude, one bit for the sign. */
export const fieldMax = (width) => 2 ** (8 * width - 1) - 1

const pushBytes = (d) => ({ op: d.length, data: d })

/** A state's fields as the literal pushes at the head of the locking script; a value too large is refused. */
export function stateChunks(layout, values) {
  return layout.map(f => {
    const v = values[f.name]
    if (v === undefined) throw new Error(`BASIC: no value for the field ${f.name}`)
    if (f.bytes) {
      if (!Array.isArray(v)) throw new Error(`BASIC: ${f.name} is a $ field — it wants ${f.width} raw bytes`)
      if (v.length !== f.width) throw new Error(`BASIC: ${f.name} is ${v.length} bytes, but DIM says ${f.width}`)
      return pushBytes(v)
    }
    if (typeof v !== 'number' || !Number.isInteger(v)) throw new Error(`BASIC: ${f.name} wants a whole number`)
    if (Math.abs(v) > fieldMax(f.width)) {
      throw new Error(`BASIC: ${f.name} = ${v} does not fit in ${f.width} bytes (max ±${fieldMax(f.width)}) — ` +
        'widen the DIM, because truncating it silently is how a covenant comes to disagree with itself')
    }
    return pushBytes(fixedField(v, f.width))
  })
}

/**
 * Compile a program that reads and writes the script's own state: the peel leaves every field a named slot, the
 * program runs, and the rebuild gathers the fields by name (a re-assigned field moves to the top of the stack).
 * env: { fieldOffset: where the first field's data starts in the scriptCode, stack?, consts?, maxOps? }
 * → { layout, peel, body, rebuild, ops (all three), stack, assigned, unrolled }
 */
export function compileState(src, env) {
  const prog = parseProgram(src)
  const layout = []
  const body = []
  let running = false
  for (const s of prog) {
    if (s.t !== 'dim') { running = true; body.push(s); continue }
    if (running) {
      throw new Error('BASIC: every DIM must come before the first statement that runs — the layout is ' +
        'fixed before anything can read it')
    }
    for (const f of s.fields) {
      if (f.name === 'PRE' || f.name === 'SUF') {
        throw new Error(`BASIC: PRE and SUF are the script either side of the fields — ${f.name} is taken`)
      }
      if (layout.some(g => g.name === f.name)) throw new Error(`BASIC: ${f.name} is DIMmed twice`)
      layout.push(f)
    }
  }
  if (!layout.length) throw new Error('BASIC: compileState needs at least one DIM — that is what it compiles')

  const a = new Asm([...(env.stack ?? []), 'scriptCode'])
  const swap = () => {
    a.raw(op(OP.OP_SWAP), 0, [])
    const n = a.st.length
    const t = a.st[n - 1]; a.st[n - 1] = a.st[n - 2]; a.st[n - 2] = t
  }
  const nip = () => { a.raw(op(OP.OP_NIP), 0, []); a.st.splice(a.st.length - 2, 1) }
  /** OP_ROLL, except that rolling the top onto itself is two bytes for nothing. */
  const rollUp = (name) => { if (a.depth(name) !== 0) a.roll(name) }

  // the peel: every field but the first has its own one-byte push opcode to cut away
  a.num(env.fieldOffset)
  a.o(OP.OP_SPLIT, 2, ['PRE', '_rest'])
  layout.forEach((f, i) => {
    if (i > 0) { a.o(OP.OP_1, 0, ['_1']); a.o(OP.OP_SPLIT, 2, ['_pfx', '_rest']); nip() }
    a.num(f.width)
    a.o(OP.OP_SPLIT, 2, [f.name, '_rest'])
    if (!f.bytes) { swap(); a.o(OP.OP_BIN2NUM, 1, [f.name]); swap() }
  })
  a.rename('SUF')
  const peel = a.ops.slice()

  // the body
  const r = emitProgram(body, a, env.consts ?? {}, env.maxOps ?? 500_000)
  for (const n of ['PRE', 'SUF']) {
    if (r.assigned.includes(n)) throw new Error(`BASIC: ${n} is the script itself — assigning it would ` +
      'rewrite the covenant rather than its state')
  }
  const bodyOps = a.ops.slice(peel.length)

  // the rebuild: a $ field's width is checked only when the program assigned it
  const seal = (f) => {
    if (!f.bytes) { a.num(f.width); a.o(OP.OP_NUM2BIN, 2, [f.name]); return }
    if (r.assigned.includes(f.name)) {
      a.o(OP.OP_SIZE, 0, ['_sz']); a.num(f.width); a.o(OP.OP_EQUALVERIFY, 2, [])
    }
  }
  for (let i = layout.length - 1; i > 0; i--) {
    rollUp(layout[i].name); seal(layout[i]); a.o(OP.OP_TOALTSTACK, 1, [])
  }
  rollUp('PRE')
  rollUp(layout[0].name)
  seal(layout[0])
  a.o(OP.OP_CAT, 2, ['_s'])
  for (let i = 1; i < layout.length; i++) {
    a.raw(pushBytes([layout[i].width]), 0, ['_w'])
    a.o(OP.OP_CAT, 2, ['_s'])
    a.o(OP.OP_FROMALTSTACK, 0, ['_f'])
    a.o(OP.OP_CAT, 2, ['_s'])
  }
  rollUp('SUF')
  a.o(OP.OP_CAT, 2, ['script'])

  return {
    layout, peel, body: bodyOps, rebuild: a.ops.slice(peel.length + bodyOps.length),
    ops: a.ops, stack: a.st, assigned: r.assigned, unrolled: r.unrolled,
  }
}

// ── the covenant (1.1 beta) ──────────────────────────────────────────────────────────────────────────
// A covenant compiled whole, its rules stated in its own program:
//
//   the state    the DIM fields, pushed at the head of the script and dropped: the program reads them from the
//                script code in the checked preimage, the only copy a miner has verified
//   the frame    OP_PUSH_TX checks the preimage the spend pushed; then the frame reads from it what the program
//                needs: the outputs' hash, the spent output's value and, where a word needs them, the lock time,
//                the sequence and TXID; then the script code, peeled into PRE, the fields and SUF
//   the program  its INPUTs checked and bound, then its statements
//   the bind     HASH256 of the outputs it stated, then the spender's own, against the outputs' hash; the stack is
//                cleared to that one result
//
// The words (statements only in a covenant, so 1.0's programs read as they did):
//   INPUT key$33, n%2, data$         what every spend pushes, in this order: `$33` exactly 33 bytes, `$` any length,
//                                    `%2` a number of at most 2 bytes (`%` at most 8), read as BIN2NUM reads it
//   OUTPUT n = THIS [WITH f = v, …]  output n is this script, its fields as they stand but f = v, holding the
//                                    satoshis of the output spent
//   OUTPUT n = PAY amount TO key     output n pays amount satoshis to key's address, key a public key (P2PKH)
//   SIGNED BY key                    the spend carries a signature by key: one signature, whichever key asks
//   NOT BEFORE t                     the lock time is at least t and of t's kind (below 500,000,000 a block
//                                    height, from there a time), and the sequence is not final
//   TXID                             the transaction the spent output sits in, as its bytes run in the outpoint
//   ELSE IF c THEN                   at the end of its line, goes on a block IF's chain; one END IF closes the chain
//
// Outputs are numbered from 0 on each path through the program; the spender's own outputs follow them. A spend
// pushes, bottom first: the signature (when the program says SIGNED BY), each INPUT, the spender's outputs
// serialized, and the preimage, made with SIGHASH_ALL | FORKID.
//
// Each word compiles to the program it stands for, in 1.0's words, and the stack model places it. Their Script
// is that of hand-written covenants: BRC-226's replicate (THIS WITH, PAY) and transfer (SIGNED BY), grafverse's
// basicCovenant.ts (the bind) and oxoSeatFrame.ts (the lock time widened to five bytes, the sequence compared as
// bytes, as a number `ffffffff` would read as less than `fffffffe`).

/** OP_PUSH_TX's public keys, a = 0x11…11 and k = 0x22…22, and what follows from them (grafverse pushtx.ts). */
const PUSHTX = Object.freeze({
  Q: '034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa',
  rDer: '0220466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27',
  raLE: 'ff2124d658a1d062565b70e9ce3f5dd2007787210f479d9f683773d22417233c',
  nLE: '414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff00',
  kInvLE: '5ce5f9aa4d120993bb99d9410bdf471ad0f2772bebbc9be31d946f64957f63c400',
})
/** The sighash type the frame's signature carries, and so the preimage a spend pushes. */
export const COVENANT_SCOPE = 0x41
const hexBytes = (h) => (h.match(/../g) ?? []).map(x => parseInt(x, 16))

/** A push of any length: OP_0 for none, then direct, PUSHDATA1, PUSHDATA2, PUSHDATA4. */
export function pushData(d) {
  const data = Array.from(d)
  if (data.length === 0) return op(OP.OP_0)
  if (data.length <= 75) return { op: data.length, data }
  if (data.length <= 0xff) return { op: OP.OP_PUSHDATA1, data }
  if (data.length <= 0xffff) return { op: OP.OP_PUSHDATA2, data }
  return { op: OP.OP_PUSHDATA4, data }
}
const p1 = (b) => ({ op: 1, data: [b] })

/** Reverses the top item, `len` bytes exactly. */
function reverseOps(len) {
  const out = []
  for (let i = 0; i < len - 1; i++) out.push(op(OP.OP_1), op(OP.OP_SPLIT))
  for (let i = 0; i < len - 1; i++) out.push(op(OP.OP_SWAP), op(OP.OP_CAT))
  return out
}

/**
 * The preimage on top is the spend's own, or the spend fails; it stays on top. The script derives the signature
 * s = k⁻¹(e + r·a) mod n over e = HASH256(preimage), writes it as minimal DER, and checks it against Q = a·G.
 */
function pushTxVerifyOps() {
  const c = Object.fromEntries(Object.entries(PUSHTX).map(([k, v]) => [k, hexBytes(v)]))
  return [
    op(OP.OP_DUP),
    op(OP.OP_HASH256), ...reverseOps(32), p1(0x00), op(OP.OP_CAT), op(OP.OP_BIN2NUM),
    pushData(c.raLE), op(OP.OP_ADD), pushData(c.nLE), op(OP.OP_MOD),
    pushData(c.kInvLE), op(OP.OP_MUL), pushData(c.nLE), op(OP.OP_MOD),
    op(OP.OP_SIZE), p1(33), op(OP.OP_SWAP), op(OP.OP_SUB), op(OP.OP_TOALTSTACK),
    p1(33), op(OP.OP_NUM2BIN), ...reverseOps(33),
    op(OP.OP_FROMALTSTACK), op(OP.OP_SPLIT), op(OP.OP_NIP),
    op(OP.OP_SIZE), op(OP.OP_SWAP), op(OP.OP_CAT),
    p1(0x02), op(OP.OP_SWAP), op(OP.OP_CAT),
    pushData(c.rDer), op(OP.OP_SWAP), op(OP.OP_CAT),
    op(OP.OP_SIZE), op(OP.OP_SWAP), op(OP.OP_CAT),
    p1(0x30), op(OP.OP_SWAP), op(OP.OP_CAT),
    p1(COVENANT_SCOPE), op(OP.OP_CAT),
    pushData(c.Q), op(OP.OP_CHECKSIG), op(OP.OP_VERIFY),
  ]
}

/** `width` bytes, `fromEnd` bytes from the preimage's end: BIP143 puts the last fields at fixed distances there. */
const tailOps = (fromEnd, width) => [
  op(OP.OP_SIZE), p1(fromEnd), op(OP.OP_SUB), op(OP.OP_SPLIT), op(OP.OP_NIP), p1(width), op(OP.OP_SPLIT), op(OP.OP_DROP),
]
/** From the preimage on top, each leaves one field in its place. */
const PREIMAGE = {
  _ho: () => tailOps(40, 32),
  _v8: () => tailOps(52, 8),
  _seq: () => tailOps(44, 4),
  _lock: () => [...tailOps(8, 4), p1(0x00), op(OP.OP_CAT), op(OP.OP_BIN2NUM)],
  TXID: () => [p1(68), op(OP.OP_SPLIT), op(OP.OP_NIP), p1(32), op(OP.OP_SPLIT), op(OP.OP_DROP)],
  scriptCode: () => [p1(104), op(OP.OP_SPLIT), op(OP.OP_NIP), op(OP.OP_SIZE), p1(52), op(OP.OP_SUB), op(OP.OP_SPLIT), op(OP.OP_DROP)],
}

/** The covenant's statements, read only where the program is a covenant's. */
function covenantStmt(p, t, lineScoped) {
  const w = (k) => k?.k === 'name' ? k.v.toUpperCase() : undefined
  const next = p.peekAt(1)
  if (w(t) === 'INPUT' && next?.k === 'name') {
    if (lineScoped) throw new Error('BASIC: INPUT names what a spend pushes: it cannot sit inside an IF')
    p.next(); return inputStmt(p)
  }
  if (w(t) === 'OUTPUT' && next?.k === 'num') { p.next(); return outputStmt(p) }
  if (w(t) === 'SIGNED' && w(next) === 'BY') { p.next(); p.next(); return { t: 'signed', key: p.expr() } }
  if (t.k === 'kw' && t.v === 'NOT' && w(next) === 'BEFORE') { p.next(); p.next(); return { t: 'notbefore', e: p.expr() } }
  return null
}

/** `INPUT key$33, n%2, data$`, as jetBASIC writes it. */
function inputStmt(p) {
  const items = []
  do {
    const n = p.next()
    if (!n || n.k !== 'name') throw new Error('BASIC: INPUT wants a name: INPUT key$33, n%2')
    const sig = p.next()
    if (!sig || (sig.v !== '$' && sig.v !== '%')) {
      throw new Error(`BASIC: INPUT ${n.v} needs a sigil: ${n.v}$ for bytes, ${n.v}%2 for a number of at most two bytes`)
    }
    let width = null
    if (p.peek()?.k === 'num') {
      const v = p.next().n
      const most = sig.v === '%' ? 8 : 0xffffffff
      if (!Number.isInteger(v) || v < 1 || v > most) {
        throw new Error(`BASIC: INPUT ${n.v}${sig.v}${v}: the width must be a whole number of bytes from 1 to ${most}`)
      }
      width = v
    }
    items.push({ name: n.v, bytes: sig.v === '$', width: width ?? (sig.v === '%' ? 8 : null) })
  } while (p.eat(','))
  return { t: 'input', items }
}

/** `OUTPUT n = THIS [WITH f = v, …]` or `OUTPUT n = PAY amount TO key`. */
function outputStmt(p) {
  const n = p.next().n
  if (!Number.isInteger(n) || n < 0) throw new Error(`BASIC: OUTPUT ${n}: an output's number is a whole number from 0`)
  p.expect('=')
  const k = p.next()
  const w = k?.k === 'name' ? k.v.toUpperCase() : undefined
  if (w === 'THIS') {
    const withs = []
    if (p.peek()?.k === 'name' && p.peek().v.toUpperCase() === 'WITH') {
      p.next()
      do {
        const f = p.next()
        if (!f || f.k !== 'name') throw new Error('BASIC: THIS WITH wants a field: THIS WITH holder = key')
        if (withs.some(x => x.name === f.v)) throw new Error(`BASIC: THIS WITH sets ${f.v} twice`)
        p.expect('=')
        withs.push({ name: f.v, e: p.expr() })
      } while (p.eat(','))
    }
    return { t: 'output', n, kind: 'this', withs }
  }
  if (w === 'PAY') {
    const amount = p.expr()
    p.expect('TO')
    return { t: 'output', n, kind: 'pay', amount, key: p.expr() }
  }
  throw new Error(`BASIC: OUTPUT ${n} = THIS [WITH field = value, …], or OUTPUT ${n} = PAY amount TO key`)
}

/** The names an expression reads. */
function namesIn(e, into = new Set()) {
  if (!e) return into
  if (e.t === 'var') into.add(e.v)
  else if (e.t === 'bin') { namesIn(e.l, into); namesIn(e.r, into) }
  else if (e.t === 'neg') namesIn(e.e, into)
  else if (e.t === 'call') e.a.forEach(x => namesIn(x, into))
  return into
}

/**
 * The covenant's words written out as the 1.0 statements they stand for. Returns the statements and what the frame
 * must supply: the signature, the lock time and sequence, TXID.
 */
function lowerCovenant(body, layout) {
  const V = (v) => ({ t: 'var', v }), N = (v) => ({ t: 'num', v }), B = (d) => ({ t: 'bytes', d })
  const C = (f, ...a) => ({ t: 'call', f, a })
  const bin = (o, l, r) => ({ t: 'bin', op: o, l, r })
  const verify = (e) => ({ t: 'verify', e })
  const need = { sig: false, lock: false, seq: false, txid: false }
  const fields = new Map(layout.map(f => [f.name, f]))

  // a $ field the program assigns is checked for its width wherever an output carries it
  const assigned = new Set()
  const scan = (ss) => ss.forEach(s => {
    if (s.t === 'let') assigned.add(s.name)
    else if (s.t === 'split') { assigned.add(s.left); assigned.add(s.right) }
    else if (s.t === 'for') scan(s.body)
    else if (s.t === 'if') { scan(s.then); scan(s.else) }
  })
  scan(body)
  for (const n of ['PRE', 'SUF', 'TXID']) {
    if (assigned.has(n)) throw new Error(`BASIC: ${n} is the covenant's own, and cannot be assigned`)
  }

  const exprs = (s) => s.t === 'let' ? [s.e] : s.t === 'verify' ? [s.e] : s.t === 'split' ? [s.of, s.at]
    : s.t === 'if' ? [s.cond] : s.t === 'for' ? [s.from, s.to, s.step]
    : s.t === 'output' ? (s.kind === 'pay' ? [s.amount, s.key] : s.withs.map(x => x.e))
    : s.t === 'signed' ? [s.key] : s.t === 'notbefore' ? [s.e] : []

  const thisScript = (withs, out) => {
    for (const x of withs) {
      if (!fields.has(x.name)) throw new Error(`BASIC: THIS WITH ${x.name}: ${x.name} is not one of the DIM fields`)
    }
    let e = V('PRE')
    layout.forEach((f, i) => {
      if (i > 0) e = C('CAT', e, B([f.width]))
      const x = withs.find(y => y.name === f.name)
      const v = x ? x.e : V(f.name)
      if (f.bytes && (x || assigned.has(f.name))) out.push(verify(bin('=', C('SIZE', v), N(f.width))))
      e = C('CAT', e, f.bytes ? v : C('NUM2BIN', v, N(f.width)))
    })
    return C('CAT', e, V('SUF'))
  }

  /** `count`: the outputs stated so far on this path, or null after an IF whose arms stated different numbers. */
  function walk(ss, count, inFor) {
    const out = []
    for (const s of ss) {
      for (const e of exprs(s)) if (namesIn(e).has('TXID')) need.txid = true
      if (s.t === 'input') throw new Error('BASIC: every INPUT comes before the first statement that runs')
      if (s.t === 'output') {
        if (inFor) throw new Error(`BASIC: OUTPUT ${s.n} inside a FOR would state the same output on every trip`)
        if (count === null) {
          throw new Error(`BASIC: OUTPUT ${s.n} follows an IF whose arms state different numbers of outputs, so its ` +
            'place is not known: state it inside each arm')
        }
        if (s.n !== count) throw new Error(`BASIC: OUTPUT ${s.n} on a path that has stated ${count}: outputs are numbered 0, 1, 2 … in order`)
        const bytes = s.kind === 'this'
          ? C('CAT', V('_v8'), thisScript(s.withs, out))
          : C('CAT', C('CAT', C('CAT', C('NUM2BIN', s.amount, N(8)), B([0x19, 0x76, 0xa9, 0x14])), C('HASH160', s.key)), B([0x88, 0xac]))
        out.push({ t: 'let', name: '_outs', e: C('CAT', V('_outs'), bytes) })
        count++
        continue
      }
      if (s.t === 'signed') { need.sig = true; out.push(verify(C('CHECKSIG', V('_sig'), s.key))); continue }
      if (s.t === 'notbefore') {
        need.lock = need.seq = true
        out.push(verify(bin('>=', V('_lock'), s.e)))
        out.push(verify(bin('OR', bin('>=', s.e, N(500000000)), bin('<', V('_lock'), N(500000000)))))
        out.push(verify(C('NOT', C('SAMEBYTES', V('_seq'), B([0xff, 0xff, 0xff, 0xff])))))
        continue
      }
      if (s.t === 'if') {
        const a = walk(s.then, count, inFor), b = walk(s.else, count, inFor)
        out.push({ ...s, then: a.out, else: b.out })
        count = a.count === b.count ? a.count : null
        continue
      }
      if (s.t === 'for') { out.push({ ...s, body: walk(s.body, count, true).out }); continue }
      out.push(s)
    }
    return { out, count }
  }
  return { body: walk(body, 0, false).out, need }
}

/** The peel: the script code, split into PRE, each field (a % field as a number) and SUF. */
function peelInto(a, layout, fieldOffset) {
  a.num(fieldOffset)
  a.o(OP.OP_SPLIT, 2, ['PRE', '_rest'])
  layout.forEach((f, i) => {
    if (i > 0) { a.o(OP.OP_1, 0, ['_1']); a.o(OP.OP_SPLIT, 2, ['_pfx', '_rest']); a.raw(op(OP.OP_NIP), 0, []); a.st.splice(a.st.length - 2, 1) }
    a.num(f.width)
    a.o(OP.OP_SPLIT, 2, [f.name, '_rest'])
    if (!f.bytes) {
      a.raw(op(OP.OP_SWAP), 0, []); [a.st[a.st.length - 1], a.st[a.st.length - 2]] = [a.st[a.st.length - 2], a.st[a.st.length - 1]]
      a.o(OP.OP_BIN2NUM, 1, [f.name])
      a.raw(op(OP.OP_SWAP), 0, []); [a.st[a.st.length - 1], a.st[a.st.length - 2]] = [a.st[a.st.length - 2], a.st[a.st.length - 1]]
    }
  })
  a.rename('SUF')
}

function covenantOps(prog, env, fieldOffset) {
  const layout = [], inputs = [], body = []
  let running = false
  for (const s of prog) {
    if (s.t === 'dim' || s.t === 'input') {
      if (running) throw new Error(`BASIC: every ${s.t === 'dim' ? 'DIM' : 'INPUT'} comes before the first statement that runs`)
      if (s.t === 'dim') layout.push(...s.fields); else inputs.push(...s.items)
      continue
    }
    running = true
    body.push(s)
  }
  if (!layout.length) throw new Error('BASIC: a covenant needs at least one DIM: its state')
  const taken = new Set(['PRE', 'SUF', 'TXID'])
  for (const x of [...layout, ...inputs]) {
    if (taken.has(x.name)) throw new Error(`BASIC: ${x.name} is ${['PRE', 'SUF', 'TXID'].includes(x.name) ? 'the covenant\'s own' : 'named twice'}`)
    taken.add(x.name)
  }
  const low = lowerCovenant(body, layout)

  const names = [...(low.need.sig ? ['_sig'] : []), ...inputs.map(i => i.name), '_spender', '_pre']
  const a = new Asm(names)
  for (const c of stateChunks(layout, env.state ?? {})) a.raw(c, 0, ['_field'])
  while (a.st[a.st.length - 1] === '_field' && a.st[a.st.length - 2] === '_field') a.o(OP.OP_2DROP, 2, [])
  if (a.st[a.st.length - 1] === '_field') a.o(OP.OP_DROP, 1, [])
  a.ops.push(...pushTxVerifyOps())
  const read = (name) => { a.pick('_pre', name); a.ops.push(...PREIMAGE[name]()) }
  read('_ho'); read('_v8')
  if (low.need.lock) read('_lock')
  if (low.need.seq) read('_seq')
  if (low.need.txid) read('TXID')
  if (a.depth('_pre') !== 0) a.roll('_pre')
  a.ops.push(...PREIMAGE.scriptCode()); a.rename('scriptCode')
  peelInto(a, layout, fieldOffset)

  const V = (v) => ({ t: 'var', v }), N = (v) => ({ t: 'num', v })
  const C = (f, ...x) => ({ t: 'call', f, a: x })
  const pre = []
  for (const i of inputs) {
    if (i.bytes) { if (i.width !== null) pre.push({ t: 'verify', e: { t: 'bin', op: '=', l: C('SIZE', V(i.name)), r: N(i.width) } }); continue }
    pre.push({ t: 'verify', e: { t: 'bin', op: '<=', l: C('SIZE', V(i.name)), r: N(i.width) } })
    pre.push({ t: 'let', name: i.name, e: C('BIN2NUM', V(i.name)) })
  }
  a.num(0, '_outs')
  const bind = { t: 'let', name: '_ok', e: C('SAMEBYTES', C('HASH256', C('CAT', V('_outs'), V('_spender'))), V('_ho')) }
  const r = emitProgram([...pre, ...low.body, bind], a, env.consts ?? {}, env.maxOps ?? 500_000)
  a.armReturnFinal(['_ok'])
  return { ops: a.ops, layout, inputs, signed: low.need.sig, assigned: r.assigned, unrolled: r.unrolled }
}

/**
 * Compile a covenant: its DIM fields, its INPUTs, its program and the frame around them.
 * env: { state: { field: value } for this instance, consts?, maxOps? }
 * → { ops, script (bytes), layout, inputs, signed, assigned, unrolled }. The first field's data starts one byte
 * into the script, after the varint BIP143 puts in front of the script code, so the script is built once to learn
 * its length and then again.
 */
export function compileCovenant(src, env = {}) {
  const prog = parseProgram(src, true)
  const probe = toBytes(covenantOps(prog, env, 1).ops).length
  const c = covenantOps(prog, env, scriptCodeVarIntSize(probe) + 1)
  const script = toBytes(c.ops)
  if (script.length !== probe) throw new Error('BASIC: the covenant changed length between its two builds')
  return { ...c, script }
}

/**
 * A spend's unlocking script for a covenant from compileCovenant, bottom first: the signature (when it says SIGNED
 * BY), each INPUT (one not given: zero bytes of its width, or 0; a number given as bytes is pushed as they are),
 * the spender's outputs, the preimage.
 */
export function covenantUnlock(cov, { sig = [], inputs = {}, spenderOutputs = [], preimage }) {
  if (!preimage) throw new Error('covenantUnlock: the preimage is what the frame checks; it is required')
  const out = []
  if (cov.signed) out.push(pushData(sig))
  for (const i of cov.inputs) {
    let v = inputs[i.name]
    if (v === undefined) v = i.bytes ? new Array(i.width ?? 0).fill(0) : 0
    out.push(pushData(i.bytes || Array.isArray(v) ? v : snum(v)))
  }
  out.push(pushData(spenderOutputs), pushData(preimage))
  return out
}

/** For the reader (unbasic-sv-beta.mjs): the frame's runs as this compiler writes them, and its parser. */
export const FRAME = Object.freeze({ pushTxVerifyOps, PREIMAGE })
export const parseBasic = (src, cov = false) => parseProgram(src, cov)
