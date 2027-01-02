// © 2027 sun-dive. Apache License 2.0 - see LICENSE.
/**
 * BASIC → jetForth 4: the compiler for the covenants of jetmora's threads.
 *
 * A covenant is the script in the output at a thread's tip, and it decides whether a tick may spend that output. It is
 * written in BASIC and compiled here. The language is BRC-173, the one Bitcoin BASIC takes: this began as a port of
 * basic-sv-1.5-beta.mjs, and a program that both can compile means the same in both. unbasic-jf4.mjs reads a compiled
 * covenant back. tools/interpreter-jf4.mjs and server/interpreter-jf4.php judge its ticks.
 *
 *   VERSION JF 4                                            the first line names the version
 *   DIM owner$32, details$32                                the thread's state: $32 is 32 bytes, %4 a number in 4
 *   INPUT packed$                                           what a tick brings: $ bytes of any length, $32 exactly 32,
 *                                                           %2 a number of at most 2 bytes, % of at most 8
 *   SIGNED BY owner                                         the tick brings an Ed25519 signature by that key
 *   VERIFY SIZE(packed) <= 1687
 *   OUTPUT 0 = THIS TICKED WITH details = SHA256(packed)    the thread goes on: this script, its state brought up to date
 *
 * Bytes are written in hex, &H666f656e, or as text in quotes: "foen" is the same four, one for each character. The text is
 * plain ASCII, without a quote in it. SAMEBYTES compares bytes, and = compares numbers.
 *
 * ── THE SCRIPT ───────────────────────────────────────────────────────────────────────────────────────────────────────
 *   the declaration   62 04 00 4A 46: VER JF 4
 *   the state         each DIM field, one push of its own width
 *   the count         DEPTH, how many, NUMEQUALVERIFY: the tick brought what INPUT and SIGNED BY name, and nothing more
 *   the sizes         each INPUT that says one
 *   the program       its statements, in order
 *   the outputs       HASH256 of the outputs the program named is the tick's OUTPUTS-HASH, so the tick has those and no
 *                     others. That is what is left on top, true or false
 * A tick's own script pushes the signature, where the program says SIGNED BY, then each INPUT in order (covenantUnlock).
 *
 * ── A COVENANT'S WORDS ───────────────────────────────────────────────────────────────────────────────────────────────
 *   SIGNED BY key            an Ed25519 signature by key over HASH256(PREIMAGE). One signature, whichever key asks
 *   NOT BEFORE t             the tick's number, its nSequence, is at least t
 *   OUTPUT n = THIS          output n is this script, its fields as they stand, with the value of the output spent
 *     TICKED                   the next tick, never another: its value is the spent value + 1, and the tick's nSequence
 *                              is that same number
 *     WITH f = v, …            but field f holds v
 *     HOLDING amount           its value is amount
 *   TXID                     the tick before this one: the 32 bytes the outpoint names it by
 * Outputs are numbered from 0 on each path through the program, and every path names at least one, as a tick has one.
 *
 * ── HOW IT COMPILES ──────────────────────────────────────────────────────────────────────────────────────────────────
 *   values      each name is an item on the stack, and the compiler works out where it is. A value is moved where it is
 *               read for the last time, and copied before that. Numbers are exact, at any size
 *   IF          both arms leave the same names in the same places: those the IF gives a value, above what was there
 *   FOR … NEXT  one loop, its body written once: DO, the count, the body, LOOP. The interpreter holds the counter, and a
 *               pass leaves the stack as it found it, but for the values the names it assigns have now
 *   THIS        SCRIPTCODE, the script with its length, cut where a field changes and joined again
 *   a field     is the bytes the script pushes. Where a program reads a % field's bytes, BIN2NUM gives the number's own
 *
 * THE HARD RULE carries over from the compilers before this one:
 *   1. the compiled script says what the program says: `x = 2 * 3 + 4` is a multiply and an add;
 *   2. only what the script has no word for is worked out here: `^`, but that 2 ^ n, n known only as the script runs, is
 *      a shift;
 *   3. a released version is never changed in place: a new version, proved against the old one.
 * A word that does the same work in fewer bytes says the same thing: `x * 2` is 2*.
 */
import { JF4 } from '../tools/ops-jf4.mjs'

/** The version of this compiler: a script's bytes are a function of it. */
export const BASIC_JF4_VERSION = '0.2'
/** JF, revision 4, as a tick names it. */
export const JF4_NVERSION = 0x464a0004
/** VER and those four bytes as they are written: what every script starts with. */
export const DECLARATION = Object.freeze([JF4.VER, 0x04, 0x00, 0x4a, 0x46])
/** The most a tick may ask of a host: bytes of script, and steps. */
export const MAX_SCRIPT = 500000, MAX_STEPS = 500000
/** 1.0 in the fixed point FMUL and FDIV use. */
export const BASIC_S = 1n << 32n

const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k)

// ── NUMBERS, PUSHES AND BYTES ────────────────────────────────────────────────────────────────────────────────────────
/** A number's shortest bytes: the lowest first, the top bit of the last its sign. 0 is no bytes. */
export function snum(n) {
  let x = n < 0n ? -n : n
  const out = []
  while (x > 0n) { out.push(Number(x & 0xffn)); x >>= 8n }
  if (out[out.length - 1] & 0x80) out.push(n < 0n ? 0x80 : 0x00)
  else if (n < 0n) out[out.length - 1] |= 0x80
  return out
}
/** A number read from its bytes, in any form. */
export function numberOf(d) {
  let x = 0n
  for (let i = d.length - 1; i >= 0; i--) x = x * 256n + BigInt(i === d.length - 1 ? d[i] & 0x7f : d[i])
  return d.length && d[d.length - 1] & 0x80 ? -x : x
}
/** A whole number as it is given, by a caller: a bigint, or a number that holds it exactly. */
function whole(v, what) {
  if (typeof v === 'bigint') return v
  if (Number.isSafeInteger(v)) return BigInt(v)
  throw new Error(`BASIC: ${what} is ${v}, and wants a whole number (give one past 2^53 as a BigInt)`)
}

// A script is made of chunks: { op }, a push { op, data }, or a loop's start { op, count }.
export const op = (code) => ({ op: code })
/** The shortest push of some bytes: 0, -1 and 1 to 16 are one byte each, then a direct push, then PUSHDATA1, 2 and 4. */
export function push(data) {
  const d = Array.from(data), n = d.length
  if (n === 0) return op(0x00)
  if (n === 1 && d[0] >= 1 && d[0] <= 16) return op(0x50 + d[0])
  if (n === 1 && d[0] === 0x81) return op(0x4f)
  return { op: n <= 0x4b ? n : n <= 0xff ? JF4.PUSHDATA1 : n <= 0xffff ? JF4.PUSHDATA2 : JF4.PUSHDATA4, data: d }
}
const pushNumber = (n) => push(snum(BigInt(n)))

/** A script's bytes from its chunks. */
export function toBytes(chunks) {
  const out = []
  for (const c of chunks) {
    out.push(c.op)
    if (c.count !== undefined) out.push(...toBytes([pushNumber(c.count)]))
    if (!c.data) continue
    const n = c.data.length
    if (c.op === JF4.PUSHDATA1) out.push(n)
    else if (c.op === JF4.PUSHDATA2) out.push(n & 0xff, n >> 8)
    else if (c.op === JF4.PUSHDATA4) out.push(n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24)
    for (const b of c.data) out.push(b)
  }
  return Uint8Array.from(out)
}

/** The number a chunk pushes, when it is 0, -1 or 1 to 16; else null. */
const smallNumber = (c) => c.data || c.count !== undefined ? null : c.op === 0x00 ? 0 : c.op === 0x4f ? -1
  : c.op >= 0x51 && c.op <= 0x60 ? c.op - 0x50 : null
/** k, when a chunk pushes the number 2^k, k from 2, in its shortest form; else null. */
function powerOfTwo(c) {
  const n = c.data ? numberOf(c.data) : BigInt(smallNumber(c) ?? 0)
  if (n < 4n || n & (n - 1n) || (c.data && snum(n).length !== c.data.length)) return null
  return n.toString(2).length - 1
}

/** A small number and the word after it, as the one word that does both. */
const WITH_NUMBER = new Map(Object.entries({
  [`0 ${JF4.PICK}`]: [JF4.DUP], [`1 ${JF4.PICK}`]: [JF4.OVER], [`0 ${JF4.ROLL}`]: [], [`1 ${JF4.ROLL}`]: [JF4.SWAP], [`2 ${JF4.ROLL}`]: [JF4.ROT],
  [`1 ${JF4['+']}`]: [JF4['1+']], [`1 ${JF4['-']}`]: [JF4['1-']], [`2 ${JF4['*']}`]: [JF4['2*']], [`2 ${JF4['/']}`]: [JF4['2/']],
  [`0 ${JF4['=']}`]: [JF4['0=']], [`0 ${JF4['<>']}`]: [JF4['0<>']], [`0 ${JF4['<']}`]: [JF4['0<']], [`0 ${JF4['>']}`]: [JF4['0>']],
}))
/** Runs of words that do nothing, or that a shorter run does as well: each leaves the stack as the run did. */
const RUNS = [
  [['SWAP', 'SWAP'], []], [['ROT', 'ROT', 'ROT'], []], [['DUP', 'DROP'], []], [['OVER', 'DROP'], []], [['DUP', 'SWAP'], ['DUP']],
  [['OVER', 'OVER'], ['2DUP']], [['DROP', 'DROP'], ['2DROP']], [['DUP', 'SIZE', 'NIP'], ['SIZE']],
  [['EQUAL', 'VERIFY'], ['EQUALVERIFY']], [['=', 'VERIFY'], ['NUMEQUALVERIFY']], [['CHECKSIG', 'VERIFY'], ['CHECKSIGVERIFY']],
  [['CHECKMULTISIG', 'VERIFY'], ['CHECKMULTISIGVERIFY']], [['ED25519-CHECKSIG', 'VERIFY'], ['ED25519-CHECKSIGVERIFY']],
  [['ELSE', 'ENDIF'], ['ENDIF']], [['IF', 'ELSE'], ['NOTIF']], [['NOTIF', 'ELSE'], ['IF']],
].map(([from, to]) => [from.map((n) => JF4[n]), to.map((n) => JF4[n])])
/** The same, by the word each ends with. */
const ENDS_WITH = new Map(RUNS.map(([from]) => [from.at(-1), RUNS.filter(([run]) => run.at(-1) === from.at(-1))]))
/** The words that give 1 or 0 and nothing else. */
export const GIVES_FLAG = new Set(['EQUAL', '=', '<>', '<', '>', '<=', '>=', '0=', '0<>', '0<', '0>', 'BOOLAND', 'BOOLOR', 'WITHIN',
  'CHECKSIG', 'CHECKMULTISIG', 'ED25519-CHECKSIG'].map((n) => JF4[n]))

/**
 * The same work in fewer bytes: each change leaves the stack as it was, so the compiler's picture of it still holds. A
 * number before PICK, ROLL, +, -, *, /, =, <>, < or > as the one word for both; a multiply or divide by a larger power of
 * 2 as a shift, which rounds toward zero as the division does; a check and VERIFY as one; an IF that turns a flag over
 * first as NOTIF; and RUNS. What a change leaves is looked at again with what stands before it.
 */
export function shorter(chunks) {
  const out = []
  const put = (c) => {
    out.push(c)
    const n = out.length, last = (k) => out[n - k]
    const instead = (taken, codes) => { out.length = n - taken; codes.forEach((x) => put(typeof x === 'number' ? op(x) : x)) }
    if (c.data || c.count !== undefined || n < 2) return
    const before = last(2), small = smallNumber(before)
    if (small !== null && WITH_NUMBER.has(`${small} ${c.op}`)) return instead(2, WITH_NUMBER.get(`${small} ${c.op}`))
    if (c.op === JF4['*'] || c.op === JF4['/']) {
      const k = powerOfTwo(before)
      if (k !== null) return instead(2, [pushNumber(k), c.op === JF4['*'] ? JF4.LSHIFT : JF4.RSHIFT])
    }
    if (c.op === JF4.IF && n > 2 && before.op === JF4['0='] && !last(3).data && GIVES_FLAG.has(last(3).op)) return instead(2, [JF4.NOTIF])
    for (const [from, to] of ENDS_WITH.get(c.op) ?? []) {
      if (from.length <= n && from.every((code, k) => { const x = out[n - from.length + k]; return x.op === code && !x.data })) return instead(from.length, to)
    }
  }
  chunks.forEach(put)
  return out
}

/** The most words a script of these chunks runs: each once for every pass of the loops around it. */
function wordsOf(chunks) {
  let words = 0, times = 1
  const around = []
  for (const c of chunks) {
    words += times
    if (c.op === JF4.DO && !c.data) { around.push(times); times *= c.count }
    else if (c.op === JF4.LOOP && !c.data) times = around.pop()
  }
  return words
}

// ── THE PROGRAM'S WORDS ──────────────────────────────────────────────────────────────────────────────────────────────
const KEYWORDS = new Set([
  'LET', 'IF', 'THEN', 'ELSE', 'REM', 'AND', 'OR', 'NOT',
  'FOR', 'TO', 'STEP', 'NEXT', 'DIM', 'VERIFY', 'END', 'ENDIF',
])
/** The words of jetForth 4 that are written with something after them. */
const TAKES = { DO: 'count', '?DO': 'count', CALL: 'count', 'ABORT"': 'data' }

/** Whether a byte may stand in quotes as its character: a space, or what prints in ASCII, but the quote that ends the text. */
export const isText = (byte) => byte >= 0x20 && byte <= 0x7e && byte !== 0x22

/**
 * Keywords are case-insensitive, names case-sensitive. A newline is a token, as a one-line IF ends with its line. `&H` is
 * hex BYTES, and text in quotes its characters' bytes. A `'` or REM comments to the end of the line. `OP name`, a line of
 * its own, is a word of jetForth 4.
 */
function lex(src) {
  const out = []
  /** The text from i that a pattern takes there. */
  const at = (pattern, from) => { pattern.lastIndex = from; return pattern.exec(src)[0] }
  const starts = () => !out.length || out[out.length - 1].k === 'eol' || out[out.length - 1].v === ':'
    || (out[out.length - 1].k === 'num' && out[out.length - 2]?.k === 'eol')
  let i = 0
  while (i < src.length) {
    const c = src[i]
    if (c === '\n') {
      if (out.length && out[out.length - 1].k !== 'eol') out.push({ k: 'eol', v: '\n' })
      i++; continue
    }
    if (c === ' ' || c === '\t' || c === '\r') { i++; continue }
    if (c === "'") { i += at(/[^\n]*/y, i).length; continue }
    if (c === '&' && /[Hh]/.test(src[i + 1] ?? '')) {
      const h = at(/[0-9a-fA-F]*/y, i + 2)
      if (!h.length || h.length % 2) throw new Error(`BASIC: &H${h.slice(0, 20)}: a hex literal is whole BYTES, so it needs an even number of digits`)
      out.push({ k: 'hex', v: h, d: h.match(/../g).map((x) => parseInt(x, 16)) })
      i += 2 + h.length; continue
    }
    if (c === '"') {
      const said = at(/[^"\n]*/y, i + 1), odd = [...said].find((x) => !isText(x.codePointAt(0)))
      if (src[i + 1 + said.length] !== '"') throw new Error(`BASIC: "${said.slice(0, 20)}: text in quotes ends with a " on the line it starts on`)
      if (odd) throw new Error(`BASIC: ${JSON.stringify(odd)} is not plain ASCII, as text in quotes is: write its bytes with &H`)
      out.push({ k: 'text', v: `"${said}"`, d: [...said].map((x) => x.charCodeAt(0)) })
      i += said.length + 2; continue
    }
    if (/[0-9]/.test(c)) {
      const written = at(/[0-9._]*/y, i), raw = written.replace(/_/g, '')
      if (!/^\d+$/.test(raw)) throw new Error(`BASIC: ${raw} is not a whole number, and a script's numbers are`)
      out.push({ k: 'num', v: raw, n: BigInt(raw) })
      i += written.length; continue
    }
    if (/[A-Za-z]/.test(c)) {
      const w = at(/[A-Za-z0-9_]*/y, i), up = w.toUpperCase()
      if (up === 'REM') { i += at(/[^\n]*/y, i).length; continue }
      i += w.length
      if (up === 'OP' && starts()) {
        const rest = at(/[^\n]*/y, i), line = /^[ \t]+(\S+)(?:[ \t]+(?!REM\b|')(\S+))?\s*(?:REM\b.*|'.*)?$/i.exec(rest)
        const name = line?.[1].toUpperCase()
        if (line && has(JF4, name) && has(TAKES, name) === (line[2] !== undefined)) {
          out.push({ k: 'word', v: name, arg: line[2] })
          i += rest.length; continue
        }
        // else a variable named OP, where it is given a value
        if (!/^[ \t]*[=,]/.test(rest)) throw new Error(`BASIC: OP${rest}: OP is one word of jetForth 4 on a line of its own, a count after DO, ?DO and CALL, and &H bytes after ABORT"`)
      }
      out.push(KEYWORDS.has(up) ? { k: 'kw', v: up } : { k: 'name', v: w })
      continue
    }
    const two = src.slice(i, i + 2)
    if (two === '<=' || two === '>=' || two === '<>') { out.push({ k: 'op', v: two }); i += 2; continue }
    if ('+-*/()<>=,:%$^'.includes(c)) { out.push({ k: 'op', v: c }); i++; continue }
    throw new Error(`BASIC: what is ${JSON.stringify(c)}? (at ${i})`)
  }
  return out
}

// ── THE PARSER ───────────────────────────────────────────────────────────────────────────────────────────────────────
// An expression is { t: 'num', v } (a bigint), { t: 'bytes', d }, { t: 'var', v }, { t: 'neg', e }, { t: 'bin', op, l, r },
// { t: 'call', f, a } or { t: 'multisig', sigs, keys }.
/** Binding power: comparisons loosest, then + and -, then * and /; `^` tightest, and right-associative. */
const BP = {
  OR: 1, AND: 2,
  '=': 3, '<>': 3, '<': 3, '>': 3, '<=': 3, '>=': 3,
  '+': 4, '-': 4,
  '*': 5, '/': 5,
  '^': 6,
}

class Parser {
  constructor(t) { this.p = 0; this.t = t }
  peek() { return this.t[this.p] }
  peekAt(k) { return this.t[this.p + k] }
  next() { return this.t[this.p++] }
  eat(v) {
    const t = this.peek()
    if (t && t.k !== 'word' && t.v === v) { this.p++; return true }
    return false
  }
  found() { const v = this.peek()?.v; return v === undefined ? 'the end' : v === '\n' ? 'the end of the line' : v }
  expect(v) { if (!this.eat(v)) throw new Error(`BASIC: expected ${v}, found ${this.found()}`) }
  /** A name's word, in capitals, k tokens on; undefined where that is no name. */
  word(k = 0) { const t = this.peekAt(k); return t?.k === 'name' ? t.v.toUpperCase() : undefined }

  expr(min = 0) {
    let left = this.atom()
    for (;;) {
      const t = this.peek()
      if (!t || (t.k !== 'op' && t.k !== 'kw')) break
      const bp = BP[t.v]
      if (bp === undefined || bp < min) break
      this.next()
      left = { t: 'bin', op: t.v, l: left, r: this.expr(t.v === '^' ? bp : bp + 1) }
    }
    return left
  }

  atom() {
    const t = this.peek()
    if (!t || t.k === 'eol') throw new Error(`BASIC: an expression ends early, at ${this.found()}`)
    this.next()
    if (t.k === 'num') return { t: 'num', v: t.n }
    if (t.k === 'hex' || t.k === 'text') return { t: 'bytes', d: t.d }
    if (t.k === 'kw' && t.v === 'NOT') return { t: 'call', f: 'NOT', a: [this.atom()] }
    if (t.v === '-') {
      const e = this.atom()
      return e.t === 'num' ? { t: 'num', v: -e.v } : { t: 'neg', e }
    }
    if (t.v === '(') { const e = this.expr(); this.expect(')'); return e }
    if (t.k === 'name') {
      if (!this.eat('(')) return { t: 'var', v: t.v }
      const f = t.v.toUpperCase(), list = () => {
        const xs = []
        while (this.peek() && this.peek().v !== ')' && this.word() !== 'BY') { xs.push(this.expr()); if (!this.eat(',')) break }
        return xs
      }
      if (f !== 'CHECKMULTISIG') { const a = list(); this.expect(')'); return { t: 'call', f, a } }
      // CHECKMULTISIG(sig1, sig2 BY key1, key2, key3): the signatures, BY, then the keys
      const sigs = list()
      if (this.word() !== 'BY') throw new Error('BASIC: CHECKMULTISIG(sig1, sig2 BY key1, key2, key3): the keys follow BY')
      this.next()
      const keys = list()
      this.expect(')')
      if (sigs.length > keys.length) throw new Error(`BASIC: CHECKMULTISIG with ${sigs.length} signatures but ${keys.length} keys`)
      return { t: 'multisig', sigs, keys }
    }
    throw new Error(`BASIC: ${t.v} cannot start an expression`)
  }
}

/** `lineScoped`: an IF's arms end at the end of the line. A leading number is a line number, and is dropped. */
function parseStmts(p, stopAt, lineScoped = false) {
  const out = []
  const whole = (what) => { if (lineScoped) throw new Error(`BASIC: ${what}: it cannot sit inside an IF`) }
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
    if (t.k === 'word') { whole(`OP ${t.v} writes a word as it is`); p.next(); out.push(wordStmt(t)); continue }
    if (t.k === 'kw') {
      if (t.v === 'LET') { p.next(); out.push(letStmt(p)); continue }
      if (t.v === 'IF') { p.next(); out.push(ifStmt(p)); continue }
      if (t.v === 'FOR') {
        if (lineScoped) throw new Error('BASIC: a FOR cannot open inside a one-line IF, whose arms end with the line: put it in a block, closed by END IF')
        p.next(); out.push(forStmt(p)); continue
      }
      if (t.v === 'NEXT') throw new Error('BASIC: a NEXT with no FOR to close')
      if (t.v === 'VERIFY') { p.next(); out.push({ t: 'verify', e: p.expr() }); continue }
      if (t.v === 'END' || t.v === 'ENDIF') {
        throw new Error(`BASIC: ${t.v === 'END' ? 'END IF' : 'ENDIF'} with no open IF block to close (an ELSE IF chain is closed by one END IF)`)
      }
      if (t.v === 'DIM') { whole('DIM lays out the state at the head of the script'); p.next(); out.push(dimStmt(p)); continue }
      if (t.v === 'NOT' && p.word(1) === 'BEFORE') { p.next(); p.next(); out.push({ t: 'notbefore', e: p.expr() }); continue }
      if (t.v === 'NOT' && p.word(1) === 'FINAL') {
        throw new Error("BASIC: NOT FINAL: a tick's sequence is its own number, as a thread has no clock: NOT BEFORE reads it")
      }
    }
    if (t.k === 'name') {
      const w = p.word(), next = p.peekAt(1)
      if (w === 'VERSION' && next?.k === 'name' && p.peekAt(2)?.k === 'num') throw new Error('BASIC: VERSION is said once, as the first line')
      if (w === 'INPUT' && next?.k === 'name') { whole('INPUT names what a tick brings'); p.next(); out.push(inputStmt(p)); continue }
      if (w === 'OUTPUT' && next?.k === 'num') { p.next(); out.push(outputStmt(p)); continue }
      if (w === 'SIGNED' && p.word(1) === 'BY') { p.next(); p.next(); out.push({ t: 'signed', key: p.expr() }); continue }
      if (w === 'CODESEPARATOR' && (!next || next.k === 'eol' || next.v === ':')) { p.next(); out.push({ t: 'codesep' }); continue }
      if (w === 'PUSH' && next && next.k !== 'eol' && next.v !== '=') { whole('PUSH writes a push as it is'); p.next(); out.push({ t: 'push', e: p.expr() }); continue }
      out.push(letStmt(p)); continue
    }
    throw new Error(`BASIC: ${t.v} cannot start a statement`)
  }
  return out
}

/** `OP ROLL`, `OP DO 20`, `OP ABORT" &H6E6F`: a word of jetForth 4 as it is, with what is written after it. */
function wordStmt({ v: name, arg }) {
  const c = op(JF4[name])
  if (TAKES[name] === 'count') {
    if (!/^\d+$/.test(arg) || Number(arg) > 0x7fffffff) throw new Error(`BASIC: OP ${name} ${arg}: a whole number follows it, 0 to 2147483647`)
    return { t: 'word', chunks: [{ ...c, count: Number(arg) }] }
  }
  if (TAKES[name] === 'data') {
    if (!/^&H([0-9a-f]{2})*$/i.test(arg)) throw new Error(`BASIC: OP ${name} ${arg}: its message follows it, as &H bytes`)
    return { t: 'word', chunks: [c, push((arg.slice(2).match(/../g) ?? []).map((x) => parseInt(x, 16)))] }
  }
  return { t: 'word', chunks: [c] }
}

/** `x = …`, or `left, right = SPLIT(bytes, at)`: SPLIT is the one word that gives two values. */
function letStmt(p) {
  const n = p.next()
  if (!n || n.k !== 'name') throw new Error('BASIC: LET wants a variable name')
  if (p.eat(',')) {
    const n2 = p.next()
    if (!n2 || n2.k !== 'name') throw new Error('BASIC: two names on the left, and the second is missing')
    if (n2.v === n.v) throw new Error(`BASIC: ${n.v}, ${n.v} = SPLIT(…): the halves need different names`)
    p.expect('=')
    const e = p.expr()
    if (e.t !== 'call' || e.f !== 'SPLIT' || e.a.length !== 2) {
      throw new Error(`BASIC: ${n.v}, ${n2.v} = … needs SPLIT(bytes, at) on the right: it is the only word that gives two values`)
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
    const node = ifBlock(p, cond)
    if (!p.eat('ENDIF')) {
      if (!p.eat('END')) throw new Error('BASIC: an IF written as a block has to be closed by END IF')
      if (!p.eat('IF')) throw new Error('BASIC: END on its own: did you mean END IF?')
    }
    return node
  }
  const then = parseStmts(p, ['ELSE'], true)
  return { t: 'if', cond, then, else: p.eat('ELSE') ? parseStmts(p, [], true) : [] }
}
/** A block IF's arms, up to the END IF that closes them. `ELSE IF c THEN`, ending its line, goes on the chain. */
function ifBlock(p, cond) {
  const then = parseStmts(p, ['ELSE', 'END', 'ENDIF'])
  if (!p.eat('ELSE')) return { t: 'if', cond, then, else: [] }
  if (p.peek()?.k === 'kw' && p.peek().v === 'IF') {
    const at = p.p
    p.next()
    const c = p.expr()
    if (p.eat('THEN') && (p.peek()?.k === 'eol' || !p.peek())) return { t: 'if', cond, then, else: [ifBlock(p, c)] }
    p.p = at                                                // a one-line IF in the ELSE arm
  }
  return { t: 'if', cond, then, else: parseStmts(p, ['END', 'ENDIF']) }
}

/** `DIM v%5, tag$20`: widths in bytes, 1 to 75, so each field is pushed by one byte and then its own. */
function dimStmt(p) {
  const fields = []
  do {
    const n = p.next()
    if (!n || n.k !== 'name') throw new Error('BASIC: DIM wants a name: DIM v%5')
    const sig = p.next()
    if (!sig || (sig.v !== '%' && sig.v !== '$')) {
      throw new Error(`BASIC: DIM ${n.v} needs a width: ${n.v}%5 for a number in five bytes, ${n.v}$20 for twenty bytes as they are`)
    }
    const w = p.next()
    if (w?.k !== 'num' || w.n < 1n || w.n > 75n) throw new Error(`BASIC: DIM ${n.v}: the width is a whole number of bytes from 1 to 75`)
    fields.push({ name: n.v, width: Number(w.n), bytes: sig.v === '$' })
  } while (p.eat(','))
  return { t: 'dim', fields }
}

/** `INPUT key$32, n%2, data$`. */
function inputStmt(p) {
  const items = []
  do {
    const n = p.next()
    if (!n || n.k !== 'name') throw new Error('BASIC: INPUT wants a name: INPUT key$32, n%2')
    const sig = p.next()
    if (!sig || (sig.v !== '$' && sig.v !== '%')) {
      throw new Error(`BASIC: INPUT ${n.v} needs a sigil: ${n.v}$ for bytes, ${n.v}%2 for a number of at most two bytes`)
    }
    const most = sig.v === '%' ? 8 : MAX_SCRIPT
    let width = sig.v === '%' ? 8 : null
    if (p.peek()?.k === 'num') {
      const v = p.next().n
      if (v < 1n || v > BigInt(most)) throw new Error(`BASIC: INPUT ${n.v}${sig.v}${v}: the width is a whole number of bytes from 1 to ${most}`)
      width = Number(v)
    }
    items.push({ name: n.v, bytes: sig.v === '$', width })
  } while (p.eat(','))
  return { t: 'input', items }
}

/** `FOR i = <from> TO <to> [STEP <s>] … NEXT [i]`. */
function forStmt(p) {
  const n = p.next()
  if (!n || n.k !== 'name') throw new Error('BASIC: FOR wants a counter name: FOR i = 0 TO 9')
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

/** `OUTPUT n = THIS [TICKED] [WITH f = v, …] [HOLDING amount]`. */
function outputStmt(p) {
  const n = Number(p.next().n)
  p.expect('=')
  const w = p.word()
  if (w === 'PAY') throw new Error('BASIC: PAY: what an output that pays is on a jetForth 4 thread is not settled yet')
  if (w !== 'THIS') throw new Error(`BASIC: OUTPUT ${n} = THIS [TICKED] [WITH field = value, …]`)
  p.next()
  const ticked = p.word() === 'TICKED'
  if (ticked) p.next()
  const withs = []
  if (p.word() === 'WITH') {
    p.next()
    do {
      const f = p.next()
      if (!f || f.k !== 'name') throw new Error('BASIC: THIS WITH wants a field: THIS WITH owner = newOwner')
      if (withs.some((x) => x.name === f.v)) throw new Error(`BASIC: THIS WITH sets ${f.v} twice`)
      p.expect('=')
      withs.push({ name: f.v, e: p.expr() })
    } while (p.eat(','))
  }
  if (p.word() !== 'HOLDING') return { t: 'output', n, ticked, withs }
  if (ticked) throw new Error(`BASIC: OUTPUT ${n} = THIS TICKED … HOLDING: TICKED already says what it holds, the value spent and one more`)
  p.next()
  return { t: 'output', n, ticked, withs, holding: p.expr() }
}

/** A program's statements: VERSION JF 4, its first line, then the rest. A line number before it is dropped. */
export function parseBasic(src) {
  const tokens = lex(src)
  const i = tokens[0]?.k === 'num' ? 1 : 0
  const [v, family, revision, end] = tokens.slice(i, i + 4)
  if (!(v?.k === 'name' && v.v.toUpperCase() === 'VERSION')) throw new Error("BASIC: a program for a jetmora thread names its version first: VERSION JF 4")
  if (family?.v !== 'JF' || revision?.v !== '4' || (end && end.k !== 'eol')) {
    throw new Error(`BASIC: VERSION ${family?.v ?? ''} ${revision?.v ?? ''}: this compiler writes jetForth 4: VERSION JF 4`)
  }
  return parseStmts(new Parser(tokens.slice(i + 3)), [])
}

// ── WHAT EACH WORD COMPILES TO ───────────────────────────────────────────────────────────────────────────────────────
/** An operator on two values. Comparisons are of numbers: `0`, `-0` and a padded zero are one number. */
export const OPERATOR = Object.freeze({
  '+': JF4['+'], '-': JF4['-'], '*': JF4['*'], '/': JF4['/'], AND: JF4.BOOLAND, OR: JF4.BOOLOR,
  '=': JF4['='], '<>': JF4['<>'], '<': JF4['<'], '>': JF4['>'], '<=': JF4['<='], '>=': JF4['>='],
})
/** A function that is one word of jetForth 4's: how many values it takes, and its byte. SAMEBYTES compares byte strings. */
export const FUNCTION = Object.freeze({
  ABS: [1, JF4.ABS], NEGATE: [1, JF4.NEGATE], NOT: [1, JF4['0=']], ISTRUE: [1, JF4['0<>']], BIN2NUM: [1, JF4.BIN2NUM], INVERT: [1, JF4.INVERT],
  SHA256: [1, JF4.SHA256], HASH256: [1, JF4.HASH256], HASH160: [1, JF4.HASH160], RIPEMD160: [1, JF4.RIPEMD160], SHA1: [1, JF4.SHA1],
  MIN: [2, JF4.MIN], MAX: [2, JF4.MAX], MOD: [2, JF4.MOD], LSHIFTNUM: [2, JF4.LSHIFT], RSHIFTNUM: [2, JF4.RSHIFT],
  CAT: [2, JF4.CAT], NUM2BIN: [2, JF4.NUM2BIN], LEFT: [2, JF4.LEFT], RIGHT: [2, JF4.RIGHT], SAMEBYTES: [2, JF4.EQUAL],
  BITAND: [2, JF4.AND], BITOR: [2, JF4.OR], BITXOR: [2, JF4.XOR], LSHIFT: [2, JF4.LSHIFTBITS], RSHIFT: [2, JF4.RSHIFTBITS],
  WITHIN: [3, JF4.WITHIN], SUBSTR: [3, JF4.SUBSTR], CHECKSIG: [2, JF4.CHECKSIG], ED25519SIG: [3, JF4['ED25519-CHECKSIG']],
})
/** A word that stands alone and gives one value: how many items the stack holds, and the tick, as the script is handed it. */
export const WORD = Object.freeze({
  DEPTH: JF4.DEPTH, PREIMAGE: JF4.PREIMAGE, SCRIPTCODE: JF4.SCRIPTCODE, TXVALUE: JF4.TXVALUE, NSEQUENCE: JF4.NSEQUENCE,
  OUTPOINT: JF4.OUTPOINT, OUTPUTS_HASH: JF4['OUTPUTS-HASH'], PREVOUTS_HASH: JF4['PREVOUTS-HASH'],
  SEQUENCES_HASH: JF4['SEQUENCES-HASH'], LOCKTIME: JF4.LOCKTIME,
})
/** Names a program cannot give a value of its own. */
const isWord = (name) => has(WORD, name) || name === 'TXID'

export const V = (v) => ({ t: 'var', v }), N = (v) => ({ t: 'num', v: BigInt(v) }), B = (d) => ({ t: 'bytes', d })
export const C = (f, ...a) => ({ t: 'call', f, a })
export const bin = (o, l, r) => ({ t: 'bin', op: o, l, r })
const verify = (e) => ({ t: 'verify', e })

const divide = (l, r) => {
  if (r === 0n) throw new Error('BASIC: a division by zero the compiler can already see: every tick would be refused')
  return l / r
}
/** An expression's value where it is known as the program compiles, else undefined. `names`: constants, and their values. */
export function constValue(e, names) {
  const of = (x) => constValue(x, names)
  switch (e?.t) {
    case 'num': return e.v
    case 'var': return names.get(e.v)
    case 'neg': { const x = of(e.e); return x === undefined ? undefined : -x }
    case 'bin': {
      const l = of(e.l), r = of(e.r)
      if (l === undefined || r === undefined) return undefined
      switch (e.op) {
        case '+': return l + r
        case '-': return l - r
        case '*': return l * r
        case '/': return divide(l, r)
        case '^':
          if (r < 0n) throw new Error(`BASIC: ${l} ^ ${r}: a negative power is not a whole number`)
          if (r > 4096n) throw new Error(`BASIC: ${l} ^ ${r}: a number that long does not belong in a script`)
          return l ** r
        case 'AND': return BigInt(l !== 0n && r !== 0n)
        case 'OR': return BigInt(l !== 0n || r !== 0n)
        case '=': return BigInt(l === r)
        case '<>': return BigInt(l !== r)
        case '<': return BigInt(l < r)
        case '>': return BigInt(l > r)
        case '<=': return BigInt(l <= r)
        case '>=': return BigInt(l >= r)
      }
      return undefined
    }
    case 'call': {
      const v = e.a.map(of)
      if (v.includes(undefined)) return undefined
      const [a, b, c] = v
      switch (`${e.f} ${v.length}`) {
        case 'MIN 2': return a < b ? a : b
        case 'MAX 2': return a > b ? a : b
        case 'ABS 1': return a < 0n ? -a : a
        case 'NEGATE 1': return -a
        case 'NOT 1': return BigInt(a === 0n)
        case 'MOD 2': divide(a, b); return a % b
        case 'FMUL 2': return divide(a * b, BASIC_S)
        case 'FDIV 2': return divide(a * BASIC_S, b)
        case 'WITHIN 3': return BigInt(a >= b && a < c)
      }
      return undefined
    }
  }
  return undefined
}

/** Whether any statement here, or in an arm or a body of one, is of this kind. */
const anywhere = (ss, kind) => ss.some((s) => s.t === kind || (s.t === 'if' && (anywhere(s.then, kind) || anywhere(s.else, kind)))
  || (s.t === 'for' && anywhere(s.body, kind)))
/** Whether any statement here reads a name. */
const reads = (ss, name) => { let found = false; mapReadings(ss, () => 'bytes', (e) => { found ||= e.t === 'var' && e.v === name }); return found }
/** The names statements give a value, in the order they first do. */
export function assignedBy(ss, into = new Set()) {
  for (const s of ss) {
    if (s.t === 'let') into.add(s.name)
    else if (s.t === 'split') { into.add(s.left); into.add(s.right) }
    else if (s.t === 'for') assignedBy(s.body, into)
    else if (s.t === 'if') { assignedBy(s.then, into); assignedBy(s.else, into) }
  }
  return into
}

/**
 * A program's statements with everything known as it compiles worked out: each constant its number, `^` its value, each
 * word and function its byte, and each FOR its count of passes, its counter written as what the script has for it.
 *
 * A counter is I, the number of passes made, brought to what the program calls it: FOR i = 1 TO 20 reads i as I + 1. In
 * a loop inside that loop it is J. Further in there is no word for it, so the loop it belongs to keeps it, by a name no
 * program can write, where the loops inside it can read it.
 */
function resolve(prog, consts, given) {
  const open = []                                          // the FORs around here, the innermost last
  const counter = (loop, e) => {
    const size = loop.step < 0n ? -loop.step : loop.step
    const by = size === 1n ? e : bin('*', e, N(size))
    if (loop.step > 0n) return loop.from === 0n ? by : loop.from > 0n ? bin('+', by, N(loop.from)) : bin('-', by, N(-loop.from))
    return loop.from === 0n ? { t: 'neg', e: by } : bin('-', N(loop.from), by)
  }
  const expr = (e) => {
    switch (e.t) {
      case 'num': case 'bytes': case 'word': return e
      case 'var': {
        const k = open.findLastIndex((l) => l.name === e.v)
        if (k >= 0) {
          const out = open.length - 1 - k
          if (out < 2) return counter(open[k], { t: 'counter', out })
          open[k].kept = true
          return V(`${e.v}#`)
        }
        if (consts.has(e.v)) return N(consts.get(e.v))
        if (given.has(e.v)) return e
        if (has(WORD, e.v)) return { t: 'word', op: WORD[e.v] }
        if (e.v === 'TXID') return C('LEFT', { t: 'word', op: WORD.OUTPOINT }, N(32))
        return e
      }
      case 'neg': return { ...e, e: expr(e.e) }
      case 'multisig': return { ...e, sigs: e.sigs.map(expr), keys: e.keys.map(expr) }
      case 'bin': {
        const two = (x) => x.t === 'bin' && x.op === '^' && constValue(x, consts) === undefined && constValue(x.l, consts) === 2n
        // x * 2 ^ n and x / 2 ^ n, n known only as the script runs: the shift itself
        if ((e.op === '*' || e.op === '/') && two(e.r)) return C(e.op === '*' ? 'LSHIFTNUM' : 'RSHIFTNUM', expr(e.l), expr(e.r.r))
        if (e.op !== '^') return { ...e, l: expr(e.l), r: expr(e.r) }
        const v = constValue(e, consts)
        if (v !== undefined) return N(v)
        if (two(e)) return C('LSHIFTNUM', N(1), expr(e.r))
        throw new Error('BASIC: ^ is worked out as the program compiles, and one side of this one is known only as the script runs. ' +
          '2 ^ n is the one it can do then: for another, multiply as a FOR goes round')
      }
      case 'call': {
        const takes = e.f === 'FMUL' || e.f === 'FDIV' ? 2 : e.f === 'SIZE' ? 1 : has(FUNCTION, e.f) ? FUNCTION[e.f][0] : null
        if (e.f === 'SPLIT') throw new Error('BASIC: SPLIT gives TWO values, so it needs two names: left, right = SPLIT(bytes, at)')
        if (takes === null) throw new Error(`BASIC: no such word: ${e.f}`)
        if (e.a.length !== takes) throw new Error(`BASIC: ${e.f} takes ${takes} value${takes === 1 ? '' : 's'}, not ${e.a.length}`)
        const a = e.a.map(expr)
        if (e.f === 'FMUL') return bin('/', bin('*', a[0], a[1]), N(BASIC_S))
        if (e.f === 'FDIV') return bin('/', bin('*', a[0], N(BASIC_S)), a[1])
        return { ...e, a }
      }
    }
    throw new Error(`BASIC: a fault in this compiler: an expression ${e.t}`)
  }
  const give = (name) => {
    if (consts.has(name)) throw new Error(`BASIC: ${name} is a compile-time constant and cannot be assigned`)
    if (open.some((l) => l.name === name)) throw new Error(`BASIC: ${name} is a FOR's counter, which the loop keeps: it cannot be assigned inside it. Use another variable`)
    if (isWord(name)) throw new Error(`BASIC: ${name} is a word, and cannot be assigned`)
    given.add(name)
  }
  const stmt = (s) => {
    switch (s.t) {
      case 'let': { const e = expr(s.e); give(s.name); return [{ ...s, e }] }
      case 'split': { const of = expr(s.of), at = expr(s.at); give(s.left); give(s.right); return [{ ...s, of, at }] }
      case 'verify': return [{ ...s, e: expr(s.e) }]
      case 'codesep': return [s]
      case 'if': {
        const cond = expr(s.cond), before = new Set(given)
        const then = s.then.flatMap(stmt), after = new Set(given)
        given.clear(); before.forEach((n) => given.add(n))
        const other = s.else.flatMap(stmt)
        after.forEach((n) => given.add(n))
        return [{ t: 'if', cond, then, else: other }]
      }
      case 'for': return loop(s)
    }
    throw new Error(`BASIC: a fault in this compiler: a statement ${s.t}`)
  }
  const loop = (s) => {
    const what = `BASIC: FOR ${s.name}`
    if (open.some((l) => l.name === s.name)) throw new Error(`${what} is already open: a loop inside it needs a counter of its own`)
    const taken = consts.has(s.name) ? 'the constant' : given.has(s.name) ? 'the variable' : isWord(s.name) ? 'the word' : null
    if (taken) throw new Error(`${what} would hide ${taken} ${s.name}: pick another name for the counter`)
    const fixed = (e, which) => {
      const v = constValue(e, consts)
      if (v === undefined) {
        throw new Error(`${what}: its ${which} has to be a number as the program compiles. The count is written in the script, so that ` +
          'every host can tell the most a tick can ask before it runs')
      }
      return v
    }
    const from = fixed(s.from, 'start'), to = fixed(s.to, 'end'), step = s.step ? fixed(s.step, 'STEP') : 1n
    if (step === 0n) throw new Error(`${what} STEP 0: a counter that never moves has no last pass`)
    const passes = (step > 0n ? to >= from : to <= from) ? (to - from) / step + 1n : 0n
    if (passes > BigInt(MAX_STEPS)) throw new Error(`${what} goes round ${passes} times, and a tick is judged in at most ${MAX_STEPS} steps`)
    if (passes === 0n) return []
    const l = { name: s.name, from, step, kept: false }
    open.push(l)
    const body = s.body.flatMap(stmt)
    open.pop()
    if (l.kept) body.unshift({ t: 'let', name: `${s.name}#`, e: counter(l, { t: 'counter', out: 0 }) })
    return [{ t: 'for', passes: Number(passes), body }]
  }
  return prog.flatMap(stmt)
}

// ── THE STACK ────────────────────────────────────────────────────────────────────────────────────────────────────────
/** The names an expression reads, each its own node, in the order the script reads them. */
export function readsOf(e, out = []) {
  if (e.t === 'var') out.push(e)
  else if (e.t === 'neg') readsOf(e.e, out)
  else if (e.t === 'bin') { readsOf(e.l, out); readsOf(e.r, out) }
  else if (e.t === 'call') e.a.forEach((x) => readsOf(x, out))
  else if (e.t === 'multisig') [...e.sigs, ...e.keys].forEach((x) => readsOf(x, out))
  return out
}

const same = (a, b) => a.size === b.size && [...a].every((x) => b.has(x))

/**
 * Statements read backwards from what is read after them (`after`), which gives the names read before they get a value
 * here. With `mark`, each read after which nothing reads that value again is marked `last`; an IF is given the names read
 * after it (`after`) and at the start of an arm (`into`); and a FOR the names read at the start of a pass (`head`) and at
 * the end of one (`end`): by the next pass, or after the loop.
 */
function live(ss, after, mark) {
  let L = new Set(after)
  const read = (...es) => {
    const seen = new Set()
    for (const r of es.flatMap((e) => readsOf(e)).reverse()) {
      if (mark) r.last = !L.has(r.v) && !seen.has(r.v)
      seen.add(r.v)
    }
    seen.forEach((v) => L.add(v))
  }
  for (let k = ss.length - 1; k >= 0; k--) {
    const s = ss[k]
    if (s.t === 'let') { L.delete(s.name); read(s.e) }
    else if (s.t === 'split') { L.delete(s.left); L.delete(s.right); read(s.of, s.at) }
    else if (s.t === 'verify') read(s.e)
    else if (s.t === 'if') {
      const into = new Set([...live(s.then, L, mark), ...live(s.else, L, mark)])
      if (mark) { s.after = L; s.into = into }
      L = new Set(into)
      read(s.cond)
    } else if (s.t === 'for') {
      let end = L
      for (;;) {
        const round = new Set([...end, ...live(s.body, end, false)])
        if (same(round, end)) break
        end = round
      }
      const head = live(s.body, end, mark)
      if (mark) { s.head = head; s.end = end }
      L = new Set(head)
    }
  }
  return L
}

/** A copy in which every node is its own, as one expression may stand in two places. Bytes are no nodes, and stay. */
function tree(x) {
  if (Array.isArray(x)) return typeof x[0] === 'number' ? x : x.map(tree)
  if (!x || typeof x !== 'object') return x
  const made = {}
  for (const k of Object.keys(x)) made[k] = tree(x[k])
  return made
}

/**
 * Statements, resolved, as chunks. `names`: what the stack holds as they begin, bottom first. `leave`: the names whose
 * values are all that is left at the end, in that order; without it, what is left is what was not moved, and a name in
 * `kept` is never moved by the last read of it.
 * The stack is followed by name as each word is written. `floor`: in an IF's arm or a FOR's body, the items under it stay
 * where they are, as the other arm and the next pass find them there: they are copied, never moved or dropped.
 * → { ops, stack }
 */
function emitProgram(prog, names, leave = null, kept = []) {
  prog = tree(prog)
  for (const n of live(prog, new Set(leave ?? kept), true)) {
    if (names.includes(n)) continue
    throw new Error(`BASIC: ${n} is read ${assignedBy(prog).has(n) || leave?.includes(n) ? 'where it may have no value yet: give it one before the IF or the FOR' : 'but nothing gives it a value'}`)
  }
  const ops = [], st = names.slice()
  let floor = 0
  const put = (c) => { ops.push(c) }
  const place = (n) => st.lastIndexOf(n)
  const deep = (n) => {
    const i = place(n)
    if (i < 0) throw new Error(`BASIC: a fault in this compiler: ${n} is not on the stack`)
    return st.length - 1 - i
  }
  /** A word that takes so many items off the top and leaves these names there. */
  const word = (code, takes, ...gives) => { put(op(code)); st.length -= takes; st.push(...gives) }
  const copy = (n, as) => { put(pushNumber(deep(n))); put(op(JF4.PICK)); st.push(as) }
  const move = (n, as) => { const i = place(n); put(pushNumber(deep(n))); put(op(JF4.ROLL)); st.splice(i, 1); st.push(as) }
  const drop = (i) => {
    const d = st.length - 1 - i
    if (d === 1) put(op(JF4.NIP))
    else { if (d) { put(pushNumber(d)); put(op(JF4.ROLL)) } put(op(JF4.DROP)) }
    st.splice(i, 1)
  }

  const emit = (e) => {
    switch (e.t) {
      case 'num': put(pushNumber(e.v)); st.push('_'); return
      case 'bytes': put(push(e.d)); st.push('_'); return
      case 'var': (e.last && place(e.v) >= floor ? move : copy)(e.v, '_'); return
      case 'word': word(e.op, 0, '_'); return
      case 'counter': word(e.out ? JF4.J : JF4.I, 0, '_'); return
      case 'neg': emit(e.e); word(JF4.NEGATE, 1, '_'); return
      case 'bin': emit(e.l); emit(e.r); word(OPERATOR[e.op], 2, '_'); return
      case 'call':
        e.a.forEach(emit)
        if (e.f !== 'SIZE') { word(FUNCTION[e.f][1], e.a.length, '_'); return }
        word(JF4.SIZE, 0, '_'); drop(st.length - 2); return     // SIZE leaves what it measured
      case 'multisig':                                          // an item CHECKMULTISIG takes and ignores, then both lists, counted
        put(pushNumber(0)); st.push('_')
        for (const list of [e.sigs, e.keys]) { list.forEach(emit); put(pushNumber(list.length)); st.push('_') }
        word(JF4.CHECKMULTISIG, e.sigs.length + e.keys.length + 3, '_'); return
    }
    throw new Error(`BASIC: a fault in this compiler: an expression ${e.t}`)
  }

  /** A name's new value is on the stack: the one it had goes, unless it lies under the floor. */
  const settle = (n) => {
    const now = place(n), old = now > 0 ? st.lastIndexOf(n, now - 1) : -1
    if (old >= floor) drop(old)
  }
  /** Those of these names that are free to move brought to the top, in the order they lie in: the ones now there. */
  const lift = (list) => {
    const up = list.filter((n) => place(n) >= floor).sort((x, y) => place(x) - place(y))
    let j = up.length                                      // how many are there already
    while (j > 0 && !up.slice(0, j).every((n, k) => st[st.length - j + k] === n)) j--
    up.slice(j).forEach((n) => move(n, n))
    return up
  }
  /**
   * The end of an arm or a pass: above the floor, `ends` in that order and nothing else. What else is there goes, the
   * nearest the top first; a name that lies only under the floor is copied from there.
   */
  const arrange = (ends) => {
    const stays = (i) => ends.includes(st[i]) && place(st[i]) === i
    for (let i = st.length - 1; i >= floor; i--) if (!stays(i)) { drop(i); i = st.length }
    let k = 0
    while (k < ends.length && st[floor + k] === ends[k]) k++
    ends.slice(k).forEach((n) => (place(n) >= floor ? move : copy)(n, n))
  }

  /**
   * An IF. The names it gives a value, of those read after it: the ones an arm reads first come up before the test. Each
   * arm ends with those, then the others in the order the first arm leaves them.
   */
  const branch = (s) => {
    const given = [...assignedBy([s])].filter((n) => s.after.has(n))
    const up = lift(given.filter((n) => s.into.has(n)))
    emit(s.cond)
    word(JF4.IF, 1)
    const start = st.slice(), outer = floor
    floor = st.length - up.length
    run(s.then)
    const order = (n) => (place(n) < floor ? st.length : 0) + place(n)
    const ends = [...up, ...given.filter((n) => !up.includes(n)).sort((x, y) => order(x) - order(y))]
    arrange(ends)
    const first = st.slice()
    st.splice(0, st.length, ...start)
    put(op(JF4.ELSE))
    run(s.else)
    arrange(ends)
    put(op(JF4.ENDIF))
    alike(first, 'an IF\'s arms end')
    floor = outer
  }

  /**
   * A FOR. The names a pass gives a value that is read by the next, or after the loop, have their places on top of the
   * stack before it starts, and each pass ends with them there. One that is free to move is moved there, one that lies
   * under the floor copied; one that has no value yet, and that no pass reads before giving it one, starts as 0.
   */
  const loop = (s) => {
    const kept = [...assignedBy(s.body)].filter((n) => s.end.has(n))
    const up = lift(kept), rest = kept.filter((n) => !up.includes(n))
    const under = rest.filter((n) => s.head.has(n)).sort((x, y) => place(x) - place(y))
    under.forEach((n) => copy(n, n))
    const fresh = rest.filter((n) => !s.head.has(n))
    fresh.forEach((n) => { put(pushNumber(0)); st.push(n) })
    put({ op: JF4.DO, count: s.passes })
    const start = st.slice(), outer = floor
    floor = st.length - kept.length
    run(s.body)
    arrange([...up, ...under, ...fresh])
    put(op(JF4.LOOP))
    alike(start, 'a FOR\'s pass ends')
    floor = outer
  }
  const alike = (was, what) => {
    if (was.join('\n') !== st.join('\n')) throw new Error(`BASIC: a fault in this compiler: ${what} with another stack: ${was} / ${st}`)
  }

  const run = (ss) => {
    for (const s of ss) {
      if (s.t === 'let') { emit(s.e); st[st.length - 1] = s.name; settle(s.name) }
      else if (s.t === 'split') { emit(s.of); emit(s.at); word(JF4.SPLIT, 2, s.left, s.right); settle(s.left); settle(s.right) }
      else if (s.t === 'verify') { emit(s.e); word(JF4.VERIFY, 1) }
      else if (s.t === 'codesep') put(op(JF4.CODESEPARATOR))
      else if (s.t === 'if') branch(s)
      else if (s.t === 'for') loop(s)
    }
  }
  run(prog)
  if (leave) arrange(leave)
  return { ops, stack: st }
}

/** Statements as the chunks a script has for them: what both compilers write, and what the decompiler holds its reading to. */
export function chunksOf(prog, names, { consts = new Map(), leave = null, kept = [] } = {}) {
  const { ops, stack } = emitProgram(resolve(prog, consts, new Set(names)), names, leave, kept)
  return { ops: shorter(ops), stack }
}

// ── HOW A VALUE IS READ, AND HOW WIDE IT IS ──────────────────────────────────────────────────────────────────────────
/** Functions whose values are all numbers, but that BIN2NUM takes either; the rest read bytes. */
const READS_NUMBERS = new Set(['ABS', 'NEGATE', 'NOT', 'ISTRUE', 'MIN', 'MAX', 'MOD', 'WITHIN', 'LSHIFTNUM', 'RSHIFTNUM', 'FMUL', 'FDIV', 'NUM2BIN'])
/**
 * Statements with each expression in them seen, and how what it gives is read: 'number', 'bytes', or 'either' (as true or
 * false, or by BIN2NUM). `f(e, as)` gives what stands in e's place, or undefined to go on inside it; `withAs(field)`, how
 * THIS WITH reads the value it puts in a field. The decompiler shares it, so the two agree.
 */
export function mapReadings(ss, withAs, f) {
  const fix = (e, as) => {
    const r = f(e, as)
    if (r !== undefined) return r
    if (e.t === 'bin') return { ...e, l: fix(e.l, 'number'), r: fix(e.r, 'number') }
    if (e.t === 'neg') return { ...e, e: fix(e.e, 'number') }
    if (e.t === 'multisig') return { ...e, sigs: e.sigs.map((x) => fix(x, 'bytes')), keys: e.keys.map((x) => fix(x, 'bytes')) }
    if (e.t !== 'call') return e
    const how = READS_NUMBERS.has(e.f) ? ['number'] : e.f === 'BIN2NUM' ? ['either']
      : ['LEFT', 'RIGHT', 'LSHIFT', 'RSHIFT', 'SUBSTR'].includes(e.f) ? ['bytes', 'number'] : ['bytes']
    return { ...e, a: e.a.map((x, i) => fix(x, how[Math.min(i, how.length - 1)])) }
  }
  const stmt = (s) => {
    switch (s.t) {
      case 'let': return { ...s, e: fix(s.e, 'bytes') }
      case 'verify': return { ...s, e: fix(s.e, 'either') }
      case 'if': return { ...s, cond: fix(s.cond, 'either'), then: s.then.map(stmt), else: s.else.map(stmt) }
      case 'for': return { ...s, body: s.body.map(stmt) }
      case 'split': return { ...s, of: fix(s.of, 'bytes'), at: fix(s.at, 'number') }
      case 'output': return { ...s, withs: s.withs.map((w) => ({ ...w, e: fix(w.e, withAs(w.name)) })), ...(s.holding ? { holding: fix(s.holding, 'number') } : {}) }
      case 'signed': return { ...s, key: fix(s.key, 'bytes') }
      case 'notbefore': return { ...s, e: fix(s.e, 'number') }
    }
    return s
  }
  return ss.map(stmt)
}
/**
 * Statements with each % field and number INPUT, `numbers`, read where it was pushed: a number in any form, as every word
 * that reads a number takes it. Where a word reads its bytes, or a name keeps it, BIN2NUM gives the number's own form.
 */
const readNumbers = (ss, numbers) => mapReadings(ss, (name) => numbers.has(name) ? 'number' : 'bytes',
  (e, as) => e.t === 'var' && numbers.has(e.v) && as === 'bytes' ? C('BIN2NUM', e) : undefined)

const HASHED = new Map([['SHA256', 32], ['HASH256', 32], ['HASH160', 20], ['RIPEMD160', 20], ['SHA1', 20]])
const WORD_WIDTH = new Map([['TXID', 32], ['OUTPOINT', 36], ['OUTPUTS_HASH', 32], ['PREVOUTS_HASH', 32], ['SEQUENCES_HASH', 32]])
/**
 * The bytes each value is sure to have, followed as the program runs: a Map giving, for each statement `want` picks, the
 * function that gives an expression's width where that statement begins, or null where it may vary. A name has the width
 * of the value it was last given; after an IF, the one both arms leave it, else none; a FOR is followed pass by pass, its
 * counter that pass's number. `start`: the widths of the names the program begins with. The decompiler shares it.
 */
export function widthsAt(ss, start, consts, want) {
  const at = new Map()
  let passes = 0
  /** What is known with these names, each { w: its width or null, n: the number it is, or undefined }, and counters. */
  const known = (names, counters) => {
    const number = (e) => e.t === 'num' ? e.v : e.t === 'bytes' ? numberOf(e.d)
      : e.t === 'var' ? counters.get(e.v) ?? consts.get(e.v) ?? names.get(e.v)?.n : undefined
    const length = (e) => { const n = number(e); return n !== undefined && n >= 0n && n <= BigInt(MAX_SCRIPT) ? Number(n) : null }
    const width = (e) => {
      if (e.t === 'bytes') return e.d.length
      if (e.t === 'num') return snum(e.v).length
      if (e.t === 'var') {
        const n = counters.get(e.v) ?? consts.get(e.v)
        return n !== undefined ? snum(n).length : names.has(e.v) ? names.get(e.v).w : WORD_WIDTH.get(e.v) ?? null
      }
      if (e.t !== 'call') return null
      const [x, y, z] = e.a
      if (HASHED.has(e.f)) return HASHED.get(e.f)
      if (e.f === 'NUM2BIN' || e.f === 'LEFT' || e.f === 'RIGHT') return length(y)
      if (e.f === 'SUBSTR') return length(z)
      if (e.f === 'CAT') { const l = width(x), r = width(y); return l === null || r === null ? null : l + r }
      if (e.f === 'BITAND' || e.f === 'BITOR' || e.f === 'BITXOR') return width(x) ?? width(y)
      if (e.f === 'INVERT' || e.f === 'LSHIFT' || e.f === 'RSHIFT') return width(x)
      return null
    }
    return { width, number, length }
  }
  const walk = (list, names, counters) => {
    for (const s of list) {
      if (want(s)) at.set(s, known(new Map(names), new Map(counters)).width)
      const { width, number, length } = known(names, counters)
      if (s.t === 'let') names.set(s.name, { w: width(s.e), n: number(s.e) })
      else if (s.t === 'split') {
        const n = length(s.at), w = width(s.of)
        names.set(s.left, { w: n, n: undefined })
        names.set(s.right, { w: n === null || w === null ? null : w - n, n: undefined })
      } else if (s.t === 'if') {
        const a = new Map(names), b = new Map(names)
        walk(s.then, a, counters)
        walk(s.else, b, counters)
        names.clear()
        for (const [k, x] of a) {
          const y = b.get(k)
          if (y) names.set(k, { w: x.w === y.w ? x.w : null, n: x.n === y.n ? x.n : undefined })
        }
      } else if (s.t === 'for') {
        const from = constValue(s.from, consts), to = constValue(s.to, consts), step = s.step ? constValue(s.step, consts) : 1n
        const count = [from, to, step].includes(undefined) || step === 0n ? null : (step > 0n ? to >= from : to <= from) ? (to - from) / step + 1n : 0n
        // a loop the compiler refuses: what it gives is not sure
        if (count === null || count + BigInt(passes) > BigInt(MAX_STEPS)) {
          for (const n of assignedBy(s.body)) names.set(n, { w: null, n: undefined })
          continue
        }
        passes += Number(count)
        for (let k = 0n; k < count; k++) { counters.set(s.name, from + k * step); walk(s.body, names, counters) }
        counters.delete(s.name)
      }
    }
  }
  walk(ss, new Map([...start].map(([k, w]) => [k, { w, n: undefined }])), new Map())
  return at
}

// ── A PROGRAM ────────────────────────────────────────────────────────────────────────────────────────────────────────
/** The constants a caller gives, each a whole number. */
const constantsOf = (consts = {}) => new Map(Object.entries(consts).map(([k, v]) => [k, whole(v, `the constant ${k}`)]))
/** Names, each once, and none a word. */
function checkNames(names, consts) {
  names.forEach((n, k) => {
    if (isWord(n)) throw new Error(`BASIC: ${n} is a word, and cannot be a name of the program's`)
    if (consts.has(n)) throw new Error(`BASIC: ${n} is a compile-time constant too: give one of them another name`)
    if (names.indexOf(n) !== k) throw new Error(`BASIC: ${n} is named twice`)
  })
}
/** What each INPUT that says a width is held to: `$32` exactly 32 bytes, `%2` at most 2. */
const sizes = (inputs) => inputs.filter((i) => i.width !== null)
  .map((i) => verify(bin(i.bytes ? '=' : '<=', C('SIZE', V(i.name)), N(i.width))))

/** A covenant that could never be ticked is refused here, where it can still be put right. */
function checkLimits(script, chunks) {
  const words = wordsOf(chunks)
  if (words > MAX_STEPS) throw new Error(`BASIC: the script can run ${words} words, and a tick is judged in at most ${MAX_STEPS} steps`)
  if (script.length > MAX_SCRIPT) throw new Error(`BASIC: the script is ${script.length} bytes, and may be ${MAX_SCRIPT}`)
  return words
}

/**
 * Compile a program that is not a covenant: one with no state.
 * env: { stack?: names already on the stack, bottom first, above the INPUTs, consts?: { name: number }, leave?: the names
 * whose values are all it leaves, in that order }
 * Its INPUT lines, first, name what the tick brings. Its OP and PUSH lines, last, are written as they are: they find what
 * the program left, each name whose value nothing read after it was given, or that `leave` names.
 * → { script, ops, inputs, stack: what it leaves, bottom first (null after an OP or PUSH line), words }
 */
export function compileBasic(src, env = {}) {
  const prog = parseBasic(src), consts = constantsOf(env.consts)
  for (const [kind, words] of [['dim', 'DIM'], ['output', 'OUTPUT'], ['signed', 'SIGNED BY'], ['notbefore', 'NOT BEFORE']]) {
    if (anywhere(prog, kind)) throw new Error(`BASIC: ${words} is a covenant's: compile it with compileCovenant`)
  }
  const k = prog.findIndex((s) => s.t !== 'input'), from = k < 0 ? prog.length : k
  const tailAt = prog.findIndex((s) => s.t === 'word' || s.t === 'push'), to = tailAt < 0 ? prog.length : tailAt
  const inputs = prog.slice(0, from).flatMap((s) => s.items), body = prog.slice(from, to), tail = prog.slice(to)
  if (anywhere([...body, ...tail], 'input')) throw new Error('BASIC: every INPUT comes before the first statement that runs')
  if (anywhere(body, 'word') || anywhere(body, 'push') || tail.some((s) => s.t !== 'word' && s.t !== 'push')) {
    throw new Error('BASIC: OP and PUSH lines come last, outside every IF and FOR: after one, the compiler no longer knows where its names are')
  }
  const names = [...inputs.map((i) => i.name), ...(env.stack ?? [])]
  checkNames(names, consts)
  const read = readNumbers(body, new Set(inputs.filter((i) => !i.bytes).map((i) => i.name)))
  const unread = inputs.map((i) => i.name).filter((n) => !reads(body, n))     // its own size check is no reading of an INPUT
  const r = chunksOf([...sizes(inputs), ...read], names, { consts, leave: env.leave ?? null, kept: unread })
  const asWritten = tail.flatMap((s) => {
    if (s.t === 'word') return s.chunks
    if (s.e.t === 'bytes') return [push(s.e.d)]
    if (s.e.t === 'num') return [pushNumber(s.e.v)]
    throw new Error('BASIC: PUSH takes a number, &H bytes or text in quotes, as it is')
  })
  const ops = [...r.ops, ...asWritten], script = Uint8Array.from([...DECLARATION, ...toBytes(ops)])
  return { script, ops, inputs, stack: tail.length ? null : r.stack, words: tail.length ? null : checkLimits(script, ops) }
}

// ── A COVENANT ───────────────────────────────────────────────────────────────────────────────────────────────────────
/** What a preimage puts before a script: its length, in 1, 3 or 5 bytes. */
export const lengthBytes = (n) => (n < 253 ? 1 : n < 65536 ? 3 : 5)

/** A field as the head of the script pushes it. A value too large for it is refused. */
function fieldBytes(f, v) {
  if (v === undefined) throw new Error(`BASIC: no value for the field ${f.name}`)
  if (f.bytes) {
    if (!Array.isArray(v) && !(v instanceof Uint8Array)) throw new Error(`BASIC: ${f.name} is a $ field: it wants ${f.width} bytes`)
    if (v.length !== f.width) throw new Error(`BASIC: ${f.name} is ${v.length} bytes, but DIM says ${f.width}`)
    return Array.from(v)
  }
  const n = whole(v, `the field ${f.name}`), most = (1n << BigInt(8 * f.width - 1)) - 1n
  if (n > most || n < -most) throw new Error(`BASIC: ${f.name} = ${n} does not fit in ${f.width} byte${f.width === 1 ? '' : 's'}, which hold up to ${most}: widen the DIM`)
  return fixedWidth(n, f.width)
}
/** A number in exactly so many bytes, its sign in the last: as NUM2BIN writes it. */
export function fixedWidth(n, width) {
  const b = snum(n)
  const sign = b.length ? b[b.length - 1] & 0x80 : 0
  if (sign) b[b.length - 1] &= 0x7f
  while (b.length < width) b.push(0)
  b[width - 1] |= sign
  return b
}

/** Roughly the bytes an expression compiles to: for choosing between two ways to write the same output. */
const roughCost = (e) => e.t === 'num' ? toBytes([pushNumber(e.v)]).length : e.t === 'bytes' ? toBytes([push(e.d)]).length
  : e.t === 'var' ? (has(WORD, e.v) ? 1 : 2)
  : e.t === 'call' ? e.a.reduce((n, x) => n + roughCost(x), e.f === 'SIZE' ? 2 : 1)
  : e.t === 'bin' ? roughCost(e.l) + roughCost(e.r) + 1 : e.t === 'neg' ? roughCost(e.e) + 1 : 2

/** The names the compiler keeps for itself, which no program can write: the signature, the outputs so far, the result. */
const SIG = '#sig', OUTS = '#outs', RESULT = '#ok'

/**
 * A covenant's words written out as the statements they stand for. `length`: the script's own, as it is written in the
 * script. `widths`: widthsAt's, for each OUTPUT.
 */
function writeOut(body, layout, length, widths) {
  const fields = new Map(layout.map((f) => [f.name, f]))
  const assigned = assignedBy(body)
  const ahead = lengthBytes(length), total = ahead + length

  /**
   * This script, its length first, with the fields this output changes put in: one WITH sets, and one the program gives a
   * value, written as it now is. SCRIPTCODE is taken in units: what comes before the first field's push, then each field's
   * push and its bytes, then what comes after the last. A run of units is cut from SCRIPTCODE, or each written: the push
   * as its byte, a field as its new value or as it stands.
   */
  const thisScript = (s, out) => {
    for (const x of s.withs) if (!fields.has(x.name)) throw new Error(`BASIC: THIS WITH ${x.name}: ${x.name} is not one of the DIM fields`)
    const value = layout.map((f) => s.withs.find((y) => y.name === f.name)?.e ?? (assigned.has(f.name) ? V(f.name) : null))
    const width = widths.get(s)
    layout.forEach((f, i) => { if (f.bytes && value[i] && width(value[i]) !== f.width) out.push(verify(bin('=', C('SIZE', value[i]), N(f.width)))) })
    const units = [{ from: 0, to: ahead + layout[0].at - 1, put: null }]
    layout.forEach((f, i) => {
      const at = ahead + f.at
      units.push({ from: at - 1, to: at, put: B([f.width]) })
      units.push({ from: at, to: at + f.width, changed: !!value[i],
        put: !value[i] ? V(f.name) : f.bytes ? value[i] : C('NUM2BIN', value[i], N(f.width)) })
    })
    units.push({ from: units[units.length - 1].to, to: total, put: null })
    const SC = V('SCRIPTCODE')
    const cut = (from, to) => from === 0 && to === total ? SC : from === 0 ? C('LEFT', SC, N(to))
      : to === total ? C('RIGHT', SC, N(total - from)) : C('SUBSTR', SC, N(from), N(to - from))
    // the fewest bytes to write units 0 … j - 1, and how
    const best = [{ cost: 0 }]
    for (let j = 0; j < units.length; j++) {
      const offer = (k, e) => {
        const cost = best[j].cost + roughCost(e) + 1
        if (!best[k] || cost < best[k].cost) best[k] = { cost, from: j, e }
      }
      if (units[j].put) offer(j + 1, units[j].put)
      for (let k = j; k < units.length && !units[k].changed; k++) offer(k + 1, cut(units[j].from, units[k].to))
    }
    const pieces = []
    for (let k = units.length; k > 0; k = best[k].from) pieces.unshift(best[k].e)
    return pieces.reduce((e, x) => C('CAT', e, x))
  }

  /**
   * `path`: what holds on the way here. count, the outputs named so far, or null after an IF whose arms named different
   * numbers; none, whether some way here named none; ticked, whether TICKED has been checked; cut, whether a CODESEPARATOR
   * may have run.
   */
  const walk = (ss, path, inFor) => {
    const out = []
    for (const s of ss) {
      if (s.t === 'output') {
        const what = `BASIC: OUTPUT ${s.n}`
        if (inFor) throw new Error(`${what} inside a FOR would name the same output on every pass`)
        if (path.count === null) throw new Error(`${what} follows an IF whose arms name different numbers of outputs, so its place is not known: name it inside each arm`)
        if (s.n !== path.count) throw new Error(`${what} on a path that has named ${path.count}: outputs are numbered 0, 1, 2 … in order`)
        if (path.cut) throw new Error(`${what} = THIS after a CODESEPARATOR: the script reads itself only from there on. Name the output before it`)
        if (s.ticked && !path.ticked) out.push(verify(bin('=', V('NSEQUENCE'), bin('+', V('TXVALUE'), N(1)))))
        const script = thisScript(s, out)
        const made = C('CAT', C('NUM2BIN', s.ticked ? V('NSEQUENCE') : s.holding ?? V('TXVALUE'), N(8)), script)
        out.push({ t: 'let', name: OUTS, e: path.count ? C('CAT', V(OUTS), made) : made })
        path = { ...path, count: path.count + 1, none: false, ticked: path.ticked || s.ticked }
      } else if (s.t === 'signed') out.push(verify(C('ED25519SIG', V(SIG), s.key, C('HASH256', V('PREIMAGE')))))
      else if (s.t === 'notbefore') out.push(verify(bin('>=', V('NSEQUENCE'), s.e)))
      else if (s.t === 'if') {
        const a = walk(s.then, path, inFor), b = walk(s.else, path, inFor)
        out.push({ ...s, then: a.out, else: b.out })
        path = { count: a.path.count === b.path.count ? a.path.count : null, none: a.path.none || b.path.none,
          ticked: a.path.ticked && b.path.ticked, cut: a.path.cut || b.path.cut }
      } else if (s.t === 'for') {
        const a = walk(s.body, path, true)
        out.push({ ...s, body: a.out })
        path = { ...path, cut: a.path.cut }
      } else {
        if (s.t === 'codesep') path = { ...path, cut: true }
        out.push(s)
      }
    }
    return { out, path }
  }
  const { out, path } = walk(body, { count: 0, none: true, ticked: false, cut: false }, false)
  if (path.none) {
    throw new Error(anywhere(body, 'output') ? 'BASIC: a way through the program names no OUTPUT, and a tick has at least one: no tick could go that way. Name one there, or VERIFY what must hold'
      : 'BASIC: a covenant names its outputs: OUTPUT 0 = THIS TICKED carries the thread on')
  }
  return [...out, { t: 'let', name: RESULT, e: C('SAMEBYTES', C('HASH256', V(OUTS)), V('OUTPUTS_HASH')) }]
}
/** A covenant's DIM fields, each with the byte its data starts at in the script, its INPUTs, and its program. */
function partsOf(prog, consts) {
  const layout = [], inputs = []
  let at = DECLARATION.length
  const k = prog.findIndex((s) => s.t !== 'dim' && s.t !== 'input'), body = k < 0 ? [] : prog.slice(k)
  for (const s of k < 0 ? prog : prog.slice(0, k)) {
    if (s.t === 'input') inputs.push(...s.items)
    else for (const f of s.fields) { layout.push({ ...f, at: at + 1 }); at += 1 + f.width }
  }
  for (const [kind, word] of [['dim', 'DIM'], ['input', 'INPUT']]) {
    if (anywhere(body, kind)) throw new Error(`BASIC: every ${word} comes before the first statement that runs`)
  }
  if (anywhere(body, 'word') || anywhere(body, 'push')) throw new Error('BASIC: OP and PUSH write a script as it is, and a covenant is built around its program: they are for compileBasic')
  if (!layout.length) throw new Error('BASIC: a covenant has at least one DIM: its state, which makes the thread this one and no other')
  checkNames([...layout, ...inputs].map((x) => x.name), consts)
  return { layout, inputs, body }
}

/**
 * Compile a covenant. env: { state: { field: its value in this thread, bytes for $, a number for % }, consts? }
 * → { script, ops, layout: the fields, each { name, width, bytes, at: where its data starts in the script }, inputs: what
 *     INPUT names, signed: whether the tick brings a signature first, words: the most it can run }
 * Where an output is cut from SCRIPTCODE depends on the script's own length, which is built in again until it holds still.
 */
export function compileCovenant(src, env = {}) {
  const consts = constantsOf(env.consts)
  const { layout, inputs, body } = partsOf(parseBasic(src), consts)
  const signed = anywhere(body, 'signed')
  if (!signed && !inputs.length) {
    throw new Error("BASIC: a covenant says what a tick brings, INPUT or SIGNED BY: a tick's own script is never empty, and what it pushes has to be named")
  }
  const program = readNumbers(body, new Set([...layout, ...inputs].filter((x) => !x.bytes).map((x) => x.name)))
  const locktime = (e) => { if (e.t === 'var' && e.v === 'LOCKTIME') throw new Error("BASIC: LOCKTIME: a tick's lock time is 0, as a thread has no clock: NOT BEFORE reads its number") }
  mapReadings(program, () => 'bytes', locktime)
  // a field has its width, and so does an INPUT the script has held to one
  const start = new Map([...layout, ...inputs].map((x) => [x.name, 'at' in x || x.bytes ? x.width : null]))
  const widths = widthsAt(program, start, consts, (s) => s.t === 'output')
  const names = [...(signed ? [SIG] : []), ...inputs.map((i) => i.name), ...layout.map((f) => f.name)]
  const head = layout.map((f) => ({ op: f.width, data: fieldBytes(f, env.state?.[f.name]) }))
  const frame = [verify(bin('=', V('DEPTH'), N(names.length))), ...sizes(inputs)]

  for (let length = 0x10000, builds = 0; builds < 8; builds++) {
    const ops = [...head, ...chunksOf([...frame, ...writeOut(program, layout, length, widths)], names, { consts }).ops], script = Uint8Array.from([...DECLARATION, ...toBytes(ops)])
    if (script.length === length) return { script, ops, layout, inputs, signed, words: checkLimits(script, ops) }
    length = script.length
  }
  throw new Error("BASIC: the script's length never held still: it sits where its own size in bytes changes. Any change to the program moves it")
}

/**
 * A tick's own script for a covenant from compileCovenant: the signature, where it is SIGNED BY (none given: an empty
 * one, for a path that does not ask for it), then each INPUT in order (one not given: zeros of its width, or 0).
 */
export function covenantUnlock(cov, { signature = [], inputs = {} } = {}) {
  for (const k of Object.keys(inputs)) if (!cov.inputs.some((i) => i.name === k)) throw new Error(`BASIC: the covenant has no INPUT ${k}`)
  return toBytes([...(cov.signed ? [push(signature)] : []), ...cov.inputs.map((i) => {
    const v = inputs[i.name]
    if (v === undefined) return push(i.bytes ? new Array(i.width ?? 0).fill(0) : [])
    return typeof v === 'number' || typeof v === 'bigint' ? pushNumber(whole(v, `the INPUT ${i.name}`)) : push(v)
  })])
}
