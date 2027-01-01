// © 2027 sun-dive. Apache License 2.0 - see LICENSE.
/**
 * Programs in VERSION JF 4 that nobody wrote, what each of them is to do, and both of jetForth 4's judges to ask: what
 * basic/test/basic-jf4.mjs holds the compiler to, and basic/test/unbasic-jf4.mjs the decompiler.
 *
 *   makePrograms(seed)           → { program(), covenant(), tickFor(c, more), int, pick, chance, bytes }
 *   runBasic(prog, start, tick)  what a program's statements do, worked out from the statements alone and never from a
 *                                script: each name's value as its bytes, and the outputs named. Throws Stops where it
 *                                refuses the tick, TooBig where it makes more than is worth working out here
 *   makeTick(cov, t, outputs)    the entry that spends a covenant's output as `t` says
 *   judgeScripts(cases)          both judges' answers, one for each script run as a covenant; PHP's asked for by several
 *   judgeTicks(ticks)            processes at once. The second judges whole ticks, as the thread service and a page do
 * A value is a list of bytes, as an item on the stack is; a number is its shortest bytes.
 */
import { spawn } from 'node:child_process'
import { createHash, generateKeyPairSync, sign as nodeSign } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { verifyTick, Jf4HostError } from '../../tools/interpreter-jf4.mjs'
import { jfCrypto } from '../../tools/jf-crypto.mjs'
import { tick as buildTick, judge } from '../../tools/thread.mjs'
import { versionBuild } from '../../tools/dispatch.mjs'
import { covenantUnlock } from '../basic-jf4.mjs'

export const hex = (b) => Buffer.from(b).toString('hex')
const digest = (name, b) => [...createHash(name).update(Uint8Array.from(b)).digest()]
export const sha256 = (b) => digest('sha256', b), hash256 = (b) => sha256(sha256(b))

// ── NUMBERS AND BYTES ────────────────────────────────────────────────────────────────────────────────────────────────
/** A number's shortest bytes, worked out from its hex. */
export function bytesOf(v) {
  if (v === 0n) return []
  const h = (v < 0n ? -v : v).toString(16), b = (h.length % 2 ? '0' + h : h).match(/../g).map((x) => parseInt(x, 16)).reverse()
  if (b[b.length - 1] > 127) b.push(0)
  if (v < 0n) b[b.length - 1] += 128
  return b
}
/** The number in some bytes, in any form. */
export function numberIn(b) {
  if (!b.length) return 0n
  const last = b[b.length - 1], v = BigInt('0x' + hex([last & 127, ...b.slice(0, -1).reverse()]))
  return last > 127 ? -v : v
}
/** A number in so many bytes, or null where it does not fit. */
export function inBytes(v, width) {
  const b = bytesOf(v < 0n ? -v : v)
  while (b.length < width) b.push(0)
  if (b.length > width) return null
  if (v < 0n) b[width - 1] += 128
  return b
}
const isTrue = (b) => b.some((x, k) => x !== 0 && !(k === b.length - 1 && x === 128))
export const le = (v, width) => Array.from({ length: width }, (_, k) => Number(BigInt(v) >> BigInt(8 * k) & 255n))
const sized = (n) => n < 253 ? [n] : n < 65536 ? [253, ...le(n, 2)] : [254, ...le(n, 4)]

// ── WHAT A PROGRAM DOES ──────────────────────────────────────────────────────────────────────────────────────────────
/** The program refuses the tick here. Its message is the words the judges refuse it with, after where. */
export class Stops extends Error {}
export class TooBig extends Error {}
const FAILED = 'VERIFY failed', RANGE = ': out of range'
/** Whether a judge's words are those of a stop: a check and the VERIFY after it may be one word. */
export const saysSo = (why, words) => why === FAILED ? /: (|EQUAL|NUMEQUAL|CHECKSIG|CHECKMULTISIG|ED25519-CHECKSIG)VERIFY failed$/.test(words) : words.endsWith(why)
/** Every way a program may refuse a tick: any other words are a fault in the script. */
export const MAY_SAY = /VERIFY failed$|division by zero$|out of range$|does not fit the size$|a negative shift$|which must be the same$|more than 500,000 steps$|longer than 10,000 bytes$/

/**
 * @param {object[]} prog  a program's statements (parseBasic)
 * @param {{ names: Object<string, number[]>, consts?: Object<string, bigint>, script?: number[], layout?: object[] }} start
 *        each name's value as it begins; a covenant's script and fields, which its OUTPUTs are written from
 * @param {{ value: bigint, sequence: number, tip: number[], index: number, signer?: number[] }} [tick]
 * @returns {{ names: Map<string, number[]>, outputs: { value: bigint, locking: number[] }[], ticked: boolean, signed: boolean }}
 */
export function runBasic(prog, start, tick = null) {
  const names = new Map(Object.entries(start.names)), consts = start.consts ?? {}, counters = new Map()
  const outputs = [], said = { ticked: false, signed: false }
  let work = 0
  const made = (b) => { work += 1 + (b.length >> 4); if (b.length > 4000 || work > 60000) throw new TooBig(); return b }
  const flag = (f) => f ? [1] : []
  const words = tick && {
    TXID: () => tick.tip, OUTPOINT: () => [...tick.tip, ...le(tick.index, 4)], TXVALUE: () => bytesOf(tick.value),
    NSEQUENCE: () => bytesOf(BigInt(tick.sequence)), PREVOUTS_HASH: () => hash256([...tick.tip, ...le(tick.index, 4)]),
    SEQUENCES_HASH: () => hash256(le(tick.sequence, 4)), SCRIPTCODE: () => [...sized(start.script.length), ...start.script],
  }
  const place = (b, word) => { const v = b.length > 9 || (b.length === 9 && b[8] & 127) ? -1n : numberIn(b); if (v < 0n) throw new Stops(word + RANGE); return v }
  const over = (v, by) => { if (by === 0n) throw new Stops('division by zero'); return v / by }
  const shift = (v, by, word) => { if (by < 0n) throw new Stops(`${word}: a negative shift`); if (by > 30000n) throw new TooBig(); return word === 'LSHIFT' ? v << by : v < 0n ? -(-v >> by) : v >> by }

  const of = (e) => made(value(e)), num = (e) => numberIn(of(e))
  const value = (e) => {
    switch (e.t) {
      case 'num': return bytesOf(e.v)
      case 'bytes': return e.d
      case 'var':
        if (counters.has(e.v)) return bytesOf(counters.get(e.v))
        if (names.has(e.v)) return names.get(e.v)
        if (Object.hasOwn(consts, e.v)) return bytesOf(consts[e.v])
        if (words && Object.hasOwn(words, e.v)) return words[e.v]()
        throw new Error(`${e.v} has no value`)
      case 'neg': return bytesOf(-num(e.e))
      case 'bin': {
        if (e.op === '^') { const a = num(e.l), n = num(e.r); return bytesOf(a === 2n ? shift(1n, n, 'LSHIFT') : a ** n) }
        // a power of two worked out as the script runs is a shift, which it is divided by whole
        if (e.op === '/' && e.r.t === 'bin' && e.r.op === '^') { const a = num(e.l), n = num(e.r.r); return bytesOf(shift(a, n, 'RSHIFT')) }
        const a = num(e.l), b = num(e.r)
        switch (e.op) {
          case '+': return bytesOf(a + b)
          case '-': return bytesOf(a - b)
          case '*': return bytesOf(a * b)
          case '/': return bytesOf(over(a, b))
          case '=': return flag(a === b)
          case '<>': return flag(a !== b)
          case '<': return flag(a < b)
          case '>': return flag(a > b)
          case '<=': return flag(a <= b)
          case '>=': return flag(a >= b)
          case 'AND': return flag(a !== 0n && b !== 0n)
          case 'OR': return flag(a !== 0n || b !== 0n)
        }
        break
      }
      case 'call': {
        const a = e.a.map(of), n = (k) => numberIn(a[k])
        const pair = (f, word) => { if (a[0].length !== a[1].length) throw new Stops(`${word}: ${a[0].length} bytes and ${a[1].length}, which must be the same`); return a[0].map((x, k) => f(x, a[1][k])) }
        const bits = () => { const by = n(1); if (by < 0n) throw new Stops(`${e.f}BITS: a negative shift`); return [a[0].map((x) => x.toString(2).padStart(8, '0')).join(''), Number(by > 99999n ? 99999n : by)] }
        const unbits = (s) => (s.match(/.{8}/g) ?? []).map((x) => parseInt(x, 2))
        switch (e.f) {
          case 'ABS': return bytesOf(n(0) < 0n ? -n(0) : n(0))
          case 'NEGATE': return bytesOf(-n(0))
          case 'NOT': return flag(n(0) === 0n)
          case 'ISTRUE': return flag(n(0) !== 0n)
          case 'MIN': return bytesOf(n(0) < n(1) ? n(0) : n(1))
          case 'MAX': return bytesOf(n(0) > n(1) ? n(0) : n(1))
          case 'MOD': over(n(0), n(1)); return bytesOf(n(0) % n(1))
          case 'WITHIN': return flag(n(0) >= n(1) && n(0) < n(2))
          case 'FMUL': return bytesOf(n(0) * n(1) / 2n ** 32n)
          case 'FDIV': return bytesOf(over(n(0) * 2n ** 32n, n(1)))
          case 'LSHIFTNUM': return bytesOf(shift(n(0), n(1), 'LSHIFT'))
          case 'RSHIFTNUM': return bytesOf(shift(n(0), n(1), 'RSHIFT'))
          case 'BIN2NUM': return bytesOf(n(0))
          case 'NUM2BIN': {
            if (n(1) < 0n) throw new Stops('NUM2BIN: the size is out of range')
            if (n(1) > 5000n) throw new TooBig()
            const b = inBytes(n(0), Number(n(1)))
            if (!b) throw new Stops('NUM2BIN: the number does not fit the size')
            return b
          }
          case 'SIZE': return bytesOf(BigInt(a[0].length))
          case 'CAT': return [...a[0], ...a[1]]
          case 'LEFT': case 'RIGHT': {
            const k = place(a[1], e.f)
            if (k > BigInt(a[0].length)) throw new Stops(e.f + RANGE)
            return e.f === 'LEFT' ? a[0].slice(0, Number(k)) : a[0].slice(a[0].length - Number(k))
          }
          case 'SUBSTR': {
            const from = place(a[1], 'SUBSTR'), many = place(a[2], 'SUBSTR')
            if (from >= BigInt(a[0].length) || from + many > BigInt(a[0].length)) throw new Stops('SUBSTR' + RANGE)
            return a[0].slice(Number(from), Number(from + many))
          }
          case 'SAMEBYTES': return flag(hex(a[0]) === hex(a[1]))
          case 'INVERT': return a[0].map((x) => 255 - x)
          case 'BITAND': return pair((x, y) => x & y, 'AND')
          case 'BITOR': return pair((x, y) => x | y, 'OR')
          case 'BITXOR': return pair((x, y) => x ^ y, 'XOR')
          case 'LSHIFT': { const [s, by] = bits(); return unbits((s.slice(by) + '0'.repeat(s.length)).slice(0, s.length)) }
          case 'RSHIFT': { const [s, by] = bits(); return unbits(('0'.repeat(Math.min(by, s.length)) + s).slice(0, s.length)) }
          case 'SHA256': return sha256(a[0])
          case 'HASH256': return hash256(a[0])
          case 'HASH160': return digest('ripemd160', sha256(a[0]))
          case 'RIPEMD160': return digest('ripemd160', a[0])
          case 'SHA1': return digest('sha1', a[0])
        }
      }
    }
    throw new Error(`nothing here works out ${e.f ?? e.op ?? e.t}`)
  }
  const verify = (f) => { if (!f) throw new Stops(FAILED) }
  const run = (list) => {
    for (const s of list) {
      switch (s.t) {
        case 'dim': case 'input': break
        case 'let': names.set(s.name, [...of(s.e)]); break       // a value of its own: a name not given one keeps its first
        case 'split': {
          const b = of(s.of), at = num(s.at)
          if (at < 0n || at > BigInt(b.length)) throw new Stops('SPLIT' + RANGE)
          names.set(s.left, b.slice(0, Number(at))); names.set(s.right, b.slice(Number(at)))
          break
        }
        case 'verify': verify(isTrue(of(s.e))); break
        case 'if': run(isTrue(of(s.cond)) ? s.then : s.else); break
        case 'for': {
          const from = num(s.from), to = num(s.to), step = s.step ? num(s.step) : 1n
          for (let i = from; step > 0n ? i <= to : i >= to; i += step) { counters.set(s.name, i); run(s.body) }
          counters.delete(s.name)
          break
        }
        case 'signed': said.signed = true; verify(hex(of(s.key)) === hex(tick.signer)); break
        case 'notbefore': verify(BigInt(tick.sequence) >= num(s.e)); break
        case 'output': {
          if (s.ticked) { said.ticked = true; verify(BigInt(tick.sequence) === tick.value + 1n) }
          const locking = start.script.slice()
          for (const f of start.layout) {
            const given = s.withs.find((w) => w.name === f.name), b = given ? of(given.e) : names.get(f.name)
            if (f.bytes) verify(b.length === f.width)
            const put = f.bytes ? b : inBytes(numberIn(b), f.width)
            if (!put) throw new Stops('NUM2BIN: the number does not fit the size')
            locking.splice(f.at, f.width, ...put)
          }
          const held = s.ticked ? BigInt(tick.sequence) : s.holding ? num(s.holding) : tick.value, eight = inBytes(held, 8)
          if (!eight) throw new Stops('NUM2BIN: the number does not fit the size')
          outputs.push({ value: Buffer.from(eight).readBigUInt64LE(), locking })
          break
        }
        default: throw new Error(`nothing here does ${s.t}`)
      }
    }
  }
  run(prog)
  return { names, outputs, ...said }
}

// ── PROGRAMS NOBODY WROTE ────────────────────────────────────────────────────────────────────────────────────────────
const NUMBERS = ['x', 'y', 'z', 'w', 'u', 'v'], STRINGS = ['p', 'q', 'r', 's']
const CONSTS = { K: 7n, BIG: 2n ** 70n + 3n, MINUS: -300n }
const EDGES = [127, 128, 255, 256, -127, -128, -255, 32767, 32768, 2147483648, 4294967295, 4294967296].map(BigInt).concat([2n ** 63n, 2n ** 64n - 1n, -(2n ** 64n), 10n ** 30n])

/** An Ed25519 key pair: { pub, sign(bytes) }. */
export function keyPair() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  return { pub: [...publicKey.export({ format: 'der', type: 'spki' }).subarray(-32)], sign: (m) => [...nodeSign(null, Uint8Array.from(m), privateKey)] }
}
export const OWNER = keyPair(), STRANGER = keyPair()

export function makePrograms(seed) {
  let st = seed >>> 0 || 1
  const rnd = () => { st ^= st << 13; st >>>= 0; st ^= st >>> 17; st ^= st << 5; st >>>= 0; return st / 2 ** 32 }
  const int = (lo, hi) => lo + Math.floor(rnd() * (hi - lo + 1)), pick = (a) => a[Math.floor(rnd() * a.length)], chance = (p) => rnd() < p
  const bytes = (n) => Array.from({ length: n }, () => int(0, 255))
  const shuffled = (a) => a.map((x) => [rnd(), x]).sort((x, y) => x[0] - y[0]).map((x) => x[1])
  let uid = 0

  // `c`, what a statement may read: have, each name with a value and its kind; counters, the FORs around it; words, the
  // tick's; risky, whether it may refuse the tick
  const ofKind = (c, kind) => [...c.have].filter(([, k]) => k === kind).map(([n]) => n)
  const literal = () => String(chance(0.85) ? int(-3, 20) : pick(EDGES))
  function someNumber(c) {
    const names = ofKind(c, 'number')
    if (c.counters.length && chance(0.3)) return pick(c.counters)
    if (names.length && chance(0.7)) return pick(names)
    if (c.words && chance(0.25)) return pick(['TXVALUE', 'NSEQUENCE'])
    return chance(0.15) ? pick(Object.keys(CONSTS)) : literal()
  }
  const small = (c) => `MOD(ABS(${number(c, 0)}), ${int(2, 40)})`
  function number(c, d = 2) {
    if (d <= 0 || chance(0.28)) return someNumber(c)
    const a = () => number(c, d - 1), b = () => string(c, d - 1)
    const by = () => c.risky && chance(0.08) ? a() : String(pick([2, 3, 4, 7, 8, 10, 16, 256, 1000, -3, -8]))
    return pick([
      () => `(${a()} ${pick(['+', '-', '+', '-', '*'])} ${a()})`, () => `(${a()} ${pick(['+', '-', '+', '-', '*'])} ${a()})`,
      () => `(${a()} ${pick(['=', '<>', '<', '>', '<=', '>='])} ${a()})`, () => `(${a()} ${pick(['AND', 'OR'])} ${a()})`,
      () => `(${a()} / ${by()})`, () => `MOD(${a()}, ${by()})`, () => `${pick(['MIN', 'MAX'])}(${a()}, ${a()})`,
      () => `${pick(['ABS', 'NOT', 'ISTRUE', 'NEGATE'])}(${a()})`, () => `-(${a()})`, () => `SIZE(${b()})`, () => `BIN2NUM(LEFT(SHA256(${b()}), ${int(1, 9)}))`,
      () => `2 ^ ${small(c)}`, () => `(${a()} ${pick(['*', '/'])} 2 ^ ${small(c)})`, () => `${pick(['LSHIFTNUM', 'RSHIFTNUM'])}(${a()}, ${small(c)})`,
      () => `WITHIN(${a()}, ${a()}, ${a()})`, () => `SAMEBYTES(${b()}, ${b()})`, () => `FMUL(${a()}, ${a()})`, () => `FDIV(${a()}, ${by()})`,
      () => `(${literal()} ${pick(['*', '+', '-'])} ${someNumber(c)} ${pick(['+', '-', '*'])} ${someNumber(c)})`,
    ])()
  }
  function string(c, d = 1) {
    const names = ofKind(c, 'bytes')
    if (d <= 0 || chance(0.3)) {
      if (names.length && chance(0.75)) return pick(names)
      if (c.words && chance(0.5)) return pick(['TXID', 'OUTPOINT', 'PREVOUTS_HASH', 'SEQUENCES_HASH', 'SHA256(SCRIPTCODE)'])
      return chance(0.1) ? someNumber(c) : '&H' + hex(bytes(int(1, 5)))
    }
    const a = () => string(c, d - 1), w = int(1, 30), most = () => c.risky && chance(0.1) ? int(0, 9) : int(0, 5)
    return pick([
      () => `CAT(${a()}, ${a()})`, () => `NUM2BIN(${number(c, 1)}, ${c.risky && chance(0.15) ? int(1, 4) : int(24, 40)})`,
      () => `${pick(['SHA256', 'HASH256', 'HASH160', 'RIPEMD160', 'SHA1'])}(${a()})`, () => `LEFT(CAT(${a()}, &H0011223344), ${most()})`,
      () => `RIGHT(CAT(&H0011223344, ${a()}), ${most()})`, () => `SUBSTR(SHA256(${a()}), ${int(0, c.risky ? 24 : 20)}, ${int(0, 12)})`, () => `INVERT(${a()})`,
      () => `${pick(['BITAND', 'BITOR', 'BITXOR'])}(LEFT(SHA256(${a()}), ${w}), RIGHT(SHA256(${a()}), ${c.risky && chance(0.05) ? w + 1 : w}))`,
      () => `${pick(['LSHIFT', 'RSHIFT'])}(${a()}, ${small(c)})`,
    ])()
  }
  const test = (c) => pick([() => number(c, 1), () => `${number(c, 1)} ${pick(['=', '<', '>=', '<>'])} ${number(c, 1)}`, () => string(c, 1), () => `SAMEBYTES(${string(c, 1)}, ${string(c, 0)})`])()
  const inside = (c) => ({ ...c, have: new Map(c.have) })
  /** The names both of two arms leave with a value. */
  const joined = (c, a, b) => { for (const [n, k] of a.have) if (b.have.has(n)) c.have.set(n, k === b.have.get(n) ? k : 'bytes') }
  const given = (c) => pick(chance(0.6) ? NUMBERS : STRINGS)
  function assign(c) {
    const fields = c.fields ?? []
    if (fields.length && chance(0.12)) { const f = pick(fields); return `${f.name} = ${fieldValue(c, f)}` }
    const name = given(c)
    if (NUMBERS.includes(name)) { const line = `${name} = ${number(c)}`; c.have.set(name, 'number'); return line }
    const line = `${name} = ${string(c)}`
    c.have.set(name, 'bytes')
    return line
  }
  /** A value for a field: nearly always one that fits. */
  function fieldValue(c, f) {
    if (!f.bytes) return chance(0.75) ? `MOD(${number(c, 1)}, ${100n ** BigInt(f.width)})` : c.risky ? number(c, 1) : `${f.name}`
    const like = (c.fields ?? []).filter((g) => g.bytes && g.width === f.width).map((g) => g.name)
    return pick([...(f.width <= 32 ? [() => f.width === 32 ? `SHA256(${string(c, 1)})` : `LEFT(HASH256(${string(c, 1)}), ${f.width})`] : []),
      () => `NUM2BIN(${small(c)}, ${f.width})`, () => pick(like), ...(c.risky && chance(0.2) ? [() => string(c, 1)] : [])])()
  }
  const indent = (lines) => lines.map((s) => '  ' + s)
  function block(c, n, depth) {
    const out = []
    for (let k = 0; k < n; k++) {
      const r = rnd()
      if (r < 0.5) out.push(assign(c))
      else if (r < 0.57) {
        const [a, b] = shuffled(STRINGS)
        out.push(`${a}, ${b} = SPLIT(${chance(0.5) ? `CAT(${string(c, 1)}, &H010203)` : string(c, 1)}, ${c.risky && chance(0.1) ? small(c) : chance(0.5) ? 0 : 1})`)
        c.have.set(a, 'bytes'); c.have.set(b, 'bytes')
      } else if (r < 0.63) { const e = number(c, 1); out.push(c.risky && chance(0.35) ? `VERIFY ${test(c)}` : `VERIFY ${e} + 1 > ${e}`) }
      else if (r < 0.66) {
        const t = inside(c), e = inside(c)
        const arm = (a) => Array.from({ length: int(1, 2) }, () => assign(a)).join(' : ')
        out.push(`IF ${test(c)} THEN ${arm(t)}${chance(0.6) ? ` ELSE ${arm(e)}` : ''}`)
        joined(c, t, e)
      } else if (r < 0.83) {
        if (depth >= 4) continue
        const arms = [inside(c)]
        out.push(`IF ${test(c)} THEN`, ...indent(block(arms[0], int(0, 3), depth + 1)))
        while (chance(0.15)) { const t = test(c); arms.push(inside(c)); out.push(`ELSE IF ${t} THEN`, ...indent(block(arms.at(-1), int(0, 3), depth + 1))) }
        arms.push(inside(c))
        if (chance(0.6)) out.push('ELSE', ...indent(block(arms.at(-1), int(0, 3), depth + 1)))
        out.push(pick(['END IF', 'ENDIF']))
        const all = arms.reduce((a, b) => { const both = { have: new Map() }; joined(both, a, b); return both })
        for (const [x, kind] of all.have) c.have.set(x, kind)
      } else {
        if (depth >= 4) continue
        const i = `i${++uid}`, from = int(-3, 5), step = pick([1, 1, 1, 1, 2, 3, -1, -2]), passes = chance(0.04) ? 0 : int(1, c.counters.length ? 3 : 5)
        const to = passes ? from + step * (passes - 1) + Math.sign(step) * int(0, Math.abs(step) - 1) : from - step
        const body = { ...inside(c), counters: [...c.counters, i] }
        out.push(`FOR ${i} = ${from} TO ${to}${step === 1 ? '' : ` STEP ${step}`}`, ...indent(block(body, int(1, 4), depth + 1)), chance(0.5) ? 'NEXT' : `NEXT ${i}`)
        // what a pass leaves a name with is its kind: the first pass gave it one
        if (passes) for (const [x, kind] of body.have) c.have.set(x, kind)
      }
    }
    return out
  }
  /** An INPUT's value as a tick pushes it: a number now and then in more bytes than it needs. */
  const brought = (i) => {
    if (i.bytes) return bytes(i.width ?? int(0, 8))
    const v = BigInt(int(-60, 300)), b = bytesOf(i.width === 1 ? v % 128n : v)
    return chance(0.2) ? inBytes(numberIn(b), i.width) : b
  }

  /** A program that is no covenant: { src, env, start: what its names begin as, tick: its own script's pushes }. */
  function program(risky = chance(0.35)) {
    const inputs = [{ name: 'x', width: 4 }, { name: 'y', width: 8 }, { name: 'p', bytes: true, width: null }, { name: 'q', bytes: true, width: 5 }]
    const c = { have: new Map([['x', 'number'], ['y', 'number'], ['p', 'bytes'], ['q', 'bytes']]), counters: [], risky }
    const src = `VERSION JF 4\nINPUT x%4, y%, p$, q$5\n${block(c, int(2, 8), 0).join('\n')}\n`
    const values = Object.fromEntries(inputs.map((i) => [i.name, brought(i)]))
    return { src, env: { consts: CONSTS, leave: shuffled([...c.have.keys()]) }, values, names: asRead(inputs, values) }
  }
  /** What each INPUT is read as: a number in its shortest form, however it was pushed. */
  const asRead = (inputs, values) => Object.fromEntries(inputs.map((i) => [i.name, i.bytes ? values[i.name] : bytesOf(numberIn(values[i.name]))]))

  /** A covenant, with a state for it: { src, env, fields, inputs }. */
  function covenant(risky = chance(0.3)) {
    const fields = [{ name: 'owner', width: 32, bytes: true }]
    for (const name of ['a', 'b', 'tag', 'mark', 'n'].filter(() => chance(0.35))) {
      const isBytes = name === 'tag' || name === 'mark'
      fields.push({ name, bytes: isBytes, width: isBytes ? pick([1, 4, 20, 32, 33, 75]) : int(1, 9) })
    }
    const dims = shuffled(fields), inputs = []
    if (chance(0.6)) inputs.push({ name: 'x', width: int(1, 8) })
    if (chance(0.5)) inputs.push({ name: 'p', bytes: true, width: chance(0.5) ? null : int(1, 40) })
    if (chance(0.3)) inputs.push({ name: 'q', bytes: true, width: 32 })
    const signed = !inputs.length || chance(0.85)
    const have = new Map([...dims, ...inputs].map((f) => [f.name, f.bytes ? 'bytes' : 'number']))
    const c = { have, counters: [], words: true, risky, fields: dims }
    const say = (f) => `${f.name}${f.bytes ? '$' : '%'}${f.width ?? ''}`
    const withs = (o) => { const list = shuffled(dims).filter(() => chance(0.45)).slice(0, 3); return list.length ? ' WITH ' + list.map((f) => `${f.name} = ${fieldValue(o, f)}`).join(', ') : '' }
    const ticked = chance(0.75)
    const output = (o, n) => `OUTPUT ${n} = THIS${ticked && (n === 0 || chance(0.3)) ? ' TICKED' + withs(o) : withs(o) + (chance(0.4) ? ` HOLDING ${chance(0.7) ? `ABS(MOD(${number(o, 1)}, 1000000))` : pick(['TXVALUE', '0', '546', 'TXVALUE + 1'])}` : '')}`
    /** Outputs from `n` on, `many` of them, straight or in the arms of an IF. */
    const outs = (o, n, many, depth) => {
      if (depth < 2 && chance(0.3)) {
        const t = inside(o), e = inside(o), m = chance(0.8) ? many : int(1, 3)
        return [`IF ${test(o)} THEN`, ...indent([...block(t, int(0, 2), 2), ...outs(t, n, many, depth + 1)]), 'ELSE', ...indent([...block(e, int(0, 2), 2), ...outs(e, n, m, depth + 1)]), 'END IF']
      }
      return Array.from({ length: many }, (_, k) => [...block(o, chance(0.2) ? 1 : 0, 2), output(o, n + k)]).flat()
    }
    const body = [...block(c, int(0, 3), 1)]
    if (signed) body.splice(int(0, body.length ? 1 : 0), 0, ...(chance(0.85) ? ['SIGNED BY owner'] : [`IF ${test({ ...c, have: new Map([...dims, ...inputs].map((f) => [f.name, f.bytes ? 'bytes' : 'number'])) })} THEN SIGNED BY owner ELSE SIGNED BY owner`]))
    if (chance(0.15)) body.push(`NOT BEFORE ${c.risky ? number(c, 1) : 'TXVALUE - 1'}`)
    body.push(...outs(c, 0, chance(0.7) ? 1 : int(1, 3), 0))
    if (chance(0.15)) body.push(`VERIFY ${c.risky ? test(c) : 'TXVALUE >= 0'}`)
    const src = ['VERSION JF 4', `DIM ${dims.map(say).join(', ')}`, ...(inputs.length ? [`INPUT ${inputs.map(say).join(', ')}`] : []), ...body].join('\n') + '\n'
    const number0 = (w) => BigInt(w === 1 ? int(-127, 127) : int(-300, 30000))
    const state = Object.fromEntries(dims.map((f) => [f.name, f.name === 'owner' ? OWNER.pub : f.bytes ? bytes(f.width) : number0(f.width)]))
    return { src, env: { state, consts: CONSTS }, fields: dims, inputs, signed }
  }

  /** A tick for a compiled covenant before its outputs are known: { value, sequence, tip, index, signer, values, names }. */
  function tickFor(c, { keen = 0.93 } = {}) {
    const value = chance(0.9) ? BigInt(int(0, 5000)) : 2n ** 32n - 3n
    const values = Object.fromEntries(c.inputs.map((i) => [i.name, brought(i)]))
    const names = { ...Object.fromEntries(c.fields.map((f) => [f.name, f.bytes ? c.env.state[f.name] : bytesOf(c.env.state[f.name])])), ...asRead(c.inputs, values) }
    return { value, sequence: chance(keen) ? Number(value) + 1 : int(0, 6000), tip: bytes(32), index: int(0, 3), signer: chance(0.96) ? OWNER : STRANGER, values, names }
  }
  return { program, covenant, tickFor, int, pick, chance, bytes, shuffled }
}

// ── A TICK, WHOLE ────────────────────────────────────────────────────────────────────────────────────────────────────
export const JF4_TICK = versionBuild('JF', 4)
/** The entry that spends `cov`'s output as `t` says, with these outputs: tools/thread.mjs's tick. */
export const makeTick = (cov, t, outputs, { version = JF4_TICK, brings } = {}) =>
  buildTick(Uint8Array.from(t.tip), t.index, cov.script, t.value, outputs, t.sequence, (pre) => {
    const signature = cov.signed ? t.signer.sign(hash256(pre)) : []
    return brings ? brings(signature, pre) : covenantUnlock(cov, { signature, inputs: t.values })
  }, version).then((made) => ({ ...made, lock: cov.script, value: t.value }))

// ── BOTH JUDGES ──────────────────────────────────────────────────────────────────────────────────────────────────────
const RUN = fileURLToPath(new URL('../../tools/judge-run.php', import.meta.url))
const askPhp = (mode, cases) => new Promise((done, failed) => {
  const php = spawn('php', ['-d', 'memory_limit=256M', RUN, mode], { stdio: ['pipe', 'pipe', 'inherit'] }), got = []
  php.stdout.on('data', (d) => got.push(d))
  php.on('error', failed)
  php.on('close', (code) => { try { code ? failed(new Error(`judge-run.php ended with ${code}`)) : done(JSON.parse(Buffer.concat(got).toString())) } catch (e) { failed(e) } })
  php.stdin.end(JSON.stringify(cases))
})
/** PHP's answers, asked for by several processes at once. */
async function php(mode, cases, processes = 6) {
  const size = Math.max(1, Math.ceil(cases.length / processes)), parts = []
  for (let k = 0; k < cases.length; k += size) parts.push(cases.slice(k, k + size))
  return (await Promise.all(parts.map((p) => askPhp(mode, p)))).flat()
}
const answer = (v) => v.stack ? { accepted: v.accepted, stack: v.stack.map((b) => typeof b === 'string' ? b : hex(b)), ...(v.steps === undefined ? {} : { steps: v.steps }) }
  : { accepted: false, error: typeof v.error === 'string' && !v.errorBytes ? v.error : hex(v.errorBytes) }
const said = (r) => ({ ...r, ...(r.error === undefined ? {} : { error: Buffer.from(r.error, 'hex').toString() }) })
const noVerdict = (e) => { if (e instanceof Jf4HostError) return { noVerdict: 'Jf4HostError', message: e.message }; throw e }
/** Each answer, the two judges' as one where they agree: { accepted, stack?, steps?, error? }, or { differ: [js, php] }. */
const agreed = (js, theirs) => js.map((a, k) => JSON.stringify(a) === JSON.stringify(theirs[k].noVerdict ? theirs[k] : answer(theirs[k])) ? said(a) : { differ: [said(a), theirs[k]] })

/** Scripts run as covenants: each { unlocking, lock, preimage? }. */
export async function judgeScripts(cases) {
  const theirs = php('jf4-tick', cases.map((c) => ({ unlocking: hex(c.unlocking), lock: hex(c.lock), preimage: c.preimage ? hex(c.preimage) : null })))
  const js = []
  for (const c of cases) js.push(await verifyTick({ unlocking: c.unlocking, lock: c.lock, preimage: c.preimage ?? null, crypto: jfCrypto }).then(answer, noVerdict))
  return agreed(js, await theirs)
}
/** Whole ticks, each { entry, bytes, lock, value }, judged as the thread service and a page judge them. */
export async function judgeTicks(ticks) {
  const theirs = php('judge', ticks.map((t) => ({ entry: hex(t.bytes), input: 0, lock: hex(t.lock), value: hex(le(t.value, 8)) })))
  const js = []
  for (const t of ticks) js.push(await judge(t.entry, 0, t.lock, t.value).then((v) => { const { steps, ...a } = answer(v); return a }, noVerdict))
  return agreed(js, await theirs)
}
