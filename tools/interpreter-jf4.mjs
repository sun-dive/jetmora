// © 2027 sun-dive. Business Source License 1.1 - see LICENSE.
//
// ══ jetForth 4: THE JUDGE, IN JAVASCRIPT ═════════════════════════════════════════════════════════════════════════════
//
// A covenant is the script in the output at a thread's tip. This runs it, from the thread, on the tick that spends that
// output. server/interpreter-jf4.php is the same judge for the hosts: the same verdict, stack, steps and words on every
// tick, which tools/verify-jf4.mjs holds the two to.
//
//   verifyTick({ unlocking, lock, preimage, crypto }) → Promise<{ accepted, stack?, steps?, error?, errorBytes? }>
//     unlocking  the tick's own script
//     lock       the covenant, its declaration first
//     preimage   spec §3's, which the caller builds from the tick and never takes from it (tools/thread.mjs)
//     crypto     { sha256, sha1, ripemd160, ed25519Verify, ecdsaVerify }, as tools/jf-crypto.mjs
//   1  the covenant starts with its declaration, VER JF 4: 62 04 00 4A 46
//   2  neither script is longer than 500,000 bytes
//   3  the tick's own script only pushes, bytes and numbers
//   4  the covenant is read before anything runs: its blocks matched, its steps counted (below)
//   5  the tick's script runs, then the covenant, as a second run, on the stack it left
//   6  the tick is accepted when the covenant leaves a true item on top. Any error refuses it, and says at which byte
// ⚠ Jf4HostError, thrown, is no verdict, and never a refusal: the covenant holds a word of stdForth, which this host
//   does not run, or needs a crypto function it was not given.
//
// ── A COVENANT IS READ BEFORE IT RUNS ────────────────────────────────────────────────────────────────────────────────
// The main code runs to its first RETURN outside every IF and loop, or to the end of the script. Definitions come after
// that RETURN, one straight after another, each ending at its first EXIT outside its own IFs and loops. CALL names one
// by the byte it starts at, counted from the script's first byte. They are read as far as the last one a CALL names, and
// nothing past that is read: with no CALL, nothing after the RETURN.
// A loop's count is a number written after DO or ?DO, and a definition's address one written after CALL: 0 to 16 in one
// byte, or a push of 1 to 4 bytes, never negative. ABORT"'s message is a push written after it.
// No definition calls itself, directly or through another. So the most words a covenant can run is known before it runs:
// each word once for every pass of every loop around it, both arms of an IF, a CALL as itself and its definition. Past
// 500,000, the tick is refused with nothing run.
//
// ── STEPS ────────────────────────────────────────────────────────────────────────────────────────────────────────────
// A tick takes at most 500,000 steps, both runs together. A word that runs is one, and one more for every whole 64 bytes
// in each item it reads or writes: a push writes its bytes, a copy writes what it copies, a move or a drop reads and
// writes nothing, and a signature check also reads what the signature signs. Long multiplication goes by both lengths, so
// * is one more for every whole 1,024 of the one times the other, 32 bytes by 32. A division is its answer times the
// divisor, so /, MOD and /MOD are one more for every whole 1,024 of the divisor's length times how much longer the number
// divided is. These lengths are the numbers' in their shortest form. An ELSE or ENDIF that ends an arm not taken does not
// run. Steps are counted before the work they pay for.
//
// ── NUMBERS ──────────────────────────────────────────────────────────────────────────────────────────────────────────
// A number is its bytes, the lowest first, the top bit of the last its sign: at most 10,000 of them, read in any form
// and written in the shortest. 0 is no bytes. Division truncates toward zero, and a remainder has the sign of the number
// divided. True is 1 and false is 0; any item with a byte that is not zero is true, but for a sign alone.
import { jf4Name } from './ops-jf4.mjs'

/** The script refuses the tick. `bytes` are its words as bytes, where a message written in the script is part of them. */
export class Jf4ScriptError extends Error { bytes = null }
/** This host cannot judge the tick: no verdict. */
export class Jf4HostError extends Error {}

/** VER, then the version it names, as a tick names it: JF, revision 4. */
export const JF4_DECLARATION = Object.freeze([0x62, 0x04, 0x00, 0x4a, 0x46])
export const MAX_SCRIPT = 500000
export const MAX_STEPS = 500000
/** CHECKSIG and ED25519-CHECKSIG count one each, CHECKMULTISIG one for each of its keys. */
export const MAX_SIGNATURES = 100
/** The items on the stack and the altstack, the loops open and the calls under way, together. */
export const MAX_ITEMS = 1000
export const MAX_NUMBER = 10000

const EMPTY = new Uint8Array(0), TRUE = Uint8Array.of(1)
const UTF8 = new TextEncoder()
const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'))
const HASH_BYTES = { sha256: 32, sha1: 20, ripemd160: 20 }
const bytesOf = b => b instanceof Uint8Array ? b : Uint8Array.from(b)
const refuse = why => { throw new Jf4ScriptError(why) }
const items = n => `${n} item${n === 1 ? '' : 's'}`

function cat(...parts) {
  let n = 0
  for (const p of parts) n += p.length
  const out = new Uint8Array(n)
  let k = 0
  for (const p of parts) { out.set(p, k); k += p.length }
  return out
}
function equal(a, b) {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false
  return true
}
/** Bitcoin's CompactSize: the length before a script in a preimage. */
function compactSize(n) {
  if (n < 0xfd) return Uint8Array.of(n)
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, n >>> 8)
  return Uint8Array.of(0xfe, n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, n >>> 24)
}

// ── NUMBERS ──────────────────────────────────────────────────────────────────────────────────────────────────────────
/** A number from its bytes, in any form. Zero with a sign is zero. */
function number(b) {
  const n = b.length
  if (n > MAX_NUMBER) refuse('a number is longer than 10,000 bytes')
  if (n === 0) return 0n
  if (n <= 4) {
    let v = b[n - 1] & 0x7f
    for (let i = n - 2; i >= 0; i--) v = v * 256 + b[i]
    return BigInt(b[n - 1] & 0x80 ? -v : v)
  }
  let h = HEX[b[n - 1] & 0x7f]
  for (let i = n - 2; i >= 0; i--) h += HEX[b[i]]
  const v = BigInt('0x' + h)
  return b[n - 1] & 0x80 ? -v : v
}

/** A number's shortest bytes: a byte more for the sign only where the top byte's high bit is taken. */
function numberBytes(v) {
  if (v === 0n) return EMPTY
  const neg = v < 0n
  let h = (neg ? -v : v).toString(16)
  if (h.length & 1) h = '0' + h
  const m = h.length / 2, high = parseInt(h.slice(0, 2), 16) & 0x80
  const n = high ? m + 1 : m
  if (n > MAX_NUMBER) refuse('a result is longer than 10,000 bytes')
  const out = new Uint8Array(n)
  for (let i = 0; i < m; i++) out[m - 1 - i] = parseInt(h.slice(2 * i, 2 * i + 2), 16)
  if (high) out[m] = neg ? 0x80 : 0
  else if (neg) out[m - 1] |= 0x80
  return out
}

/** True when a byte is not zero, a sign alone in the last byte aside. */
function isTrue(b) {
  for (let i = 0; i < b.length; i++) if (b[i] !== 0) return i < b.length - 1 || b[i] !== 0x80
  return false
}

/** The same number in its shortest form, by its bytes alone: a byte string of any length. */
function shortest(b) {
  const n = b.length
  if (n === 0 || (b[n - 1] & 0x7f)) return b
  let k = n - 2
  while (k >= 0 && b[k] === 0) k--
  if (k < 0) return EMPTY
  const sign = b[n - 1] & 0x80
  if (b[k] & 0x80) { const out = b.slice(0, k + 2); out[k + 1] = sign; return out }
  const out = b.slice(0, k + 1)
  out[k] |= sign
  return out
}

/** SUBSTR's, LEFT's and RIGHT's numbers, which Bitcoin reads in at most 9 bytes, the ninth only a sign: a place in a byte
 *  string or a length, or -1 for a number that is neither. */
function place(b) {
  if (b.length > 9 || (b.length === 9 && (b[8] & 0x7f))) return -1
  const v = number(b)
  return v < 0n || v > 0x7fffffffn ? -1 : Number(v)
}

/** A byte string as one row of bits, the first byte's high bit first, moved n places: its length kept, zeros coming in. */
function shiftBits(x, n, left) {
  const len = x.length, out = new Uint8Array(len)
  if (n >= BigInt(len) * 8n) return out
  const by = Number(n) >> 3, bi = Number(n) & 7
  if (left) {
    for (let i = 0; i + by < len; i++) out[i] = (x[i + by] << bi) | (i + by + 1 < len ? x[i + by + 1] >> (8 - bi) : 0)
  } else {
    for (let i = by; i < len; i++) out[i] = (x[i - by] >> bi) | (i > by ? x[i - by - 1] << (8 - bi) : 0)
  }
  return out
}

// ── SIGNATURES' ENCODINGS ────────────────────────────────────────────────────────────────────────────────────────────
/** BIP66: 30 L 02 lenR R 02 lenS S, then the type byte; L the length up to it, R and S not empty, negative or padded. */
function isStrictDer(sig) {
  const n = sig.length
  if (n < 9 || n > 73 || sig[0] !== 0x30 || sig[1] !== n - 3) return false
  const lenR = sig[3]
  if (5 + lenR >= n) return false
  const lenS = sig[5 + lenR]
  if (lenR + lenS + 7 !== n) return false
  if (sig[2] !== 0x02 || lenR === 0 || (sig[4] & 0x80) || (lenR > 1 && sig[4] === 0 && !(sig[5] & 0x80))) return false
  return sig[4 + lenR] === 0x02 && lenS > 0 && !(sig[6 + lenR] & 0x80) && !(lenS > 1 && sig[6 + lenR] === 0 && !(sig[7 + lenR] & 0x80))
}
/** A signature that is not empty is strict DER with the type byte 0x01; a key is 33 bytes from 02 or 03, or 65 from 04. */
function checkEncodings(sig, key) {
  if (sig.length) {
    if (!isStrictDer(sig)) refuse('the signature is not strict DER')
    if (sig[sig.length - 1] !== 0x01) refuse('the signature\'s type byte is not 0x01')
  }
  if (!((key.length === 33 && (key[0] === 0x02 || key[0] === 0x03)) || (key.length === 65 && key[0] === 0x04)))
    refuse('the public key is not 33 bytes from 02 or 03, or 65 from 04')
}

// ── READING A SCRIPT ─────────────────────────────────────────────────────────────────────────────────────────────────
/** The byte after the push at p, or -1 where it runs past the end of the script. */
function pastPush(s, p) {
  const op = s[p]
  let n = op, q = p + 1
  if (op > 0x4b) {
    const w = op === 0x4c ? 1 : op === 0x4d ? 2 : 4
    if (q + w > s.length) return -1
    n = 0
    for (let k = w - 1; k >= 0; k--) n = n * 256 + s[q + k]
    q += w
  }
  return q + n > s.length ? -1 : q + n
}
/** The bytes the push at p pushes: the push whole. */
function pushed(s, p) {
  const op = s[p]
  return s.subarray(p + (op < 0x4c ? 1 : op === 0x4c ? 2 : op === 0x4d ? 3 : 5), pastPush(s, p))
}
/** The number written at p, after DO, ?DO or CALL, or -1 where there is none: not one, longer than 4 bytes, negative. */
function written(s, p) {
  const n = s[p]
  if (n >= 0x51 && n <= 0x60) return n - 0x50
  if (!(n <= 4) || p + n >= s.length || (n && (s[p + n] & 0x80))) return -1
  let v = 0
  for (let k = n; k > 0; k--) v = v * 256 + s[p + k]
  return v
}
/** The byte after a number written at p. */
const pastWritten = (s, p) => p + 1 + (s[p] <= 4 ? s[p] : 0)

/** One past the most steps: a count that gets there stays there. */
const PAST = MAX_STEPS + 1

/**
 * Read a covenant as the header says, before it runs.
 * @param {Uint8Array} s     the covenant
 * @param {number} [from]    where its code starts: after its declaration
 * @returns {{ jump: Int32Array, number: Int32Array, steps: number }}  by the byte a word is at: jump, where IF, NOTIF, ELSE,
 *   DO, ?DO, LOOP, +LOOP and LEAVE go when they do not go on to the next word; number, the count or the address written
 *   after DO, ?DO and CALL. steps, the most words it can run, MAX_STEPS at most
 * @throws {Jf4ScriptError} it is refused.  @throws {Jf4HostError} it holds a word of stdForth
 */
export function readCovenant(s, from = JF4_DECLARATION.length) {
  const end = s.length, jump = new Int32Array(end), num = new Int32Array(end)
  const at = (p, why) => refuse(`byte ${p}: ${why}`)
  const bodies = []                                        // the main code, then each definition: { words, calls }
  const calls = []                                         // every CALL: { at, to, times }, a body's from its `calls` on
  const starts = new Int32Array(end)                       // by its first byte: which body a definition is
  let furthest = -1                                        // the furthest byte a CALL names

  /** One body from p: gives the byte after it. */
  const read = (p, definition) => {
    const start = p, body = { words: 0, calls: calls.length }
    const open = []                                        // the blocks open here, the innermost last: { at, op, other, times }
    const loops = []                                       // the loops among them
    let times = 1                                          // the most times a word here runs
    bodies.push(body)
    /** The innermost open block, which the word at `here` must belong to: an IF, or a loop. */
    const inner = (here, op, loop) => {
      const b = open[open.length - 1]
      if (!b) at(here, `${jf4Name(op)} has no ${loop ? 'DO' : 'IF'}`)
      if ((b.op > 0x64) !== loop) at(here, `${jf4Name(op)} is inside the ${jf4Name(b.op)} at byte ${b.at}`)
      return b
    }
    while (p < end) {
      const here = p, op = s[p++]
      body.words = Math.min(PAST, body.words + times)
      if (op <= 0x4e) {
        p = pastPush(s, here)
        if (p < 0) at(here, 'a push runs past the end of the script')
        continue
      }
      switch (op) {
        case 0x63: case 0x64:                              // IF, NOTIF
          open.push({ at: here, op, other: -1, times })
          break
        case 0x67: {                                       // ELSE: an arm not taken starts after it
          const b = inner(here, op, false)
          if (b.other >= 0) at(here, `a second ELSE for the ${jf4Name(b.op)} at byte ${b.at}`)
          jump[b.at] = p
          b.other = here
          break
        }
        case 0x68: {                                       // ENDIF: an arm taken, or an IF with no ELSE, goes past it
          const b = inner(here, op, false)
          jump[b.other >= 0 ? b.other : b.at] = p
          open.pop()
          break
        }
        case 0xb3: case 0xb4: {                            // DO, ?DO
          num[here] = written(s, p)
          if (num[here] < 0) at(here, `${jf4Name(op)} needs its count written after it: 0 or more, in at most 4 bytes`)
          p = pastWritten(s, p)
          const b = { at: here, op, other: -1, times }
          open.push(b)
          loops.push(b)
          times = Math.min(PAST, times * num[here])
          break
        }
        case 0xb5: case 0xb6: {                            // LOOP, +LOOP: back to the first word after the count
          const b = inner(here, op, true)
          jump[here] = pastWritten(s, b.at + 1)
          jump[b.at] = p
          for (let l = b.other; l >= 0;) { const before = jump[l]; jump[l] = p; l = before }
          times = b.times
          open.pop()
          loops.pop()
          break
        }
        case 0xb9: {                                       // LEAVE: each keeps the one before it until LOOP is met
          const b = loops[loops.length - 1]
          if (!b) at(here, 'LEAVE is in no loop')
          jump[here] = b.other
          b.other = here
          break
        }
        case 0xb7: if (!loops.length) at(here, 'I is in no loop'); break
        case 0xb8: if (loops.length < 2) at(here, 'J is not in two loops'); break
        case 0xbb:                                         // CALL
          num[here] = written(s, p)
          if (num[here] < 0) at(here, 'CALL needs its definition\'s address written after it: 0 or more, in at most 4 bytes')
          p = pastWritten(s, p)
          calls.push({ at: here, to: num[here], times })
          furthest = Math.max(furthest, num[here])
          break
        case 0xbc:                                         // EXIT
          if (!definition) at(here, 'EXIT is in no definition')
          if (!open.length) return p
          break
        case 0x6a:                                         // RETURN
          if (!open.length && !definition) return p
          break
        case 0xc8:                                         // ABORT"
          if (!(s[p] <= 0x4e)) at(here, 'ABORT" needs its message written after it, as a push')
          p = pastPush(s, p)
          if (p < 0) at(here, 'ABORT"\'s message runs past the end of the script')
          break
        case 0xbd: case 0xf0: case 0xf1: case 0xf2: case 0xf3: case 0xf4: case 0xf5: case 0xf6: case 0xf7: case 0xf8:
        case 0xf9: case 0xfa: case 0xfb: case 0xfc:        // INVOKE, and stdForth's banks
          throw new Jf4HostError(`this host does not run stdForth, which the covenant uses at byte ${here}`)
      }
    }
    const b = open[open.length - 1]
    if (b) at(b.at, `${jf4Name(b.op)} has no ${b.op > 0x64 ? 'LOOP' : 'ENDIF'}`)
    if (definition) at(start, 'the definition that starts here has no EXIT')
    return p
  }

  let p = read(from, false)
  while (p < end && p <= furthest) { starts[p] = bodies.length; p = read(p, true) }
  for (const c of calls) if (!(c.to < end && starts[c.to])) at(c.at, `CALL: no definition starts at byte ${c.to}`)

  // Each body's steps: its own words, and for each CALL its definition's as many times as the CALL runs. A definition is
  // counted before the body that calls it; one met again on the way down to itself calls itself.
  bodies.forEach((b, k) => { b.last = k + 1 < bodies.length ? bodies[k + 1].calls : calls.length; b.next = b.calls })
  for (const first of bodies) {
    const way = first.steps === undefined ? [first] : []
    while (way.length) {
      const b = way[way.length - 1]
      b.under = true
      if (b.next === b.last) { b.steps = b.words; b.under = false; way.pop(); continue }
      const c = calls[b.next], d = bodies[starts[c.to]]
      if (d.under) at(c.at, `CALL: the definition at byte ${c.to} calls itself`)
      if (d.steps === undefined) { way.push(d); continue }
      b.words = Math.min(PAST, b.words + c.times * d.steps)
      b.next++
    }
  }
  if (bodies[0].steps > MAX_STEPS) refuse('the covenant can take more than 500,000 steps')
  return { jump, number: num, steps: bodies[0].steps }
}

// ── THE RUNS ─────────────────────────────────────────────────────────────────────────────────────────────────────────
class Judge {
  constructor(crypto, lock, preimage) {
    this.crypto = crypto ?? {}
    this.lock = lock
    // the tick, as spec §3 lays it out: 104 bytes before the script code and its length, 52 after
    this.tick = preimage !== null && preimage.length >= 157 ? preimage : null
    this.stack = []
    this.steps = 0
    this.signatures = 0
    this.signed = null                                     // what a signature signs, kept: { from, bytes }
  }
  step(n) {
    this.steps += n
    if (this.steps > MAX_STEPS) refuse('the tick takes more than 500,000 steps')
  }
  sign(n) {
    this.signatures += n
    if (this.signatures > MAX_SIGNATURES) refuse('the tick makes more than 100 signature checks')
  }
  hash(name, b) {
    const f = this.crypto[name]
    if (typeof f !== 'function') throw new Jf4HostError(`this host has no ${name}, which the covenant needs`)
    let d
    try { d = f(b) } catch (e) { throw new Jf4HostError(`${name} failed on this host: ${e?.message ?? e}`) }
    if (d?.length !== HASH_BYTES[name]) throw new Jf4HostError(`${name} on this host gave ${d?.length ?? typeof d} bytes, not ${HASH_BYTES[name]}`)
    return bytesOf(d)
  }
  async verify(name, ...signature) {
    const f = this.crypto[name]
    if (typeof f !== 'function') throw new Jf4HostError(`this host has no ${name}, which the covenant needs`)
    try { return !!(await f(...signature)) } catch (e) { throw new Jf4HostError(`${name} failed on this host: ${e?.message ?? e}`) }
  }
  /** The preimage a signature signs here: the tick's, its script code the covenant from the last CODESEPARATOR run on. */
  preimage(from) {
    const t = this.tick
    if (!t) refuse('there is no tick to read')
    if (this.signed?.from !== from) {
      const code = this.lock.subarray(from)
      this.signed = { from, bytes: cat(t.subarray(0, 104), compactSize(code.length), code, t.subarray(t.length - 52)) }
    }
    return this.signed.bytes
  }
  /** A field of the tick: its bytes from `from` to `to`, counted from the end where negative. */
  field(from, to) {
    if (!this.tick) refuse('there is no tick to read')
    return this.tick.slice(from, to)
  }
  /** CHECKSIG, its encodings checked: whether the signature, its type byte off, is the key's over HASH256 of the preimage. */
  async checkSignature(sig, key, from) {
    checkEncodings(sig, key)
    if (!sig.length) return false
    const pre = this.preimage(from)
    this.step(pre.length >>> 6)
    return this.verify('ecdsaVerify', sig.subarray(0, sig.length - 1), key, this.hash('sha256', this.hash('sha256', pre)))
  }

  /**
   * Run a script on the stack, with an altstack, loops and calls of its own.
   * @param {Uint8Array} s
   * @param {number} pc             where it starts
   * @param {object} [code]         what readCovenant gives of it; the tick's own script, which only pushes, has none
   */
  async run(s, pc, code) {
    const st = this.stack, alt = [], loops = [], calls = [], end = s.length
    let here = pc                                          // the word running
    let codeFrom = 0                                       // where the script code starts: after the last CODESEPARATOR run

    const need = (k, op) => { if (st.length < k) refuse(`${jf4Name(op)} takes ${items(k)}, and the stack holds ${st.length}`) }
    const needAlt = (k, op) => { if (alt.length < k) refuse(`${jf4Name(op)} takes ${items(k)}, and the altstack holds ${alt.length}`) }
    /** The top k items taken off, the deepest first, and read. */
    const take = (k, op) => {
      need(k, op)
      const got = st.splice(st.length - k)
      let n = 0
      for (const b of got) n += b.length >>> 6
      this.step(n)
      return got
    }
    const leave = b => { this.step(b.length >>> 6); st.push(b) }
    const leaveNumber = v => leave(numberBytes(v))
    const flag = f => st.push(f ? TRUE : EMPTY)

    try {
      while (pc < end) {
        here = pc
        const op = s[pc++]
        this.step(1)
        if (op <= 0x4e) {
          leave(pushed(s, here))
          pc = pastPush(s, here)
        } else switch (op) {
          case 0x4f: st.push(Uint8Array.of(0x81)); break                       // -1
          case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57: case 0x58: case 0x59: case 0x5a:
          case 0x5b: case 0x5c: case 0x5d: case 0x5e: case 0x5f: case 0x60:
            st.push(Uint8Array.of(op - 0x50)); break                           // 1 to 16

          // ── control ──
          case 0x61: break                                                     // NOP
          case 0x62: refuse('VER is valid only as the first word'); break
          case 0x63: case 0x64: {                                              // IF, NOTIF
            const [x] = take(1, op)
            if (isTrue(x) !== (op === 0x63)) pc = code.jump[here]
            break
          }
          case 0x67: pc = code.jump[here]; break                               // ELSE: the arm taken ends
          case 0x68: break                                                     // ENDIF
          case 0x69: { const [x] = take(1, op); if (!isTrue(x)) refuse('VERIFY failed'); break }
          case 0x6a: return                                                    // RETURN

          // ── loops ──
          case 0xb3: case 0xb4: {                                              // DO, ?DO
            let n = code.number[here]
            if (op === 0xb4) {                                                 // as many passes as asked, n at most
              const asked = number(take(1, op)[0])
              if (asked < BigInt(n)) n = asked > 0n ? Number(asked) : 0
            }
            if (n === 0) { pc = code.jump[here]; break }
            pc = pastWritten(s, pc)
            loops.push({ i: 0, n })
            break
          }
          case 0xb5: case 0xb6: {                                              // LOOP, +LOOP
            const l = loops[loops.length - 1]
            if (op === 0xb5) l.i++
            else {
              const by = number(take(1, op)[0])
              if (by < 1n) refuse('+LOOP: the step is less than 1')
              l.i = by < BigInt(l.n - l.i) ? l.i + Number(by) : l.n
            }
            if (l.i < l.n) pc = code.jump[here]
            else loops.pop()
            break
          }
          case 0xb7: st.push(numberBytes(BigInt(loops[loops.length - 1].i))); break        // I
          case 0xb8: st.push(numberBytes(BigInt(loops[loops.length - 2].i))); break        // J
          case 0xb9: loops.pop(); pc = code.jump[here]; break                  // LEAVE
          case 0xba: break                                                     // UNLOOP: nothing to drop

          // ── definitions ──
          case 0xbb:                                                           // CALL
            calls.push({ back: pastWritten(s, pc), loops: loops.length })
            pc = code.number[here]
            break
          case 0xbc: {                                                         // EXIT: the loops it leaves go with it
            const c = calls.pop()
            loops.length = c.loops
            pc = c.back
            break
          }

          // ── moves and drops: nothing read or written ──
          case 0x6b: need(1, op); alt.push(st.pop()); break                    // >R
          case 0x6c: needAlt(1, op); st.push(alt.pop()); break                 // R>
          case 0xbf: need(2, op); alt.push(...st.splice(st.length - 2)); break                // 2>R
          case 0xc0: needAlt(2, op); st.push(...alt.splice(alt.length - 2)); break            // 2R>
          case 0x6d: need(2, op); st.length -= 2; break                        // 2DROP
          case 0x71: need(6, op); st.push(...st.splice(st.length - 6, 2)); break              // 2ROT
          case 0x72: need(4, op); st.push(...st.splice(st.length - 4, 2)); break              // 2SWAP
          case 0x75: need(1, op); st.pop(); break                              // DROP
          case 0x77: need(2, op); st.splice(st.length - 2, 1); break           // NIP
          case 0x7b: need(3, op); st.push(...st.splice(st.length - 3, 1)); break              // ROT
          case 0x7c: need(2, op); st.push(...st.splice(st.length - 2, 1)); break              // SWAP

          // ── copies: what they copy is written ──
          case 0x6e: need(2, op); for (let k = 0; k < 2; k++) leave(st[st.length - 2]); break // 2DUP
          case 0x6f: need(3, op); for (let k = 0; k < 3; k++) leave(st[st.length - 3]); break // 3DUP
          case 0x70: need(4, op); for (let k = 0; k < 2; k++) leave(st[st.length - 4]); break // 2OVER
          case 0x73: need(1, op); if (isTrue(st[st.length - 1])) leave(st[st.length - 1]); break   // ?DUP
          case 0x76: need(1, op); leave(st[st.length - 1]); break              // DUP
          case 0x78: need(2, op); leave(st[st.length - 2]); break              // OVER
          case 0x7d: need(2, op); leave(st[st.length - 1]); st.splice(st.length - 3, 0, st.pop()); break   // TUCK
          case 0xbe: needAlt(1, op); leave(alt[alt.length - 1]); break         // R@
          case 0xc1: needAlt(2, op); leave(alt[alt.length - 2]); leave(alt[alt.length - 1]); break         // 2R@
          case 0x79: case 0x7a: {                                              // PICK copies, ROLL moves; n itself is free
            need(2, op)
            const n = number(st.pop())
            if (n < 0n || n >= BigInt(st.length)) refuse(`${jf4Name(op)}: no item is that deep`)
            const k = st.length - 1 - Number(n)
            if (op === 0x79) leave(st[k])
            else st.push(...st.splice(k, 1))
            break
          }
          case 0x74: leaveNumber(BigInt(st.length)); break                     // DEPTH
          case 0x82: need(1, op); leaveNumber(BigInt(st[st.length - 1].length)); break        // SIZE: its item stays

          // ── byte strings ──
          case 0x7e: {                                                         // CAT
            const [a, b] = take(2, op)
            this.step((a.length + b.length) >>> 6)
            st.push(cat(a, b))
            break
          }
          case 0x7f: {                                                         // SUBSTR ( data begin count )
            const [data, b, c] = take(3, op), begin = place(b), count = place(c)
            if (begin < 0 || begin >= data.length || count < 0 || count > data.length - begin) refuse('SUBSTR: out of range')
            leave(data.subarray(begin, begin + count))
            break
          }
          case 0x80: case 0x81: {                                              // LEFT, RIGHT ( data n ): the first n, the last n
            const [data, c] = take(2, op), count = place(c)
            if (count < 0 || count > data.length) refuse(`${jf4Name(op)}: out of range`)
            leave(op === 0x80 ? data.subarray(0, count) : data.subarray(data.length - count))
            break
          }
          case 0xb0: {                                                         // SPLIT ( data n )
            const [data, at] = take(2, op), n = number(at)
            if (n < 0n || n > BigInt(data.length)) refuse('SPLIT: out of range')
            leave(data.subarray(0, Number(n)))
            leave(data.subarray(Number(n)))
            break
          }
          case 0xb1: {                                                         // NUM2BIN ( n size )
            const [x, at] = take(2, op), size = number(at), b = shortest(x)
            if (size < 0n || size > 0x7fffffffn) refuse('NUM2BIN: the size is out of range')
            if (BigInt(b.length) > size) refuse('NUM2BIN: the number does not fit the size')
            const n = Number(size)
            this.step(n >>> 6)
            const out = new Uint8Array(n)
            out.set(b)
            if (b.length && b.length < n) { out[b.length - 1] &= 0x7f; out[n - 1] = b[b.length - 1] & 0x80 }   // its sign goes last
            st.push(out)
            break
          }
          case 0xb2: {                                                         // BIN2NUM
            const b = shortest(take(1, op)[0])
            if (b.length > MAX_NUMBER) refuse('a number is longer than 10,000 bytes')
            leave(b)
            break
          }

          // ── bits ──
          case 0x83: {                                                         // INVERT
            const [x] = take(1, op)
            this.step(x.length >>> 6)
            st.push(x.map(b => ~b))
            break
          }
          case 0x84: case 0x85: case 0x86: {                                   // AND, OR, XOR
            const [a, b] = take(2, op)
            if (a.length !== b.length) refuse(`${jf4Name(op)}: ${a.length} bytes and ${b.length}, which must be the same`)
            this.step(a.length >>> 6)
            st.push(a.map(op === 0x84 ? (x, i) => x & b[i] : op === 0x85 ? (x, i) => x | b[i] : (x, i) => x ^ b[i]))
            break
          }
          case 0xc5: case 0xc6: {                                              // LSHIFTBITS, RSHIFTBITS
            const [x, at] = take(2, op), n = number(at)
            if (n < 0n) refuse(`${jf4Name(op)}: a negative shift`)
            this.step(x.length >>> 6)
            st.push(shiftBits(x, n, op === 0xc5))
            break
          }
          case 0x87: { const [a, b] = take(2, op); flag(equal(a, b)); break }  // EQUAL
          case 0x88: { const [a, b] = take(2, op); if (!equal(a, b)) refuse('EQUALVERIFY failed'); break }

          // ── numbers ──
          case 0x8b: leaveNumber(number(take(1, op)[0]) + 1n); break           // 1+
          case 0x8c: leaveNumber(number(take(1, op)[0]) - 1n); break           // 1-
          case 0x8d: leaveNumber(number(take(1, op)[0]) * 2n); break           // 2*
          case 0x8e: leaveNumber(number(take(1, op)[0]) / 2n); break           // 2/
          case 0x8f: leaveNumber(-number(take(1, op)[0])); break               // NEGATE
          case 0x90: { const v = number(take(1, op)[0]); leaveNumber(v < 0n ? -v : v); break }              // ABS
          case 0x91: flag(number(take(1, op)[0]) === 0n); break                // 0=
          case 0x92: flag(number(take(1, op)[0]) !== 0n); break                // 0<>
          case 0xc2: flag(number(take(1, op)[0]) < 0n); break                  // 0<
          case 0xc3: flag(number(take(1, op)[0]) > 0n); break                  // 0>
          case 0x93: case 0x94: case 0x95: case 0x96: case 0x97: case 0xc4: case 0x9a: case 0x9b: case 0x9c: case 0x9d:
          case 0x9e: case 0x9f: case 0xa0: case 0xa1: case 0xa2: case 0xa3: case 0xa4: {
            const [x, y] = take(2, op), a = number(x), b = number(y)
            switch (op) {
              case 0x93: leaveNumber(a + b); break                             // +
              case 0x94: leaveNumber(a - b); break                             // -
              case 0x95:                                                       // *
                this.step(shortest(x).length * shortest(y).length >>> 10)
                leaveNumber(a * b)
                break
              case 0x96: case 0x97: case 0xc4:                                 // /, MOD, /MOD: the remainder, then the quotient
                if (b === 0n) refuse(`${jf4Name(op)}: division by zero`)
                this.step(Math.max(0, shortest(x).length - shortest(y).length) * shortest(y).length >>> 10)
                if (op !== 0x96) leaveNumber(a % b)
                if (op !== 0x97) leaveNumber(a / b)
                break
              case 0x9a: flag(a !== 0n && b !== 0n); break                     // BOOLAND
              case 0x9b: flag(a !== 0n || b !== 0n); break                     // BOOLOR
              case 0x9c: flag(a === b); break                                  // =
              case 0x9d: if (a !== b) refuse('NUMEQUALVERIFY failed'); break
              case 0x9e: flag(a !== b); break                                  // <>
              case 0x9f: flag(a < b); break                                    // <
              case 0xa0: flag(a > b); break                                    // >
              case 0xa1: flag(a <= b); break                                   // <=
              case 0xa2: flag(a >= b); break                                   // >=
              case 0xa3: leaveNumber(a < b ? a : b); break                     // MIN
              case 0xa4: leaveNumber(a > b ? a : b); break                     // MAX
            }
            break
          }
          case 0xa5: {                                                         // WITHIN ( x min max )
            const [x, lo, hi] = take(3, op).map(number)
            flag(lo <= x && x < hi)
            break
          }
          case 0x98: {                                                         // LSHIFT ( x n ): x times 2 to the n
            const [x, at] = take(2, op), v = number(x), n = number(at)
            if (n < 0n) refuse('LSHIFT: a negative shift')
            // refused before it is made: the number's own bytes and the shift's whole ones, as Bitcoin adds them up
            if (BigInt(shortest(x).length) + n / 8n > BigInt(MAX_NUMBER)) refuse('a result is longer than 10,000 bytes')
            leaveNumber(v << n)
            break
          }
          case 0x99: {                                                         // RSHIFT ( x n ): x divided by 2 to the n
            const [x, at] = take(2, op), v = number(x), n = number(at)
            if (n < 0n) refuse('RSHIFT: a negative shift')
            if (n > 0x7fffffffn) refuse('RSHIFT: a shift of 2^31 bits or more')
            leaveNumber(v < 0n ? -(-v >> n) : v >> n)
            break
          }

          // ── hashes ──
          case 0xa6: st.push(this.hash('ripemd160', take(1, op)[0])); break
          case 0xa7: st.push(this.hash('sha1', take(1, op)[0])); break
          case 0xa8: st.push(this.hash('sha256', take(1, op)[0])); break
          case 0xa9: st.push(this.hash('ripemd160', this.hash('sha256', take(1, op)[0]))); break           // HASH160
          case 0xaa: st.push(this.hash('sha256', this.hash('sha256', take(1, op)[0]))); break              // HASH256

          // ── signatures ──
          case 0xab: codeFrom = pc; break                                      // CODESEPARATOR
          case 0xac: case 0xad: {                                              // CHECKSIG ( sig key )
            const [sig, key] = take(2, op)
            this.sign(1)
            const ok = await this.checkSignature(sig, key, codeFrom)
            if (op === 0xac) flag(ok)
            else if (!ok) refuse('CHECKSIGVERIFY failed')
            break
          }
          case 0xd2: case 0xd3: {                                              // ED25519-CHECKSIG ( sig key message )
            const [sig, key, message] = take(3, op)
            this.sign(1)
            const ok = sig.length === 64 && key.length === 32 && await this.verify('ed25519Verify', sig, key, message)
            if (op === 0xd2) flag(ok)
            else if (!ok) refuse('ED25519-CHECKSIGVERIFY failed')
            break
          }
          case 0xae: case 0xaf: {                                              // CHECKMULTISIG ( extra sigs m keys n )
            /** One of its two counts, the item k down: Bitcoin reads each in at most 4 bytes. */
            const count = (k, most, what) => {
              const b = st[st.length - k], v = b.length > 4 ? -1n : number(b)
              if (v < 0n || v > BigInt(most)) refuse(`${jf4Name(op)}: the number of ${what} is out of range`)
              return Number(v)
            }
            need(1, op)
            const n = count(1, 0x7fffffff, 'keys')
            need(n + 2, op)
            const m = count(n + 2, n, 'signatures')
            const got = take(n + m + 3, op)
            this.sign(n)
            // the last of each first; a signature's key comes after the key of the one before it
            let sig = m, key = n
            while (sig > 0 && sig <= key) {
              if (await this.checkSignature(got[sig], got[m + 1 + key], codeFrom)) sig--
              key--
            }
            if (op === 0xae) flag(sig === 0)
            else if (sig) refuse('CHECKMULTISIGVERIFY failed')
            break
          }

          // ── the tick ──
          case 0xc9: st.push(numberBytes(number(cat(this.field(-8, -4), [0])))); break        // LOCKTIME
          case 0xca: st.push(numberBytes(number(cat(this.field(-44, -40), [0])))); break      // NSEQUENCE
          case 0xcb: st.push(numberBytes(number(cat(this.field(-52, -44), [0])))); break      // TXVALUE
          case 0xcc: st.push(this.field(68, 104)); break                       // OUTPOINT
          case 0xcd: st.push(this.field(-40, -8)); break                       // OUTPUTS-HASH
          case 0xce: st.push(this.field(4, 36)); break                         // PREVOUTS-HASH
          case 0xcf: st.push(this.field(36, 68)); break                        // SEQUENCES-HASH
          case 0xd0: { const pre = this.preimage(codeFrom); leave(pre.subarray(104, pre.length - 52)); break }             // SCRIPTCODE
          case 0xd1: leave(this.preimage(codeFrom)); break                     // PREIMAGE

          // ── refusing ──
          case 0xc7: refuse('ABORT'); break
          case 0xc8: {                                                         // ABORT": its message follows it
            if (isTrue(take(1, op)[0])) {
              const e = new Jf4ScriptError('ABORT: ')
              e.bytes = pushed(s, pc)
              throw e
            }
            pc = pastPush(s, pc)
            break
          }
          case 0x50: case 0x65: case 0x66: case 0x89: case 0x8a: refuse(`${jf4Name(op)} is reserved`); break
          default: refuse(`${jf4Name(op)} is not a word of jetForth 4`)
        }
        if (st.length + alt.length + loops.length + calls.length > MAX_ITEMS) refuse('more than 1,000 items are held at once')
      }
    } catch (e) {
      if (!(e instanceof Jf4ScriptError)) throw e
      const placed = new Jf4ScriptError(`${code ? '' : 'the tick\'s own script, '}byte ${here}: ${e.message}`)
      if (e.bytes) {
        placed.bytes = cat(UTF8.encode(placed.message), e.bytes)
        placed.message += new TextDecoder().decode(e.bytes)
      }
      throw placed
    }
  }
}

// ── TICKS ────────────────────────────────────────────────────────────────────────────────────────────────────────────
/** The tick's own script only pushes: bytes and numbers, each whole. */
function readTick(s) {
  for (let p = 0; p < s.length;) {
    const op = s[p], next = op <= 0x4e ? pastPush(s, p) : op === 0x4f || (op >= 0x51 && op <= 0x60) ? p + 1 : 0
    if (next === 0) refuse(`the tick's own script, byte ${p}: ${jf4Name(op)} is not a push`)
    if (next < 0) refuse(`the tick's own script, byte ${p}: a push runs past the end of the script`)
    p = next
  }
}

/**
 * Judge a tick whose covenant declares jetForth 4.
 * @param {object} t
 * @param {Uint8Array|number[]} t.unlocking        the tick's own script
 * @param {Uint8Array|number[]} t.lock             the covenant it spends, its declaration first
 * @param {Uint8Array|number[]|null} [t.preimage]  spec §3's preimage of the tick
 * @param {object} [t.crypto]                      { sha256, sha1, ripemd160, ed25519Verify, ecdsaVerify }
 * @returns {Promise<{accepted: boolean, stack?: Uint8Array[], steps?: number, error?: string, errorBytes?: Uint8Array}>}
 *   stack, what the covenant left, and steps, what both runs took, wherever it ran to its end
 * @throws {Jf4HostError} no verdict
 */
export async function verifyTick({ unlocking, lock, preimage = null, crypto = {} }) {
  const refused = (error, more = {}) => ({ accepted: false, ...more, error, errorBytes: UTF8.encode(error) })
  try {
    unlocking = bytesOf(unlocking)
    lock = bytesOf(lock)
    if (!JF4_DECLARATION.every((b, i) => lock[i] === b)) refuse('the covenant does not start with the declaration of jetForth 4, 62 04 00 4A 46')
    if (lock.length > MAX_SCRIPT || unlocking.length > MAX_SCRIPT) refuse('a script is longer than 500,000 bytes')
    readTick(unlocking)
    const code = readCovenant(lock)
    const vm = new Judge(crypto, lock, preimage === null ? null : bytesOf(preimage))
    await vm.run(unlocking, 0, null)
    await vm.run(lock, JF4_DECLARATION.length, code)
    const ran = { stack: vm.stack.map(b => Uint8Array.from(b)), steps: vm.steps }
    return ran.stack.length && isTrue(ran.stack[ran.stack.length - 1]) ? { accepted: true, ...ran }
      : refused('the covenant did not leave a true item on top', ran)
  } catch (e) {
    if (e instanceof Jf4ScriptError) return { ...refused(e.message), ...(e.bytes ? { errorBytes: e.bytes } : {}) }
    if (e instanceof Jf4HostError) throw e
    throw new Jf4HostError(`the judge itself failed: ${e?.constructor?.name ?? 'Error'}: ${e?.message ?? e}`)
  }
}
