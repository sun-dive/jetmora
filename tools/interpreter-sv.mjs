// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// ══ THE `SV` SET IN JAVASCRIPT: BSV's own Script, as a BSV node judges a version 2 spend it relays ═══════════════════
//
// The SV set beside server/interpreter-sv.php, for the pages that write and read SV threads and for the tests that hold
// the two to each other. It is written from the spec (§3.3, SV revision 1) and from what the node does (bitcoin-sv:
// VerifyScript and EvalScript in src/script/interpreter.cpp, and its numbers in script_num.cpp, int_serialization.h and
// big_int.cpp), not from the PHP: two judges written apart, graded by the node's tests, the shared vectors and each
// other, show a mistake that either alone would keep.
//
//   verifyTick({ unlocking, lock, preimage, crypto }) → Promise<{ accepted, stack?, error?, errorBytes? }>
//     a tick whose lock declares SV revision 1, by spec §3.3:
//       1  the lock starts with D1 01 00 53 56, VER and SV revision 1, and its run steps over them. That the entry
//          names the same version is the judge's to check (tools/thread.mjs)
//       2  a signature signs §3's preimage, the BIP143 layout, over the script code Chronicle gives it: from the last
//          OP_CODESEPARATOR run to the end of its script, and the lock after that when its script is the unlocking
//          script. Its type byte is 0x01 (§3.0a); a signature of any other type fails the script
//       3  the unlocking script may be any script
//       4  it runs, then the lock runs on the stack it left: a second run, with its own alt stack and IFs
//       5  accepted when the lock leaves a true item on top; any error refuses it
//       7  a script of at most 500,000 bytes, a number of at most 10,000, and at most 5,000 steps, both runs together
//     stack is what both runs leave, accepted or not; an error leaves none.
//   SvEngine   the runs themselves, for a caller that judges something else with them: tools/spend-sv.mjs judges a BSV
//              spend with its transaction's digests.
//
// ── THE NODE'S RULES FOR A VERSION 2 SPEND IT RELAYS ────────────────────────────────────────────────────────────────
// Chronicle's: the opcodes it brought back run (OP_VER, OP_VERIF, OP_VERNOTIF, OP_SUBSTR, OP_LEFT, OP_RIGHT,
// OP_LSHIFTNUM, OP_RSHIFTNUM, OP_2MUL, OP_2DIV), and a version 2 transaction is held to none of the rules against
// malleability: a push in any form, any true value for an IF, a failed signature that is not empty, any extra item for
// CHECKMULTISIG, a high S, any opcode in the unlocking script, and any number of items left at the end. Strict encoding
// stays: a signature that is not empty is strict DER (BIP66) with a type byte the rules allow, and a key is 33 bytes
// starting 02 or 03, or 65 starting 04. Relay policy, as the node's defaults: a script of at most 500,000 bytes, a
// number of at most 10,000, and an upgradable NOP (OP_NOP1, OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY, OP_NOP9,
// OP_NOP10) fails the script when it runs. Genesis's: one OP_ELSE to an IF; OP_RETURN outside every IF ends its script
// there, what follows unread, and inside one ends what runs, the rest still read for its pushes and its IFs; no limit on
// the items held or the opcodes run.
// ⚠ The node also holds a spend's stacks to 100 MB. That is not counted here: a tick's steps hold them to about a
//   megabyte, and tools/spend-sv.mjs judges spends for the tests.
//
// ── NUMBERS ──────────────────────────────────────────────────────────────────────────────────────────────────────────
// A number is its bytes little-endian, the top bit of the last its sign. It is read in any form up to 10,000 bytes, and
// negative zero reads as zero; a result is written in its shortest form, and one longer than 10,000 bytes fails the
// script. Division truncates, and a remainder takes the dividend's sign; OP_RSHIFTNUM truncates too, taking -5 one bit
// right to -2. OP_SUBSTR, OP_LEFT, OP_RIGHT and CHECKMULTISIG's two counts read a number into 64 bits, as the node does:
// at most 9 bytes, the ninth only a sign, and CHECKMULTISIG's at most 4; a value past 32 bits stands at the 32-bit
// limit, out of range of any item.
//
// ── STEPS (spec §3.3, rule 7) ───────────────────────────────────────────────────────────────────────────────────────
// A tick takes at most 5,000 steps, both runs together. Each opcode run is one step: an opcode in a branch not taken
// does not run, nor does the OP_ELSE or OP_ENDIF that ends that branch. Each item an opcode reads or writes is one step
// more for every whole 64 bytes in it: a push writes its bytes; a copy (OP_DUP, OP_2DUP, OP_3DUP, OP_OVER, OP_2OVER,
// OP_PICK, OP_TUCK, OP_IFDUP) writes what it copies; a move or a drop (OP_SWAP, OP_2SWAP, OP_ROT, OP_2ROT, OP_ROLL,
// OP_TOALTSTACK, OP_FROMALTSTACK, OP_DROP, OP_2DROP, OP_NIP) reads and writes nothing; any other opcode reads each item
// it takes from the stack and writes each it leaves there, and each signature it checks reads the preimage that
// signature signs. Steps are counted before the work they pay for, so no tick builds or hashes past its limit.
//
// ── CRYPTO ───────────────────────────────────────────────────────────────────────────────────────────────────────────
// The caller's, as tools/interpreter-jf.mjs takes it: { sha256, sha1, ripemd160, ecdsaVerify(der, key, digest32) }, a
// verify synchronous or not; tools/jf-crypto.mjs is ours. A function a script needs that was not given, or that fails,
// is SvCryptoError: no verdict, never a refusal.
import { svOpName } from './ops-sv.mjs'

/** The script fails: the tick or the spend is refused. */
export class SvScriptError extends Error {}
/** A crypto function the script needs was not given, or failed on this host: no verdict. */
export class SvCryptoError extends Error {}

/** VER and SV revision 1, as a lock declares them (spec §3.3, rule 1). */
export const SV1_DECLARATION = Object.freeze([0xd1, 0x01, 0x00, 0x53, 0x56])
export const MAX_SCRIPT_BYTES = 500000
export const MAX_NUMBER_BYTES = 10000
export const TICK_STEPS = 5000

const EMPTY = new Uint8Array(0)
const TRUE = Uint8Array.of(1)
const UTF8 = new TextEncoder()
const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'))
const HASH_BYTES = { sha256: 32, sha1: 20, ripemd160: 20 }
const comma = n => n.toLocaleString('en-US')
/** The steps an item of n bytes adds: one for every whole 64 bytes. */
const per64 = n => Math.floor(n / 64)
const bytesOf = b => b instanceof Uint8Array ? b : Uint8Array.from(b)
const le32 = v => Uint8Array.of(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff)
/** OP_1NEGATE and OP_1 to OP_16: the one byte each pushes. */
const SMALL = []
SMALL[0x4f] = Uint8Array.of(0x81)
for (let k = 1; k <= 16; k++) SMALL[0x50 + k] = Uint8Array.of(k)

export function cat(...parts) {
  let n = 0
  for (const p of parts) n += p.length
  const out = new Uint8Array(n)
  let k = 0
  for (const p of parts) { out.set(p, k); k += p.length }
  return out
}
const equal = (a, b) => a.length === b.length && a.every((x, i) => x === b[i])
/** Bitcoin's CompactSize: the length before a script in a preimage. */
export function compactSize(n) {
  if (n < 0xfd) return Uint8Array.of(n)
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, n >>> 8)
  return Uint8Array.of(0xfe, n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, n >>> 24)
}

// ── NUMBERS ──────────────────────────────────────────────────────────────────────────────────────────────────────────
/**
 * A number from its bytes, read in any form up to `max` bytes. Negative zero reads as zero.
 * @param {Uint8Array} b
 * @param {number} [max]
 * @returns {bigint}
 */
export function svNumber(b, max = MAX_NUMBER_BYTES) {
  const n = b.length
  if (n > max) throw new SvScriptError(`a number longer than ${comma(max)} bytes`)
  if (n === 0) return 0n
  let h = HEX[b[n - 1] & 0x7f]
  for (let i = n - 2; i >= 0; i--) h += HEX[b[i]]
  const v = BigInt('0x' + h)
  return b[n - 1] & 0x80 ? -v : v
}

/**
 * A number's shortest bytes: none for zero, and a byte for the sign only where the top byte's high bit is taken.
 * @param {bigint} v
 * @returns {Uint8Array}
 */
export function svBytes(v) {
  if (v === 0n) return EMPTY
  const neg = v < 0n
  let h = (neg ? -v : v).toString(16)
  if (h.length % 2) h = '0' + h
  const m = h.length / 2, high = parseInt(h.slice(0, 2), 16) & 0x80
  const out = new Uint8Array(high ? m + 1 : m)
  for (let i = 0; i < m; i++) out[m - 1 - i] = parseInt(h.slice(2 * i, 2 * i + 2), 16)
  if (high) out[m] = neg ? 0x80 : 0
  else if (neg) out[m - 1] |= 0x80
  return out
}

/** What arithmetic leaves: its shortest bytes, which the node holds to 10,000 as it holds what it reads. */
function result(v) {
  const b = svBytes(v)
  if (b.length > MAX_NUMBER_BYTES) throw new SvScriptError(`a result longer than ${comma(MAX_NUMBER_BYTES)} bytes`)
  return b
}

const INT64_MIN = -(1n << 63n), INT64_MAX = (1n << 63n) - 1n
/**
 * A number read into 64 bits, as the node reads OP_SUBSTR's, OP_LEFT's and OP_RIGHT's operands and CHECKMULTISIG's
 * counts: at most `max` bytes and at most 9, the ninth only a sign, within 64 bits. Then taken to 32 bits as the node
 * takes it, a value past them standing at their limit.
 */
function int32Of(b, max) {
  if (b.length > max) throw new SvScriptError(`a number longer than ${comma(max)} bytes`)
  if (b.length > 9 || (b.length === 9 && (b[8] & 0x7f))) throw new SvScriptError('a number that does not fit in 64 bits')
  const v = svNumber(b, 9)
  if (v < INT64_MIN || v > INT64_MAX) throw new SvScriptError('a number that does not fit in 64 bits')
  return v > 0x7fffffffn ? 0x7fffffff : v < -0x80000000n ? -0x80000000 : Number(v)
}

/** True unless every byte is zero, the last perhaps 0x80: negative zero is false. */
export function svTrue(b) {
  for (let i = 0; i < b.length; i++) if (b[i] !== 0) return i < b.length - 1 || b[i] !== 0x80
  return false
}

/** The same number in its shortest form, at any length: what OP_NUM2BIN and OP_BIN2NUM make of their item. */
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

/** OP_LSHIFT and OP_RSHIFT: the bytes as one string of bits, the first byte's high bit first, shifted, their length kept. */
function shiftBits(x, n, left) {
  const len = x.length, out = new Uint8Array(len)
  if (n >= BigInt(len) * 8n) return out
  const by = Number(n) >> 3, bi = Number(n) & 7
  if (left) {
    for (let i = 0; i + by < len; i++) {
      const next = i + by + 1 < len ? x[i + by + 1] : 0
      out[i] = ((x[i + by] << bi) | (bi ? next >> (8 - bi) : 0)) & 0xff
    }
  } else {
    for (let i = by; i < len; i++) {
      const prev = i - by - 1 >= 0 ? x[i - by - 1] : 0
      out[i] = ((x[i - by] >> bi) | (bi ? prev << (8 - bi) : 0)) & 0xff
    }
  }
  return out
}

// ── ENCODINGS ────────────────────────────────────────────────────────────────────────────────────────────────────────
/**
 * BIP66: a signature is DER, one encoding of one (r, s), and its type byte follows. 0x30 L 0x02 lenR R 0x02 lenS S
 * type, 9 to 73 bytes, L the length up to the type byte, R and S neither empty nor negative nor padded.
 */
export function isStrictDer(sig) {
  const n = sig.length
  if (n < 9 || n > 73) return false
  if (sig[0] !== 0x30 || sig[1] !== n - 3) return false
  const lenR = sig[3]
  if (5 + lenR >= n) return false
  const lenS = sig[5 + lenR]
  if (lenR + lenS + 7 !== n) return false
  if (sig[2] !== 0x02 || lenR === 0 || (sig[4] & 0x80)) return false
  if (lenR > 1 && sig[4] === 0 && !(sig[5] & 0x80)) return false
  if (sig[4 + lenR] !== 0x02 || lenS === 0 || (sig[6 + lenR] & 0x80)) return false
  if (lenS > 1 && sig[6 + lenR] === 0 && !(sig[7 + lenR] & 0x80)) return false
  return true
}
/** A key the strict encoding allows: 33 bytes starting 02 or 03, or 65 starting 04. */
const isKeyForm = k => (k.length === 33 && (k[0] === 0x02 || k[0] === 0x03)) || (k.length === 65 && k[0] === 0x04)

// ── THE RUNS ─────────────────────────────────────────────────────────────────────────────────────────────────────────
export class SvEngine {
  /**
   * @param {object} o
   * @param {object} o.crypto   { sha256, sha1, ripemd160, ecdsaVerify }
   * @param {object} o.signing  what a signature signs here:
   *   version    the transaction's nVersion as a signed 32-bit number: what OP_VER pushes. null where there is none
   *   typeError  (type) → the words for a type byte the rules refuse, or null for one they allow
   *   digest     (engine, scriptCode, type) → the 32 bytes a signature of that type signs over that script code; it
   *              may count the steps it reads, by engine.step
   * @param {number|null} [o.steps]  the most steps the runs may take together, or null for no limit
   */
  constructor({ crypto, signing, steps = null }) {
    this.crypto = crypto ?? {}
    this.signing = signing
    this.limit = steps
    this.steps = 0
    this.stack = []
  }

  /** Count n steps; past the limit the tick is refused. */
  step(n) {
    if (this.limit === null) return
    this.steps += n
    if (this.steps > this.limit) throw new SvScriptError(`the tick takes more than ${comma(this.limit)} steps`)
  }

  /** The caller's hash `name` of b: one not given, or one that fails, is SvCryptoError. */
  hash(name, b) {
    const f = this.crypto[name]
    if (typeof f !== 'function') throw new SvCryptoError(`this host was given no crypto.${name}, which the script needs`)
    let d
    try { d = f(b) } catch (e) { throw new SvCryptoError(`crypto.${name} failed on this host: ${e?.message ?? e}`) }
    if (d === null || typeof d !== 'object' || d.length !== HASH_BYTES[name])
      throw new SvCryptoError(`crypto.${name} on this host gave ${d?.length ?? typeof d} bytes, not ${HASH_BYTES[name]}`)
    return bytesOf(d)
  }
  sha256d(b) { return this.hash('sha256', this.hash('sha256', b)) }

  /** The caller's ecdsaVerify: one not given, or one that throws, is SvCryptoError. */
  async verify(der, key, digest) {
    const f = this.crypto.ecdsaVerify
    if (typeof f !== 'function') throw new SvCryptoError('this host was given no crypto.ecdsaVerify, which the script needs')
    try { return !!(await f(der, key, digest)) } catch (e) { throw new SvCryptoError(`crypto.ecdsaVerify failed on this host: ${e?.message ?? e}`) }
  }

  /** The version OP_VER pushes and OP_VERIF compares with. */
  version(op) {
    const v = this.signing.version
    if (v === null || v === undefined) throw new SvScriptError(`${svOpName(op)}: there is no transaction, so no version`)
    return v
  }

  /** The strict encodings, checked before a signature is: of the signature when it is not empty, and of the key. */
  encodings(sig, key) {
    if (sig.length) {
      if (!isStrictDer(sig)) throw new SvScriptError('the signature is not strict DER')
      const why = this.signing.typeError(sig[sig.length - 1])
      if (why) throw new SvScriptError(why)
    }
    if (!isKeyForm(key)) throw new SvScriptError('the public key is neither compressed nor uncompressed')
  }

  /** Whether sig, its type byte last, is key's over this script code. An empty signature is simply false. */
  async checkSig(sig, key, scriptCode) {
    if (!sig.length) return false
    const digest = await this.signing.digest(this, scriptCode, sig[sig.length - 1])
    return this.verify(sig.subarray(0, sig.length - 1), key, digest)
  }

  /**
   * One script, on this.stack, with its own alt stack and IFs, as the node runs each script of a spend.
   * @param {Uint8Array} script
   * @param {object} [o]
   * @param {number} [o.from]  where it starts running: a tick's lock after its declaration. Its script code starts at
   *                           its first byte all the same, until an OP_CODESEPARATOR runs
   * @param {Uint8Array|null} [o.signsAlso]  what a signature checked in it signs after its own script code: the lock,
   *                           for the unlocking script (Chronicle)
   * @throws {SvScriptError} the script fails.  @throws {SvCryptoError} no verdict
   */
  async run(script, { from = 0, signsAlso = null } = {}) {
    if (script.length > MAX_SCRIPT_BYTES)
      throw new SvScriptError(`a script longer than ${comma(MAX_SCRIPT_BYTES)} bytes (relay policy)`)
    const st = this.stack, alt = [], ifs = []
    let off = 0              // how many of the open IFs are in a branch not taken: an opcode runs only when none is
    let returned = false     // an OP_RETURN ran inside an IF: from here on only OP_RETURN runs
    let codeFrom = 0         // where the script code starts: after the last OP_CODESEPARATOR run
    const end = script.length
    let pc = from

    const need = (k, op) => {
      if (st.length < k) throw new SvScriptError(`stack underflow: ${svOpName(op)} takes ${comma(k)} item${k === 1 ? '' : 's'}, and the stack holds ${comma(st.length)}`)
    }
    const top = (k = 1) => st[st.length - k]
    /** Count what an opcode reads: each item, one step for every whole 64 bytes in it. */
    const reads = (...items) => { let s = 0; for (const b of items) s += per64(b.length); this.step(s) }
    /** Push what an opcode writes, counted first. */
    const leave = b => { this.step(per64(b.length)); st.push(b) }
    const scriptCode = () => signsAlso ? cat(script.subarray(codeFrom), signsAlso) : script.subarray(codeFrom)

    while (pc < end) {
      const op = script[pc++]

      if (op <= 0x4e) {                                    // a push, read whether it runs or not
        let n = op
        if (op >= 0x4c) {
          const w = op === 0x4c ? 1 : op === 0x4d ? 2 : 4
          if (end - pc < w) throw new SvScriptError(`bad opcode: ${svOpName(op)} runs past the end of the script`)
          n = 0
          for (let k = w - 1; k >= 0; k--) n = n * 256 + script[pc + k]
          pc += w
        }
        if (end - pc < n) throw new SvScriptError(`bad opcode: a push of ${comma(n)} bytes runs past the end of the script`)
        const data = script.subarray(pc, pc + n)
        pc += n
        if (off === 0 && !returned) { this.step(1); leave(data) }
        continue
      }

      const running = off === 0 && (!returned || op === 0x6a)
      if (!running && (op < 0x63 || op > 0x68)) continue  // not run; IF to ENDIF are still followed
      if (running) this.step(1)

      switch (op) {
        case 0x4f: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57: case 0x58:
        case 0x59: case 0x5a: case 0x5b: case 0x5c: case 0x5d: case 0x5e: case 0x5f: case 0x60:
          leave(SMALL[op])                                 // OP_1NEGATE, OP_1 to OP_16
          break

        // ── control ──
        case 0x61: break                                   // OP_NOP
        case 0x62: leave(le32(this.version(op))); break    // OP_VER: the transaction's nVersion, 4 bytes
        case 0x63: case 0x64: case 0x65: case 0x66: {      // OP_IF, OP_NOTIF, OP_VERIF, OP_VERNOTIF
          let on = false
          if (running) {
            if (!st.length) throw new SvScriptError(`unbalanced conditional: ${svOpName(op)} with no item to test`)
            const x = st.pop()
            reads(x)
            on = op <= 0x64 ? svTrue(x) : x.length === 4 && equal(x, le32(this.version(op)))
            if (op === 0x64 || op === 0x66) on = !on
          }
          ifs.push({ on, elsed: false })
          if (!on) off++
          break
        }
        case 0x67: {                                       // OP_ELSE
          const c = ifs[ifs.length - 1]
          if (!c) throw new SvScriptError('unbalanced conditional: OP_ELSE with no IF')
          if (c.elsed) throw new SvScriptError('unbalanced conditional: a second OP_ELSE')
          off += c.on ? 1 : -1
          c.on = !c.on
          c.elsed = true
          break
        }
        case 0x68: {                                       // OP_ENDIF
          const c = ifs.pop()
          if (!c) throw new SvScriptError('unbalanced conditional: OP_ENDIF with no IF')
          if (!c.on) off--
          break
        }
        case 0x69: {                                       // OP_VERIFY
          need(1, op)
          const x = st.pop()
          reads(x)
          if (!svTrue(x)) throw new SvScriptError('OP_VERIFY failed')
          break
        }
        case 0x6a:                                         // OP_RETURN
          if (!ifs.length) return                          // the script ends here, its stack as it stands
          returned = true
          break

        // ── moves and drops: no bytes read or written ──
        case 0x6b: need(1, op); alt.push(st.pop()); break  // OP_TOALTSTACK
        case 0x6c:                                         // OP_FROMALTSTACK
          if (!alt.length) throw new SvScriptError('stack underflow: OP_FROMALTSTACK, and the alt stack is empty')
          st.push(alt.pop())
          break
        case 0x6d: need(2, op); st.length -= 2; break      // OP_2DROP
        case 0x71: need(6, op); st.push(...st.splice(st.length - 6, 2)); break   // OP_2ROT
        case 0x72: need(4, op); st.push(...st.splice(st.length - 4, 2)); break   // OP_2SWAP
        case 0x75: need(1, op); st.pop(); break            // OP_DROP
        case 0x77: need(2, op); st.splice(st.length - 2, 1); break               // OP_NIP
        case 0x7b: need(3, op); st.push(st.splice(st.length - 3, 1)[0]); break   // OP_ROT
        case 0x7c: { need(2, op); const b = st.pop(), a = st.pop(); st.push(b, a); break }   // OP_SWAP

        // ── copies: what they copy is written ──
        case 0x6e: { need(2, op); const a = top(2), b = top(1); leave(a); leave(b); break }   // OP_2DUP
        case 0x6f: { need(3, op); const a = top(3), b = top(2), c = top(1); leave(a); leave(b); leave(c); break }  // OP_3DUP
        case 0x70: { need(4, op); const a = top(4), b = top(3); leave(a); leave(b); break }   // OP_2OVER
        case 0x73: { need(1, op); const a = top(); if (svTrue(a)) leave(a); break }           // OP_IFDUP
        case 0x76: need(1, op); leave(top()); break        // OP_DUP
        case 0x78: need(2, op); leave(top(2)); break       // OP_OVER
        case 0x7d: {                                       // OP_TUCK
          need(2, op)
          const b = top()
          this.step(per64(b.length))
          st.splice(st.length - 2, 0, b)
          break
        }
        case 0x79: case 0x7a: {                            // OP_PICK (a copy), OP_ROLL (a move)
          need(2, op)
          const n = svNumber(st.pop())
          if (n < 0n || n >= BigInt(st.length))
            throw new SvScriptError(`${svOpName(op)}: no item ${n} down a stack of ${comma(st.length)}`)
          const i = st.length - 1 - Number(n)
          if (op === 0x79) leave(st[i])
          else st.push(st.splice(i, 1)[0])
          break
        }

        case 0x74: leave(result(BigInt(st.length))); break // OP_DEPTH
        case 0x82: need(1, op); leave(result(BigInt(top().length))); break       // OP_SIZE: its item stays

        // ── byte strings ──
        case 0x7e: {                                       // OP_CAT
          need(2, op)
          const b = st.pop(), a = st.pop()
          reads(a, b)
          this.step(per64(a.length + b.length))
          st.push(cat(a, b))
          break
        }
        case 0x7f: {                                       // OP_SPLIT
          need(2, op)
          const data = top(2), at = top(1), n = svNumber(at)
          if (n < 0n || n > BigInt(data.length)) throw new SvScriptError('Invalid OP_SPLIT range')
          reads(data, at)
          st.length -= 2
          leave(data.subarray(0, Number(n)))
          leave(data.subarray(Number(n)))
          break
        }
        case 0x80: {                                       // OP_NUM2BIN
          need(2, op)
          const x = top(2), at = top(1), n = svNumber(at)
          if (n < 0n || n > 0x7fffffffn) throw new SvScriptError('OP_NUM2BIN: a size below 0 or past 2^31 - 1 bytes')
          const size = Number(n), raw = shortest(x)
          reads(x, at)
          if (raw.length > size) throw new SvScriptError('OP_NUM2BIN: The requested encoding is impossible to satisfy')
          this.step(per64(size))                           // before the bytes are made
          st.length -= 2
          if (raw.length === size) { st.push(raw); break }
          const out = new Uint8Array(size)
          out.set(raw)
          if (raw.length) { out[raw.length - 1] &= 0x7f; out[size - 1] = raw[raw.length - 1] & 0x80 }
          st.push(out)
          break
        }
        case 0x81: {                                       // OP_BIN2NUM
          need(1, op)
          const x = st.pop()
          reads(x)
          const v = shortest(x)
          if (v.length > MAX_NUMBER_BYTES) throw new SvScriptError(`OP_BIN2NUM: a number longer than ${comma(MAX_NUMBER_BYTES)} bytes`)
          leave(v)
          break
        }
        case 0xb3: {                                       // OP_SUBSTR (data begin length -- part)
          need(3, op)
          const data = top(3), b = top(2), l = top(1)
          const len = int32Of(l, MAX_NUMBER_BYTES), begin = int32Of(b, MAX_NUMBER_BYTES)
          if (begin < 0 || begin >= data.length || len < 0 || len > data.length - begin)
            throw new SvScriptError('OP_SUBSTR: out of range')
          reads(data, b, l)
          st.length -= 3
          leave(data.subarray(begin, begin + len))
          break
        }
        case 0xb4: case 0xb5: {                            // OP_LEFT, OP_RIGHT (data length -- part)
          need(2, op)
          const data = top(2), l = top(1), len = int32Of(l, MAX_NUMBER_BYTES)
          if (len < 0 || len > data.length) throw new SvScriptError(`${svOpName(op)}: out of range`)
          reads(data, l)
          st.length -= 2
          leave(op === 0xb4 ? data.subarray(0, len) : data.subarray(data.length - len))
          break
        }

        // ── bits ──
        case 0x83: {                                       // OP_INVERT
          need(1, op)
          const x = st.pop()
          reads(x)
          this.step(per64(x.length))
          const out = new Uint8Array(x.length)
          for (let i = 0; i < x.length; i++) out[i] = ~x[i] & 0xff
          st.push(out)
          break
        }
        case 0x84: case 0x85: case 0x86: {                 // OP_AND, OP_OR, OP_XOR
          need(2, op)
          const a = top(2), b = top(1)
          if (a.length !== b.length)
            throw new SvScriptError(`${svOpName(op)}: operands of ${comma(a.length)} and ${comma(b.length)} bytes, not the same size`)
          reads(a, b)
          this.step(per64(a.length))
          st.length -= 2
          const out = new Uint8Array(a.length)
          for (let i = 0; i < a.length; i++) out[i] = op === 0x84 ? a[i] & b[i] : op === 0x85 ? a[i] | b[i] : a[i] ^ b[i]
          st.push(out)
          break
        }
        case 0x98: case 0x99: {                            // OP_LSHIFT, OP_RSHIFT: of bits, not of a number
          need(2, op)
          const x = top(2), at = top(1), n = svNumber(at)
          if (n < 0n) throw new SvScriptError(`${svOpName(op)}: a negative shift`)
          reads(x, at)
          this.step(per64(x.length))
          st.length -= 2
          st.push(shiftBits(x, n, op === 0x98))
          break
        }
        case 0x87: case 0x88: {                            // OP_EQUAL, OP_EQUALVERIFY
          need(2, op)
          const b = st.pop(), a = st.pop()
          reads(a, b)
          const same = equal(a, b)
          if (op === 0x88) { if (!same) throw new SvScriptError('OP_EQUALVERIFY failed'); break }
          st.push(same ? TRUE : EMPTY)
          break
        }

        // ── numbers ──
        case 0x8b: case 0x8c: case 0x8d: case 0x8e: case 0x8f: case 0x90: case 0x91: case 0x92: {
          need(1, op)                                      // OP_1ADD 1SUB 2MUL 2DIV NEGATE ABS NOT 0NOTEQUAL
          const x = st.pop()
          reads(x)
          const v = svNumber(x)
          const r = op === 0x8b ? v + 1n : op === 0x8c ? v - 1n : op === 0x8d ? v + v : op === 0x8e ? v / 2n
                  : op === 0x8f ? -v : op === 0x90 ? (v < 0n ? -v : v) : op === 0x91 ? BigInt(v === 0n) : BigInt(v !== 0n)
          leave(result(r))
          break
        }
        case 0x93: case 0x94: case 0x95: case 0x96: case 0x97: case 0x9a: case 0x9b: case 0x9c: case 0x9d:
        case 0x9e: case 0x9f: case 0xa0: case 0xa1: case 0xa2: case 0xa3: case 0xa4: {
          need(2, op)
          const y = top(1), x = top(2)
          const a = svNumber(x), b = svNumber(y)
          reads(x, y)
          st.length -= 2
          let r
          switch (op) {
            case 0x93: r = a + b; break                    // OP_ADD
            case 0x94: r = a - b; break                    // OP_SUB
            case 0x95: r = a * b; break                    // OP_MUL
            case 0x96:                                     // OP_DIV, truncating
              if (b === 0n) throw new SvScriptError('OP_DIV: division by zero')
              r = a / b; break
            case 0x97:                                     // OP_MOD, the dividend's sign
              if (b === 0n) throw new SvScriptError('OP_MOD: modulo by zero')
              r = a % b; break
            case 0x9a: r = BigInt(a !== 0n && b !== 0n); break   // OP_BOOLAND
            case 0x9b: r = BigInt(a !== 0n || b !== 0n); break   // OP_BOOLOR
            case 0x9c: case 0x9d: r = BigInt(a === b); break     // OP_NUMEQUAL, OP_NUMEQUALVERIFY
            case 0x9e: r = BigInt(a !== b); break                // OP_NUMNOTEQUAL
            case 0x9f: r = BigInt(a < b); break                  // OP_LESSTHAN
            case 0xa0: r = BigInt(a > b); break                  // OP_GREATERTHAN
            case 0xa1: r = BigInt(a <= b); break                 // OP_LESSTHANOREQUAL
            case 0xa2: r = BigInt(a >= b); break                 // OP_GREATERTHANOREQUAL
            case 0xa3: r = a < b ? a : b; break                  // OP_MIN
            case 0xa4: r = a > b ? a : b; break                  // OP_MAX
          }
          if (op === 0x9d) { if (r === 0n) throw new SvScriptError('OP_NUMEQUALVERIFY failed'); break }
          leave(result(r))
          break
        }
        case 0xa5: {                                       // OP_WITHIN (x min max -- min <= x < max)
          need(3, op)
          const x = top(3), lo = top(2), hi = top(1)
          const v = svNumber(x), a = svNumber(lo), b = svNumber(hi)
          reads(x, lo, hi)
          st.length -= 3
          st.push(a <= v && v < b ? TRUE : EMPTY)
          break
        }
        case 0xb6: case 0xb7: {                            // OP_LSHIFTNUM, OP_RSHIFTNUM (x n -- x shifted n bits)
          need(2, op)
          const at = top(1), n = svNumber(at)
          if (n < 0n) throw new SvScriptError(`${svOpName(op)}: a negative shift`)
          const x = top(2), v = svNumber(x)
          let r
          if (op === 0xb6) {
            // the node refuses first what cannot fit: the number's bytes and the whole bytes of the shift
            if (BigInt(svBytes(v).length) + n / 8n > BigInt(MAX_NUMBER_BYTES))
              throw new SvScriptError(`OP_LSHIFTNUM: a result longer than ${comma(MAX_NUMBER_BYTES)} bytes`)
            r = v << n
          } else {
            if (n > 0x7fffffffn) throw new SvScriptError('OP_RSHIFTNUM: a shift of 2^31 bits or more')
            r = v < 0n ? -((-v) >> n) : v >> n           // the magnitude shifted: truncates, as division does
          }
          reads(x, at)
          st.length -= 2
          leave(result(r))
          break
        }

        // ── hashes ──
        case 0xa6: case 0xa7: case 0xa8: case 0xa9: case 0xaa: {
          need(1, op)
          const x = st.pop()
          reads(x)
          leave(op === 0xa6 ? this.hash('ripemd160', x) : op === 0xa7 ? this.hash('sha1', x)
              : op === 0xa8 ? this.hash('sha256', x) : op === 0xa9 ? this.hash('ripemd160', this.hash('sha256', x))
              : this.sha256d(x))
          break
        }

        // ── signatures ──
        case 0xab: codeFrom = pc; break                    // OP_CODESEPARATOR: the script code starts after it
        case 0xac: case 0xad: {                            // OP_CHECKSIG, OP_CHECKSIGVERIFY
          need(2, op)
          const sig = top(2), key = top(1)
          this.encodings(sig, key)
          reads(sig, key)
          const ok = await this.checkSig(sig, key, scriptCode())
          st.length -= 2
          if (op === 0xad) { if (!ok) throw new SvScriptError('OP_CHECKSIGVERIFY failed'); break }
          st.push(ok ? TRUE : EMPTY)
          break
        }
        case 0xae: case 0xaf: {                            // OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY
          need(1, op)
          const keys = int32Of(top(1), 4)
          if (keys < 0) throw new SvScriptError(`${svOpName(op)}: a negative number of keys`)
          need(keys + 2, op)
          const sigs = int32Of(top(keys + 2), 4)
          if (sigs < 0 || sigs > keys) throw new SvScriptError(`${svOpName(op)}: ${sigs} signatures for ${keys} keys`)
          const all = keys + sigs + 3                      // the two counts, the keys, the signatures, the extra item
          need(all, op)
          let s = 0
          for (let k = 1; k <= all; k++) s += per64(top(k).length)
          this.step(s)
          const code = scriptCode()
          let ok = true, isig = keys + 3, ikey = 2, sigsLeft = sigs, keysLeft = keys
          while (ok && sigsLeft > 0) {                     // each signature against the keys after the last one's
            const sig = top(isig), key = top(ikey)
            this.encodings(sig, key)
            if (await this.checkSig(sig, key, code)) { isig++; sigsLeft-- }
            ikey++
            keysLeft--
            if (sigsLeft > keysLeft) ok = false
          }
          st.length -= all
          if (op === 0xaf) { if (!ok) throw new SvScriptError('OP_CHECKMULTISIGVERIFY failed'); break }
          st.push(ok ? TRUE : EMPTY)
          break
        }

        case 0xb0: case 0xb1: case 0xb2: case 0xb8: case 0xb9:
          throw new SvScriptError(`${svOpName(op)}: NOPx reserved for soft-fork upgrades (relay policy)`)
        default:                                           // OP_RESERVED, OP_RESERVED1, OP_RESERVED2, 0xba to 0xff
          throw new SvScriptError(`bad opcode ${svOpName(op)}: not one BSV runs`)
      }
    }
    if (ifs.length) throw new SvScriptError(`unbalanced OP_IF: the script ends with ${ifs.length === 1 ? 'an IF' : `${ifs.length} IFs`} open`)
  }
}

// ── TICKS ────────────────────────────────────────────────────────────────────────────────────────────────────────────
/**
 * What a tick's signatures sign (spec §3.3, rule 2): §3's preimage with this script code in its place, 104 bytes
 * before it and 52 after, its type byte 0x01. Reading it is a signature check's steps.
 */
function tickSigning(preimage) {
  const whole = preimage !== null && preimage.length >= 157
  return {
    version: whole ? preimage[0] | (preimage[1] << 8) | (preimage[2] << 16) | (preimage[3] << 24) : null,
    typeError: t => t === 0x01 ? null : `a tick's signature has the type byte 0x01, and this one 0x${HEX[t]} (spec §3.0a)`,
    digest(engine, code) {
      if (!whole) throw new SvScriptError('a signature is checked, and the tick has no preimage for it to sign')
      const pre = cat(preimage.subarray(0, 104), compactSize(code.length), code, preimage.subarray(preimage.length - 52))
      engine.step(per64(pre.length))
      return engine.sha256d(pre)
    },
  }
}

const declares = lock => lock.length >= SV1_DECLARATION.length && SV1_DECLARATION.every((b, i) => lock[i] === b)

/**
 * Judge a tick whose lock declares SV revision 1 (spec §3.3).
 * @param {object} t
 * @param {Uint8Array|number[]} t.unlocking        the unlocking script of the input judged
 * @param {Uint8Array|number[]} t.lock             the locking script of the output it spends, its declaration first
 * @param {Uint8Array|number[]|null} [t.preimage]  §3's preimage for that input, as the judge builds it
 * @param {object} [t.crypto]                      { sha256, sha1, ripemd160, ecdsaVerify }
 * @returns {Promise<{accepted: boolean, stack?: Uint8Array[], error?: string, errorBytes?: Uint8Array}>}
 * @throws {SvCryptoError} a crypto function the script needs was not given, or failed: no verdict
 */
export async function verifyTick({ unlocking, lock, preimage = null, crypto = {} }) {
  const refuse = (error, stack) => ({ accepted: false, ...(stack ? { stack } : {}), error, errorBytes: UTF8.encode(error) })
  unlocking = bytesOf(unlocking)
  lock = bytesOf(lock)
  if (!declares(lock)) return refuse('the lock does not start with the declaration of SV revision 1, D1 01 00 53 56')
  const vm = new SvEngine({ crypto, signing: tickSigning(preimage === null ? null : bytesOf(preimage)), steps: TICK_STEPS })
  try {
    await vm.run(unlocking, { signsAlso: lock })
    await vm.run(lock, { from: SV1_DECLARATION.length })
  } catch (e) {
    if (e instanceof SvCryptoError) throw e                // this host cannot judge: never a refusal
    if (e instanceof SvScriptError) return refuse(e.message)
    return refuse(`the interpreter faulted: ${e?.constructor?.name ?? 'Error'}`)
  }
  const stack = vm.stack.map(b => Uint8Array.from(b))
  return stack.length && svTrue(stack[stack.length - 1]) ? { accepted: true, stack }
    : refuse('the lock did not leave a true item on top', stack)
}
