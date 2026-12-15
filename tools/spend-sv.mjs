// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// ── A BSV SPEND JUDGED BY THE `SV` SET, IN JAVASCRIPT ────────────────────────────────────────────────────────────────
// The runs of tools/interpreter-sv.mjs with what a BSV transaction's signatures sign, so that tools/verify-sv.mjs can
// hold the SV set's JavaScript to the node's own tests and to the spends in vectors/core.json judged on mainnet, as
// server/verify-sv.php and server/verify-sv-node.php hold the PHP. Written from BIP143 and from what the node does
// (src/script/interpreter.cpp: SignatureHash, and the serializer of the original digest), not from the PHP's wallet.
//
//   parseTx(bytes) → { version, inputs: [{ txid, vout, script, sequence }], outputs: [{ value, script }], locktime }
//   serializeTx(tx) → Uint8Array
//   bip143Digest(tx, input, scriptCode, amount, type) → 32 bytes   what a FORKID signature signs (BIP143): HASH256 of
//                                                                  bip143Preimage, with the same arguments
//   originalDigest(tx, input, scriptCode, type) → 32 bytes         what one with CHRONICLE (0x20) as well signs: the
//                                                                  original algorithm, its OP_CODESEPARATORs left out;
//                                                                  HASH256 of originalPreimage, or the number 1 where
//                                                                  that is null (an input or SINGLE's output not there)
//   verifySpend({ unlocking, lock, tx, input, amount, crypto }) → Promise<{ valid, stack?, error? }>
//       input `input` of tx, spending `amount` satoshis locked by `lock`, judged as the node judges a version 2 spend it
//       relays (tools/interpreter-sv.mjs). A signature's type byte is ALL, NONE or SINGLE, with ANYONECANPAY,
//       CHRONICLE and FORKID as it likes, and FORKID is required: with CHRONICLE it signs the original digest, without
//       it BIP143's. No steps: the node bounds a spend by its fee.
//   runScript(script, crypto) → Promise<{ valid, stack?, error? }>  one script alone, with no transaction to sign
// The digests are hashed by tools/sha256.mjs, ours; the scripts' hashes and signatures by the crypto given.
import { SvEngine, SvScriptError, SvCryptoError, svTrue, cat, compactSize } from './interpreter-sv.mjs'
import { sha256 } from './sha256.mjs'

const bytesOf = b => b instanceof Uint8Array ? b : Uint8Array.from(b)
const sha256d = b => Uint8Array.from(sha256(sha256(b)))
const le32 = v => Uint8Array.of(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff)
const le64 = v => { const o = new Uint8Array(8); let x = BigInt.asUintN(64, BigInt(v)); for (let k = 0; k < 8; k++) { o[k] = Number(x & 0xffn); x >>= 8n } return o }
const ZERO32 = new Uint8Array(32)
/** The digest the original algorithm gives where there is nothing to sign: the number 1, its first byte first. */
const ONE = Uint8Array.from({ length: 32 }, (_, i) => i === 0 ? 1 : 0)
/** An output left blank for SIGHASH_SINGLE: a value of -1 and no script. */
const BLANK_OUTPUT = Uint8Array.of(0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00)
const NONE = 2, SINGLE = 3

// ── THE TRANSACTION ──────────────────────────────────────────────────────────────────────────────────────────────────
/**
 * A transaction's bytes read: its version a signed 32-bit number, each value a bigint.
 * @param {Uint8Array|number[]} bytes
 */
export function parseTx(bytes) {
  const b = bytesOf(bytes)
  let p = 0
  const take = n => { if (n > b.length - p) throw new RangeError('the transaction ends early'); const s = b.subarray(p, p + n); p += n; return s }
  const u32 = () => { const s = take(4); return (s[0] | (s[1] << 8) | (s[2] << 16) | (s[3] << 24)) >>> 0 }
  const size = () => {
    const f = take(1)[0]
    if (f < 0xfd) return f
    if (f === 0xfd) { const s = take(2); return s[0] | (s[1] << 8) }
    if (f === 0xfe) return u32()
    const lo = u32(), hi = u32()
    if (hi) throw new RangeError('a length past 2^32')
    return lo
  }
  const version = u32() | 0
  const inputs = Array.from({ length: size() }, () => ({ txid: take(32), vout: u32(), script: take(size()), sequence: u32() }))
  const outputs = Array.from({ length: size() }, () => {
    const v = take(8)
    let value = 0n
    for (let k = 7; k >= 0; k--) value = (value << 8n) | BigInt(v[k])
    return { value, script: take(size()) }
  })
  const locktime = u32()
  if (p !== b.length) throw new RangeError('bytes after the transaction')
  return { version, inputs, outputs, locktime }
}

const outputBytes = o => cat(le64(o.value), compactSize(o.script.length), o.script)

/** @returns {Uint8Array} the transaction's bytes; sha256d of them is its txid, as stored */
export function serializeTx(tx) {
  return cat(le32(tx.version), compactSize(tx.inputs.length),
    ...tx.inputs.flatMap(i => [i.txid, le32(i.vout), compactSize(i.script.length), i.script, le32(i.sequence)]),
    compactSize(tx.outputs.length), ...tx.outputs.map(outputBytes), le32(tx.locktime))
}

// ── WHAT A SIGNATURE SIGNS ───────────────────────────────────────────────────────────────────────────────────────────
/**
 * BIP143's digest, as the node makes it for a signature with FORKID: the type's low five bits its base (NONE 2,
 * SINGLE 3, anything else ALL), 0x80 ANYONECANPAY, all four of its bytes signed.
 */
export function bip143Preimage(tx, input, scriptCode, amount, type) {
  const base = type & 0x1f, anyone = (type & 0x80) !== 0, i = tx.inputs[input]
  const prevouts = anyone ? ZERO32 : sha256d(cat(...tx.inputs.flatMap(x => [x.txid, le32(x.vout)])))
  const sequences = !anyone && base !== SINGLE && base !== NONE ? sha256d(cat(...tx.inputs.map(x => le32(x.sequence)))) : ZERO32
  const outputs = base !== SINGLE && base !== NONE ? sha256d(cat(...tx.outputs.map(outputBytes)))
    : base === SINGLE && input < tx.outputs.length ? sha256d(outputBytes(tx.outputs[input])) : ZERO32
  return cat(le32(tx.version), prevouts, sequences, i.txid, le32(i.vout), compactSize(scriptCode.length),
    scriptCode, le64(amount), le32(i.sequence), outputs, le32(tx.locktime), le32(type))
}
export const bip143Digest = (tx, input, scriptCode, amount, type) => sha256d(bip143Preimage(tx, input, scriptCode, amount, type))

/**
 * The script code as the original algorithm writes it: walked opcode by opcode, each OP_CODESEPARATOR left out, its
 * length counted without them. Where a push runs past the end, the walk stops and what it had not reached is left out,
 * as the node writes it, the length still counting every byte.
 */
function originalScriptCode(code) {
  const parts = []
  let seps = 0, from = 0, pc = 0
  for (;;) {
    if (pc >= code.length) break
    const op = code[pc++]
    if (op <= 0x4e) {
      let n = op
      if (op >= 0x4c) {
        const w = op === 0x4c ? 1 : op === 0x4d ? 2 : 4
        if (code.length - pc < w) break
        n = 0
        for (let k = w - 1; k >= 0; k--) n = n * 256 + code[pc + k]
        pc += w
      }
      if (code.length - pc < n) break
      pc += n
    } else if (op === 0xab) {
      seps++
      parts.push(code.subarray(from, pc - 1))
      from = pc
    }
  }
  parts.push(code.subarray(from, pc))
  return cat(compactSize(code.length - seps), ...parts)
}

/**
 * The original digest, as the node makes it for a signature with CHRONICLE: the transaction with this input's script
 * code in its place and the others' blank, cut down by the type's base and ANYONECANPAY, then the type's four bytes.
 */
export function originalPreimage(tx, input, scriptCode, type) {
  const base = type & 0x1f, anyone = (type & 0x80) !== 0
  if (input >= tx.inputs.length || (base === SINGLE && input >= tx.outputs.length)) return null
  const parts = [le32(tx.version)]
  const signed = anyone ? [input] : tx.inputs.map((_, k) => k)
  parts.push(compactSize(signed.length))
  for (const k of signed) {
    const i = tx.inputs[k]
    parts.push(i.txid, le32(i.vout), k === input ? originalScriptCode(scriptCode) : Uint8Array.of(0),
      le32(k !== input && (base === SINGLE || base === NONE) ? 0 : i.sequence))
  }
  const outs = base === NONE ? 0 : base === SINGLE ? input + 1 : tx.outputs.length
  parts.push(compactSize(outs))
  for (let o = 0; o < outs; o++) parts.push(base === SINGLE && o !== input ? BLANK_OUTPUT : outputBytes(tx.outputs[o]))
  parts.push(le32(tx.locktime), le32(type))
  return cat(...parts)
}
export function originalDigest(tx, input, scriptCode, type) {
  const p = originalPreimage(tx, input, scriptCode, type)
  return p === null ? ONE : sha256d(p)
}

// ── JUDGING ──────────────────────────────────────────────────────────────────────────────────────────────────────────
function spendSigning(tx, input, amount) {
  return {
    version: tx.version,
    typeError: t => {
      const base = t & 0x1f
      if (base < 1 || base > 3) return 'an undefined sighash type'
      if (!(t & 0x40)) return 'a signature without SIGHASH_FORKID (0x40), which every signature on BSV carries'
      return null
    },
    digest: (engine, code, type) => (type & 0x40) && !(type & 0x20)
      ? bip143Digest(tx, input, code, amount, type) : originalDigest(tx, input, code, type),
  }
}

async function judged(vm, runs) {
  try {
    await runs()
  } catch (e) {
    if (e instanceof SvCryptoError) throw e
    return { valid: false, error: e instanceof SvScriptError ? e.message : `the interpreter faulted: ${e?.constructor?.name ?? 'Error'}` }
  }
  const stack = vm.stack.map(b => Uint8Array.from(b))
  return { valid: stack.length > 0 && svTrue(stack[stack.length - 1]), stack }
}

/**
 * Judge input `input` of tx, spending `amount` satoshis locked by `lock`.
 * @param {object} s
 * @param {Uint8Array|number[]} s.unlocking  the input's unlocking script
 * @param {Uint8Array|number[]} s.lock       the locking script of the output it spends
 * @param {object} s.tx                      as parseTx gives it
 * @param {number} s.input
 * @param {bigint|number} s.amount           the output's value, in satoshis
 * @param {object} s.crypto                  { sha256, sha1, ripemd160, ecdsaVerify }
 * @returns {Promise<{valid: boolean, stack?: Uint8Array[], error?: string}>}
 */
export async function verifySpend({ unlocking, lock, tx, input, amount, crypto }) {
  const vm = new SvEngine({ crypto, signing: spendSigning(tx, input, BigInt(amount)) })
  const l = bytesOf(lock)
  return judged(vm, async () => { await vm.run(bytesOf(unlocking), { signsAlso: l }); await vm.run(l) })
}

/** One script alone, with no transaction: a signature it checks fails the script, and so does OP_VER. */
export async function runScript(script, crypto) {
  const vm = new SvEngine({ crypto, signing: { version: null, typeError: () => null,
    digest() { throw new SvScriptError('a signature is checked, and there is no transaction for it to sign') } } })
  return judged(vm, () => vm.run(bytesOf(script)))
}
