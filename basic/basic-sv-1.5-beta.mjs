// © 2026 sun-dive — Apache License 2.0.
/**
 * BASIC → Bitcoin Script, version 1.5 beta: 1.4 beta, with three words for a covenant.
 *
 * A beta beside basic-sv-1.4-beta.mjs, which is never edited: it began as that file's copy, and for every program 1.4
 * beta compiles it gives 1.4 beta's bytes, but a covenant that names a value of its own LOCKTIME, now a word's name
 * (test/basic-sv-1.5-beta.mjs runs 1.4 beta's own test on it, and judges the words' spends). What it adds, for a
 * covenant on BSV mainnet:
 *   - LOCKTIME: the spend's own lock time, read from the preimage and widened with a zero byte, so it reads as a
 *     number. A covenant records when a spend was made with it, where the spend would otherwise push a time for NOT
 *     BEFORE to hold it to
 *   - NOT FINAL, a statement: the covenant input's sequence is not ffffffff, so the network holds the spend to its lock
 *     time, and refuses one ahead of its clock, the median time of the last 11 blocks. LOCKTIME is the network's to
 *     hold only on a path that says NOT FINAL. NOT BEFORE t is three checks, as before: LOCKTIME >= t, the two of one
 *     kind (below 500,000,000 a block height, from there a time), and NOT FINAL
 *   - OUTPUT n = THIS [WITH f = v, …] HOLDING amount: output n is this script as THIS writes it, holding amount
 *     satoshis, where THIS alone holds the spent output's
 * A thread's tick has lock time 0 and its index for its sequence (spec §3), so LOCKTIME and NOT FINAL are refused there.
 *
 * 1.4 beta, as it began from 1.3 beta (basic-sv-1.3-beta.mjs): for every program 1.3 beta compiles it gives 1.3 beta's
 * bytes, but in a covenant's frame. What it changes:
 *   - OP_PUSH_TX's keys: k = 1, so r is the x of the generator G, and the private key a = 1/r (mod n), so that the
 *     signature's s = k⁻¹(z + r·a) is z + 1, z the digest the spend signs. No multiplication mod n is left to do:
 *       BSV mainnet   s is the digest's own bytes, the last one more: a frame of 85 bytes, where 1.3 beta's is 499. It
 *                     signs a digest (HASH256 of the preimage) that s, so written, is DER's shortest form of (its first
 *                     byte 01 to 7f, or 00 before one from 80) and whose last byte is 00 to 7e, about one in four: a spend's builder varies a field the covenant does not fix, a funding input's
 *                     nSequence, or the covenant input's own counted down from fffffffe, until its digest fits
 *                     (`digestFits`), about 4 tries, and every such signature has a low S. Any other digest gives a
 *                     signature CHECKSIG refuses, so that spend fails, as one whose preimage is not its own does
 *       a thread      a tick's nSequence is its index and its lock time 0 (spec §3), so a writer may have nothing to
 *                     vary: z is read as a number, 1 added, and s written in DER as 1.3 beta writes it, 360 bytes, for
 *                     any digest (all but about one in 2^128, past n)
 *   - the DIM fields stay where the script pushes them, each its own slot, no longer dropped and cut back out of the
 *     script code. A % field is then its width's bytes: a number in any form, which a version 2 spend's words read as
 *     that number; where a word reads its bytes, BIN2NUM gives it the number's own form, so a program means what it did
 *   - the preimage read in one pass and gone, each field only where the program needs it: split where the script code
 *     starts and where the last 52 bytes do, those walked in order, the txid by SUBSTR; or in the order that leaves
 *     what a program reads most on top, the script code, then the value
 *   - a version 2 spend's rules: the covenant ends with its outputs' check on top, the items under it left; a number
 *     INPUT is read where the spend pushes it, as a % field is, BIN2NUM only where a word reads its bytes, its width
 *     still checked
 *   - a value moved, not copied, where the program reads it for the last time (ROLL, SWAP, ROT, or on top no opcode);
 *     an IF's arms end alike without the alt stack: the values the IF gives come up before its test, what lies under
 *     them stays where it is in both arms, and each arm ends with those values above it in one order, what else it
 *     left dropped. Then SWAP SWAP, DUP DROP and OVER DROP go, OVER OVER is 2DUP, and an empty arm goes (ELSE ENDIF as
 *     ENDIF, IF ELSE as NOTIF)
 *   - a $ field's new value is checked for its width only where that width is not sure (`widthsAt`): each value
 *     followed as the program runs, a hash 32 or 20 bytes, NUM2BIN, LEFT, RIGHT and SUBSTR the length they are given,
 *     CAT its two together, a field its own width, TXID 32; what an INPUT gives is never sure, so it is always checked
 *   - a value the program began with that it reads from deeper than 16 at least twice (3 bytes a read) is brought up
 *     (ROLL) before the first IF that reads it, where that makes the script smaller: a search tries each such name,
 *     the most read first, on top of those kept and under them (`compileCovenant`)
 *   - OUTPUT n = THIS: the script code (LEFT, SUBSTR and RIGHT of it), the fields the output writes put in, and each
 *     other run of it taken from the script code or written field by field, whichever looks fewer bytes. The script
 *     code's length is in the script, so a covenant is built until its length holds still. THIS is written three ways,
 *     each run as it looks cheapest, every run it can from the script code, or every field written, each with the
 *     preimage read in either order: of the six builds, the smallest is kept
 *
 * 1.3 beta, as it began from 1.2 beta (basic-sv-1.2-beta.mjs): for every program 1.2 beta compiles it gives 1.2 beta's
 * bytes. What it adds is the target, chosen before compiling, by the program's own first line:
 *   - a program for BSV mainnet has no VERSION line, and compiles as 1.2 beta compiles it;
 *   - a program for a jetmora thread says `VERSION SV 1` first. Its script starts with the lock's declaration, VER and
 *     SV revision 1, D1 01 00 53 56 (jetmora spec §3.3), which a thread's judge steps over and BSV cannot run: 0xd1 is
 *     no opcode there. In a covenant, the frame's signature carries the type byte 0x01, jetmora's, where BSV's is 0x41
 *     (spec §3.0a), and two words have a thread's meaning, as a thread has no money and no clock:
 *       NOT BEFORE t                     the tick index, the tick's nSequence (spec §3), is at least t
 *       OUTPUT n = PAY amount TO key     output n has the value amount, locked to key by an SV pay-to-key-hash lock:
 *                                        D1 01 00 53 56, DUP HASH160 <the key's HASH160> EQUALVERIFY CHECKSIG
 *     The same program compiled with and without the line gives the two twins, a constant different on each.
 *
 * 1.2 beta, as it began from 1.1 beta (basic-sv-beta.mjs). What it adds:
 *   - every opcode BSV runs (the node's src/script/opcodes.h), in its table;
 *   - in a program, the smaller opcode for the same work: 1 to 16 and -1 as OP_1 to OP_16 and OP_1NEGATE, not a
 *     two-byte push; `0 PICK` as DUP, `1 PICK` as OVER, `1 ROLL` as SWAP, `2 ROLL` as ROT, and no `0 ROLL`, which does
 *     nothing; `+ 1` and `- 1` as 1ADD and 1SUB, `* 2` and `/ 2` as 2MUL and 2DIV, `*` and `/` by a larger power of 2
 *     as LSHIFTNUM and RSHIFTNUM; no TOALTSTACK then FROMALTSTACK, which does nothing; EQUAL, NUMEQUAL, CHECKSIG and
 *     CHECKMULTISIG then VERIFY as their VERIFY opcodes; NOT then IF as NOTIF, after a comparison. A covenant's frame,
 *     and a DIM layout's peel and rebuild, are written as 1.1 beta writes them, so the frame reads back as before;
 *   - the words: SUBSTR(x, from, length), LEFT(x, n), RIGHT(x, n), LSHIFTNUM(x, n), RSHIFTNUM(x, n), VER, DEPTH,
 *     PICK(n), CHECKMULTISIG(sig1, sig2 BY key1, key2, key3), and CODESEPARATOR, a statement.
 * It never writes a NOP: relay policy refuses a script that runs one.
 *
 * What it is for, his words: "someone who couldn't write Bitcoin Script could write their code in Z80 BASIC and it
 * would be compiled into Bitcoin Script."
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
 * An opcode that does the same work in fewer bytes says the same thing: `x * 2` is 2MUL.
 *
 * The scripts are for version 2 (Chronicle) transactions, and for the ticks of SV revision 1, judged as a node judges
 * those.
 */

export const BASIC_SV_VERSION = '1.5 beta'

/** 1.0 in the fixed point FMUL and FDIV use: 2^32. */
export const BASIC_S = 2 ** 32

/** Every opcode BSV runs, in its numbering (the node's src/script/opcodes.h): OP_0, then 0x4c to 0xb9. */
const NAMED_FROM_4C = [
  'PUSHDATA1', 'PUSHDATA2', 'PUSHDATA4', '1NEGATE', 'RESERVED', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10',
  '11', '12', '13', '14', '15', '16', 'NOP', 'VER', 'IF', 'NOTIF', 'VERIF', 'VERNOTIF', 'ELSE', 'ENDIF', 'VERIFY',
  'RETURN', 'TOALTSTACK', 'FROMALTSTACK', '2DROP', '2DUP', '3DUP', '2OVER', '2ROT', '2SWAP', 'IFDUP', 'DEPTH',
  'DROP', 'DUP', 'NIP', 'OVER', 'PICK', 'ROLL', 'ROT', 'SWAP', 'TUCK', 'CAT', 'SPLIT', 'NUM2BIN', 'BIN2NUM', 'SIZE',
  'INVERT', 'AND', 'OR', 'XOR', 'EQUAL', 'EQUALVERIFY', 'RESERVED1', 'RESERVED2', '1ADD', '1SUB', '2MUL', '2DIV',
  'NEGATE', 'ABS', 'NOT', '0NOTEQUAL', 'ADD', 'SUB', 'MUL', 'DIV', 'MOD', 'LSHIFT', 'RSHIFT', 'BOOLAND', 'BOOLOR',
  'NUMEQUAL', 'NUMEQUALVERIFY', 'NUMNOTEQUAL', 'LESSTHAN', 'GREATERTHAN', 'LESSTHANOREQUAL', 'GREATERTHANOREQUAL',
  'MIN', 'MAX', 'WITHIN', 'RIPEMD160', 'SHA1', 'SHA256', 'HASH160', 'HASH256', 'CODESEPARATOR', 'CHECKSIG',
  'CHECKSIGVERIFY', 'CHECKMULTISIG', 'CHECKMULTISIGVERIFY', 'NOP1', 'CHECKLOCKTIMEVERIFY', 'CHECKSEQUENCEVERIFY',
  'SUBSTR', 'LEFT', 'RIGHT', 'LSHIFTNUM', 'RSHIFTNUM', 'NOP9', 'NOP10',
]
export const OP = Object.freeze(Object.fromEntries([['OP_0', 0x00], ...NAMED_FROM_4C.map((n, i) => [`OP_${n}`, 0x4c + i])]))

// ── chunks and bytes ─────────────────────────────────────────────────────────────────────────────────
// A chunk is { op } or { op, data }: a push carries its own opcode (a length 1-75, or OP_PUSHDATA1/2/4).

export const op = (code) => ({ op: code })

/** VER and SV revision 1, the first five bytes of a program for a jetmora thread: the lock's declaration. */
export const SV1_DECLARATION = Object.freeze([0xd1, 0x01, 0x00, 0x53, 0x56])
/** The declaration as chunks, so a program's chunks still give its bytes: D1, a push of 00, OP_3, OP_6. */
const DECLARATION_CHUNKS = Object.freeze([op(0xd1), { op: 1, data: [0x00] }, op(0x53), op(0x56)])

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

/** k, when a push is 2^k, k from 2, written as Script writes that number (snum); else null. */
function powerOfTwo(c) {
  if (!c.data) return c.op === OP.OP_4 ? 2 : c.op === OP.OP_8 ? 3 : c.op === OP.OP_16 ? 4 : null
  const d = c.data
  let top = d.length - 1
  if (top < 0) return null
  // a top bit of 0x80 has a 0 byte above it, so it does not read as the sign
  if (d[top] === 0) { if (top === 0 || d[top - 1] !== 0x80) return null; top-- } else if (d[top] & 0x80) return null
  const b = d[top]
  if (b & (b - 1)) return null
  for (let i = 0; i < top; i++) if (d[i] !== 0) return null
  const k = 8 * top + Math.log2(b)
  return k >= 2 ? k : null
}

/**
 * A program's opcodes, the same work in fewer bytes: each change leaves the stack exactly as before, so the compiler's
 * model of it still holds. 1 to 16 and -1 pushed as one opcode (the same byte on the stack); `0 PICK` DUP, `1 PICK`
 * OVER, `1 ROLL` SWAP, `2 ROLL` ROT, `0 ROLL` nothing; `1 ADD` 1ADD, `1 SUB` 1SUB, `2 MUL` 2MUL, `2 DIV` 2DIV; a MUL
 * or DIV by a larger power of 2, LSHIFTNUM or RSHIFTNUM by its exponent, so `4294967296 MUL` is `32 LSHIFTNUM` (the
 * same bytes: the shift rounds toward zero as DIV does, and the node refuses a result past the same longest number);
 * TOALTSTACK then FROMALTSTACK nothing; EQUAL, NUMEQUAL, CHECKSIG or CHECKMULTISIG then VERIFY, its VERIFY opcode; NOT
 * then IF, NOTIF, when what NOT took was a comparison's 0 or 1 (NOT reads a number, NOTIF any bytes, so only then are
 * they the same).
 */
export function smaller(ops) {
  const one = ops.map((c) => {
    if (c.op !== 1 || !c.data || c.data.length !== 1) return c
    if (c.data[0] >= 1 && c.data[0] <= 16) return op(OP.OP_1 + c.data[0] - 1)
    if (c.data[0] === 0x81) return op(OP.OP_1NEGATE)
    return c
  })
  const num = (c) => (!c || c.data ? null : c.op === OP.OP_0 ? 0 : c.op >= OP.OP_1 && c.op <= OP.OP_16 ? c.op - OP.OP_1 + 1 : null)
  const PAIR = new Map([
    ['0:' + OP.OP_PICK, [OP.OP_DUP]], ['1:' + OP.OP_PICK, [OP.OP_OVER]], ['1:' + OP.OP_ROLL, [OP.OP_SWAP]],
    ['2:' + OP.OP_ROLL, [OP.OP_ROT]], ['0:' + OP.OP_ROLL, []],
    ['1:' + OP.OP_ADD, [OP.OP_1ADD]], ['1:' + OP.OP_SUB, [OP.OP_1SUB]], ['2:' + OP.OP_MUL, [OP.OP_2MUL]], ['2:' + OP.OP_DIV, [OP.OP_2DIV]],
  ])
  const VERIFIES = new Map([[OP.OP_EQUAL, OP.OP_EQUALVERIFY], [OP.OP_NUMEQUAL, OP.OP_NUMEQUALVERIFY],
    [OP.OP_CHECKSIG, OP.OP_CHECKSIGVERIFY], [OP.OP_CHECKMULTISIG, OP.OP_CHECKMULTISIGVERIFY]])
  const BOOLEAN = new Set([OP.OP_EQUAL, OP.OP_NUMEQUAL, OP.OP_NUMNOTEQUAL, OP.OP_LESSTHAN, OP.OP_GREATERTHAN,
    OP.OP_LESSTHANOREQUAL, OP.OP_GREATERTHANOREQUAL, OP.OP_BOOLAND, OP.OP_BOOLOR, OP.OP_NOT, OP.OP_0NOTEQUAL,
    OP.OP_CHECKSIG, OP.OP_CHECKMULTISIG, OP.OP_WITHIN])
  const out = []
  for (let i = 0; i < one.length; i++) {
    const c = one[i], d = one[i + 1]
    const n = num(c)
    if (d && !d.data && n !== null && PAIR.has(`${n}:${d.op}`)) { out.push(...PAIR.get(`${n}:${d.op}`).map(op)); i++; continue }
    const k = d && !d.data && (d.op === OP.OP_MUL || d.op === OP.OP_DIV) ? powerOfTwo(c) : null
    if (k !== null) {
      out.push(k <= 16 ? op(OP.OP_1 + k - 1) : PN(k), op(d.op === OP.OP_MUL ? OP.OP_LSHIFTNUM : OP.OP_RSHIFTNUM)); i++; continue
    }
    if (d && !c.data && !d.data && c.op === OP.OP_TOALTSTACK && d.op === OP.OP_FROMALTSTACK) { i++; continue }
    if (d && !d.data && !c.data && d.op === OP.OP_VERIFY && VERIFIES.has(c.op)) { out.push(op(VERIFIES.get(c.op))); i++; continue }
    const before = out[out.length - 1]
    if (d && !c.data && c.op === OP.OP_NOT && !d.data && d.op === OP.OP_IF && before && !before.data && BOOLEAN.has(before.op)) {
      out.push(op(OP.OP_NOTIF)); i++; continue
    }
    out.push(c)
  }
  return out
}

/**
 * A covenant's program after `smaller`, with fewer moves: SWAP SWAP, DUP DROP and OVER DROP, which do nothing, gone;
 * OVER OVER as 2DUP; an empty ELSE arm gone (ELSE ENDIF as ENDIF), and an empty IF arm turned to the other's test (IF
 * ELSE as NOTIF, NOTIF ELSE as IF). Each change leaves the stack as before; it runs until nothing changes.
 */
function fewerMoves(ops) {
  const RUNS = [
    [[OP.OP_SWAP, OP.OP_SWAP], []], [[OP.OP_DUP, OP.OP_DROP], []], [[OP.OP_OVER, OP.OP_DROP], []],
    [[OP.OP_OVER, OP.OP_OVER], [OP.OP_2DUP]], [[OP.OP_ELSE, OP.OP_ENDIF], [OP.OP_ENDIF]],
    [[OP.OP_IF, OP.OP_ELSE], [OP.OP_NOTIF]], [[OP.OP_NOTIF, OP.OP_ELSE], [OP.OP_IF]],
  ]
  for (let changed = true; changed;) {
    changed = false
    const out = []
    for (let i = 0; i < ops.length; i++) {
      const run = RUNS.find(([from]) => from.every((code, k) => ops[i + k] && !ops[i + k].data && ops[i + k].op === code))
      if (!run) { out.push(ops[i]); continue }
      out.push(...run[1].map(op))
      i += run[0].length - 1
      changed = true
    }
    ops = out
  }
  return ops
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
        throw new Error(`BASIC: &H${h} - a hex literal is whole BYTES, so it needs an even number of digits`)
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
        // CHECKMULTISIG(sig1, sig2 BY key1, key2, key3): the signatures, BY, then the keys
        if (t.v.toUpperCase() === 'CHECKMULTISIG') {
          const isBy = (x) => x?.k === 'name' && x.v.toUpperCase() === 'BY'
          const list = () => {
            const xs = []
            while (this.peek() && this.peek().v !== ')' && !isBy(this.peek())) { xs.push(this.expr()); if (!this.eat(',')) break }
            return xs
          }
          const sigs = list()
          if (!isBy(this.next())) throw new Error('BASIC: CHECKMULTISIG(sig1, sig2 BY key1, key2, key3): the keys follow BY')
          const keys = list()
          this.expect(')')
          if (sigs.length > keys.length) throw new Error(`BASIC: CHECKMULTISIG with ${sigs.length} signatures but ${keys.length} keys`)
          return { t: 'multisig', sigs, keys }
        }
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
        throw new Error('BASIC: a FOR cannot open inside an IF arm - an IF is line-scoped, so its arms ' +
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
      if (lineScoped) throw new Error('BASIC: DIM declares the script\'s layout - it cannot sit inside an IF')
      p.next(); out.push(dimStmt(p)); continue
    }
    // VERSION SV 1 is the program's first line, taken off before the statements are read (parseSource)
    if (t.k === 'name' && t.v.toUpperCase() === 'VERSION' && p.peekAt(1)?.k === 'name' && p.peekAt(2)?.k === 'num') {
      throw new Error('BASIC: VERSION is said once, as the first statement')
    }
    if (p.cov) { const s = covenantStmt(p, t, lineScoped); if (s) { out.push(s); continue } }
    // CODESEPARATOR: a signature after it signs the script from here on
    if (t.k === 'name' && t.v.toUpperCase() === 'CODESEPARATOR' && (!p.peekAt(1) || p.peekAt(1).k === 'eol' || p.peekAt(1).v === ':')) {
      p.next(); out.push({ t: 'codesep' }); continue
    }
    // INPUT, in any program: what the unlocking script pushes, bottom first
    if (!p.cov && t.k === 'name' && t.v.toUpperCase() === 'INPUT' && p.peekAt(1)?.k === 'name') {
      if (lineScoped) throw new Error('BASIC: INPUT names what a spend pushes: it cannot sit inside an IF')
      p.next(); out.push(inputStmt(p)); continue
    }
    // OP name and PUSH value, as the plain listing writes them: an opcode by name, written as it is
    if (t.k === 'name' && (t.v.toUpperCase() === 'OP' || t.v.toUpperCase() === 'PUSH') && p.peekAt(1) && p.peekAt(1).k !== 'eol'
        && p.peekAt(1).v !== '=') {
      if (lineScoped) throw new Error(`BASIC: ${t.v.toUpperCase()} writes an opcode as it is: it cannot sit inside an IF`)
      p.next(); out.push(t.v.toUpperCase() === 'OP' ? opStmt(p) : { t: 'push', e: p.expr() }); continue
    }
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
    if (n2.v === n.v) throw new Error(`BASIC: ${n.v}, ${n.v} = SPLIT(…) - the halves need different names`)
    p.expect('=')
    const e = p.expr()
    if (e.t !== 'call' || e.f !== 'SPLIT' || e.a.length !== 2) {
      throw new Error(`BASIC: ${n.v}, ${n2.v} = … needs SPLIT(bytes, at) on the right - it is the only ` +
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
      if (!p.eat('IF')) throw new Error('BASIC: END on its own - did you mean END IF?')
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
    if (!n || n.k !== 'name') throw new Error('BASIC: DIM wants a name - DIM v%5')
    const sig = p.next()
    if (!sig || (sig.v !== '%' && sig.v !== '$')) {
      throw new Error(`BASIC: DIM ${n.v} needs a WIDTH - ${n.v}%5 for a five-byte number, ${n.v}$20 for ` +
        'twenty raw bytes. A field is a layout, and a layout has a size.')
    }
    const w = p.next()
    if (!w || w.k !== 'num' || !Number.isInteger(w.n) || w.n < 1 || w.n > 75) {
      throw new Error(`BASIC: DIM ${n.v} - the width must be a whole number of bytes from 1 to 75 ` +
        '(above 75 a push needs OP_PUSHDATA1, which moves every offset after it)')
    }
    fields.push({ name: n.v, width: w.n, bytes: sig.v === '$' })
  } while (p.eat(','))
  return { t: 'dim', fields }
}

/** `FOR i = <from> TO <to> [STEP <s>] … NEXT [i]`: unrolled at compile time, so the bounds must be known. */
function forStmt(p) {
  const n = p.next()
  if (!n || n.k !== 'name') throw new Error('BASIC: FOR wants a counter name - FOR i = 0 TO 9')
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
  LEFT: OP.OP_LEFT, RIGHT: OP.OP_RIGHT, LSHIFTNUM: OP.OP_LSHIFTNUM, RSHIFTNUM: OP.OP_RSHIFTNUM,
  SAMEBYTES: OP.OP_EQUAL, CHECKSIG: OP.OP_CHECKSIG,
}

/** Folding is in BigInt: its division truncates toward zero as OP_DIV does; a double does not past 2^53. */
const divz = (l, r) => {
  if (r === 0n) throw new Error('BASIC: a division by zero the compiler can already see - the spend would fail')
  return l / r
}

/**
 * An expression's value when it is known as the program compiles (`consts`, and the FOR counters `loopVars` holds),
 * else undefined: for `^`, FOR bounds and FOR counters.
 */
function constValue(e, consts, loopVars) {
  const SB = BigInt(BASIC_S)
  const constEval = (x) => constValue(x, consts, loopVars)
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
          if (r < 0n) throw new Error(`BASIC: ${l} ^ ${r} - a negative power is not a whole number`)
          if (r > 4096n) throw new Error(`BASIC: ${l} ^ ${r} - that exponent would build a number ` +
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

/**
 * Compile statements onto `a`, a stack model that already exists. `moves` (a covenant's program): a value read for
 * the last time is moved (ROLL) rather than copied, and an IF's arms end alike without the alt stack (`branch`); the
 * names `hot` lists, each brought up (ROLL) before the first IF that reads it, in that order, the last on top.
 * → { assigned, unrolled, deep: how many times each name the program began with is read from deeper than 16 }
 */
function emitProgram(prog, a, consts, maxOps, moves = false, hot = []) {
  const assigned = []
  const deep = new Map(), raised = new Set()
  /** FOR counters: inside their body a compile-time constant, never a stack slot. */
  const loopVars = new Map()
  let unrolled = 0
  let branchDepth = 0
  /** With `moves`: the slots below this index lie under the open IF's arms, and stay where they are. */
  let floor = 0
  /** The names the stack holds when the program begins. */
  const initial = new Set(a.st)
  // each read its own object, as one expression may stand in two places (a value and its width check)
  const tree = (x) => Array.isArray(x) ? x.map(tree)
    : x && typeof x === 'object' ? Object.fromEntries(Object.entries(x).map(([k, v]) => [k, tree(v)])) : x
  if (moves) { prog = tree(prog); live(prog, new Set(), false) }

  /** trunc(x·y / 2^32) */
  const fmul = () => { a.o(OP.OP_MUL, 2, ['_p']); a.num(BASIC_S); a.o(OP.OP_DIV, 2, ['_q']) }
  const SAFE = BigInt(Number.MAX_SAFE_INTEGER)

  /** An expression's value if knowable now, else undefined. Only for `^`, FOR bounds and FOR counters. */
  const constEval = (e) => constValue(e, consts, loopVars)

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
        // VER, the spending transaction's version, 4 bytes; DEPTH, how many items the stack holds here
        if ((e.v === 'VER' || e.v === 'DEPTH') && !a.st.includes(e.v)) {
          a.o(e.v === 'VER' ? OP.OP_VER : OP.OP_DEPTH, 0, ['_t']); return
        }
        if (moves && initial.has(e.v) && a.depth(e.v) > 16) deep.set(e.v, (deep.get(e.v) ?? 0) + 1)
        // its last read moves it, unless it lies under the open IF's arms
        if (moves && e.last && a.st.lastIndexOf(e.v) >= floor) { a.roll(e.v, '_t'); return }
        a.pick(e.v, '_t')
        return
      }
      case 'neg': a.num(0); emit(e.e); a.bin(OP.OP_SUB, '_t'); return
      case 'bin': {
        if (e.op === '^') {                                // no power opcode: the one thing worked out here
          const k = constEval(e)
          if (k === undefined) {
            throw new Error('BASIC: ^ is worked out at COMPILE time, and one side of this one is not ' +
              'known until the script runs. Script has no power opcode, so there is nothing to emit - ' +
              'use a FOR whose counter supplies the exponent.')
          }
          if (k > SAFE || k < -SAFE) {
            throw new Error(`BASIC: ${k} is past what this compiler will push as a literal - beyond ` +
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
        // SUBSTR(x, from, length): the bytes of x from `from`, that many
        if (f === 'SUBSTR') {
          need(3); emit(e.a[0]); emit(e.a[1]); emit(e.a[2]); a.o(OP.OP_SUBSTR, 3, ['_t']); return
        }
        // PICK(n): a copy of the item n deep, n worked out as the script runs
        if (f === 'PICK') { need(1); emit(e.a[0]); a.o(OP.OP_PICK, 1, ['_t']); return }
        if (f === 'SPLIT') {
          throw new Error('BASIC: SPLIT gives back TWO values - a left half and a right half - so it ' +
            'needs two names: left, right = SPLIT(bytes, at)')
        }
        throw new Error(`BASIC: no such word - ${f}`)
      }
      // CHECKMULTISIG(sig1, sig2 BY key1, key2, key3): the item it takes and ignores, the signatures and their
      // count, the keys and theirs
      case 'multisig': {
        a.num(0, '_dummy')
        for (const s of e.sigs) emit(s)
        a.num(e.sigs.length, '_m')
        for (const k of e.keys) emit(k)
        a.num(e.keys.length, '_n')
        a.o(OP.OP_CHECKMULTISIG, e.sigs.length + e.keys.length + 3, ['_t'])
        return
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
      else if (s.t === 'dim' || s.t === 'verify' || s.t === 'codesep') continue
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

  // ── `moves`: each value moved where it is read for the last time ──
  /** The names an expression reads, in the order emit() reads them (`^` is worked out here, so reads none). */
  function readsOf(e, out = []) {
    if (!e) return out
    if (e.t === 'var') out.push(e)
    else if (e.t === 'neg') readsOf(e.e, out)
    else if (e.t === 'bin') { if (e.op !== '^') { readsOf(e.l, out); readsOf(e.r, out) } }
    else if (e.t === 'call') e.a.forEach(x => readsOf(x, out))
    else if (e.t === 'multisig') { e.sigs.forEach(x => readsOf(x, out)); e.keys.forEach(x => readsOf(x, out)) }
    return out
  }
  /** Every name statements read or assign. */
  function namesUsed(ss, into) {
    for (const s of ss) {
      if (s.t === 'let') into.add(s.name)
      if (s.t === 'split') { into.add(s.left); into.add(s.right) }
      for (const e of [s.e, s.of, s.at, s.cond]) readsOf(e).forEach(r => into.add(r.v))
      if (s.t === 'if') { namesUsed(s.then, into); namesUsed(s.else, into) }
      if (s.t === 'for') namesUsed(s.body, into)
    }
    return into
  }
  /**
   * Statements read backwards from what is read after them (`after`): a read after which no path reads that value
   * again is marked `last`; an IF is given what is read after it (`after`) and what its arms read before they assign
   * (`into`). In a FOR's body, which runs once a trip, no read is the last, and all it uses is read after it.
   * → what the statements read before they assign
   */
  function live(ss, after, loop) {
    let L = new Set(after)
    const mark = (reads) => {
      const seen = new Set()
      for (let i = reads.length - 1; i >= 0; i--) {
        if (!loop && !seen.has(reads[i].v) && !L.has(reads[i].v)) reads[i].last = true
        seen.add(reads[i].v)
      }
      reads.forEach(r => L.add(r.v))
    }
    for (let k = ss.length - 1; k >= 0; k--) {
      const s = ss[k]
      if (s.t === 'let') { L.delete(s.name); mark(readsOf(s.e)) }
      else if (s.t === 'split') { L.delete(s.left); L.delete(s.right); mark([...readsOf(s.of), ...readsOf(s.at)]) }
      else if (s.t === 'verify') mark(readsOf(s.e))
      else if (s.t === 'if') {
        s.after = new Set(L)
        s.into = new Set([...live(s.then, L, loop), ...live(s.else, L, loop)])
        L = new Set(s.into)
        mark(readsOf(s.cond))
      } else if (s.t === 'for') {
        const used = namesUsed(s.body, new Set())
        live(s.body, new Set([...L, ...used]), true)
        L = new Set([...L, ...used])
      }
    }
    return L
  }

  /** A name assigned anew: its slot before goes (NIP when just below), unless it lies under the open IF's arms. */
  function settle(name) {
    const now = a.st.lastIndexOf(name)
    const old = now > 0 ? a.st.lastIndexOf(name, now - 1) : -1
    if (old < floor) return
    const d = a.st.length - 1 - old
    if (d === 1) { a.raw(op(OP.OP_NIP), 0, []); a.st.splice(old, 1); return }
    a.raw(PN(d), 0, ['_d']); a.raw(op(OP.OP_ROLL), 1, []); a.st.splice(old, 1); a.st.push('_stale')
    a.o(OP.OP_DROP, 1, [])
  }

  /**
   * An IF whose arms end alike without the alt stack. The values it gives (names an arm assigns and that are read
   * after it) whose slots are free and which an arm reads first come up, in their order, before the condition; what
   * lies under them then stays where it is in both arms, the floor. Each arm ends with the values it gives above the
   * floor, those in that order, then the rest (`arrange`).
   */
  function branch(s) {
    const names = new Set()
    assignedBy(s.then, names); assignedBy(s.else, names)
    // given a value before: its slot may be gone, moved where it was last read, when no arm reads it before assigning
    for (const n of names) {
      if (!a.st.includes(n) && !initial.has(n) && !assigned.includes(n)) {
        throw new Error(`BASIC: ${n} is assigned inside an IF but does not exist before it - ` +
          'give it a value first, or both arms have nothing to agree about')
      }
    }
    const at = (n) => a.st.lastIndexOf(n)
    // a name `hot` lists that this IF reads, and does not assign, brought up, where it is free to move
    const reads = hot.length ? namesUsed([s], new Set()) : null
    for (const n of hot) {
      if (!raised.has(n) && reads.has(n) && !names.has(n) && at(n) >= floor) { a.roll(n, n); raised.add(n) }
    }
    const given = [...names].filter(n => s.after.has(n))
    const up = given.filter(n => at(n) >= floor && s.into.has(n)).sort((x, y) => at(x) - at(y))
    let j = up.length
    while (j > 0 && !up.slice(0, j).every((n, t) => a.st[a.st.length - j + t] === n)) j--
    for (const n of up.slice(j)) a.roll(n, n)
    emit(s.cond)
    a.o(OP.OP_IF, 1, [])
    const entry = a.st.slice(), outer = floor
    floor = a.st.length - up.length
    const ends = [...up, ...given.filter(n => !up.includes(n))]
    run(s.then)
    arrange(ends)
    a.raw(op(OP.OP_ELSE), 0, [])
    const thenEnd = a.st.slice()
    a.st = entry.slice()
    run(s.else)
    arrange(ends)
    a.raw(op(OP.OP_ENDIF), 0, [])
    if (thenEnd.join('\n') !== a.st.join('\n')) {
      throw new Error('BASIC: an IF\'s arms end with different stacks - a fault in this compiler\n  if  : ' +
        thenEnd.join(',') + '\n  else: ' + a.st.join(','))
    }
    floor = outer
    for (const n of names) if (!assigned.includes(n)) assigned.push(n)
  }
  /**
   * An arm's end: above the floor, the values `ends` names in that order, each moved there, or copied from under the
   * floor where this arm did not assign it; whatever else is above the floor dropped first, the shallowest first.
   */
  function arrange(ends) {
    const kept = (i) => ends.includes(a.st[i]) && a.st.lastIndexOf(a.st[i]) === i
    for (;;) {
      let i = a.st.length - 1
      while (i >= floor && kept(i)) i--
      if (i < floor) break
      const d = a.st.length - 1 - i
      if (d === 0 && i - 1 >= floor && !kept(i - 1)) a.o(OP.OP_2DROP, 2, [])
      else if (d === 0) a.o(OP.OP_DROP, 1, [])
      else if (d === 1) { a.raw(op(OP.OP_NIP), 0, []); a.st.splice(i, 1) }
      else { a.raw(PN(d), 0, ['_d']); a.raw(op(OP.OP_ROLL), 1, []); a.st.splice(i, 1); a.st.push('_dead'); a.o(OP.OP_DROP, 1, []) }
    }
    let p = 0
    while (p < ends.length && a.st[floor + p] === ends[p]) p++
    for (const n of ends.slice(p)) {
      if (a.st.lastIndexOf(n) >= floor) a.roll(n, n)
      else a.pick(n, n)
    }
  }

  function run(ss) {
    for (const s of ss) {
      if (s.t === 'let') {
        if (Object.prototype.hasOwnProperty.call(consts, s.name)) {
          throw new Error(`BASIC: ${s.name} is a compile-time constant and cannot be assigned`)
        }
        if (loopVars.has(s.name)) {
          throw new Error(`BASIC: ${s.name} is a FOR counter - it is a constant inside the loop body, ` +
            'because the loop is laid down at compile time and there is nothing left to increment')
        }
        emit(s.e)
        a.rename(s.name)
        if (moves) settle(s.name); else coalesce(s.name)
        if (!assigned.includes(s.name)) assigned.push(s.name)
        continue
      }
      if (s.t === 'verify') { emit(s.e); a.o(OP.OP_VERIFY, 1, []); continue }
      if (s.t === 'codesep') { a.raw(op(OP.OP_CODESEPARATOR), 0, []); continue }
      if (s.t === 'split') {
        emit(s.of); emit(s.at)
        a.o(OP.OP_SPLIT, 2, [s.left, s.right])
        if (moves) { settle(s.left); settle(s.right) } else { coalesce(s.left); coalesce(s.right) }
        for (const n of [s.left, s.right]) if (!assigned.includes(n)) assigned.push(n)
        continue
      }
      if (s.t === 'for') { unrollFor(s); continue }
      if (s.t === 'dim') {
        throw new Error('BASIC: every DIM must come before the first statement that runs - the layout is ' +
          'fixed before anything can read it, because the offsets it sets are baked into the script')
      }
      if (moves && s.t === 'if') { branch(s); continue }
      // the branch: both arms return the union of what either assigns, in one order, so the stack agrees after
      const names = new Set()
      assignedBy(s.then, names); assignedBy(s.else, names)
      const list = [...names]
      for (const n of list) {
        if (!a.st.includes(n)) {
          throw new Error(`BASIC: ${n} is assigned inside an IF but does not exist before it - ` +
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
    if (loopVars.has(s.name)) throw new Error(`BASIC: ${what} is already open - a nested loop needs its own counter`)
    const clash = Object.prototype.hasOwnProperty.call(consts, s.name) ? 'constant'
      : a.st.includes(s.name) ? 'variable' : ''
    if (clash) {
      throw new Error(`BASIC: ${what} would shadow the ${clash} ${s.name} that already exists - a counter ` +
        'quietly hiding a real value is how a name comes to read the wrong thing. Pick another letter.')
    }
    const bound = (e, which) => {
      const v = constEval(e)
      if (v === undefined) {
        throw new Error(`BASIC: ${what} - the ${which} has to be known at COMPILE time. Script has no ` +
          'runtime loop, so the body is laid down trip by trip and the count must be a number now, not ' +
          'a value that will only exist while the script runs.')
      }
      return v
    }
    const from = bound(s.from, 'start'), to = bound(s.to, 'end')
    const step = s.step ? bound(s.step, 'STEP') : 1n
    if (step === 0n) throw new Error(`BASIC: ${what} STEP 0 - a counter that never advances has no trip count`)

    const inner = new Set()
    assignedBy(s.body, inner)
    if (inner.has(s.name)) {
      throw new Error(`BASIC: ${s.name} is the ${what} counter and the loop is unrolled, so inside the ` +
        'body it is a constant. Assigning it would change nothing at all - use another variable.')
    }

    const span = to - from
    const trips = (step > 0n ? span >= 0n : span <= 0n) ? span / step + 1n : 0n
    if (trips > BigInt(maxOps)) {
      throw new Error(`BASIC: ${what} unrolls ${trips} times, past the fuse of ${maxOps}. Script grows ` +
        'linearly with the work - raise env.maxOps only once you have priced what comes out.')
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
  return { assigned, unrolled, deep }
}

/**
 * The target a program names by its first line: `VERSION SV 1` for a jetmora thread, nothing for BSV mainnet. A line
 * number before it is dropped, as before any statement. → { target: 'thread', used: tokens it took } or null
 */
function versionLine(tokens) {
  let i = 0
  while (tokens[i]?.k === 'eol') i++
  if (tokens[i]?.k === 'num' && tokens[i + 1]?.k === 'name' && tokens[i + 1].v.toUpperCase() === 'VERSION') i++
  const [v, f, r, end] = tokens.slice(i, i + 4)
  if (!(v?.k === 'name' && v.v.toUpperCase() === 'VERSION' && f?.k === 'name')) return null
  if (!/^[A-Z0-9]{2}$/.test(f.v) || r?.k !== 'num' || !Number.isInteger(r.n) || (end && end.k !== 'eol')) {
    throw new Error('BASIC: VERSION names an instruction set and its revision: VERSION SV 1')
  }
  if (f.v !== 'SV' || r.n !== 1) {
    throw new Error(`BASIC: VERSION ${f.v} ${r.n}: this compiler writes Bitcoin Script, for BSV mainnet (no VERSION line) ` +
      'or for a jetmora thread (VERSION SV 1)')
  }
  return { target: 'thread', used: i + 3 }
}

/** A program's statements, and its target: 'thread' when its first line is VERSION SV 1, else 'mainnet'. */
function parseSource(src, cov = false) {
  const tokens = lex(src)
  const version = versionLine(tokens)
  const p = new Parser(version ? tokens.slice(version.used) : tokens, cov)
  const prog = parseStmts(p, [])
  if (!p.atEnd()) throw new Error(`BASIC: stopped making sense at ${p.peek()?.v}`)
  return { prog, target: version ? version.target : 'mainnet' }
}
const parseProgram = (src, cov = false) => parseSource(src, cov).prog

/**
 * Compile a program against a stack that already exists.
 * env: { stack?: names bottom first, consts?: { name: number }, maxOps?: the unroll fuse (500,000) }
 * The program's INPUT lines, first, name what the unlocking script pushes, below `env.stack`; its OP and PUSH lines,
 * last, are written as they are, after which nothing knows where its variables are (`stack` is then null).
 * → { ops: chunks, stack, assigned, unrolled, target }; `toBytes(ops)` is the script. For a jetmora thread (VERSION
 * SV 1) the ops start with the declaration's chunks, which the thread's judge steps over.
 */
export function compileBasic(src, env = {}) {
  const { prog, target } = parseSource(src)
  if (prog.some(s => s.t === 'dim')) {
    throw new Error('BASIC: DIM declares a state LAYOUT inside a covenant\'s own script, which needs ' +
      'the field offset and the peel and rebuild around it - compile it with compileState, not compileBasic')
  }
  const inputs = []
  let k = 0
  for (; k < prog.length && prog[k].t === 'input'; k++) inputs.push(...prog[k].items)
  const tailFrom = prog.findIndex((s) => s.t === 'op' || s.t === 'push')
  const body = prog.slice(k, tailFrom < 0 ? prog.length : tailFrom)
  const tail = tailFrom < 0 ? [] : prog.slice(tailFrom)
  if (body.some((s) => s.t === 'input')) throw new Error('BASIC: every INPUT comes before the first statement that runs')
  if (tail.some((s) => s.t !== 'op' && s.t !== 'push')) {
    throw new Error('BASIC: after an OP or PUSH line only OP and PUSH lines may follow: the compiler no longer knows ' +
      'where its variables are')
  }
  const names = inputs.map((i) => i.name)
  if (new Set(names).size !== names.length) throw new Error('BASIC: an INPUT named twice')
  // what a typed INPUT says is checked, as a covenant's: a width of bytes, a number of at most so many
  const V = (v) => ({ t: 'var', v }), N = (v) => ({ t: 'num', v }), C = (f, ...x) => ({ t: 'call', f, a: x })
  const pre = []
  for (const i of inputs) {
    if (i.bytes) { if (i.width !== null) pre.push({ t: 'verify', e: { t: 'bin', op: '=', l: C('SIZE', V(i.name)), r: N(i.width) } }); continue }
    pre.push({ t: 'verify', e: { t: 'bin', op: '<=', l: C('SIZE', V(i.name)), r: N(i.width) } })
    pre.push({ t: 'let', name: i.name, e: C('BIN2NUM', V(i.name)) })
  }
  const a = new Asm([...names, ...(env.stack ?? [])])
  const r = emitProgram([...pre, ...body], a, env.consts ?? {}, env.maxOps ?? 500_000)
  const written = tail.map((s) => {
    if (s.t === 'op') return op(s.code)
    if (s.e.t === 'bytes') return pushData(s.e.d)
    const v = s.e.t === 'num' ? s.e.v : s.e.t === 'neg' && s.e.e.t === 'num' ? -s.e.e.v : NaN
    if (!Number.isInteger(v)) throw new Error('BASIC: PUSH takes a number or &H bytes, as it is')
    return v === -1 ? op(OP.OP_1NEGATE) : v >= 1 && v <= 16 ? op(OP.OP_1 + v - 1) : PN(v)
  })
  const head = target === 'thread' ? DECLARATION_CHUNKS : []
  return { ops: [...head, ...smaller(a.ops), ...written], stack: tail.length ? null : a.st, assigned: r.assigned, unrolled: r.unrolled, target }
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
      if (!Array.isArray(v)) throw new Error(`BASIC: ${f.name} is a $ field - it wants ${f.width} raw bytes`)
      if (v.length !== f.width) throw new Error(`BASIC: ${f.name} is ${v.length} bytes, but DIM says ${f.width}`)
      return pushBytes(v)
    }
    if (typeof v !== 'number' || !Number.isInteger(v)) throw new Error(`BASIC: ${f.name} wants a whole number`)
    if (Math.abs(v) > fieldMax(f.width)) {
      throw new Error(`BASIC: ${f.name} = ${v} does not fit in ${f.width} bytes (max ±${fieldMax(f.width)}) - ` +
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
  const { prog, target } = parseSource(src)
  if (target === 'thread') {
    throw new Error('BASIC: compileState compiles a part of a script, and VERSION names the whole: compile the program with ' +
      'compileBasic or compileCovenant')
  }
  const layout = []
  const body = []
  let running = false
  for (const s of prog) {
    if (s.t !== 'dim') { running = true; body.push(s); continue }
    if (running) {
      throw new Error('BASIC: every DIM must come before the first statement that runs - the layout is ' +
        'fixed before anything can read it')
    }
    for (const f of s.fields) {
      if (f.name === 'PRE' || f.name === 'SUF') {
        throw new Error(`BASIC: PRE and SUF are the script either side of the fields - ${f.name} is taken`)
      }
      if (layout.some(g => g.name === f.name)) throw new Error(`BASIC: ${f.name} is DIMmed twice`)
      layout.push(f)
    }
  }
  if (!layout.length) throw new Error('BASIC: compileState needs at least one DIM - that is what it compiles')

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
    if (r.assigned.includes(n)) throw new Error(`BASIC: ${n} is the script itself - assigning it would ` +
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

  // the body in fewer bytes; the peel and the rebuild as 1.1 beta writes them
  const rebuild = a.ops.slice(peel.length + bodyOps.length)
  const code = smaller(bodyOps)
  return {
    layout, peel, body: code, rebuild,
    ops: [...peel, ...code, ...rebuild], stack: a.st, assigned: r.assigned, unrolled: r.unrolled,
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
//   the program  its INPUTs checked and bound, then its statements, each value moved where it is read for the last
//                time, an IF's arms ending alike without the alt stack (emitProgram's `moves`)
//   the bind     HASH256 of the outputs it stated, then the spender's own, against the outputs' hash: that result on
//                top, ending the script, the items under it left (a version 2 spend may leave any)
//
// The words (statements only in a covenant, so 1.0's programs read as they did):
//   INPUT key$33, n%2, data$         what every spend pushes, in this order: `$33` exactly 33 bytes, `$` any length,
//                                    `%2` a number of at most 2 bytes (`%` at most 8), read as BIN2NUM reads it
//   OUTPUT n = THIS [WITH f = v, …] [HOLDING amount]
//                                    output n is this script, its fields as they stand but f = v, holding the
//                                    satoshis of the output spent, or amount; a $ field's v checked for its width
//                                    where that width is not sure (widthsAt)
//   OUTPUT n = PAY amount TO key     output n pays amount satoshis to key's address, key a public key (P2PKH)
//   SIGNED BY key                    the spend carries a signature by key: one signature, whichever key asks
//   NOT BEFORE t                     the lock time is at least t and of t's kind (below 500,000,000 a block
//                                    height, from there a time), and the sequence is not final
//   NOT FINAL                        the sequence is not final, so the network holds the spend to its lock time
//   LOCKTIME                         the spend's lock time, a number: the network's to hold where NOT FINAL is
//   TXID                             the transaction the spent output sits in, as its bytes run in the outpoint
//   ELSE IF c THEN                   at the end of its line, goes on a block IF's chain; one END IF closes the chain
//
// Outputs are numbered from 0 on each path through the program; the spender's own outputs follow them. A spend
// pushes, bottom first: the signature (when the program says SIGNED BY), each INPUT, the spender's outputs
// serialized, and the preimage, made with SIGHASH_ALL | FORKID, of a digest the frame signs (`digestFits`).
//
// For a jetmora thread (VERSION SV 1), a tick pushes the same, the preimage its judge builds (spec §3, the BIP143
// layout, type 0x01), and a signature carries the type byte 0x01. Two words read what a thread has:
//   NOT BEFORE t                     the tick index, nSequence read as an unsigned number, is at least t
//   OUTPUT n = PAY amount TO key     output n has the value amount, locked to key by an SV pay-to-key-hash lock
// LOCKTIME and NOT FINAL are refused there: a tick's lock time is 0, and its sequence its index.
//
// Each word compiles to the program it stands for, in 1.0's words, and the stack model places it. Their Script
// is that of hand-written covenants: BRC-226's replicate (THIS WITH, PAY) and transfer (SIGNED BY), grafverse's
// basicCovenant.ts (the bind) and oxoSeatFrame.ts (the lock time widened to five bytes, the sequence compared as
// bytes, as a number `ffffffff` would read as less than `fffffffe`).

/**
 * OP_PUSH_TX's keys: k = 1, so r is G's x, and a = 1/r (mod n), so s = k⁻¹(z + r·a) is z + 1. Q = a·G, the key the frame
 * checks against; rDer, r as DER writes it.
 */
const PUSHTX = Object.freeze({
  Q: '038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218',
  rDer: '022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
})
/** The sighash type the frame's signature carries, and so the preimage a spend pushes. */
export const COVENANT_SCOPE = 0x41
/** The same on a jetmora thread: SIGHASH_ALL, whose one algorithm there is BIP143's layout (spec §3.0a). */
export const THREAD_SCOPE = 0x01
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
 * The preimage on top is the spend's own, or the spend fails; it stays on top. The script writes the signature (r, s),
 * s = z + 1 for z = HASH256(preimage) (PUSHTX), and checks it against Q. Its type byte is the scope: BSV's 0x41, or a
 * thread's 0x01.
 *   BSV mainnet (0x41): s is the digest's bytes with OP_1ADD on the last, so CHECKSIG takes it only for a digest
 *     `digestFits` takes: DER wants s's first byte 01 to 7f, or 00 before one from 80, and 1ADD on one byte gives the
 *     next byte only up to 7e.
 *   a thread (0x01): z read as a number, 1 added, and s written back in DER's shortest form: any digest.
 */
function pushTxVerifyOps(scope = COVENANT_SCOPE) {
  const c = Object.fromEntries(Object.entries(PUSHTX).map(([k, v]) => [k, hexBytes(v)]))
  if (scope !== THREAD_SCOPE) {
    return [
      pushData([0x30, 0x44, ...c.rDer, 0x02, 0x20]), op(OP.OP_OVER), op(OP.OP_HASH256),
      p1(31), op(OP.OP_SPLIT), op(OP.OP_1ADD), op(OP.OP_CAT), op(OP.OP_CAT),
      p1(scope), op(OP.OP_CAT), pushData(c.Q), op(OP.OP_CHECKSIGVERIFY),
    ]
  }
  return [
    op(OP.OP_DUP),
    op(OP.OP_HASH256), ...reverseOps(32), p1(0x00), op(OP.OP_CAT), op(OP.OP_BIN2NUM), op(OP.OP_1ADD),
    op(OP.OP_SIZE), p1(33), op(OP.OP_SWAP), op(OP.OP_SUB), op(OP.OP_TOALTSTACK),
    p1(33), op(OP.OP_NUM2BIN), ...reverseOps(33),
    op(OP.OP_FROMALTSTACK), op(OP.OP_SPLIT), op(OP.OP_NIP),
    op(OP.OP_SIZE), op(OP.OP_SWAP), op(OP.OP_CAT),
    p1(0x02), op(OP.OP_SWAP), op(OP.OP_CAT),
    pushData(c.rDer), op(OP.OP_SWAP), op(OP.OP_CAT),
    op(OP.OP_SIZE), op(OP.OP_SWAP), op(OP.OP_CAT),
    p1(0x30), op(OP.OP_SWAP), op(OP.OP_CAT),
    p1(scope), op(OP.OP_CAT),
    pushData(c.Q), op(OP.OP_CHECKSIGVERIFY),
  ]
}

/**
 * Whether the frame signs a spend whose digest, HASH256 of the preimage it pushes, is `digest`: on BSV mainnet its first
 * byte 01 to 7f, or 00 before one from 80, and its last 00 to 7e; on a thread (scope 0x01), any.
 */
export const digestFits = (digest, scope = COVENANT_SCOPE) => scope === THREAD_SCOPE || (digest[31] <= 0x7e &&
  ((digest[0] >= 0x01 && digest[0] <= 0x7f) || (digest[0] === 0x00 && digest[1] >= 0x80)))

/**
 * The preimage on top, read in one pass and gone: what `need` asks for, from BIP143's places. The outpoint's txid is
 * at 68 and the script code (_sc, its varint first) at 104; the last 52 bytes are the value (_v8), the sequence
 * (_seq, or on a thread _tick, the tick index), hashOutputs (_ho, always), the lock time (_lock) and the type. The
 * lock time and the tick index are widened with a zero byte, so a number past 2^31 reads as itself. `order`: 'walk',
 * the fewest bytes, each in the place's order; 'used', a few more, the txid deepest and then hashOutputs, the lock
 * time, the sequence, the value and the script code on top, as a program reads them most.
 * → { ops, names: what it leaves, deepest first }
 */
function preimageReads(need, thread = false, order = 'walk') {
  const ops = [], names = []
  const num = (n) => ops.push(n >= 1 && n <= 16 ? op(OP.OP_1 + n - 1) : PN(n))
  const o = (...cs) => cs.forEach(c => ops.push(op(c)))
  const seqName = thread && need.tick ? '_tick' : need.seq ? '_seq' : null
  if (order === 'used') {
    if (need.txid) { o(OP.OP_DUP); num(68); num(32); o(OP.OP_SUBSTR, OP.OP_SWAP); names.push('TXID') }
    if (need.sc) { o(OP.OP_SIZE); num(52); o(OP.OP_SUB, OP.OP_SPLIT); names.push('_front') } else { num(52); o(OP.OP_RIGHT) }
    // the last 52: the value and sequence (12 bytes), hashOutputs, the lock time
    if (need.v8 || seqName) { num(12); o(OP.OP_SPLIT); names.push('_vs') }
    if (need.lock) { num(32); o(OP.OP_SPLIT); names.push('_ho'); num(4); o(OP.OP_LEFT); ops.push(p1(0x00)); o(OP.OP_CAT); names.push('_lock') }
    else if (need.v8 || seqName) { num(32); o(OP.OP_LEFT); names.push('_ho') }
    else { num(12); num(32); o(OP.OP_SUBSTR); names.push('_ho') }
    if (need.v8 || seqName) {
      o(need.lock ? OP.OP_ROT : OP.OP_SWAP)
      names.splice(names.indexOf('_vs'), 1)
      if (need.v8 && seqName) {
        num(8); o(OP.OP_SPLIT)
        if (seqName === '_tick') { ops.push(p1(0x00)); o(OP.OP_CAT) }
        o(OP.OP_SWAP); names.push(seqName, '_v8')
      } else if (need.v8) { num(8); o(OP.OP_LEFT); names.push('_v8') }
      else { num(4); o(OP.OP_RIGHT); if (seqName === '_tick') { ops.push(p1(0x00)); o(OP.OP_CAT) } names.push(seqName) }
    }
    if (need.sc) {
      const d = names.length - 1 - names.indexOf('_front')
      if (d === 1) o(OP.OP_SWAP); else if (d === 2) o(OP.OP_ROT); else if (d > 2) { num(d); o(OP.OP_ROLL) }
      num(104); o(OP.OP_SPLIT, OP.OP_NIP)
      names.splice(names.indexOf('_front'), 1)
      names.push('_sc')
    }
    return { ops, names }
  }
  const tail = [...(need.v8 ? [['_v8', 0, 8]] : []), ...(seqName ? [[seqName, 8, 4]] : []), ['_ho', 12, 32], ...(need.lock ? [['_lock', 44, 4]] : [])]
  if (need.sc) {
    num(104); o(OP.OP_SPLIT)
    if (need.txid) names.push('_head'); else o(OP.OP_NIP)
    o(OP.OP_SIZE); num(52); o(OP.OP_SUB, OP.OP_SPLIT)
    names.push('_sc')
  } else {
    if (need.txid) { o(OP.OP_DUP); num(68); num(32); o(OP.OP_SUBSTR, OP.OP_SWAP); names.push('TXID') }
    num(52); o(OP.OP_RIGHT)
  }
  let pos = 0
  tail.forEach(([name, at, w], k) => {
    const widen = name === '_lock' || name === '_tick'
    if (k === tail.length - 1) {
      if (at > pos) { num(at - pos); num(w); o(OP.OP_SUBSTR) } else { num(w); o(OP.OP_LEFT) }
      if (widen) { ops.push(p1(0x00)); o(OP.OP_CAT) }
    } else {
      if (at > pos) { num(at - pos); o(OP.OP_SPLIT, OP.OP_NIP) }
      num(w); o(OP.OP_SPLIT)
      if (widen) { o(OP.OP_SWAP); ops.push(p1(0x00)); o(OP.OP_CAT, OP.OP_SWAP) }
      pos = at + w
    }
    names.push(name)
  })
  if (need.sc && need.txid) {
    // the first 104 bytes, under the script code and the last 52's fields: the txid at 68
    const d = names.length - 1 - names.indexOf('_head')
    if (d === 1) o(OP.OP_SWAP); else if (d === 2) o(OP.OP_ROT); else { num(d); o(OP.OP_ROLL) }
    num(68); num(32); o(OP.OP_SUBSTR)
    names.splice(names.indexOf('_head'), 1)
    names.push('TXID')
  }
  return { ops, names }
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
  if (t.k === 'kw' && t.v === 'NOT' && w(next) === 'FINAL') { p.next(); p.next(); return { t: 'notfinal' } }
  return null
}

/** `OP ROLL`: an opcode by its name. Never a NOP (relay policy refuses a script that runs one), nor a push (PUSH). */
function opStmt(p) {
  const a = p.next(), b = p.peek()
  // a name that begins with a digit, 2DUP or 1ADD, comes as a number and a name
  const name = (a.k === 'num' && b?.k === 'name' ? (p.next(), `${a.v}${b.v}`) : String(a.v)).toUpperCase()
  const code = OP[`OP_${name}`]
  if (code === undefined) throw new Error(`BASIC: OP ${name}: no opcode BSV runs has that name`)
  if ([OP.OP_NOP1, OP.OP_CHECKLOCKTIMEVERIFY, OP.OP_CHECKSEQUENCEVERIFY, OP.OP_NOP9, OP.OP_NOP10].includes(code)) {
    throw new Error(`BASIC: OP ${name}: relay policy refuses a script that runs it, so this compiler never writes it`)
  }
  if (code >= OP.OP_PUSHDATA1 && code <= OP.OP_PUSHDATA4) throw new Error(`BASIC: OP ${name}: a push is written PUSH and its value`)
  return { t: 'op', code }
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

/** `OUTPUT n = THIS [WITH f = v, …] [HOLDING amount]` or `OUTPUT n = PAY amount TO key`. */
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
    let holding = null
    if (p.peek()?.k === 'name' && p.peek().v.toUpperCase() === 'HOLDING') { p.next(); holding = p.expr() }
    return { t: 'output', n, kind: 'this', withs, ...(holding ? { holding } : {}) }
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
 * must supply: the signature, the lock time and sequence (a thread's tick index), TXID.
 */
/**
 * Roughly the bytes an expression compiles to, for choosing between two ways to write the same output: a name is a
 * PICK and its depth, a number or bytes their push, a word its opcode after what it takes.
 */
const roughCost = (e) => e.t === 'var' ? 2
  : e.t === 'num' ? (Number.isInteger(e.v) && e.v >= -1 && e.v <= 16 ? 1 : snum(Math.round(e.v)).length + 1)
  : e.t === 'bytes' ? (e.d.length === 1 && e.d[0] >= 1 && e.d[0] <= 16 ? 1 : e.d.length + 1)
  : e.t === 'call' ? e.a.reduce((n, x) => n + roughCost(x), e.f === 'SIZE' ? 2 : 1)
  : e.t === 'bin' ? roughCost(e.l) + roughCost(e.r) + 1 : e.t === 'neg' ? roughCost(e.e) + 2 : 2

/** Words whose arguments are all numbers; BIN2NUM takes either; the rest read bytes (NUM2BIN's two are numbers). */
const READS_NUMBERS = new Set(['ABS', 'NOT', 'NEGATE', 'ISTRUE', 'MIN', 'MAX', 'MOD', 'WITHIN', 'LSHIFTNUM', 'RSHIFTNUM', 'FMUL', 'FDIV', 'PICK', 'NUM2BIN'])
/**
 * A covenant's statements, each expression in them seen with how what it gives is read: 'number', 'bytes', or
 * 'either' (as true or false, or by BIN2NUM). `f(e, as)` gives what stands in e's place, or undefined to go on inside
 * it; `withAs(field)`, how THIS WITH reads the value it puts in a field. The reader shares it, so the two agree.
 */
export function mapReadings(body, withAs, f) {
  const fix = (e, as) => {
    if (!e || typeof e !== 'object') return e
    const r = f(e, as)
    if (r !== undefined) return r
    if (e.t === 'bin') return { ...e, l: fix(e.l, 'number'), r: fix(e.r, 'number') }
    if (e.t === 'neg') return { ...e, e: fix(e.e, 'number') }
    if (e.t === 'multisig') return { ...e, sigs: e.sigs.map(x => fix(x, 'bytes')), keys: e.keys.map(x => fix(x, 'bytes')) }
    if (e.t !== 'call') return e
    const as2 = READS_NUMBERS.has(e.f) ? ['number'] : e.f === 'BIN2NUM' ? ['either']
      : e.f === 'LEFT' || e.f === 'RIGHT' || e.f === 'LSHIFT' || e.f === 'RSHIFT' ? ['bytes', 'number']
        : e.f === 'SUBSTR' ? ['bytes', 'number', 'number'] : ['bytes']
    return { ...e, a: e.a.map((x, i) => fix(x, as2[Math.min(i, as2.length - 1)])) }
  }
  const stmt = (s) => {
    switch (s.t) {
      case 'let': return { ...s, e: fix(s.e, 'bytes') }
      case 'verify': return { ...s, e: fix(s.e, 'either') }
      case 'if': return { ...s, cond: fix(s.cond, 'either'), then: s.then.map(stmt), else: s.else.map(stmt) }
      case 'for': return { ...s, body: s.body.map(stmt) }
      case 'split': return { ...s, of: fix(s.of, 'bytes'), at: fix(s.at, 'number') }
      case 'output': return s.kind === 'pay' ? { ...s, amount: fix(s.amount, 'number'), key: fix(s.key, 'bytes') }
        : { ...s, withs: s.withs.map(w => ({ ...w, e: fix(w.e, withAs(w.name)) })), ...(s.holding ? { holding: fix(s.holding, 'number') } : {}) }
      case 'signed': return { ...s, key: fix(s.key, 'bytes') }
      case 'notbefore': return { ...s, e: fix(s.e, 'number') }
      case 'push': return { ...s, e: fix(s.e, 'bytes') }
      default: return s
    }
  }
  return body.map(stmt)
}

/** Script's number encoding read back: sign-magnitude, little-endian, any length. */
function numberOf(d) {
  if (!d.length) return 0
  let x = 0
  for (let i = d.length - 1; i >= 0; i--) x = x * 256 + (i === d.length - 1 ? d[i] & 0x7f : d[i])
  return (d[d.length - 1] & 0x80) ? -x : x
}

const HASHED = new Map([['SHA256', 32], ['HASH256', 32], ['HASH160', 20], ['RIPEMD160', 20], ['SHA1', 20]])
const KEEPS_WIDTH = new Map([['INVERT', 1], ['LSHIFT', 2], ['RSHIFT', 2]])
const SAME_SIZE = new Set(['BITAND', 'BITOR', 'BITXOR'])

/**
 * The width in bytes each value of a covenant's program is sure to have, followed as the program runs: `at.get(s)(e)`
 * is e's width where statement s begins, or null where it may vary, for each statement `want(s)` names. A name has
 * the width of the value it was last given; after an IF, the one both arms leave it, else none; a FOR is followed
 * trip by trip, its counter that trip's number. `start`: the names the program begins with, each { w: its width, or
 * null }. A value's width: a push's, its bytes; a hash's, 32 or 20; NUM2BIN, LEFT, RIGHT and SUBSTR to a length known
 * as the program compiles, that length (they fail at any other); CAT, its two together; BITAND, BITOR and BITXOR
 * (which fail unless both sides are one size), INVERT, LSHIFT and RSHIFT, their bytes'. The reader shares it, so a
 * reading is sure of the widths its program was.
 */
export function widthsAt(body, start, consts = {}, want = () => true, maxOps = 500_000) {
  const at = new Map()
  const isConst = (k) => Object.prototype.hasOwnProperty.call(consts, k)
  let trips = 0
  // names: each name's { w: width or null, n: the number it is as the program compiles, or undefined }
  const sure = (names, counters) => {
    const number = (e) => {
      if (!e) return undefined
      if (e.t === 'num') return Math.round(e.v)
      if (e.t === 'bytes') return numberOf(e.d)
      if (e.t !== 'var') return undefined
      if (counters.has(e.v)) return Number(counters.get(e.v))
      return isConst(e.v) ? Math.round(consts[e.v]) : names.get(e.v)?.n
    }
    const length = (e) => { const n = number(e); return Number.isInteger(n) && n >= 0 ? n : null }
    const width = (e) => {
      if (!e) return null
      if (e.t === 'bytes') return e.d.length
      if (e.t === 'num') return snum(Math.round(e.v)).length
      if (e.t === 'var') return counters.has(e.v) || isConst(e.v) ? snum(number(e)).length : names.get(e.v)?.w ?? null
      if (e.t !== 'call') return null
      const [x, y, z] = e.a
      if (HASHED.has(e.f) && e.a.length === 1) return HASHED.get(e.f)
      if ((e.f === 'NUM2BIN' || e.f === 'LEFT' || e.f === 'RIGHT') && e.a.length === 2) return length(y)
      if (e.f === 'SUBSTR' && e.a.length === 3) return length(z)
      if (e.f === 'CAT' && e.a.length === 2) { const l = width(x), r = width(y); return l === null || r === null ? null : l + r }
      if (SAME_SIZE.has(e.f) && e.a.length === 2) return width(x) ?? width(y)
      if (KEEPS_WIDTH.get(e.f) === e.a.length) return width(x)
      return null
    }
    return { width, number, length }
  }
  const setIn = (ss, into = new Set()) => {
    for (const s of ss) {
      if (s.t === 'let') into.add(s.name)
      else if (s.t === 'split') { into.add(s.left); into.add(s.right) }
      else if (s.t === 'if') { setIn(s.then, into); setIn(s.else, into) }
      else if (s.t === 'for') setIn(s.body, into)
    }
    return into
  }
  const walk = (ss, names, counters) => {
    for (const s of ss) {
      if (want(s)) at.set(s, sure(new Map(names), new Map(counters)).width)
      const { width, number, length } = sure(names, counters)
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
        const bound = (e) => { try { return constValue(e, consts, counters) } catch { return undefined } }
        const from = bound(s.from), to = bound(s.to), step = s.step ? bound(s.step) : 1n
        const laid = from === undefined || to === undefined || step === undefined || step === 0n ? null
          : (step > 0n ? to >= from : to <= from) ? (to - from) / step + 1n : 0n
        // a loop the compiler refuses, or too long to follow: what it sets is not sure
        if (laid === null || laid + BigInt(trips) > BigInt(maxOps)) {
          for (const n of setIn(s.body)) names.set(n, { w: null, n: undefined })
          continue
        }
        trips += Number(laid)
        for (let i = from; step > 0n ? i <= to : i >= to; i += step) { counters.set(s.name, i); walk(s.body, names, counters) }
        counters.delete(s.name)
      }
    }
  }
  walk(body, new Map([...start].map(([k, v]) => [k, { w: v.w ?? null, n: undefined }])), new Map())
  return at
}

/**
 * A covenant's program with each % field and number INPUT read where it is pushed: a number in any form, which every
 * word that reads a number takes. Where a word reads its bytes (CAT, SAMEBYTES, a hash, …), or a name keeps it,
 * BIN2NUM gives it the number's own form, as it was read before 1.4 beta. `numeric`: their names.
 */
function rawFieldsRead(body, numeric) {
  return mapReadings(body, (name) => numeric.has(name) ? 'number' : 'bytes',
    (e, as) => e.t === 'var' && numeric.has(e.v) && as === 'bytes' ? { t: 'call', f: 'BIN2NUM', a: [e] } : undefined)
}

/**
 * The covenant's words written out (`mode`, how THIS writes the script code's runs: 'best', 'slices' or 'fields';
 * `widths`, widthsAt's for each OUTPUT).
 */
function lowerCovenant(body, layout, target = 'mainnet', fieldOffset = 1, scLength = 0, mode = 'best', widths = new Map()) {
  const V = (v) => ({ t: 'var', v }), N = (v) => ({ t: 'num', v }), B = (d) => ({ t: 'bytes', d })
  const C = (f, ...a) => ({ t: 'call', f, a })
  const bin = (o, l, r) => ({ t: 'bin', op: o, l, r })
  const verify = (e) => ({ t: 'verify', e })
  const need = { sig: false, lock: false, seq: false, tick: false, txid: false, sc: false, v8: false }
  const thread = target === 'thread'
  const fields = new Map(layout.map(f => [f.name, f]))

  // a $ field's new value, and one the program assigns, is checked for its width wherever an output carries it, but
  // where that width is sure (widthsAt)
  const assigned = new Set()
  const scan = (ss) => ss.forEach(s => {
    if (s.t === 'let') assigned.add(s.name)
    else if (s.t === 'split') { assigned.add(s.left); assigned.add(s.right) }
    else if (s.t === 'for') scan(s.body)
    else if (s.t === 'if') { scan(s.then); scan(s.else) }
  })
  scan(body)
  for (const n of ['PRE', 'SUF', 'TXID', 'LOCKTIME']) {
    if (assigned.has(n)) throw new Error(`BASIC: ${n} is the covenant's own, and cannot be assigned`)
  }

  const exprs = (s) => s.t === 'let' ? [s.e] : s.t === 'verify' ? [s.e] : s.t === 'split' ? [s.of, s.at]
    : s.t === 'if' ? [s.cond] : s.t === 'for' ? [s.from, s.to, s.step]
    : s.t === 'output' ? (s.kind === 'pay' ? [s.amount, s.key] : [...s.withs.map(x => x.e), ...(s.holding ? [s.holding] : [])])
    : s.t === 'signed' ? [s.key] : s.t === 'notbefore' ? [s.e] : []

  // where each field's bytes start in the script code (its varint first): after its push's one-byte length
  const fieldAt = []
  for (let at = fieldOffset, i = 0; i < layout.length; at += layout[i].width + 1, i++) fieldAt.push(at)

  /**
   * This script, the fields an output writes put in: one it sets, or one the program assigns, written as it stands.
   * The script code (_sc, its varint first) in units: what is before the first field's push length, each field's push
   * length and its bytes, what is after the last field. A run of units comes from the script code (LEFT, SUBSTR,
   * RIGHT), or each unit is written: a push length as itself, a field this output writes as its new value, one it does
   * not as it stands, where it was pushed. A field it writes is always written; of the rest, the runs cost least as
   * `mode` says: 'best' as it looks cheapest, 'slices' every run it can from the script code, 'fields' every field.
   */
  const thisScript = (withs, out, width) => {
    for (const x of withs) {
      if (!fields.has(x.name)) throw new Error(`BASIC: THIS WITH ${x.name}: ${x.name} is not one of the DIM fields`)
    }
    need.sc = true
    const value = layout.map((f) => withs.find(y => y.name === f.name)?.e ?? (assigned.has(f.name) ? V(f.name) : null))
    layout.forEach((f, i) => {
      if (f.bytes && value[i] && width(value[i]) !== f.width) out.push(verify(bin('=', C('SIZE', value[i]), N(f.width))))
    })
    const units = [{ from: 0, to: fieldAt[0] - 1, put: null, data: false }]
    layout.forEach((f, i) => {
      units.push({ from: fieldAt[i] - 1, to: fieldAt[i], put: B([f.width]), data: false })
      units.push({ from: fieldAt[i], to: fieldAt[i] + f.width, data: true, written: !!value[i],
        put: !value[i] ? V(f.name) : f.bytes ? value[i] : C('NUM2BIN', value[i], N(f.width)) })
    })
    units.push({ from: units[units.length - 1].to, to: scLength, put: null, data: false })
    const slice = (from, to) => from === 0 && to === scLength ? V('_sc') : from === 0 ? C('LEFT', V('_sc'), N(to))
      : to === scLength ? C('RIGHT', V('_sc'), N(scLength - from)) : C('SUBSTR', V('_sc'), N(from), N(to - from))
    const sliceable = (u) => !u.written && !(mode === 'fields' && u.data)
    const writable = (u) => u.put !== null && (u.written || mode !== 'slices' || !u.data)
    // the fewest bytes to write units 0 … j-1, and how
    const cost = [0], how = [null]
    for (let j = 0; j < units.length; j++) {
      if (cost[j] === undefined) continue
      const at = (k, c, h) => { if (cost[k] === undefined || c < cost[k]) { cost[k] = c; how[k] = h } }
      if (writable(units[j])) at(j + 1, cost[j] + roughCost(units[j].put) + 1, { from: j, put: units[j].put })
      for (let k = j; k < units.length && sliceable(units[k]); k++) {
        const x = slice(units[j].from, units[k].to)
        at(k + 1, cost[j] + roughCost(x) + 1, { from: j, put: x })
      }
    }
    const pieces = []
    for (let k = units.length; k > 0; k = how[k].from) pieces.unshift(how[k].put)
    return pieces.reduce((e, x) => e ? C('CAT', e, x) : x, null)
  }

  /** `count`: the outputs stated so far on this path, or null after an IF whose arms stated different numbers. */
  function walk(ss, count, inFor) {
    const out = []
    for (const s of ss) {
      for (const e of exprs(s)) {
        const read = namesIn(e)
        if (read.has('TXID')) need.txid = true
        if (read.has('_lock')) {
          if (thread) throw new Error("BASIC: LOCKTIME: a tick's lock time is 0 (spec §3), as a thread has no clock; NOT BEFORE reads its tick index")
          need.lock = true
        }
      }
      if (s.t === 'input') throw new Error('BASIC: every INPUT comes before the first statement that runs')
      if (s.t === 'output') {
        if (inFor) throw new Error(`BASIC: OUTPUT ${s.n} inside a FOR would state the same output on every trip`)
        if (count === null) {
          throw new Error(`BASIC: OUTPUT ${s.n} follows an IF whose arms state different numbers of outputs, so its ` +
            'place is not known: state it inside each arm')
        }
        if (s.n !== count) throw new Error(`BASIC: OUTPUT ${s.n} on a path that has stated ${count}: outputs are numbered 0, 1, 2 … in order`)
        // PAY: the value, then the pay-to-key-hash lock with its length; on a thread, the lock's declaration first
        const payHead = thread ? [0x1e, ...SV1_DECLARATION, 0x76, 0xa9, 0x14] : [0x19, 0x76, 0xa9, 0x14]
        if (s.kind === 'this' && !s.holding) need.v8 = true
        const bytes = s.kind === 'this'
          ? C('CAT', s.holding ? C('NUM2BIN', s.holding, N(8)) : V('_v8'), thisScript(s.withs, out, widths.get(s) ?? (() => null)))
          : C('CAT', C('CAT', C('CAT', C('NUM2BIN', s.amount, N(8)), B(payHead)), C('HASH160', s.key)), B([0x88, 0xac]))
        out.push({ t: 'let', name: '_outs', e: C('CAT', V('_outs'), bytes) })
        count++
        continue
      }
      if (s.t === 'signed') { need.sig = true; out.push(verify(C('CHECKSIG', V('_sig'), s.key))); continue }
      if (s.t === 'notfinal') {
        if (thread) throw new Error("BASIC: NOT FINAL: a tick's sequence is its index (spec §3), as a thread has no clock; NOT BEFORE reads it")
        need.seq = true
        out.push(verify(C('NOT', C('SAMEBYTES', V('_seq'), B([0xff, 0xff, 0xff, 0xff])))))
        continue
      }
      if (s.t === 'notbefore' && thread) {
        need.tick = true
        out.push(verify(bin('>=', V('_tick'), s.e)))
        continue
      }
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

/** A slot brought to the top as the frame writes it: SWAP, ROT, or its depth and ROLL. */
function bringUp(a, name) {
  const d = a.depth(name)
  if (d === 0) return
  if (d === 1) a.raw(op(OP.OP_SWAP))
  else if (d === 2) a.raw(op(OP.OP_ROT))
  else { a.raw(d <= 16 ? op(OP.OP_1 + d - 1) : PN(d), 0, ['_d']); a.raw(op(OP.OP_ROLL), 1, []) }
  a.st.splice(a.st.lastIndexOf(name), 1)
  a.st.push(name)
}

function covenantOps(prog, env, fieldOffset, target = 'mainnet', scLength = 0, mode = 'best', order = 'walk', hot = []) {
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
  const taken = new Set(['PRE', 'SUF', 'TXID', 'LOCKTIME'])
  for (const x of [...layout, ...inputs]) {
    if (taken.has(x.name)) throw new Error(`BASIC: ${x.name} is ${['PRE', 'SUF', 'TXID', 'LOCKTIME'].includes(x.name) ? 'the covenant\'s own' : 'named twice'}`)
    taken.add(x.name)
  }
  // the % fields and the number INPUTs, each read where it is pushed
  const numbers = new Set([...layout.filter(f => !f.bytes), ...inputs.filter(i => !i.bytes)].map(x => x.name))
  // LOCKTIME, the word, is the lock time the frame reads from the preimage (_lock), a name no program can write
  const program = mapReadings(rawFieldsRead(body, numbers), () => 'bytes', (e) => e.t === 'var' && e.v === 'LOCKTIME' ? { t: 'var', v: '_lock' } : undefined)
  // each field its width, as the script pushes it; TXID 32 bytes; the lock time 5, widened; an INPUT none
  const start = new Map([...layout.map(f => [f.name, { w: f.width }]), ...inputs.map(i => [i.name, { w: null }]), ['TXID', { w: 32 }], ['_lock', { w: 5 }]])
  const widths = widthsAt(program, start, env.consts ?? {}, (s) => s.t === 'output', env.maxOps ?? 500_000)
  const low = lowerCovenant(program, layout, target, fieldOffset, scLength, mode, widths)

  const names = [...(low.need.sig ? ['_sig'] : []), ...inputs.map(i => i.name), '_spender', '_pre']
  const a = new Asm(names)
  // the fields, pushed at the head of the script: each stays where it is pushed, the field itself
  stateChunks(layout, env.state ?? {}).forEach((c, i) => a.raw(c, 0, [layout[i].name]))
  bringUp(a, '_pre')
  a.ops.push(...pushTxVerifyOps(target === 'thread' ? THREAD_SCOPE : COVENANT_SCOPE))
  const reads = preimageReads(low.need, target === 'thread', order)
  a.ops.push(...reads.ops)
  a.st.pop()
  a.st.push(...reads.names)

  const V = (v) => ({ t: 'var', v }), N = (v) => ({ t: 'num', v })
  const C = (f, ...x) => ({ t: 'call', f, a: x })
  const pre = []
  for (const i of inputs) {
    if (i.bytes) { if (i.width !== null) pre.push({ t: 'verify', e: { t: 'bin', op: '=', l: C('SIZE', V(i.name)), r: N(i.width) } }); continue }
    pre.push({ t: 'verify', e: { t: 'bin', op: '<=', l: C('SIZE', V(i.name)), r: N(i.width) } })
  }
  a.num(0, '_outs')
  const bind = { t: 'let', name: '_ok', e: C('SAMEBYTES', C('HASH256', C('CAT', V('_outs'), V('_spender'))), V('_ho')) }
  // the program in fewer bytes; the frame before it as pushTxVerifyOps writes it, so the reader finds it
  const programFrom = a.ops.length, begins = a.st.slice()
  const r = emitProgram([...pre, ...low.body, bind], a, env.consts ?? {}, env.maxOps ?? 500_000, true, hot)
  a.ops.splice(programFrom, a.ops.length - programFrom, ...fewerMoves(smaller(a.ops.slice(programFrom))))
  const head = target === 'thread' ? DECLARATION_CHUNKS : []
  return { ops: [...head, ...a.ops], layout, inputs, signed: low.need.sig, assigned: r.assigned, unrolled: r.unrolled, target,
    deep: r.deep, begins }
}

/**
 * Compile a covenant: its DIM fields, its INPUTs, its program and the frame around them.
 * env: { state: { field: value } for this instance, consts?, maxOps? }
 * → { ops, script (bytes), layout, inputs, signed, assigned, unrolled, target, hot }. The first field's data starts one
 * byte into the script, after the varint BIP143 puts in front of the script code, and on a thread after the lock's
 * declaration too; and an output written from the script code's slices holds its length: so the script is built until
 * its length holds still, starting from a length past any covenant's. It is built six ways, THIS writing the script
 * code's runs as they look cheapest, every run it can from the script code, or every field, each with the preimage
 * read in either order, and the smallest kept (the first of those when they are alike). Then the names the program
 * began with that it reads from deeper than 16 at least twice, the most so read first, then the deepest: each is
 * tried brought up before the first IF that reads it, on top of those kept so far and under them, in the way kept,
 * and kept where the script is smaller (`emitProgram`'s `hot`); with those, it is built six ways again, and the
 * smallest of all kept.
 */
export function compileCovenant(src, env = {}) {
  const { prog, target } = parseSource(src, true)
  const head = target === 'thread' ? SV1_DECLARATION.length : 0
  const build = ([mode, order], hot = []) => {
    let len = 0x10000
    for (let builds = 1; ; builds++) {
      const c = covenantOps(prog, env, scriptCodeVarIntSize(len) + head + 1, target, scriptCodeVarIntSize(len) + len, mode, order, hot)
      const script = toBytes(c.ops)
      if (script.length === len) return { ...c, script, way: [mode, order] }
      if (builds === 8) throw new Error('BASIC: the covenant\'s length did not hold still in 8 builds')
      len = script.length
    }
  }
  const ways = ['walk', 'used'].flatMap(order => ['best', 'slices', 'fields'].map(mode => [mode, order]))
  const smallest = (list) => list.reduce((x, y) => y.script.length < x.script.length ? y : x)
  const plain = smallest(ways.map((w) => build(w)))
  const tried = [...plain.deep].filter(([, n]) => n >= 2)
    .sort((x, y) => y[1] - x[1] || plain.begins.indexOf(x[0]) - plain.begins.indexOf(y[0])).map(([n]) => n)
  let hot = [], size = plain.script.length
  for (const n of tried) {
    let kept = null
    for (const h of [[...hot, n], [n, ...hot]]) {
      const z = build(plain.way, h).script.length
      if (z < size) { size = z; kept = h }
    }
    if (kept) hot = kept
  }
  const chosen = hot.length ? smallest([plain, ...ways.map((w) => build(w, hot))]) : plain
  const { deep, begins, way, ...out } = chosen
  return { ...out, hot: chosen === plain ? [] : hot }
}

/**
 * A spend's unlocking script for a covenant from compileCovenant, bottom first: the signature (when it says SIGNED
 * BY), each INPUT (one not given: zero bytes of its width, or 0; a number given as bytes is pushed as they are),
 * the spender's outputs, the preimage: on BSV mainnet, of a spend varied until its digest fits (`digestFits`).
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

/** For the reader (unbasic-sv-1.5-beta.mjs): the frame's runs as this compiler writes them, and its parser. */
export const FRAME = Object.freeze({ pushTxVerifyOps, preimageReads })
export const parseBasic = (src, cov = false) => parseProgram(src, cov)
