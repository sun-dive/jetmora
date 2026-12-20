// © 2026 sun-dive — Apache License 2.0.
/**
 * Bitcoin Script → BASIC, version 1.5 beta: any Bitcoin script, read back as BASIC, a jetmora thread's lock too.
 *
 * A beta beside unbasic-sv-1.4-beta.mjs, which is never edited: it began as that file's copy, and every script 1.4 beta
 * reads, 1.5 beta reads the same (test/unbasic-sv-1.5-beta.mjs runs 1.4 beta's reader test on it). What it adds is
 * basic-sv-1.5-beta.mjs's three words, in a covenant `readCovenant` reads back: LOCKTIME, where the program reads the
 * lock time; NOT FINAL, the sequence's check alone (with the lock time at least t and of its kind, it is NOT BEFORE t,
 * as before); and THIS … HOLDING amount, an output of this script whose value is NUM2BIN(amount, 8), not the spent
 * output's. The preimage's lock time and sequence are read each without the other too.
 *
 * 1.4 beta, as it began from 1.3 beta (unbasic-sv-1.3-beta.mjs): every script 1.3 beta reads, 1.4 beta reads the same.
 * What it changes is the covenant
 * `readCovenant` reads back with its words: one basic-sv-1.4-beta.mjs compiles, its frame that compiler's, its fields
 * left where the script pushes them, and OUTPUT n = THIS from the script code's slices (LEFT, SUBSTR, RIGHT) and fields.
 * A field's kind, % or $, is how an output writes it: bytes whose width is checked, or sure as the compiler works it
 * out (`widthsAt`, which it shares), $; NUM2BIN to its width alone, a % field's number or a $ field's bytes, the same
 * bytes, so $ where the program reads it as bytes, else %. A field no output writes is as the program reads it: as
 * bytes, $; as a number, or by the BIN2NUM the compiler gives a % field read as bytes, %. A check just before a value
 * whose width is sure is the program's own, and stays. A
 * number INPUT is one whose width is checked as at most, and the BIN2NUM it is given where read as bytes goes too. The
 * compiler moves a value where it is read for the last time: one moved above a value worked out after it is named
 * where it moves (`moves`), so the reading works it out first, as the script does. And it works a value out once and
 * keeps it: a value the script leaves on the stack and names later (copied, moved, made two by an IF's arms, or left
 * at the end) is named where the script works it out, a literal a name holds too, so every arm reads the one name
 * (`origin`); only a name the reading declares for what an IF's arms give is dropped where no path reads it first.
 *
 * 1.3 beta, as it began from 1.2 beta (unbasic-sv-1.2-beta.mjs): every script 1.2 beta reads, 1.3 beta reads the same.
 * What it adds is what
 * basic-sv-1.3-beta.mjs writes for a thread: a lock that starts with the declaration D1 01 00 53 56 reads `VERSION SV
 * 1` first, then the rest as any script; and `readCovenant` reads a thread's covenant back with its words, its frame's
 * type byte 0x01, NOT BEFORE as the tick index, and PAY as an SV pay-to-key-hash lock.
 *
 * 1.2 beta, as it began from 1.1 beta (unbasic-sv-beta.mjs): a script 1.1 beta reads to its end, 1.2 beta reads the
 * same. What it adds is
 * what 1.1 beta stopped at, so that every script reads to its end:
 *   - what a script reads from below its own pushes, from the unlocking script, is named and declared, `INPUT sig$,
 *     key$`. An input passed to CHECKSIG as the signature is `sig`, as the key `key`, the item CHECKMULTISIG takes and
 *     ignores `dummy`, numbered when there are several; but only when that is its one role on every path that reads
 *     it. Otherwise it is `in1`, `in2`, counted from the top, as the script reads them (a path may read fewer).
 *   - every opcode BSV runs (the node's src/script/opcodes.h): SUBSTR, LEFT, RIGHT, LSHIFTNUM and RSHIFTNUM as
 *     functions; VER, and VERIF as `IF SAMEBYTES(x, VER) THEN`; 2MUL and 2DIV as `* 2` and `/ 2`; CHECKMULTISIG as
 *     `CHECKMULTISIG(sig1, sig2 BY key1, key2, key3)`; CODESEPARATOR as a line; a NOP, or a byte that is no opcode on
 *     BSV, as a line `OP …`, with a warning.
 *   - where the data shapes the stack: a PICK at a computed depth is a value, `PICK(n)`; `IFDUP IF` and `IFDUP NOTIF`
 *     an IF whose taken arm keeps the value; an IFDUP on a value the script pushed is worked out. Anything else (a ROLL
 *     at a computed depth, IFDUP elsewhere, CHECKMULTISIG with computed counts), and a script that fails, goes on as a
 *     plain listing, one opcode a line, after a REM saying why.
 *   - an IF's arms that leave different depths are matched from the top, as what follows reads them; where something
 *     reads below what they share, the script is read again with one more slot matched.
 * `readCovenant` reads a covenant back with its words, as 1.1 beta does.
 *
 * The script is the source and BASIC is a view over it. The method is symbolic execution: the script runs on a
 * stack of expressions, and what comes back is what it computes. It never guesses: a listing that skipped an opcode
 * would be believed.
 *
 * The listing is a reading, not a source: compiled again it need not give the same bytes.
 */

/** Opcode names, as the BSV node's src/script/opcodes.h gives them: OP_0, then 0x4c to 0xb9 (1 to 75 are pushes of
 *  that many bytes). 0xba on are no opcode on BSV, and have no name. */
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

/** Opcode number → name. */
export const NAMES = Object.freeze(Object.fromEntries([[0, 'OP_0'],
  ...NAMED_FROM_4C.map((n, i) => [0x4c + i, 'OP_' + n])]))
/** Name → number, from the same list, so the two cannot disagree. */
const OP = Object.freeze(Object.fromEntries(Object.entries(NAMES).map(([c, n]) => [n, Number(c)])))

/**
 * A script's bytes as chunks: { op } or, for a push, { op, data }. A push that runs past the end of the script is its
 * last chunk, { op, past: true }: a script with one fails there.
 */
export function fromBytes(bytes) {
  const b = Array.from(bytes)
  const out = []
  for (let i = 0; i < b.length;) {
    const c = b[i++]
    if (c < 1 || c > OP.OP_PUSHDATA4) { out.push({ op: c }); continue }
    const width = c === OP.OP_PUSHDATA1 ? 1 : c === OP.OP_PUSHDATA2 ? 2 : c === OP.OP_PUSHDATA4 ? 4 : 0
    if (i + width > b.length) { out.push({ op: c, past: true }); break }
    let n = width ? 0 : c
    for (let k = width - 1; k >= 0; k--) n = n * 256 + b[i + k]
    i += width
    if (i + n > b.length) { out.push({ op: c, past: true }); break }
    out.push({ op: c, data: b.slice(i, i + n) })
    i += n
  }
  return out
}

/**
 * An expression: its text, the binding power of its outermost operator, and whether it is simple (a name or a
 * literal). A computation is not simple even when it needs no parentheses: written out twice it would claim the
 * work happens twice.
 */
const atom = (txt) => ({ txt, bp: 99, simple: true })
const wrap = (v, need) => (v.bp < need ? `(${v.txt})` : v.txt)

/** The binding powers the compiler parses with, so a round trip reads the way it was written. */
const BPOF = {
  'OR': 1, 'AND': 2,
  '=': 3, '<>': 3, '<': 3, '>': 3, '<=': 3, '>=': 3,
  '+': 4, '-': 4, '*': 5, '/': 5,
}
const bin = (l, o, r) => {
  const bp = BPOF[o]
  return { txt: `${wrap(l, bp)} ${o} ${wrap(r, bp + 1)}`, bp, simple: false }
}
const call = (f, ...a) => ({ txt: `${f}(${a.map(v => v.txt).join(', ')})`, bp: 99, simple: false })

/** Script's number encoding read back: sign-magnitude, little-endian. */
export function readScriptNum(d) {
  if (!d.length) return 0
  let x = 0
  for (let i = d.length - 1; i >= 0; i--) x = x * 256 + (i === d.length - 1 ? d[i] & 0x7f : d[i])
  return (d[d.length - 1] & 0x80) ? -x : x
}

const HEX = (d) => d.map(b => b.toString(16).padStart(2, '0')).join('')

/**
 * A known idiom ({ name, chunks, pops, push?, say?, exact? }) is a run of opcodes collapsed to its name, such as the
 * OP_PUSH_TX preamble every covenant opens with. It is matched opcode for opcode and push length for push length;
 * `exact` also requires the push data, for runs whose bytes are fixed (a short run can share its shape with another).
 */
function idiomAt(chunks, i, id) {
  if (i + id.chunks.length > chunks.length) return false
  for (let k = 0; k < id.chunks.length; k++) {
    const a = chunks[i + k], b = id.chunks[k]
    if (a.op !== b.op) return false
    if ((a.data?.length ?? -1) !== (b.data?.length ?? -1)) return false
    if (id.exact && a.data && b.data && a.data.some((x, j) => x !== b.data[j])) return false
  }
  return true
}

/** From here the data shapes the stack, or the script fails: the reading goes on as a plain listing, saying why. */
class Shape extends Error {}
/** A read below the slots an IF's arms were matched into: the script is read again with one more slot matched. */
class NeedMore extends Error { constructor(at) { super('read again'); this.at = at } }

/** Whether bytes are true as Script reads them: a non-zero byte, other than a sign bit alone in the last. */
const truthy = (d) => d.some((x, i) => x !== 0 && !(i === d.length - 1 && x === 0x80))
const fromHex = (h) => (h.match(/../g) ?? []).map((x) => parseInt(x, 16))
/** An opcode's short name, or its byte when BSV has no such opcode. */
const shortName = (c) => (NAMES[c] ? NAMES[c].slice(3) : `0x${c.toString(16).padStart(2, '0')}`)
const UPGRADABLE_NOPS = new Set([0xb0, 0xb1, 0xb2, 0xb8, 0xb9])

/** A chunk as the plain listing writes it: PUSH and its value, or OP and its name. */
function plainLine(ch) {
  if (ch.past) return `OP ${shortName(ch.op)}   REM its push runs past the end of the script`
  if (ch.data) return `PUSH ${!ch.data.length ? '0' : ch.data.length <= 6 ? readScriptNum(ch.data) : `&H${HEX(ch.data)}`}`
  if (ch.op === OP.OP_0) return 'PUSH 0'
  if (ch.op === OP.OP_1NEGATE) return 'PUSH -1'
  if (ch.op >= OP.OP_1 && ch.op <= OP.OP_16) return `PUSH ${ch.op - OP.OP_1 + 1}`
  return `OP ${shortName(ch.op)}`
}

/**
 * Read a script as BASIC.
 * opts: { stack?: what the stack holds when it starts, bottom first, named; what the script reads below them is an
 *           input it names itself,
 *         idioms?: runs of opcodes that have a name, supplied by the caller,
 *         protect?: names an IF's arms never reuse for a value they both reach: a fresh name is made instead,
 *         marks?: when an inner IF's declarations go in above the outer IFs, move those IFs' marks down with them,
 *         moves?: a value moved (SWAP, ROT, ROLL) above one worked out after it is named where it moves, as a covenant
 *           basic-sv-1.4-beta.mjs compiles moves a value where it is read for the last time,
 *         origin?: a value the script leaves on the stack, named later (copied, moved, or made two by an IF's arms), is
 *           named where the script works it out, and every arm reads that name, as a covenant basic-sv-1.4-beta.mjs
 *           compiles works a value out once and keeps it }
 * → { lines, stack: what is left, as expressions, inputs: the names given to what it reads from below, bottom first,
 *     warnings, listedFrom?: the opcode from which it is a plain listing, joins: the names declared before an IF for
 *     a value its arms give }
 */
export function unbasic(chunks, opts = {}) {
  // a jetmora thread's lock: its declaration is the VERSION line, and the rest is read as any script. listedFrom then
  // counts from the chunk after the declaration
  if (declares(chunks)) {
    const r = unbasic(chunks.slice(DECLARATION_CHUNKS), opts)
    return { ...r, lines: ['VERSION SV 1', ...r.lines], target: 'thread' }
  }
  const extra = new Map()
  for (let round = 0; ; round++) {
    const r = read(chunks, opts, extra, round >= 64)
    if (r.needMore === undefined) return r
    extra.set(r.needMore, (extra.get(r.needMore) ?? 0) + 1)
  }
}

/** One reading; `extra`: for an ENDIF, how many slots below what its arms share to match as well. */
function read(chunks, opts, extra, last) {
  const named = opts.stack ?? []
  const st = named.map(atom)
  const alt = []
  const lines = []
  const warnings = []
  let depth = 0
  let temps = 0
  const emit = (s) => {
    for (const one of s.split('\n')) lines.push('  '.repeat(depth) + one)
  }
  const nextTemp = () => `t${++temps}`
  const joins = new Set()

  /**
   * A duplicated computation gets a name and a line of its own: the script computes it once. With `origin` the line
   * goes in the place the value has held since the script worked it out, and the value itself becomes the name, so
   * every stack that holds it, an open IF's other arm too, reads the name.
   */
  const materialise = (v) => {
    if (v.simple && !(v.literal && v.place)) return v
    const t = nextTemp()
    if (v.place) {
      v.place.text = '  '.repeat(v.place.depth) + `${t} = ${v.txt}`
      return Object.assign(v, { txt: t, bp: 99, simple: true, literal: false })
    }
    emit(`${t} = ${v.txt}`)
    return atom(t)
  }
  // with `origin`, each value worked out and left on the stack holds a place in the reading, where it was worked out;
  // so does a literal, which a covenant copies only where a name holds it
  if (opts.origin) {
    st.push = (...vs) => {
      for (const v of vs) if ((!v.simple || v.literal) && !v.place) { v.place = { depth }; lines.push(v.place) }
      return Array.prototype.push.apply(st, vs)
    }
  }
  const literal = (txt) => ({ ...atom(txt), literal: true })

  const ifs = []
  const protect = new Set(opts.protect ?? [])

  // ── what the script reads from below: inputs, `in1` the top, named at the end by their role ───────────────────
  const inputs = []
  const mark = (k) => `\u0001${k}\u0002`                    // a placeholder until the inputs are named
  const arms = []                                            // the open IFs' arms, outermost first: 'id:then' or 'id:else'
  const sources = new Map()                                  // a matched slot's name → the value each arm gave it
  let ifIds = 0
  const MARKER = (at, pushed) => ({ txt: '…', bp: 99, simple: true, marker: at, pushed })
  const below = (at) => (last ? new Shape('what lies below depends on which arm of an IF ran') : new NeedMore(at))
  let closing = null                                         // the arm an ENDIF is matching, out of `ifs` already

  /** The next item down: below everything, and in every open IF's starting stacks too, as it was there all along. */
  const discover = () => {
    const stacks = [st, ...(closing ? [closing] : []), ...ifs.flatMap((f) => [f.before, f.elseBefore, f.thenEnd].filter(Boolean))]
    const m = stacks.find((s) => s[0]?.marker !== undefined)
    if (m) throw below(m[0].marker)
    const v = { txt: mark(inputs.length), bp: 99, simple: true, input: inputs.length }
    inputs.push({ uses: [] })
    protect.add(v.txt)
    for (const s of stacks) s.unshift(v)
    return v
  }
  const pop = () => {
    if (st.length && st[st.length - 1].marker !== undefined) throw below(st[st.length - 1].marker)
    if (!st.length) discover()
    return st.pop()
  }
  const top = () => {
    if (st.length && st[st.length - 1].marker !== undefined) throw below(st[st.length - 1].marker)
    if (!st.length) discover()
    return st[st.length - 1]
  }
  /** A use of a value; when it is an input, or an IF's matched slot holding one, how and on which arms. */
  const use = (v, role = null, path = arms, seen = new Set()) => {
    if (!v || seen.has(v.txt)) return
    seen.add(v.txt)
    if (v.input !== undefined) { inputs[v.input].uses.push({ role, arms: [...path] }); return }
    for (const s of sources.get(v.txt) ?? []) use(s.v, role, [...path, ...s.arms], seen)
  }

  const ARITH = {
    [OP.OP_ADD]: '+', [OP.OP_SUB]: '-', [OP.OP_MUL]: '*', [OP.OP_DIV]: '/',
    [OP.OP_BOOLAND]: 'AND', [OP.OP_BOOLOR]: 'OR',
    [OP.OP_NUMEQUAL]: '=', [OP.OP_NUMNOTEQUAL]: '<>', [OP.OP_LESSTHAN]: '<', [OP.OP_GREATERTHAN]: '>',
    [OP.OP_LESSTHANOREQUAL]: '<=', [OP.OP_GREATERTHANOREQUAL]: '>=',
  }
  const FN1 = {
    [OP.OP_ABS]: 'ABS', [OP.OP_NOT]: 'NOT', [OP.OP_NEGATE]: 'NEGATE', [OP.OP_0NOTEQUAL]: 'ISTRUE',
    [OP.OP_BIN2NUM]: 'BIN2NUM', [OP.OP_HASH256]: 'HASH256', [OP.OP_HASH160]: 'HASH160',
    [OP.OP_SHA256]: 'SHA256', [OP.OP_RIPEMD160]: 'RIPEMD160', [OP.OP_SHA1]: 'SHA1',
    [OP.OP_INVERT]: 'INVERT',
  }
  const FN2 = {
    [OP.OP_MIN]: 'MIN', [OP.OP_MAX]: 'MAX', [OP.OP_CAT]: 'CAT', [OP.OP_NUM2BIN]: 'NUM2BIN',
    [OP.OP_AND]: 'BITAND', [OP.OP_OR]: 'BITOR', [OP.OP_XOR]: 'BITXOR',
    [OP.OP_LSHIFT]: 'LSHIFT', [OP.OP_RSHIFT]: 'RSHIFT',
    [OP.OP_MOD]: 'MOD',                                    // every OP_PUSH_TX covenant computes a signature mod n
    [OP.OP_LEFT]: 'LEFT', [OP.OP_RIGHT]: 'RIGHT', [OP.OP_LSHIFTNUM]: 'LSHIFTNUM', [OP.OP_RSHIFTNUM]: 'RSHIFTNUM',
  }

  /** An IF's arms begin: `thenStart` is the stack the taken arm starts from, `elseStart` the other's. */
  const openIf = (thenStart, elseStart) => {
    const id = ++ifIds
    ifs.push({ id, before: thenStart, elseBefore: elseStart, altBefore: alt.slice(), thenMark: lines.length })
    arms.push(`${id}:then`)
    st.length = 0; st.push(...thenStart)
    depth++
  }

  let listedFrom
  for (let i = 0; i < chunks.length; i++) {
    const ch = chunks[i]
    const c = ch.op
    const name = NAMES[c] ?? shortName(c)
    try {
      if (ch.past) throw new Shape('a push that runs past the end of the script: the script fails here')

      // a named run, collapsed to its name
      const id = (opts.idioms ?? []).find(x => idiomAt(chunks, i, x))
      if (id) {
        const taken = []
        for (let k = 0; k < id.pops; k++) taken.unshift(pop())
        const subject = (id.pops ? taken[0] : st[st.length - 1]) ?? atom('?')
        if (id.say) emit(id.say.replace('$0', subject.txt))
        if (id.push) st.push({ txt: id.push.replace('$0', subject.txt), bp: 99, simple: false })
        i += id.chunks.length - 1
        continue
      }

      // literals: a short push that is a number's own form is that number; any other (a hash, a key, a padded field)
      // is &H bytes, as `2` and &H02000000 are not the same bytes; an empty push is 0
      if (ch.data) {
        const d = ch.data, n = d.length <= 6 ? readScriptNum(d) : null
        const own = n !== null && snum(n).length === d.length && snum(n).every((x, k) => x === d[k])
        st.push(literal(!d.length ? '0' : own ? String(n) : `&H${HEX(d)}`))
        continue
      }
      if (c === OP.OP_0) { st.push(literal('0')); continue }
      if (c >= OP.OP_1 && c <= OP.OP_16) { st.push(literal(String(c - OP.OP_1 + 1))); continue }
      if (c === OP.OP_1NEGATE) { st.push(literal('-1')); continue }

      // the shuffles move expressions rather than compute anything; with `moves`, one moved above another worked out
      // after it is named where it moves, so it is worked out first, as the script works it out; with `origin`, any
      // value moved is named where it was worked out, as only a value a name holds is moved
      const passed = (v, over) => (opts.origin ? materialise(v)
        : opts.moves && !v.simple && over.some((x) => !x.simple) ? materialise(v) : v)
      if (c === OP.OP_DUP) { const v = materialise(pop()); st.push(v, v); continue }
      if (c === OP.OP_DROP) { pop(); continue }
      if (c === OP.OP_2DROP) { pop(); pop(); continue }
      if (c === OP.OP_NIP) { const t = pop(); pop(); st.push(t); continue }
      if (c === OP.OP_SWAP) { const b2 = pop(), a2 = pop(); st.push(b2, passed(a2, [b2])); continue }
      if (c === OP.OP_OVER) { const b2 = pop(), a2 = materialise(pop()); st.push(a2, b2, a2); continue }
      if (c === OP.OP_TUCK) { const b2 = materialise(pop()), a2 = pop(); st.push(b2, a2, b2); continue }
      if (c === OP.OP_ROT) { const c3 = pop(), b3 = pop(), a3 = pop(); st.push(b3, c3, passed(a3, [b3, c3])); continue }
      if (c === OP.OP_2DUP) {
        const b2 = materialise(pop()), a2 = materialise(pop()); st.push(a2, b2, a2, b2); continue
      }
      // DEPTH is a number only where the stack's start is known: named, with nothing read from below it
      if (c === OP.OP_DEPTH) {
        if (opts.stack && !inputs.length && !st.some((v) => v.marker !== undefined)) { st.push(atom(String(st.length))); continue }
        const t = nextTemp(); emit(`${t} = DEPTH`); st.push(atom(t)); continue
      }
      if (c === OP.OP_TOALTSTACK) { alt.push(pop()); continue }
      if (c === OP.OP_FROMALTSTACK) {
        const v = alt.pop()
        if (!v) throw new Shape('a FROMALTSTACK with nothing on the alt stack: the script fails here')
        st.push(v); continue
      }
      // PICK and ROLL at a constant depth are followed, reading inputs from below where they reach; a PICK at a
      // computed depth is a value, a ROLL at one moves what nothing can name
      if (c === OP.OP_PICK || c === OP.OP_ROLL) {
        const d = pop()
        if (/^-\d+$/.test(d.txt)) throw new Shape(`a ${shortName(c)} at a negative depth (${d.txt}): the script fails here`)
        if (!/^\d+$/.test(d.txt)) {
          use(d)
          if (c === OP.OP_ROLL) throw new Shape(`a ROLL at a depth worked out as the script runs (${d.txt})`)
          const t = nextTemp(); emit(`${t} = PICK(${d.txt})`); st.push(atom(t)); continue
        }
        const n = Number(d.txt)
        while (n >= st.length) discover()
        if (st.slice(st.length - 1 - n).some((v) => v.marker !== undefined)) throw below(st.find((v) => v.marker !== undefined).marker)
        const idx = st.length - 1 - n
        if (c === OP.OP_PICK) { const v = materialise(st[idx]); st[idx] = v; st.push(v) }
        else { const v = st.splice(idx, 1)[0]; st.push(passed(v, st.slice(idx))) }
        continue
      }

      // arithmetic, and the words BASIC writes as functions
      if (ARITH[c]) { const r = pop(), l = pop(); use(l); use(r); st.push(bin(l, ARITH[c], r)); continue }
      if (FN1[c]) { const x = pop(); use(x); st.push(call(FN1[c], x)); continue }
      if (FN2[c]) { const r = pop(), l = pop(); use(l); use(r); st.push(call(FN2[c], l, r)); continue }
      if (c === OP.OP_1ADD) { const x = pop(); use(x); st.push(bin(x, '+', atom('1'))); continue }
      if (c === OP.OP_1SUB) { const x = pop(); use(x); st.push(bin(x, '-', atom('1'))); continue }
      if (c === OP.OP_2MUL) { const x = pop(); use(x); st.push(bin(x, '*', atom('2'))); continue }
      if (c === OP.OP_2DIV) { const x = pop(); use(x); st.push(bin(x, '/', atom('2'))); continue }
      if (c === OP.OP_EQUAL) { const r = pop(), l = pop(); use(l); use(r); st.push(call('SAMEBYTES', l, r)); continue }
      if (c === OP.OP_SIZE) { const v = top(); use(v); st.push(call('SIZE', v)); continue }
      if (c === OP.OP_CHECKSIG) { const k = pop(), s = pop(); use(s, 'sig'); use(k, 'key'); st.push(call('CHECKSIG', s, k)); continue }
      if (c === OP.OP_SUBSTR) {
        const n = pop(), from = pop(), x = pop(); use(x); use(from); use(n); st.push(call('SUBSTR', x, from, n)); continue
      }
      if (c === OP.OP_VER) { st.push(atom('VER')); continue }

      // OP_SPLIT gives two values, so both get names
      if (c === OP.OP_SPLIT) {
        const n = pop(), v = pop()
        use(v); use(n)
        const l = nextTemp(), r = nextTemp()
        emit(`${l}, ${r} = SPLIT(${v.txt}, ${n.txt})`)
        st.push(atom(l), atom(r)); continue
      }

      if (c === OP.OP_3DUP) {
        const c3 = materialise(pop()), b3 = materialise(pop()), a3 = materialise(pop())
        st.push(a3, b3, c3, a3, b3, c3); continue
      }
      if (c === OP.OP_2OVER) {
        const d4 = pop(), c4 = pop(), b4 = materialise(pop()), a4 = materialise(pop())
        st.push(a4, b4, c4, d4, a4, b4); continue
      }
      if (c === OP.OP_2SWAP) {
        const d4 = pop(), c4 = pop(), b4 = pop(), a4 = pop(); st.push(c4, d4, a4, b4); continue
      }
      if (c === OP.OP_2ROT) {
        const f6 = pop(), e6 = pop(), d6 = pop(), c6 = pop(), b6 = pop(), a6 = pop()
        st.push(c6, d6, e6, f6, a6, b6); continue
      }
      if (c === OP.OP_WITHIN) {
        const hi = pop(), lo = pop(), x = pop(); use(x); use(lo); use(hi); st.push(call('WITHIN', x, lo, hi)); continue
      }

      // CHECKMULTISIG: ([dummy] sig … m key … n): the signatures BY the keys, bottom first, the counts their lengths
      if (c === OP.OP_CHECKMULTISIG || c === OP.OP_CHECKMULTISIGVERIFY) {
        const count = (what) => {
          const v = pop()
          if (!/^\d+$/.test(v.txt)) throw new Shape(`a CHECKMULTISIG whose ${what} count is worked out as the script runs (${v.txt})`)
          use(v)
          return Number(v.txt)
        }
        const nKeys = count('key')
        const keys = []
        for (let k = 0; k < nKeys; k++) keys.unshift(pop())
        const nSigs = count('signature')
        if (nSigs > nKeys) throw new Shape('a CHECKMULTISIG with more signatures than keys: the script fails here')
        const sigs = []
        for (let k = 0; k < nSigs; k++) sigs.unshift(pop())
        const dummy = pop()
        sigs.forEach((s) => use(s, 'sig')); keys.forEach((k) => use(k, 'key')); use(dummy, 'dummy')
        emit(`REM CHECKMULTISIG also takes ${dummy.txt}, and ignores it`)
        const e = { txt: `CHECKMULTISIG(${[sigs.map((s) => s.txt).join(', '), 'BY', keys.map((k) => k.txt).join(', ')].filter(Boolean).join(' ')})`, bp: 99, simple: false }
        if (c === OP.OP_CHECKMULTISIGVERIFY) emit(`VERIFY ${e.txt}`)
        else st.push(e)
        continue
      }

      if (c === OP.OP_VERIFY) { const x = pop(); use(x); emit(`VERIFY ${x.txt}`); continue }
      if (c === OP.OP_EQUALVERIFY) {
        const r = pop(), l = pop(); use(l); use(r); emit(`VERIFY ${call('SAMEBYTES', l, r).txt}`); continue
      }
      // NUMEQUALVERIFY compares numbers, EQUALVERIFY byte strings
      if (c === OP.OP_NUMEQUALVERIFY) {
        const r = pop(), l = pop(); use(l); use(r); emit(`VERIFY ${bin(l, '=', r).txt}`); continue
      }
      if (c === OP.OP_CHECKSIGVERIFY) {
        const k = pop(), s = pop(); use(s, 'sig'); use(k, 'key'); emit(`VERIFY ${call('CHECKSIG', s, k).txt}`); continue
      }
      if (c === OP.OP_RETURN) { emit('STOP'); continue }
      if (c === OP.OP_NOP) continue
      if (c === OP.OP_CODESEPARATOR) { emit('CODESEPARATOR'); continue }
      if (UPGRADABLE_NOPS.has(c)) {
        emit(`OP ${shortName(c)}`)
        warnings.push(`⚠ relay policy refuses a script that runs ${shortName(c)}`)
        continue
      }

      // IFDUP: on a value the script pushed it is worked out; before an IF or NOTIF, the arm the value leads to keeps
      // it (the IF takes the copy when the value is true, the value itself when not)
      if (c === OP.OP_IFDUP) {
        const x = top()
        const known = /^-?\d+$/.test(x.txt) ? x.txt !== '0' : x.txt.startsWith('&H') ? truthy(fromHex(x.txt.slice(2))) : undefined
        if (known !== undefined) { if (known) st.push(x); continue }
        const nx = chunks[i + 1]
        if (nx && (nx.op === OP.OP_IF || nx.op === OP.OP_NOTIF)) {
          const v = materialise(st.pop())
          use(v)
          const not = nx.op === OP.OP_NOTIF
          emit(`IF ${not ? `NOT(${v.txt})` : v.txt} THEN`)
          const keep = [...st, v], drop = [...st]
          openIf(not ? drop : keep, not ? keep : drop)
          i++
          continue
        }
        throw new Shape(`an IFDUP of ${x.txt}: whether it copies it is known only as the script runs`)
      }

      if (c === OP.OP_IF || c === OP.OP_NOTIF || c === OP.OP_VERIF || c === OP.OP_VERNOTIF) {
        const x = pop()
        use(x)
        // VERIF: whether the top is the spending transaction's version, its 4 bytes
        const cond = c === OP.OP_VERIF || c === OP.OP_VERNOTIF ? call('SAMEBYTES', x, atom('VER')) : x
        emit(`IF ${c === OP.OP_NOTIF || c === OP.OP_VERNOTIF ? `NOT(${cond.txt})` : cond.txt} THEN`)
        openIf(st.slice(), st.slice())
        continue
      }
      if (c === OP.OP_ELSE) {
        const f = ifs[ifs.length - 1]
        if (!f) throw new Shape('an ELSE with no IF: the script fails here')
        if (f.thenEnd) throw new Shape('a second ELSE to one IF: the script fails here')
        f.thenEnd = st.slice()
        st.length = 0; st.push(...f.elseBefore)
        // both arms start from the same machine, and it has two stacks
        f.altEnd = alt.slice()
        alt.length = 0; alt.push(...f.altBefore)
        arms[arms.length - 1] = `${f.id}:else`
        depth--; emit('ELSE'); depth++
        f.elseMark = lines.length
        continue
      }
      if (c === OP.OP_ENDIF) {
        const f = ifs.pop()
        if (!f) throw new Shape('an ENDIF with no IF: the script fails here')
        arms.pop()
        depth--
        // `a`: the arm taken when the IF was not, or with an ELSE, the IF's own; `st`, the other, which ran last
        const hasElse = f.thenEnd !== undefined
        const a = hasElse ? f.thenEnd : f.elseBefore
        const armA = `${f.id}:${hasElse ? 'then' : 'else'}`, armB = `${f.id}:${hasElse ? 'else' : 'then'}`
        if (f.altEnd && f.altEnd.length !== alt.length) {
          warnings.push(`⚠ the arms of the IF at line ${f.thenMark} leave DIFFERENT ALTSTACK ` +
            `depths (then ${f.altEnd.length}, else ${alt.length}) — whatever pops from it next is wrong`)
        }
        const pad = '  '.repeat(depth + 1), pad0 = '  '.repeat(depth)
        const thenIns = [], elseIns = [], preIns = []
        const used = new Set()
        /** A value both arms worked out alike: after the IF, where it holds a place of its own. */
        const alike = (a2, b2) => (a2 === b2 || !a2.place ? a2 : { ...a2, place: undefined })
        /**
         * Slot k of each arm made one: the same value, or one variable given in each arm, reusing a name or new. With
         * `origin` (`before`, the stack the IF began with), a value from before it that the arms make two is named
         * where it was worked out, and that name is the variable.
         */
        const matchSlots = (A, B, declared, before = null) => {
          const merged = []
          for (let k = 0; k < A.length; k++) {
            const a2 = A[k], b2 = B[k]
            if (a2.txt === b2.txt) { merged.push(alike(a2, b2)); continue }
            if (a2.marker !== undefined || b2.marker !== undefined) throw below(a2.marker ?? b2.marker)
            const was = before && k < before.length && before[k].place && !before[k].simple ? materialise(before[k]) : null
            const cand = [a2, b2, ...(was ? [was] : [])].find(v => v.simple && !/^-?\d+$/.test(v.txt) && !v.txt.startsWith('&H')
              && f.before.some(q => q.txt === v.txt) && !protect.has(v.txt))
            let t
            if (cand && !used.has(cand.txt)) t = cand.txt
            else {
              t = nextTemp()
              preIns.push(`${t} = ${declared(k)}`)
              joins.add(t)
            }
            used.add(t)
            // a value is never assigned to itself: the arm that leaves it as it was says nothing
            if (t !== a2.txt) thenIns.push(`${pad}${t} = ${a2.txt}`)
            if (t !== b2.txt) elseIns.push(`${pad}${t} = ${b2.txt}`)
            sources.set(t, [{ v: a2, arms: [armA] }, { v: b2, arms: [armB] }])
            merged.push(atom(t))
          }
          return merged
        }
        let rest
        if (a.length === st.length) {
          // where the arms differ, the slot is one variable given in each arm: reuse its name, or name it before the IF
          rest = matchSlots(a, st, (k) => (k < f.before.length ? f.before[k].txt : '0'), opts.origin ? f.before : null)
        } else {
          // arms of different depths (they read different numbers of inputs, or pushed different numbers of items):
          // what follows reads from the top, so their slots are matched from the top; below what they share, a read
          // means a second reading, with one more slot matched
          const need = Math.min(a.length, st.length) + (extra.get(i) ?? 0)
          closing = a
          while (Math.min(a.length, st.length) < need) discover()
          closing = null
          const A = a.slice(a.length - need), B = st.slice(st.length - need)
          const AL = a.slice(0, a.length - need), BL = st.slice(0, st.length - need)
          const shared = AL.length === BL.length && AL.every((v, k) => v.txt === BL[k].txt)
          // the marker notes whether the script's own items differ below, or only inputs neither arm reads
          const pushed = [...AL, ...BL].some((v) => v.input === undefined && v.marker === undefined)
          rest = [...(shared ? AL.map((v, k) => alike(v, BL[k])) : [MARKER(i, pushed)]), ...matchSlots(A, B, () => '0')]
        }
        // highest index first, so each insertion leaves the ones below it in place; declarations hoist to the
        // outermost IF
        if (thenIns.length || elseIns.length) {
          lines.push(...elseIns)
          const hoist = (ifs.length ? ifs[0].thenMark : f.thenMark) - 1
          if (f.elseMark !== undefined) {
            lines.splice(f.elseMark - 1, 0, ...thenIns)
            if (preIns.length) lines.splice(hoist, 0, ...preIns)
          } else {
            // no ELSE: the arm that ran is the IF's own, so its values (`elseIns`, just pushed) end it, and the values
            // from before go under an ELSE of their own (1.1 beta and 1.0 wrote them the other way round)
            if (thenIns.length) lines.push(`${pad0}ELSE`, ...thenIns)
            if (preIns.length) lines.splice(hoist, 0, ...preIns)
          }
          // the declarations went in above every open IF's marks: with `marks`, those marks move down with them
          if (opts.marks && preIns.length) {
            for (const g of ifs) { g.thenMark += preIns.length; if (g.elseMark !== undefined) g.elseMark += preIns.length }
          }
        }
        // an ELSE with nothing under it says nothing (nor does a place no value was named in)
        let end = lines.length - 1
        while (end >= 0 && typeof lines[end] !== 'string' && lines[end].text === undefined) end--
        if (lines[end] === `${pad0}ELSE`) lines.splice(end, 1)
        emit('END IF')
        st.length = 0; st.push(...rest)
        continue
      }

      // what is left: OP_RESERVED, 1 and 2, and the bytes that are no opcode on BSV; a script that runs one fails
      emit(`OP ${shortName(c)}`)
      warnings.push(`⚠ ${shortName(c)} is no opcode BSV runs: a script that runs it fails there`)
    } catch (e) {
      if (e instanceof NeedMore) return { needMore: e.at }
      if (!(e instanceof Shape)) throw e
      emit(`REM ${e.message}: from here, one opcode a line`)
      for (let j = i; j < chunks.length; j++) emit(plainLine(chunks[j]))
      listedFrom = i
      break
    }
  }
  if (listedFrom === undefined) {
    // what is left on the stack is named, as the author would have written it; with `origin`, a literal left too
    for (let k = 0; k < st.length; k++) if (!st[k].simple || st[k].place) st[k] = materialise(st[k])
    if (ifs.length) warnings.push(`⚠ ${ifs.length} IF(s) never closed by an ENDIF`)
    for (const v of alt) warnings.push(`⚠ left on the altstack: ${v.txt}`)
    if (st.some((v) => v.marker !== undefined && v.pushed)) warnings.push('⚠ below what is left, what the stack holds depends on which arm of an IF ran')
  }

  // the inputs: named by their one role on every path that reads them, or by their place from the top
  const within = (x, y) => x.every((e) => y.includes(e))
  const roleOf = (inp) => {
    const roles = [...new Set(inp.uses.filter((u) => u.role).map((u) => u.role))]
    if (roles.length !== 1) return null
    const firm = inp.uses.filter((u) => u.role === roles[0])
    return inp.uses.every((u) => firm.some((v) => within(v.arms, u.arms))) ? roles[0] : null
  }
  const taken = new Set(named)
  const names = inputs.map((_, k) => (taken.has(`in${k + 1}`) ? `input${k + 1}` : `in${k + 1}`))
  const roles = inputs.map(roleOf)
  for (const r of ['sig', 'key', 'dummy']) {
    const ks = roles.map((x, k) => (x === r ? k : -1)).filter((k) => k >= 0).sort((p, q) => q - p)   // bottom first
    ks.forEach((k, j) => { const nm = ks.length === 1 ? r : `${r}${j + 1}`; if (!taken.has(nm)) names[k] = nm })
  }
  const named2 = (s) => s.replace(/\u0001(\d+)\u0002/g, (_, k) => names[Number(k)])
  // a place a value held is a line only where it was named
  const out = lines.filter((l) => typeof l === 'string' || l.text !== undefined).map((l) => named2(typeof l === 'string' ? l : l.text))
  if (inputs.length) out.unshift(`INPUT ${names.slice().reverse().map((n) => `${n}$`).join(', ')}`)
  return {
    lines: out,
    stack: listedFrom === undefined ? st.filter((v) => v.marker === undefined).map((v) => named2(v.txt)) : [],
    inputs: names.slice().reverse(),
    warnings: warnings.map(named2),
    ...(listedFrom !== undefined ? { listedFrom } : {}),
    joins: [...joins],
  }
}

/** The declaration a jetmora thread's lock starts with, VER and SV revision 1, as four chunks: D1, a push of 00, OP_3, OP_6. */
const DECLARATION_CHUNKS = 4
const declares = (chunks) => chunks.length >= DECLARATION_CHUNKS && chunks[0].op === 0xd1 && !chunks[0].data
  && chunks[1].op === 1 && chunks[1].data?.length === 1 && chunks[1].data[0] === 0x00
  && chunks[2].op === 0x53 && !chunks[2].data && chunks[3].op === 0x56 && !chunks[3].data

/** A full listing, numbered the way BASIC always was. */
export function unbasicListing(chunks, opts = {}) {
  const r = unbasic(chunks, opts)
  const out = r.lines.map((l, i) => `${String((i + 1) * 10).padStart(5)} ${l}`)
  if (r.stack.length) {
    out.push('', 'REM  left on the stack, top last:')
    r.stack.forEach((s, i) => out.push(`REM    [${i}] ${s}`))
  }
  if (r.warnings.length) { out.push(''); r.warnings.forEach(w => out.push(`REM  ${w}`)) }
  return out.join('\n')
}

// ── a covenant read back with its words (1.1 beta) ───────────────────────────────────────────────────
// basic-sv-beta.mjs writes the same frame every time, so the reader checks it piece by piece against what that compiler
// writes, learning the DIM fields (their widths from the state's pushes) and which preimage fields the frame reads. The program after the frame is read by `unbasic` with every slot named, parsed as BASIC, and
// each word's written-out form raised back to the word. Where a form is not recognised it stays as the BASIC it reads
// as, so nothing is hidden.

import { FRAME, parseBasic, PN, snum, OP as B, COVENANT_SCOPE, THREAD_SCOPE, SV1_DECLARATION, toBytes, scriptCodeVarIntSize, mapReadings, widthsAt } from './basic-sv-1.5-beta.mjs'

const READ_AS = { _ho: 'OUTPUTS_HASH', _v8: 'VALUE', _lock: 'LOCKTIME', _seq: 'SEQUENCE', _tick: 'TICK', TXID: 'TXID', _sc: 'SCRIPTCODE' }
/** Every reading of the preimage the compiler can write: the value, the lock time, the sequence (a thread's tick
 *  index), the txid and the script code, each read or not; each in either order. */
const NEEDS = (thread) => Array.from({ length: thread ? 16 : 32 }, (_, b) => ({ v8: !!(b & 1), txid: !!(b & 4), sc: !!(b & 8),
  ...(thread ? { tick: !!(b & 2) } : { lock: !!(b & 2), seq: !!(b & 16) }) }))
const same = (a, b) => a.op === b.op && JSON.stringify(a.data ? Array.from(a.data) : null) === JSON.stringify(b.data ? Array.from(b.data) : null)

/** The frame basic-sv-1.5-beta.mjs writes, for mainnet or (thread) for a jetmora thread, or null:
 *  { layout: [{ width, value }], names: what the preimage's reading leaves, deepest first, start }. */
function frameOf(chunks, thread = false) {
  let i = 0
  const head = []
  while (i < chunks.length && chunks[i].data && chunks[i].op >= 1 && chunks[i].op <= 75) head.push(chunks[i++].data)
  if (!head.length) return null
  const at = (seq) => {
    if (i + seq.length > chunks.length || seq.some((c, k) => !same(chunks[i + k], c))) return false
    i += seq.length
    return true
  }
  // the fields stay where they are pushed; the preimage comes up from under them: SWAP, ROT, or the depth and ROLL
  const n = head.length
  if (!at(n === 1 ? [{ op: B.OP_SWAP }] : n === 2 ? [{ op: B.OP_ROT }] : [n <= 16 ? { op: B.OP_1 + n - 1 } : PN(n), { op: B.OP_ROLL }])) return null
  if (!at(FRAME.pushTxVerifyOps(thread ? THREAD_SCOPE : COVENANT_SCOPE))) return null
  // the preimage, read in one pass, then the outputs begun
  const read = ['walk', 'used'].flatMap(order => NEEDS(thread).map(need => FRAME.preimageReads(need, thread, order)))
    .find(r => at([...r.ops, PN(0)]))
  if (!read) return null
  return { layout: head.map(d => ({ width: d.length, value: d })), names: read.names, start: i }
}

// expressions, as basic-sv-beta.mjs's parser makes them
const V = (v) => ({ t: 'var', v })
const eqx = (a, b) => JSON.stringify(a) === JSON.stringify(b)
const isCall = (e, f, n) => e?.t === 'call' && e.f === f && e.a.length === n
/** A constant's bytes: `&H…`, or a number as Script pushes it (a short push reads back as a number, maybe negative). */
const bytesOf = (e) => e?.t === 'bytes' ? e.d : e?.t === 'num' && Number.isInteger(e.v) ? snum(e.v)
  : e?.t === 'neg' && e.e.t === 'num' && Number.isInteger(e.e.v) ? snum(-e.e.v) : null
const sameBytes = (e, d) => { const b = bytesOf(e); return b !== null && eqx(b, d) }
/** CAT(CAT(CAT(a, b), c), d) → [a, b, c, d]: the left spine, each right argument whole. */
const spine = (e) => { const out = []; while (isCall(e, 'CAT', 2)) { out.unshift(e.a[1]); e = e.a[0] } out.unshift(e); return out }
function rename(e, from, to) {
  if (!e || typeof e !== 'object') return e
  if (e.t === 'var') return e.v === from ? V(to) : e
  if (e.t === 'bin') return { ...e, l: rename(e.l, from, to), r: rename(e.r, from, to) }
  if (e.t === 'neg') return { ...e, e: rename(e.e, from, to) }
  if (e.t === 'call') return { ...e, a: e.a.map(x => rename(x, from, to)) }
  return e
}
const mapExprs = (ss, f) => ss.map(s => {
  switch (s.t) {
    case 'let': return { ...s, e: f(s.e) }
    case 'verify': return { ...s, e: f(s.e) }
    case 'split': return { ...s, of: f(s.of), at: f(s.at) }
    case 'if': return { ...s, cond: f(s.cond), then: mapExprs(s.then, f), else: mapExprs(s.else, f) }
    case 'output': return s.kind === 'pay' ? { ...s, amount: f(s.amount), key: f(s.key) } : { ...s, withs: s.withs.map(w => ({ ...w, e: f(w.e) })), ...(s.holding ? { holding: f(s.holding) } : {}) }
    case 'signed': return { ...s, key: f(s.key) }
    case 'notbefore': return { ...s, e: f(s.e) }
    default: return s
  }
})
const walkExprs = (ss, f) => mapExprs(ss, (e) => { f(e); return e })
function deep(e, f) { f(e); if (e?.t === 'bin') { deep(e.l, f); deep(e.r, f) } else if (e?.t === 'neg') deep(e.e, f); else if (e?.t === 'call') e.a.forEach(x => deep(x, f)) }

// printing
const BPP = { OR: 1, AND: 2, '=': 3, '<>': 3, '<': 3, '>': 3, '<=': 3, '>=': 3, '+': 4, '-': 4, '*': 5, '/': 5 }
function expr(e, need = 0) {
  switch (e.t) {
    case 'num': return String(e.v)
    case 'bytes': return '&H' + e.d.map(b => b.toString(16).padStart(2, '0')).join('')
    case 'var': return e.v
    case 'neg': return '-' + expr(e.e, 6)
    case 'call': return `${e.f}(${e.a.map(x => expr(x)).join(', ')})`
    case 'bin': { const bp = BPP[e.op]; const s = `${expr(e.l, bp)} ${e.op} ${expr(e.r, bp + 1)}`; return bp < need ? `(${s})` : s }
  }
  throw new Error('a reading the printer does not know: ' + e.t)
}
function print(ss, depth = 0) {
  const pad = '  '.repeat(depth), out = []
  for (const s of ss) {
    if (s.t === 'let') out.push(`${pad}${s.name} = ${expr(s.e)}`)
    else if (s.t === 'split') out.push(`${pad}${s.left}, ${s.right} = SPLIT(${expr(s.of)}, ${expr(s.at)})`)
    else if (s.t === 'verify') out.push(`${pad}VERIFY ${expr(s.e)}`)
    else if (s.t === 'signed') out.push(`${pad}SIGNED BY ${expr(s.key)}`)
    else if (s.t === 'notbefore') out.push(`${pad}NOT BEFORE ${expr(s.e)}`)
    else if (s.t === 'notfinal') out.push(`${pad}NOT FINAL`)
    else if (s.t === 'output') {
      out.push(s.kind === 'pay' ? `${pad}OUTPUT ${s.n} = PAY ${expr(s.amount)} TO ${expr(s.key)}`
        : `${pad}OUTPUT ${s.n} = THIS${s.withs.length ? ' WITH ' + s.withs.map(w => `${w.name} = ${expr(w.e)}`).join(', ') : ''}${s.holding ? ` HOLDING ${expr(s.holding)}` : ''}`)
    } else if (s.t === 'if') {
      out.push(`${pad}IF ${expr(s.cond)} THEN`, ...print(s.then, depth + 1))
      let els = s.else
      while (els.length === 1 && els[0].t === 'if') {                // ELSE IF … one END IF closes the chain
        out.push(`${pad}ELSE IF ${expr(els[0].cond)} THEN`, ...print(els[0].then, depth + 1))
        els = els[0].else
      }
      if (els.length) out.push(`${pad}ELSE`, ...print(els, depth + 1))
      out.push(`${pad}END IF`)
    } else throw new Error('a statement the printer does not know: ' + s.t)
  }
  return out
}

/**
 * Read back a covenant basic-sv-1.5-beta.mjs compiled, with its words, a thread's with VERSION SV 1 first.
 * names: { fields?: the DIM names in order, inputs?: the INPUT names in order } (else f0…, in0…)
 * → { text, layout, inputs, signed, state, raw: unbasic's own reading, listedFrom?, warnings }, or { text: null, why }
 *   for a script that is not such a covenant (unbasic reads it as it reads any script).
 */
export function readCovenant(script, names = {}) {
  const all = Array.isArray(script) && script.length && typeof script[0] === 'object' ? script : fromBytes(script)
  // a jetmora thread's covenant: its declaration first, then the frame with a thread's type byte and words
  const thread = declares(all)
  const chunks = thread ? all.slice(DECLARATION_CHUNKS) : all
  const frame = frameOf(chunks, thread)
  if (!frame) return { text: null, why: 'not a covenant basic-sv-1.5-beta.mjs compiles: its frame is not there' }
  const body = chunks.slice(frame.start)
  // each field $ until the program shows it a number
  const fields = frame.layout.map((f, i) => ({ ...f, bytes: true, name: names.fields?.[i] ?? `f${i}` }))
  const after = [...fields.map(f => f.name), ...frame.names.map(r => READ_AS[r]), 'OUTS']
  // the script code's length, its varint first, and where each field's bytes start in it: after its push's length
  const length = toBytes(all).length, scLength = scriptCodeVarIntSize(length) + length
  const fieldAt = []
  for (let at = scriptCodeVarIntSize(length) + (thread ? SV1_DECLARATION.length : 0) + 1, k = 0; k < fields.length; at += fields[k].width + 1, k++) fieldAt.push(at)
  const protect = ['spenderOutputs', ...after.filter(n => n !== 'OUTS')]
  const run = (unlock) => unbasic(body, { stack: [...unlock, 'spenderOutputs', ...after], protect: [...protect, ...unlock], marks: true, moves: true, origin: true })

  // how many pushes the spend makes below its outputs: as many as the program reads from below what is named; then
  // read with that many named, in0 the deepest
  const n = Math.min(run([]).inputs.length, 32)
  let r = run(Array.from({ length: n }, (_, i) => `in${i}`))
  // the deepest is the signature when a CHECKSIG reads it
  const signed = n > 0 && r.lines.some(l => l.includes('CHECKSIG(in0,'))
  const inputNames = Array.from({ length: n - (signed ? 1 : 0) }, (_, i) => names.inputs?.[i] ?? `in${i + (signed ? 1 : 0)}`)
  const unlock = [...(signed ? ['SIGNATURE'] : []), ...inputNames]
  r = run(unlock)
  const outOf = () => ({ layout: fields.map(({ name, width, bytes }) => ({ name, width, bytes })), signed, raw: r.lines, warnings: r.warnings,
    state: Object.fromEntries(fields.map(f => [f.name, f.bytes ? Array.from(f.value) : readScriptNum(Array.from(f.value))])) })
  const out = outOf()
  if (r.listedFrom !== undefined) return { ...out, text: null, inputs: inputNames, listedFrom: r.listedFrom, why: 'the program does not read as BASIC to its end' }

  let ss
  try { ss = parseBasic(r.lines.join('\n') + '\n') } catch (e) { return { ...out, text: null, inputs: inputNames, why: 'its reading did not parse: ' + e.message } }

  // SIGNED BY, NOT BEFORE and NOT FINAL
  const ffff = [0xff, 0xff, 0xff, 0xff]
  const words = (list) => {
    const keep = []
    for (let k = 0; k < list.length; k++) {
      const s = list[k]
      if (s.t === 'if') { keep.push({ ...s, then: words(s.then), else: words(s.else) }); continue }
      if (signed && s.t === 'verify' && isCall(s.e, 'CHECKSIG', 2) && eqx(s.e.a[0], V('SIGNATURE'))) { keep.push({ t: 'signed', key: s.e.a[1] }); continue }
      // a thread's NOT BEFORE: the tick index is at least t
      if (thread && s.t === 'verify' && s.e.t === 'bin' && s.e.op === '>=' && eqx(s.e.l, V('TICK'))) { keep.push({ t: 'notbefore', e: s.e.r }); continue }
      const [a, b, c] = list.slice(k, k + 3)
      if (a?.t === 'verify' && a.e.t === 'bin' && a.e.op === '>=' && eqx(a.e.l, V('LOCKTIME'))) {
        const E = a.e.r
        const kind = { t: 'bin', op: 'OR', l: { t: 'bin', op: '>=', l: E, r: { t: 'num', v: 500000000 } },
          r: { t: 'bin', op: '<', l: V('LOCKTIME'), r: { t: 'num', v: 500000000 } } }
        if (b?.t === 'verify' && eqx(b.e, kind) && c?.t === 'verify' && isCall(c.e, 'NOT', 1) && isCall(c.e.a[0], 'SAMEBYTES', 2)
          && eqx(c.e.a[0].a[0], V('SEQUENCE')) && sameBytes(c.e.a[0].a[1], ffff)) {
          keep.push({ t: 'notbefore', e: E }); k += 2; continue
        }
      }
      if (!thread && s.t === 'verify' && isCall(s.e, 'NOT', 1) && isCall(s.e.a[0], 'SAMEBYTES', 2)
        && eqx(s.e.a[0].a[0], V('SEQUENCE')) && sameBytes(s.e.a[0].a[1], ffff)) { keep.push({ t: 'notfinal' }); continue }
      keep.push(s)
    }
    return keep
  }
  ss = words(ss)
  // the width each value is sure to have where an output is written, as the compiler works it out: each field its
  // width, TXID 32 bytes, what else the program begins with none
  const widths = widthsAt(ss, new Map([...[...unlock, 'spenderOutputs', ...after].map(n => [n, { w: null }]),
    ...fields.map(f => [f.name, { w: f.width }]), ['TXID', { w: 32 }], ['LOCKTIME', { w: 5 }]]), {}, (s) => s.t === 'let')

  // OUTPUT: what the outputs value is made of, on each path
  // PAY's lock: pay-to-key-hash with its length, and on a thread the lock's declaration first
  const payHead = thread ? [0x1e, ...SV1_DECLARATION, 0x76, 0xa9, 0x14] : [0x19, 0x76, 0xa9, 0x14]
  const item = (e, keep, width) => {
    const p = spine(e)
    if (p.length === 4 && isCall(p[0], 'NUM2BIN', 2) && sameBytes(p[0].a[1], [8]) && sameBytes(p[1], payHead)
      && isCall(p[2], 'HASH160', 1) && sameBytes(p[3], [0x88, 0xac])) return { kind: 'pay', amount: p[0].a[0], key: p[2].a[0] }
    if (!isCall(e, 'CAT', 2)) return null
    // THIS holds the spent output's value; THIS … HOLDING amount, NUM2BIN(amount, 8)
    const holding = eqx(e.a[0], V('VALUE')) ? null
      : isCall(e.a[0], 'NUM2BIN', 2) && sameBytes(e.a[0].a[1], [8]) ? e.a[0].a[0] : undefined
    if (holding === undefined) return null
    const it = sliced(spine(e.a[1]), keep, width)
    return it && holding ? { ...it, holding } : it
  }
  // each field's kinds as the outputs write it: 'number' (NUM2BIN to its width: a % field's number, or a $ field's
  // bytes of a sure width) or 'bytes' (its width checked, or sure)
  const written = new Map()
  // THIS: the script code's slices, each push length, and each field, as it stands where it was pushed or written anew
  const SC = V('SCRIPTCODE')
  const numOf = (x) => x?.t === 'num' && Number.isInteger(x.v) ? x.v : x?.t === 'bytes' ? readScriptNum(x.d) : null
  const span = (x) => eqx(x, SC) ? [0, scLength] : isCall(x, 'LEFT', 2) && eqx(x.a[0], SC) && numOf(x.a[1]) !== null ? [0, numOf(x.a[1])]
    : isCall(x, 'SUBSTR', 3) && eqx(x.a[0], SC) && numOf(x.a[1]) !== null && numOf(x.a[2]) !== null ? [numOf(x.a[1]), numOf(x.a[1]) + numOf(x.a[2])]
      : isCall(x, 'RIGHT', 2) && eqx(x.a[0], SC) && numOf(x.a[1]) !== null ? [scLength - numOf(x.a[1]), scLength] : null
  const sliced = (q, keep, width) => {
    if (!frame.names.includes('_sc')) return null
    const withs = [], sizes = [], kinds = []
    let pos = 0
    for (const x of q) {
      const sp = span(x)
      if (sp) { if (sp[0] !== pos) return null; pos = sp[1]; continue }
      const op = fieldAt.indexOf(pos + 1)
      if (op >= 0 && sameBytes(x, [fields[op].width])) { pos += 1; continue }
      const k = fieldAt.indexOf(pos)
      if (k < 0) return null
      const f = fields[k]
      const sized = keep.some(s => sizeCheck(s, f.width) && eqx(s.e.l.a[0], x))
      // the compiler checks no value whose width is sure: a check before one is the program's own
      const sure = width(x) === f.width
      if (isCall(x, 'NUM2BIN', 2) && sameBytes(x.a[1], [f.width])) {
        // which of the two, its other outputs and the program's reads say: `bytes` is the value a $ field takes
        kinds.push([f.name, 'number']); withs.push({ name: f.name, e: x.a[0], bytes: x })
      } else if (eqx(x, V(f.name))) {
        // a $ field the program assigns, written as it stands
        if (sized && !sure) { kinds.push([f.name, 'bytes']); sizes.push({ v: x, w: f.width }) }
      } else if (sure || sized) {
        kinds.push([f.name, 'bytes']); withs.push({ name: f.name, e: x })
        if (!sure) sizes.push({ v: x, w: f.width })
      } else return null
      pos += f.width
    }
    if (pos !== scLength) return null
    for (const [nm, k] of kinds) written.set(nm, new Set([...(written.get(nm) ?? []), k]))
    return { kind: 'this', withs, sizes }
  }
  const sizeCheck = (s, w) => s.t === 'verify' && s.e.t === 'bin' && s.e.op === '=' && isCall(s.e.l, 'SIZE', 1) && eqx(s.e.r, { t: 'num', v: w })
  const raise = (list, acc) => {
    const keep = []
    for (const s of list) {
      if (s.t === 'if') {
        const a = new Map(acc), b = new Map(acc)
        const t = raise(s.then, a), e = raise(s.else, b)
        keep.push({ ...s, then: t, else: e })
        for (const [k, v] of a) acc.set(k, b.has(k) && b.get(k) === v ? v : null)
        continue
      }
      const bind = s.t === 'let' && isCall(s.e, 'SAMEBYTES', 2) && eqx(s.e.a[1], V('OUTPUTS_HASH')) && isCall(s.e.a[0], 'HASH256', 1)
        && isCall(s.e.a[0].a[0], 'CAT', 2) && eqx(s.e.a[0].a[0].a[1], V('spenderOutputs'))
      const made = bind ? s.e.a[0].a[0].a[0] : s.t === 'let' ? s.e : null
      if (made) {
        const p = spine(made)
        const base = p[0].t === 'var' && acc.has(p[0].v) ? acc.get(p[0].v) : undefined
        const items = p.slice(1).map((x) => item(x, keep, widths.get(s) ?? (() => null)))
        if (base !== undefined && base !== null && items.every(Boolean)) {
          items.forEach((it, k) => {
            for (const z of it.sizes ?? []) {
              const at = keep.findLastIndex(x => sizeCheck(x, z.w) && eqx(x.e.l.a[0], z.v))
              if (at >= 0) keep.splice(at, 1)
            }
            keep.push(it.kind === 'pay' ? { t: 'output', n: base + k, kind: 'pay', amount: it.amount, key: it.key }
              : { t: 'output', n: base + k, kind: 'this', withs: it.withs, ...(it.holding ? { holding: it.holding } : {}) })
          })
          if (!bind) acc.set(s.name, base + items.length)
          continue
        }
        if (base === null && p.length === 1) { if (!bind) acc.set(s.name, null); continue }
      }
      keep.push(s)
    }
    return keep
  }
  ss = raise(ss, new Map([['OUTS', 0]]))

  // each field's kind: $ where an output writes it as bytes; where the outputs write it only as NUM2BIN to its width,
  // $ if the program reads it as bytes, else %; never written, as the program reads it: as bytes $; as a number, or by
  // the BIN2NUM the compiler gives a % field read as bytes, %; never read, $. Then that BIN2NUM goes.
  const seen = new Map(fields.map(f => [f.name, new Set()]))
  const numberOnly = (nm) => !!written.get(nm)?.has('number') && !written.get(nm).has('bytes')
  mapReadings(ss, (nm) => numberOnly(nm) ? 'number' : 'bytes', (e, as) => {
    if (as === 'bytes' && isCall(e, 'BIN2NUM', 1) && e.a[0].t === 'var' && seen.has(e.a[0].v)) { seen.get(e.a[0].v).add('converted'); return e }
    if (e.t === 'var' && seen.has(e.v)) seen.get(e.v).add(as)
    return undefined
  })
  for (const f of fields) {
    const u = seen.get(f.name), w = written.get(f.name)
    f.bytes = w?.has('bytes') ? true : w ? u.has('bytes') : u.has('bytes') || !(u.has('converted') || u.has('number'))
  }
  // what each output writes in a field it wrote as NUM2BIN: a $ field that NUM2BIN, a % field its number (none, the
  // field as it stands)
  const field = new Map(fields.map(f => [f.name, f]))
  const settle = (list) => list.map((s) => s.t === 'if' ? { ...s, then: settle(s.then), else: settle(s.else) }
    : s.t !== 'output' || s.kind !== 'this' ? s
      : { ...s, withs: s.withs.flatMap(({ name, e, bytes }) => bytes === undefined ? [{ name, e }]
        : field.get(name).bytes ? [{ name, e: bytes }] : eqx(e, V(name)) ? [] : [{ name, e }]) })
  ss = settle(ss)
  const withAs = (nm) => field.get(nm)?.bytes === false ? 'number' : 'bytes'
  const numericFields = new Set(fields.filter(f => !f.bytes).map(f => f.name))
  ss = mapReadings(ss, withAs, (e, as) =>
    as === 'bytes' && isCall(e, 'BIN2NUM', 1) && e.a[0].t === 'var' && numericFields.has(e.a[0].v) ? e.a[0] : undefined)

  // INPUT: the width checks the frame puts first (each output has taken its own), and BIN2NUM of a number input
  const decl = new Map(inputNames.map(nm => [nm, { name: nm, bytes: true, width: null }]))
  while (ss.length && ss[0].t === 'verify' && ss[0].e.t === 'bin' && (ss[0].e.op === '=' || ss[0].e.op === '<=')
    && isCall(ss[0].e.l, 'SIZE', 1) && ss[0].e.l.a[0].t === 'var' && decl.has(ss[0].e.l.a[0].v) && ss[0].e.r.t === 'num') {
    const d = decl.get(ss[0].e.l.a[0].v)
    d.bytes = ss[0].e.op === '='; d.width = ss[0].e.r.v
    ss = ss.slice(1)
  }
  const numbers = [...decl.values()].filter(d => !d.bytes).map(d => d.name)
  ss = mapReadings(ss, withAs, (e, as) =>
    as === 'bytes' && isCall(e, 'BIN2NUM', 1) && e.a[0].t === 'var' && numbers.includes(e.a[0].v) ? e.a[0] : undefined)

  // a name an IF's arms join is declared before it; where no path reads that first value, the line goes
  const readsIn = (s, nm) => {
    let hit = false
    const see = (e) => deep(e, x => { if (x?.t === 'var' && x.v === nm) hit = true })
    if (s.t === 'if') see(s.cond); else walkExprs([s], see)
    return hit
  }
  /** Does any path through `list` read `nm` before it assigns it? */
  const readFirst = (list, nm) => {
    for (const s of list) {
      if (readsIn(s, nm)) return true
      if (s.t === 'let' && s.name === nm) return false
      if (s.t === 'split' && (s.left === nm || s.right === nm)) return false
      if (s.t === 'if') {
        if (readFirst(s.then, nm) || readFirst(s.else, nm)) return true
        if (assigns(s.then, nm) && assigns(s.else, nm)) return false
      }
    }
    return false
  }
  const assigns = (list, nm) => list.some(s => (s.t === 'let' && s.name === nm) || (s.t === 'split' && (s.left === nm || s.right === nm))
    || (s.t === 'if' && assigns(s.then, nm) && assigns(s.else, nm)))
  const setsSome = (s, names) => (s.t === 'let' && names.has(s.name)) || (s.t === 'split' && (names.has(s.left) || names.has(s.right)))
    || (s.t === 'if' && [...s.then, ...s.else].some(x => setsSome(x, names)))
  const varsOf = (e) => { const n = new Set(); deep(e, x => { if (x?.t === 'var') n.add(x.v) }); return n }
  /**
   * A first value no path reads, of a name declared for what an IF's arms give (`r.joins`): the line goes, unless an
   * IF after it assigns the name in both arms, which the compiler only takes for a name that exists before it. Then
   * the ELSE arm's first line, `t = E`, becomes the declaration and leaves the arm, where nothing between them sets
   * what E reads. A value the script works out, named where it does, stays. `after`: what runs once `list` is done.
   */
  const declared = new Set(r.joins)
  const unread = (list, after = []) => {
    list = list.slice()
    const out = []
    for (let k = 0; k < list.length; k++) {
      const s = list[k]
      const next = [...list.slice(k + 1), ...after]
      if (s.t === 'let' && declared.has(s.name) && !readFirst(next, s.name)) {
        const j = list.findIndex((x, i) => i > k && (readsIn(x, s.name) || setsSome(x, new Set([s.name]))))
        const g = list[j]
        if (g?.t === 'if' && assigns(g.then, s.name) && assigns(g.else, s.name)) {
          const first = g.else[0]
          if (first?.t === 'let' && first.name === s.name && !list.slice(k + 1, j).some(x => setsSome(x, varsOf(first.e)))) {
            out.push({ ...s, e: first.e })
            list[j] = { ...g, else: g.else.slice(1) }
          } else out.push(s)
        }
        continue
      }
      out.push(s.t === 'if' ? { ...s, then: unread(s.then, next), else: unread(s.else, next) } : s)
    }
    return out
  }
  ss = unread(ss)

  const dim = 'DIM ' + fields.map(f => `${f.name}${f.bytes ? '$' : '%'}${f.width}`).join(', ')
  const inp = [...decl.values()].map(d => `${d.name}${d.bytes ? '$' : '%'}${d.width ?? ''}`)
  const text = [...(thread ? ['VERSION SV 1'] : []), dim, ...(inp.length ? ['INPUT ' + inp.join(', ')] : []), ...print(ss)].join('\n') + '\n'
  return { ...outOf(), text, inputs: [...decl.values()], target: thread ? 'thread' : 'mainnet' }
}
