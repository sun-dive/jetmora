// © 2026 sun-dive — Apache License 2.0.
/**
 * Bitcoin Script → BASIC, version 1.1 beta: unbasic-sv.mjs, and the reading of a covenant basic-sv-beta.mjs compiles.
 *
 * A beta beside unbasic-sv.mjs, which is never edited: it began as that file's copy, and without `protect` it reads
 * every script as that file does (test/unbasic-sv-beta.mjs replays its corpus). `readCovenant` reads a covenant back
 * with the words it was written in: DIM, INPUT, OUTPUT … THIS WITH, PAY … TO, SIGNED BY, NOT BEFORE, TXID.
 *
 * The script is the source and BASIC is a view over it. The method is symbolic execution: the script runs on a
 * stack of expressions, and what comes back is what it computes. An opcode with no BASIC word is rendered as a
 * function (`SPLIT`, `HASH256`, `NUM2BIN`); one it does not model stops the reading, by name, at that opcode. It
 * never guesses: a listing that skipped an opcode would be believed.
 *
 * The listing is a reading, not a source: compiled again it need not give the same bytes.
 */

/** Opcode names, as BSV's table gives them: OP_0, then 0x4c to 0xff (1 to 75 are pushes of that many bytes). */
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
  'SUBSTR', 'LEFT', 'RIGHT', 'LSHIFTNUM', 'RSHIFTNUM', 'NOP9', 'NOP10', 'NOP11', 'NOP12', 'NOP13', 'NOP14', 'NOP15',
  'NOP16', 'NOP17', 'NOP18', 'NOP19', 'NOP20', 'NOP21', 'NOP22', 'NOP23', 'NOP24', 'NOP25', 'NOP26', 'NOP27',
  'NOP28', 'NOP29', 'NOP30', 'NOP31', 'NOP32', 'NOP33', 'NOP34', 'NOP35', 'NOP36', 'NOP37', 'NOP38', 'NOP39',
  'NOP40', 'NOP41', 'NOP42', 'NOP43', 'NOP44', 'NOP45', 'NOP46', 'NOP47', 'NOP48', 'NOP49', 'NOP50', 'NOP51',
  'NOP52', 'NOP53', 'NOP54', 'NOP55', 'NOP56', 'NOP57', 'NOP58', 'NOP59', 'NOP60', 'NOP61', 'NOP62', 'NOP63',
  'NOP64', 'NOP65', 'NOP66', 'NOP67', 'NOP68', 'NOP69', 'NOP70', 'NOP71', 'NOP72', 'NOP73', 'SMALLDATA',
  'SMALLINTEGER', 'PUBKEYS', 'NOP77', 'PUBKEYHASH', 'PUBKEY', 'INVALIDOPCODE',
]

/** Opcode number → name. */
export const NAMES = Object.freeze(Object.fromEntries([[0, 'OP_0'],
  ...NAMED_FROM_4C.map((n, i) => [0x4c + i, 'OP_' + n])]))
/** Name → number, from the same list, so the two cannot disagree. */
const OP = Object.freeze(Object.fromEntries(Object.entries(NAMES).map(([c, n]) => [n, Number(c)])))

/** A script's bytes as chunks: { op } or, for a push, { op, data }. A push running past the end is refused. */
export function fromBytes(bytes) {
  const b = Array.from(bytes)
  const out = []
  for (let i = 0; i < b.length;) {
    const c = b[i++]
    if (c < 1 || c > OP.OP_PUSHDATA4) { out.push({ op: c }); continue }
    const width = c === OP.OP_PUSHDATA1 ? 1 : c === OP.OP_PUSHDATA2 ? 2 : c === OP.OP_PUSHDATA4 ? 4 : 0
    if (i + width > b.length) throw new Error(`${NAMES[c]} at byte ${i - 1}: its length runs past the end of the script`)
    let n = width ? 0 : c
    for (let k = width - 1; k >= 0; k--) n = n * 256 + b[i + k]
    i += width
    if (i + n > b.length) throw new Error(`a push of ${n} bytes at byte ${i - 1 - width} runs past the end of the script`)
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

/**
 * Read a script as BASIC.
 * opts: { stack?: what the stack holds when it starts, bottom first (the unlocking script's pushes, named),
 *         idioms?: runs of opcodes that have a name, supplied by the caller,
 *         protect?: names an IF's arms never reuse for a value they both reach: a fresh name is made instead,
 *         marks?: when an inner IF's declarations go in above the outer IFs, move those IFs' marks down with them.
 *                 Without it (as unbasic-sv.mjs and grafverse read), an outer IF's assignments that follow such an
 *                 inner IF are written that many lines too early }
 * → { lines, stack: what is left, as expressions, stoppedAt?: where an unmodelled opcode stopped it, warnings }
 */
export function unbasic(chunks, opts = {}) {
  const st = (opts.stack ?? []).map(atom)
  const alt = []
  const lines = []
  const warnings = []
  let depth = 0
  let temps = 0
  const emit = (s) => {
    for (const one of s.split('\n')) lines.push('  '.repeat(depth) + one)
  }
  const nextTemp = () => `t${++temps}`

  /** A duplicated computation gets a name and a line of its own: the script computes it once. */
  const materialise = (v) => {
    if (v.simple) return v
    const t = nextTemp()
    emit(`${t} = ${v.txt}`)
    return atom(t)
  }

  const pop = () => {
    const v = st.pop()
    if (!v) throw new Error('the script reads below the bottom of the stack')
    return v
  }

  const ifs = []
  const protect = new Set(opts.protect ?? [])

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
  }

  for (let i = 0; i < chunks.length; i++) {
    const ch = chunks[i]
    const c = ch.op
    const name = NAMES[c] ?? `OP_${c}`
    try {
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

      // literals: a short push is a number, a long one (a hash, a key) is &H bytes
      if (ch.data && ch.data.length) {
        st.push(atom(ch.data.length <= 6 ? String(readScriptNum(ch.data)) : `&H${HEX(ch.data)}`))
        continue
      }
      if (c === OP.OP_0) { st.push(atom('0')); continue }
      if (c >= OP.OP_1 && c <= OP.OP_16) { st.push(atom(String(c - OP.OP_1 + 1))); continue }
      if (c === OP.OP_1NEGATE) { st.push(atom('-1')); continue }

      // the shuffles move expressions rather than compute anything
      if (c === OP.OP_DUP) { const v = materialise(pop()); st.push(v, v); continue }
      if (c === OP.OP_DROP) { pop(); continue }
      if (c === OP.OP_2DROP) { pop(); pop(); continue }
      if (c === OP.OP_NIP) { const t = pop(); pop(); st.push(t); continue }
      if (c === OP.OP_SWAP) { const b2 = pop(), a2 = pop(); st.push(b2, a2); continue }
      if (c === OP.OP_OVER) { const b2 = pop(), a2 = materialise(pop()); st.push(a2, b2, a2); continue }
      if (c === OP.OP_TUCK) { const b2 = materialise(pop()), a2 = pop(); st.push(b2, a2, b2); continue }
      if (c === OP.OP_ROT) { const c3 = pop(), b3 = pop(), a3 = pop(); st.push(b3, c3, a3); continue }
      if (c === OP.OP_2DUP) {
        const b2 = materialise(pop()), a2 = materialise(pop()); st.push(a2, b2, a2, b2); continue
      }
      if (c === OP.OP_DEPTH) { st.push(atom(String(st.length))); continue }
      if (c === OP.OP_TOALTSTACK) { alt.push(pop()); continue }
      if (c === OP.OP_FROMALTSTACK) {
        const v = alt.pop()
        if (!v) throw new Error('FROMALTSTACK on an empty altstack')
        st.push(v); continue
      }
      // PICK and ROLL are followed at a constant depth, which is what the compiler writes
      if (c === OP.OP_PICK || c === OP.OP_ROLL) {
        const d = pop()
        const n = Number(d.txt)
        if (!Number.isInteger(n) || n < 0) {
          throw new Error(`${name} at a depth that is itself computed (${d.txt}) — this reader follows ` +
            'constant depths, which is what the assembler produces; a computed one it cannot')
        }
        if (n >= st.length) {
          const named = (opts.stack ?? []).length
          throw new Error(`${name} reaches ${n} deep, but only ${st.length} items are on the stack ` +
            `(${named} named by you, the rest pushed by the script itself). Name ${n + 1 - st.length} ` +
            'more, bottom first — those are what the unlocking script puts there')
        }
        const idx = st.length - 1 - n
        if (c === OP.OP_PICK) { const v = materialise(st[idx]); st[idx] = v; st.push(v) }
        else st.push(st.splice(idx, 1)[0])
        continue
      }

      // arithmetic, and the words BASIC writes as functions
      if (ARITH[c]) { const r = pop(), l = pop(); st.push(bin(l, ARITH[c], r)); continue }
      if (FN1[c]) { st.push(call(FN1[c], pop())); continue }
      if (FN2[c]) { const r = pop(), l = pop(); st.push(call(FN2[c], l, r)); continue }
      if (c === OP.OP_1ADD) { st.push(bin(pop(), '+', atom('1'))); continue }
      if (c === OP.OP_1SUB) { st.push(bin(pop(), '-', atom('1'))); continue }
      if (c === OP.OP_EQUAL) { const r = pop(), l = pop(); st.push(call('SAMEBYTES', l, r)); continue }
      if (c === OP.OP_SIZE) { const v = st[st.length - 1]; st.push(call('SIZE', v)); continue }
      if (c === OP.OP_CHECKSIG) { const k = pop(), s = pop(); st.push(call('CHECKSIG', s, k)); continue }

      // OP_SPLIT gives two values, so both get names
      if (c === OP.OP_SPLIT) {
        const n = pop(), v = pop()
        const l = nextTemp(), r = nextTemp()
        emit(`${l}, ${r} = SPLIT(${v.txt}, ${n.txt})`)
        st.push(atom(l), atom(r)); continue
      }

      // OP_IFDUP is not followed: it makes the stack's height depend on a value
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
        const hi = pop(), lo = pop(), x = pop(); st.push(call('WITHIN', x, lo, hi)); continue
      }
      // OP_REVERSEBYTES, read only, by BSV's number (the name list calls 0xbc OP_NOP13)
      if (c === 0xbc) { st.push(call('REVERSE', pop())); continue }

      if (c === OP.OP_VERIFY) { emit(`VERIFY ${pop().txt}`); continue }
      if (c === OP.OP_EQUALVERIFY) {
        const r = pop(), l = pop(); emit(`VERIFY ${call('SAMEBYTES', l, r).txt}`); continue
      }
      // NUMEQUALVERIFY compares numbers, EQUALVERIFY byte strings
      if (c === OP.OP_NUMEQUALVERIFY) {
        const r = pop(), l = pop(); emit(`VERIFY ${bin(l, '=', r).txt}`); continue
      }
      if (c === OP.OP_CHECKSIGVERIFY) {
        const k = pop(), s = pop(); emit(`VERIFY ${call('CHECKSIG', s, k).txt}`); continue
      }
      if (c === OP.OP_RETURN) { emit('STOP'); continue }
      if (c === OP.OP_NOP) continue

      if (c === OP.OP_IF || c === OP.OP_NOTIF) {
        const cond = pop()
        emit(`IF ${c === OP.OP_NOTIF ? `NOT(${cond.txt})` : cond.txt} THEN`)
        ifs.push({ before: st.slice(), altBefore: alt.slice(), thenMark: lines.length })
        depth++
        continue
      }
      if (c === OP.OP_ELSE) {
        const f = ifs[ifs.length - 1]
        if (!f) throw new Error('ELSE with no IF')
        f.thenEnd = st.slice()
        st.length = 0; st.push(...f.before)
        // both arms start from the same machine, and it has two stacks
        f.altEnd = alt.slice()
        alt.length = 0; alt.push(...f.altBefore)
        depth--; emit('ELSE'); depth++
        f.elseMark = lines.length
        continue
      }
      if (c === OP.OP_ENDIF) {
        const f = ifs.pop()
        if (!f) throw new Error('ENDIF with no IF')
        depth--
        const thenArm = f.thenEnd ?? f.before
        // arms that leave different depths are a defect only when an opcode after the ENDIF reads across them
        if (f.altEnd && f.altEnd.length !== alt.length) {
          warnings.push(`⚠ the arms of the IF at line ${f.thenMark} leave DIFFERENT ALTSTACK ` +
            `depths (then ${f.altEnd.length}, else ${alt.length}) — whatever pops from it next is wrong`)
        }
        if (thenArm.length !== st.length && i !== chunks.length - 1) {
          warnings.push(`⚠ the arms of the IF at line ${f.thenMark} leave DIFFERENT stack depths ` +
            `(then ${thenArm.length}, else ${st.length}), and ${chunks.length - 1 - i} opcode(s) follow ` +
            'this ENDIF — every depth they read is computed against a stack that only one arm produced')
        }
        // where the arms differ, the slot is one variable given in each arm: reuse its name, or name it before the IF
        const merged = []
        const pad = '  '.repeat(depth + 1), pad0 = '  '.repeat(depth)
        const thenIns = [], elseIns = [], preIns = []
        const used = new Set()
        const n = Math.min(thenArm.length, st.length)
        for (let k = 0; k < n; k++) {
          const a2 = thenArm[k], b2 = st[k]
          if (a2.txt === b2.txt) { merged.push(a2); continue }
          const cand = [a2, b2].find(v => v.simple && !/^-?\d+$/.test(v.txt) && !v.txt.startsWith('&H')
            && f.before.some(q => q.txt === v.txt) && !protect.has(v.txt))
          let t
          if (cand && !used.has(cand.txt)) t = cand.txt
          else {
            t = nextTemp()
            preIns.push(`${t} = ${k < f.before.length ? f.before[k].txt : '0'}`)
          }
          used.add(t)
          thenIns.push(`${pad}${t} = ${a2.txt}`)
          elseIns.push(`${pad}${t} = ${b2.txt}`)
          merged.push(atom(t))
        }
        // highest index first, so each insertion leaves the ones below it in place; declarations hoist to the
        // outermost IF
        if (thenIns.length) {
          lines.push(...elseIns)
          const hoist = (ifs.length ? ifs[0].thenMark : f.thenMark) - 1
          if (f.elseMark !== undefined) {
            lines.splice(f.elseMark - 1, 0, ...thenIns)
            if (preIns.length) lines.splice(hoist, 0, ...preIns)
          } else {
            lines.splice(lines.length - elseIns.length, 0, ...thenIns, `${pad0}ELSE`)
            if (preIns.length) lines.splice(hoist, 0, ...preIns)
          }
          // the declarations went in above every open IF's marks: with `marks`, those marks move down with them
          if (opts.marks && preIns.length) {
            for (const g of ifs) { g.thenMark += preIns.length; if (g.elseMark !== undefined) g.elseMark += preIns.length }
          }
        }
        st.length = 0; st.push(...merged)
        emit('END IF')
        continue
      }

      // anything else stops the reading, by name
      return {
        lines, stack: st.map(v => v.txt), warnings,
        stoppedAt: `${name} at opcode ${i} — this reader does not model it, and guessing what it leaves ` +
          'on the stack would make every line after it fiction',
      }
    } catch (e) {
      return {
        lines, stack: st.map(v => v.txt), warnings,
        stoppedAt: `${name} at opcode ${i}: ${e.message}`,
      }
    }
  }
  // what is left on the stack is named, as the author would have written it
  for (let k = 0; k < st.length; k++) if (!st[k].simple) st[k] = materialise(st[k])
  if (ifs.length) warnings.push(`⚠ ${ifs.length} IF(s) never closed by an ENDIF`)
  for (const v of alt) warnings.push(`⚠ left on the altstack: ${v.txt}`)
  return { lines, stack: st.map(v => v.txt), warnings }
}

/** A full listing, numbered the way BASIC always was. */
export function unbasicListing(chunks, opts = {}) {
  const r = unbasic(chunks, opts)
  const out = r.lines.map((l, i) => `${String((i + 1) * 10).padStart(5)} ${l}`)
  if (r.stack.length) {
    out.push('', 'REM  left on the stack, top last:')
    r.stack.forEach((s, i) => out.push(`REM    [${i}] ${s}`))
  }
  if (r.warnings.length) { out.push(''); r.warnings.forEach(w => out.push(`REM  ${w}`)) }
  if (r.stoppedAt) out.push('', `REM  ⚠ STOPPED: ${r.stoppedAt}`)
  return out.join('\n')
}

// ── a covenant read back with its words (1.1 beta) ───────────────────────────────────────────────────
// basic-sv-beta.mjs writes the same frame every time, so the reader checks it piece by piece against what that compiler
// writes, learning the DIM fields (widths from the state's pushes, number or bytes from the peel) and which preimage
// fields the frame reads. The program after the frame is read by `unbasic` with every slot named, parsed as BASIC, and
// each word's written-out form raised back to the word. Where a form is not recognised it stays as the BASIC it reads
// as, so nothing is hidden.

import { FRAME, parseBasic, PN, snum, OP as B } from './basic-sv-beta.mjs'

const READ_AS = { _ho: 'OUTPUTS_HASH', _v8: 'VALUE', _lock: 'LOCKTIME', _seq: 'SEQUENCE', TXID: 'TXID' }
const same = (a, b) => a.op === b.op && JSON.stringify(a.data ? Array.from(a.data) : null) === JSON.stringify(b.data ? Array.from(b.data) : null)

/** The frame basic-sv-beta.mjs writes, or null: { layout: [{ width, bytes, value }], reads, start }. */
function frameOf(chunks) {
  let i = 0
  const head = []
  while (i < chunks.length && chunks[i].data && chunks[i].op >= 1 && chunks[i].op <= 75) head.push(chunks[i++].data)
  if (!head.length) return null
  const at = (seq) => {
    if (i + seq.length > chunks.length || seq.some((c, k) => !same(chunks[i + k], c))) return false
    i += seq.length
    return true
  }
  for (let k = 0; k < Math.floor(head.length / 2); k++) if (!at([{ op: B.OP_2DROP }])) return null
  if (head.length % 2 && !at([{ op: B.OP_DROP }])) return null
  if (!at(FRAME.pushTxVerifyOps())) return null
  const reads = []
  for (const name of ['_ho', '_v8', '_lock', '_seq', 'TXID']) {
    if (at([PN(reads.length), { op: B.OP_PICK }, ...FRAME.PREIMAGE[name]()])) reads.push(name)
  }
  if (reads[0] !== '_ho' || reads[1] !== '_v8') return null
  if (!at([PN(reads.length), { op: B.OP_ROLL }, ...FRAME.PREIMAGE.scriptCode()])) return null
  if (!(chunks[i]?.op === 1 && chunks[i].data)) return null
  i++
  if (!at([{ op: B.OP_SPLIT }])) return null
  const layout = []
  for (let k = 0; k < head.length; k++) {
    if (k > 0 && !at([{ op: B.OP_1 }, { op: B.OP_SPLIT }, { op: B.OP_NIP }])) return null
    if (!at([PN(head[k].length), { op: B.OP_SPLIT }])) return null
    const num = at([{ op: B.OP_SWAP }, { op: B.OP_BIN2NUM }, { op: B.OP_SWAP }])
    layout.push({ width: head[k].length, bytes: !num, value: head[k] })
  }
  if (!at([PN(0)])) return null
  return { layout, reads, start: i }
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
    case 'output': return s.kind === 'pay' ? { ...s, amount: f(s.amount), key: f(s.key) } : { ...s, withs: s.withs.map(w => ({ ...w, e: f(w.e) })) }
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
    else if (s.t === 'output') {
      out.push(s.kind === 'pay' ? `${pad}OUTPUT ${s.n} = PAY ${expr(s.amount)} TO ${expr(s.key)}`
        : `${pad}OUTPUT ${s.n} = THIS${s.withs.length ? ' WITH ' + s.withs.map(w => `${w.name} = ${expr(w.e)}`).join(', ') : ''}`)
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
 * Read back a covenant basic-sv-beta.mjs compiled, with its words.
 * names: { fields?: the DIM names in order, inputs?: the INPUT names in order } (else f0…, in0…)
 * → { text, layout, inputs, signed, state, raw: unbasic's own reading, stoppedAt?, warnings }, or { text: null, why }
 *   for a script that is not such a covenant (unbasic reads it as it reads any script).
 */
export function readCovenant(script, names = {}) {
  const chunks = Array.isArray(script) && script.length && typeof script[0] === 'object' ? script : fromBytes(script)
  const frame = frameOf(chunks)
  if (!frame) return { text: null, why: 'not a covenant basic-sv-beta.mjs compiles: its frame is not there' }
  const body = chunks.slice(frame.start)
  const fields = frame.layout.map((f, i) => ({ ...f, name: names.fields?.[i] ?? `f${i}` }))
  const after = [...frame.reads.map(r => READ_AS[r]), 'PRE', ...fields.map(f => f.name), 'SUF', 'OUTS']
  const protect = ['spenderOutputs', ...after.filter(n => n !== 'OUTS')]
  const run = (unlock) => unbasic(body, { stack: [...unlock, 'spenderOutputs', ...after], protect: [...protect, ...unlock], marks: true })

  // how many pushes the spend makes below its outputs: as many as the program reaches for
  let n = 0, r
  for (; n <= 32; n++) {
    r = run(Array.from({ length: n }, (_, i) => `in${i}`))
    if (!/reaches \d+ deep/.test(r.stoppedAt ?? '')) break
  }
  // the deepest is the signature when a CHECKSIG reads it
  const signed = n > 0 && r.lines.some(l => l.includes('CHECKSIG(in0,'))
  const inputNames = Array.from({ length: n - (signed ? 1 : 0) }, (_, i) => names.inputs?.[i] ?? `in${i + (signed ? 1 : 0)}`)
  const unlock = [...(signed ? ['SIGNATURE'] : []), ...inputNames]
  r = run(unlock)
  const state = Object.fromEntries(fields.map(f => [f.name, f.bytes ? Array.from(f.value) : readScriptNum(Array.from(f.value))]))
  const out = { layout: fields.map(({ name, width, bytes }) => ({ name, width, bytes })), signed, state, raw: r.lines, warnings: r.warnings }
  if (r.stoppedAt) return { ...out, text: null, inputs: inputNames, stoppedAt: r.stoppedAt, why: 'the program stopped the reading' }

  let ss
  try { ss = parseBasic(r.lines.join('\n') + '\n') } catch (e) { return { ...out, text: null, inputs: inputNames, why: 'its reading did not parse: ' + e.message } }

  // SIGNED BY and NOT BEFORE
  const ffff = [0xff, 0xff, 0xff, 0xff]
  const words = (list) => {
    const keep = []
    for (let k = 0; k < list.length; k++) {
      const s = list[k]
      if (s.t === 'if') { keep.push({ ...s, then: words(s.then), else: words(s.else) }); continue }
      if (signed && s.t === 'verify' && isCall(s.e, 'CHECKSIG', 2) && eqx(s.e.a[0], V('SIGNATURE'))) { keep.push({ t: 'signed', key: s.e.a[1] }); continue }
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
      keep.push(s)
    }
    return keep
  }
  ss = words(ss)

  // OUTPUT: what the outputs value is made of, on each path
  const item = (e) => {
    const p = spine(e)
    if (p.length === 4 && isCall(p[0], 'NUM2BIN', 2) && sameBytes(p[0].a[1], [8]) && sameBytes(p[1], [0x19, 0x76, 0xa9, 0x14])
      && isCall(p[2], 'HASH160', 1) && sameBytes(p[3], [0x88, 0xac])) return { kind: 'pay', amount: p[0].a[0], key: p[2].a[0] }
    if (!isCall(e, 'CAT', 2) || !eqx(e.a[0], V('VALUE'))) return null
    const q = spine(e.a[1])
    if (q.length !== 2 * fields.length + 1 || !eqx(q[0], V('PRE')) || !eqx(q[q.length - 1], V('SUF'))) return null
    const withs = [], sizes = []
    for (let k = 0; k < fields.length; k++) {
      const f = fields[k]
      if (k > 0 && !sameBytes(q[2 * k], [f.width])) return null
      const enc = q[2 * k + 1]
      let v = enc
      if (!f.bytes) { if (!isCall(enc, 'NUM2BIN', 2) || !sameBytes(enc.a[1], [f.width])) return null; v = enc.a[0] }
      if (!eqx(v, V(f.name))) withs.push({ name: f.name, e: v })
      if (f.bytes) sizes.push({ v, w: f.width })
    }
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
        const items = p.slice(1).map(item)
        if (base !== undefined && base !== null && items.every(Boolean)) {
          items.forEach((it, k) => {
            for (const z of it.sizes ?? []) {
              const at = keep.findLastIndex(x => sizeCheck(x, z.w) && eqx(x.e.l.a[0], z.v))
              if (at >= 0) keep.splice(at, 1)
            }
            keep.push(it.kind === 'pay' ? { t: 'output', n: base + k, kind: 'pay', amount: it.amount, key: it.key }
              : { t: 'output', n: base + k, kind: 'this', withs: it.withs })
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

  // INPUT: the width checks the frame puts first (each output has taken its own), and BIN2NUM of a number input
  const decl = new Map(inputNames.map(nm => [nm, { name: nm, bytes: true, width: null }]))
  while (ss.length && ss[0].t === 'verify' && ss[0].e.t === 'bin' && (ss[0].e.op === '=' || ss[0].e.op === '<=')
    && isCall(ss[0].e.l, 'SIZE', 1) && ss[0].e.l.a[0].t === 'var' && decl.has(ss[0].e.l.a[0].v) && ss[0].e.r.t === 'num') {
    const d = decl.get(ss[0].e.l.a[0].v)
    d.bytes = ss[0].e.op === '='; d.width = ss[0].e.r.v
    ss = ss.slice(1)
  }
  const numbers = [...decl.values()].filter(d => !d.bytes).map(d => d.name)
  const unnum = (e) => isCall(e, 'BIN2NUM', 1) && e.a[0].t === 'var' && numbers.includes(e.a[0].v) ? e.a[0]
    : e.t === 'bin' ? { ...e, l: unnum(e.l), r: unnum(e.r) } : e.t === 'neg' ? { ...e, e: unnum(e.e) }
      : e.t === 'call' ? { ...e, a: e.a.map(unnum) } : e
  const renames = []
  const bareNum = (list) => {
    const keep = []
    for (const s of list) {
      if (s.t === 'let' && /^t\d+$/.test(s.name) && isCall(s.e, 'BIN2NUM', 1) && s.e.a[0].t === 'var' && numbers.includes(s.e.a[0].v)) {
        renames.push([s.name, s.e.a[0].v])
        continue
      }
      keep.push(s.t === 'if' ? { ...s, then: bareNum(s.then), else: bareNum(s.else) } : s)
    }
    return keep
  }
  ss = bareNum(ss)
  for (const [from, to] of renames) ss = mapExprs(ss, (e) => rename(e, from, to))
  ss = mapExprs(ss, unnum)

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
   * A first value no path reads: the line goes, unless an IF after it assigns the name in both arms, which the
   * compiler only takes for a name that exists before it. Then the ELSE arm's first line, `t = E`, becomes the
   * declaration and leaves the arm, where nothing between them sets what E reads. `after`: what runs once `list` is done.
   */
  const unread = (list, after = []) => {
    list = list.slice()
    const out = []
    for (let k = 0; k < list.length; k++) {
      const s = list[k]
      const next = [...list.slice(k + 1), ...after]
      if (s.t === 'let' && /^t\d+$/.test(s.name) && !readFirst(next, s.name)) {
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
  const text = [dim, ...(inp.length ? ['INPUT ' + inp.join(', ')] : []), ...print(ss)].join('\n') + '\n'
  return { ...out, text, inputs: [...decl.values()] }
}
