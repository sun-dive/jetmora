// © 2026 sun-dive — Apache License 2.0.
/**
 * Bitcoin Script → BASIC: the decompiler for BSV scripts, beside unbasic-jf.mjs (the jetForth one).
 *
 * This file is grafverse's mint/src/unbasic.ts carried over without @bsv/sdk: the opcode names are its own list
 * (BSV's), and a script's bytes are read into chunks by its own `fromBytes`. It gives the same reading as that file
 * for every script, proved against it at work (test/grafverse-corpus/). grafverse's file is never edited from here.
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
 *         idioms?: runs of opcodes that have a name, supplied by the caller }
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
            && f.before.some(q => q.txt === v.txt))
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
