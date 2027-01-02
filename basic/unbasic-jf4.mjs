// © 2027 sun-dive. Apache License 2.0 - see LICENSE.
/**
 * jetForth 4 → BASIC: a covenant of jetmora's threads read back as the program it says.
 *
 *   unbasic(script, { fields, inputs }) → what any jetForth 4 script says. The names are the caller's to give: a script
 *                                         keeps none, so without them they are f1, f2 … and in1, in2 …
 *     { text        BASIC, VERSION JF 4 its first line
 *       same        whether that text compiles to these bytes, every one: it was compiled and compared, here. It is false only
 *                   for a script that BASIC cannot write, and the text is then its words, one a line
 *       kind        'covenant': compileCovenant(text, { state }) writes it. 'program': compileBasic(text, { leave }) does
 *       state       a covenant's fields as this script holds them: bytes, or a bigint for a % field
 *       leave       the names a program leaves on the stack, where its text alone does not say it
 *       notes }     what the text does not say of the script, each a line
 *   listing(script) → the same script one word a line, OP and PUSH, nothing read into it
 *
 * ── HOW IT READS ─────────────────────────────────────────────────────────────────────────────────────────────────────
 * The script runs on a stack of expressions in place of values. A word that works something out leaves the expression of
 * it. A value used where it was left stays part of an expression; one that the script moves or copies, or that still lies
 * there as a statement ends, is given a name where it was worked out.
 *
 *   names         Every value has a name of its own at first. Two become one where the script holds them for one: a new value
 *                 from under which the old one is dropped, x = …; what the arms of an IF leave in one place, or a pass leaves for
 *                 the next. They stay two where one is given a value while the other is still to be read.
 *   what is the   Its moves, copies and zeros before an IF or a loop, and the moves, copies and drops that end an arm or a
 *   compiler's    pass, are left out: the compiler makes them again.
 *   what wrote    A statement t = x writes nothing where x is on top and is not read again. It shows only in what the script
 *   nothing       does elsewhere: a copy where the last read would be a move, a value brought up that nothing gives a new one.
 *                 There, such a statement is tried in each place it may have stood.
 *
 * Each reading is compiled, and the chunks it gives held beside the script's. From the reading that differs in the fewest
 * words the next ones are made, until one gives the same. In a covenant, its fields, INPUTs, signature and outputs then get
 * back the words they are written with.
 *
 * A script by another hand is read in the same way. From the first word on that BASIC has none for (a CALL, a ?DO, LEAVE,
 * ABORT, a depth worked out as it runs, an IF whose arms leave different depths), it goes on as OP and PUSH lines, one word a
 * line; and so it is from its start where no BASIC is found that compiles to it.
 */
import { JF4, jf4Name } from '../tools/ops-jf4.mjs'
import { DECLARATION, GIVES_FLAG, FUNCTION, OPERATOR, WORD, V, N, C, bin, numberOf, snum, push, fixedWidth, lengthBytes, chunksOf, constValue,
  assignedBy, readsOf, mapReadings, widthsAt, isText, compileBasic, compileCovenant } from './basic-jf4.mjs'

export const UNBASIC_JF4_VERSION = '0.2'

const same = (a, b) => a.length === b.length && a.every((x, k) => x === b[k])
const hex = (d) => d.map((x) => x.toString(16).padStart(2, '0')).join('')
const B = (d) => ({ t: 'bytes', d })

// ── A SCRIPT'S WORDS ─────────────────────────────────────────────────────────────────────────────────────────────────
const COUNTED = [JF4.DO, JF4['?DO'], JF4.CALL]
/**
 * A script's bytes as the compiler's chunks: { op }, a push { op, data }, a loop's start or a CALL { op, count }.
 * → { chunks, cut: the byte where a push, or a number that has to follow a word, is not whole; -1 where every one is }
 */
export function fromBytes(script) {
  const b = Array.from(script), chunks = []
  /** The push at p: { data, end }, or null. */
  const pushAt = (p) => {
    const code = b[p]
    if (code >= 0x51 && code <= 0x60) return { data: [code - 0x50], end: p + 1 }
    if (code === 0x4f) return { data: [0x81], end: p + 1 }
    if (!(code <= 0x4e)) return null
    const wide = code <= 0x4b ? 0 : code === 0x4c ? 1 : code === 0x4d ? 2 : 4
    if (p + 1 + wide > b.length) return null
    const n = wide ? b.slice(p + 1, p + 1 + wide).reduceRight((v, x) => v * 256 + x, 0) : code, end = p + 1 + wide + n
    return end > b.length ? null : { data: b.slice(p + 1 + wide, end), end }
  }
  for (let p = 0; p < b.length;) {
    const code = b[p], at = pushAt(p)
    if (at) { chunks.push(code > 0 && code <= 0x4e ? { op: code, data: at.data } : { op: code }); p = at.end; continue }
    if (code <= 0x4e) return { chunks, cut: p }
    if (!COUNTED.includes(code)) { chunks.push({ op: code }); p++; continue }
    const n = pushAt(p + 1), count = n && n.data.length <= 4 ? numberOf(n.data) : -1n
    if (count < 0n) return { chunks, cut: p }
    chunks.push({ op: code, count: Number(count) })
    p = n.end
  }
  return { chunks, cut: -1 }
}
/** The bytes a chunk pushes, or null where it is no push. */
const pushed = (c) => c.data ?? (c.op === 0 ? [] : c.op === 0x4f ? [0x81] : c.op >= 0x51 && c.op <= 0x60 ? [c.op - 0x50] : null)

/** Chunks as OP and PUSH lines, each as compileBasic writes it back; a push of more than four bytes in hex. */
function asLines(chunks) {
  const out = []
  for (let k = 0; k < chunks.length; k++) {
    const c = chunks[k], d = pushed(c), name = jf4Name(c.op)
    if (d) out.push(`PUSH ${d.length <= 4 && same(snum(numberOf(d)), d) ? numberOf(d) : `&H${hex(d)}`}`)
    else if (c.count !== undefined) out.push(`OP ${name} ${c.count}`)
    else if (c.op === JF4['ABORT"'] && chunks[k + 1] && pushed(chunks[k + 1])) out.push(`OP ${name} &H${hex(pushed(chunks[++k]))}`)
    else out.push(name.startsWith('0x') ? `REM the byte ${name}, which is no word of jetForth 4` : `OP ${name}`)
  }
  return out
}
/** Any script one word a line. */
export function listing(script) {
  const b = Array.from(script), named = same(b.slice(0, DECLARATION.length), DECLARATION), { chunks, cut } = fromBytes(b.slice(named ? DECLARATION.length : 0))
  return [named ? 'VERSION JF 4' : 'REM it does not start with VER JF 4', ...asLines(chunks), ...(cut < 0 ? [] : [`REM from byte ${cut + (named ? DECLARATION.length : 0)} on, no word is whole`])].join('\n') + '\n'
}

// ── WHAT EACH WORD SAYS ──────────────────────────────────────────────────────────────────────────────────────────────
/** A literal's number, where its bytes are that number's shortest; else undefined. */
const numberIn = (e) => e.t === 'num' ? e.v : e.t === 'bytes' && same(snum(numberOf(e.d)), e.d) ? numberOf(e.d) : undefined
/** Whether an expression gives 1 or 0 and nothing else. */
const isFlag = (e) => e.t === 'multisig' || (e.t === 'bin' && GIVES_FLAG.has(OPERATOR[e.op])) || (e.t === 'call' && e.f !== 'SIZE' && GIVES_FLAG.has(FUNCTION[e.f][1]))
/** Whether the compiler knows an expression's number, each literal in it a number; or that it has none, as a division by 0. */
const known = (e) => { try { return constValue(mapE(e, (x) => x.t === 'bytes' ? N(numberOf(x.d)) : x), new Map()) !== undefined } catch { return true } }
/** x moved n bits to the left or the right, as a multiply or a divide by 2 ^ n where the compiler writes that so. */
function shifted(x, n, by, word) {
  const k = numberIn(n)
  if (k !== undefined) return k >= 2n && k <= 4096n ? bin(by, x, N(1n << k)) : C(word, x, n)
  if (known(n)) return C(word, x, n)
  const power = bin('^', N(2), n)
  return by === '*' && numberIn(x) === 1n ? power : bin(by, x, power)
}
/** x times or divided by y, as the script has it: a power of 2 known only as it runs would make the compiler shift instead. */
const times = (op) => (l, r) => bin(op, l, r.t === 'bin' && r.op === '^' ? C('LSHIFTNUM', N(1), r.r) : r)
/** What a word takes and the expression it leaves. */
const MEANS = new Map([
  ...Object.entries(OPERATOR).map(([name, code]) => [code, [2, name === '*' || name === '/' ? times(name) : (l, r) => bin(name, l, r)]]),
  ...Object.entries(FUNCTION).map(([name, [takes, code]]) => [code, [takes, (...a) => C(name, ...a)]]),
  ...Object.entries({
    '1+': (e) => bin('+', e, N(1)), '1-': (e) => bin('-', e, N(1)), '2*': (e) => bin('*', e, N(2)), '2/': (e) => bin('/', e, N(2)),
    '0=': (e) => isFlag(e) ? C('NOT', e) : bin('=', e, N(0)), '0<>': (e) => isFlag(e) ? C('ISTRUE', e) : bin('<>', e, N(0)),
    '0<': (e) => bin('<', e, N(0)), '0>': (e) => bin('>', e, N(0)), NEGATE: (e) => known(e) ? C('NEGATE', e) : { t: 'neg', e },
  }).map(([name, f]) => [JF4[name], [1, f]]),
  [JF4.LSHIFT, [2, (x, n) => shifted(x, n, '*', 'LSHIFTNUM')]], [JF4.RSHIFT, [2, (x, n) => shifted(x, n, '/', 'RSHIFTNUM')]],
])
const WORDS = new Map(Object.entries(WORD).map(([name, code]) => [code, name]))
/** A check and its VERIFY in one word: the check. */
const CHECKS = new Map([['EQUALVERIFY', 'EQUAL'], ['NUMEQUALVERIFY', '='], ['CHECKSIGVERIFY', 'CHECKSIG'], ['CHECKMULTISIGVERIFY', 'CHECKMULTISIG'],
  ['ED25519-CHECKSIGVERIFY', 'ED25519-CHECKSIG']].map(([a, b]) => [JF4[a], JF4[b]]))
/** Words that only move, copy or drop what is there, each as the depths it does that at, one after another. */
const MOVES = new Map(Object.entries({
  DUP: [['copy', 0]], OVER: [['copy', 1]], SWAP: [['move', 1]], ROT: [['move', 2]], DROP: [['drop', 0]], NIP: [['drop', 1]], '2DROP': [['drop', 0], ['drop', 0]],
  '2DUP': [['copy', 1], ['copy', 1]], '3DUP': [['copy', 2], ['copy', 2], ['copy', 2]], '2OVER': [['copy', 3], ['copy', 3]], TUCK: [['move', 1], ['copy', 1]],
  '2SWAP': [['move', 3], ['move', 3]], '2ROT': [['move', 5], ['move', 5]],
}).map(([name, list]) => [JF4[name], list]))

/** BASIC has no word for this. */
class Beyond extends Error {}

/**
 * Chunks as blocks of steps: { k: 'copy' | 'move' | 'drop', d }, { k: 'lit', d }, { k: 'does', takes, f }, { k: 'size', kept },
 * { k: 'word', e }, { k: 'check' }, { k: 'split' }, { k: 'sep' }, { k: 'multi' }, { k: 'if', not, arms } and { k: 'do', n, body },
 * each with `at`, the chunk it is. → { steps, rest: the chunk from which BASIC has no word for it, or -1, why }
 */
function blocksOf(chunks) {
  let p = 0
  const block = (ends, top) => {
    const steps = []
    for (;;) {
      if (p >= chunks.length) { if (top) return { steps, rest: -1 }; throw new Beyond('a block that is never closed') }
      const at = p, c = chunks[p++]
      if (!c.data && ends.includes(c.op)) return { steps, end: c.op }
      try { step(steps, c, at) } catch (e) {
        if (!(e instanceof Beyond) || !top) throw e
        return { steps, rest: at, why: e.message }
      }
    }
  }
  const step = (steps, c, at) => {
    const d = pushed(c), add = (k, more) => steps.push({ k, at, ...more })
    if (d) return add('lit', { d })
    if (MOVES.has(c.op)) {
      for (const [k, deep] of MOVES.get(c.op)) add(k, { d: deep })
      return
    }
    if (c.op === JF4.PICK || c.op === JF4.ROLL) {
      const last = steps[steps.length - 1], deep = last?.k === 'lit' ? numberIn(B(last.d)) : undefined
      if (deep === undefined || deep < 0n || deep > 1000n) throw new Beyond(`${jf4Name(c.op)} at a depth worked out as the script runs`)
      steps.pop()
      return add(c.op === JF4.PICK ? 'copy' : 'move', { d: Number(deep) })
    }
    if (c.op === JF4.SIZE) {
      const kept = chunks[p]?.op !== JF4.NIP
      if (!kept) p++
      return add('size', { kept })
    }
    if (c.op === JF4.VERIFY) return add('check')
    if (c.op === JF4.SPLIT) return add('split')
    if (c.op === JF4.CODESEPARATOR) return add('sep')
    if (c.op === JF4.I) return add('count', { out: 0 })
    if (c.op === JF4.J) return add('count', { out: 1 })
    if (WORDS.has(c.op)) return add('word', { e: V(WORDS.get(c.op)) })
    if (c.op === JF4.IF || c.op === JF4.NOTIF) {
      const first = block([JF4.ELSE, JF4.ENDIF]), other = first.end === JF4.ELSE ? block([JF4.ENDIF]) : null
      return add('if', { not: c.op === JF4.NOTIF, arms: [first.steps, other?.steps ?? []], second: !!other, end: p })
    }
    if (c.op === JF4.DO) return add('do', { n: c.count, body: block([JF4.LOOP]).steps, end: p })
    const check = CHECKS.get(c.op), code = check ?? c.op
    if (code === JF4.CHECKMULTISIG) add('multi')
    else if (MEANS.has(code)) { const [takes, f] = MEANS.get(code); add('does', { takes, f }) }
    else throw new Beyond(`${jf4Name(c.op)}, which BASIC has no word for`)
    if (check) add('check')
  }
  return block([], true)
}

// ── THE SCRIPT RUN ON EXPRESSIONS ────────────────────────────────────────────────────────────────────────────────────
/** The stack holds too little: the script reads `more` items that were there before it. */
class Under extends Error { constructor(more) { super('the stack holds too little'); this.more = more } }

/**
 * Blocks as statements, every value with a name of its own, t1, t2 … `names`: what the stack holds first, bottom first;
 * `leaves`: the script ends by putting in order what it leaves, as an arm does. → { prog, left: the names on the stack at
 * the end, bottom first }
 *
 * Of each statement:
 *   step     the chunk it is
 *   on       what lay on top as it began, three names at most. A block ends with { t: 'end', on: all that is there }
 *   there    what lies under the value it gives
 *   as       of x = y, which only gives a value another name: 'moved' or 'copied', as the script did; or 'met', where an IF's arms
 *            or a loop's passes meet, which no word says. `own`: the arm's end copied y there, and y is its name
 *   drops    the names dropped from under the value it gives, each then a name of that; of a SPLIT, both halves' or either's
 *   floor    of an IF and a loop: how many items at the bottom they leave as they are
 *   start, meets, changed, left      what lay there as an IF or a loop began; the names it leaves, by place; which places it
 *            changes; and what each arm had in them
 *
 * What is on the stack is either at the level of statements, and has a name, or is still being worked out. An expression
 * is worked out from left to right, so what it reads first and finds on top it reads where that is, and nothing is written
 * for it: one item, or two (SWAP SWAP is nothing) or three (ROT ROT ROT). `on` is what was on top as a value began, `lead`
 * how many of those it has read so.
 */
function statementsOf(steps, names, leaves) {
  let count = 0
  const fresh = () => `t${++count}`
  let list = [], stack = names.map((name) => ({ name })), level = stack.length, around = [], within = 0   // those under `level` have names

  const need = (n) => { if (stack.length < n) throw new Under(n - stack.length) }
  /** A value: `hole` holds its place among the statements until it has a name, or is used where it is. */
  const work = (e, begun, at, as) => { const hole = { t: 'hole', step: at, as }; list.push(hole); stack.push({ e, hole, ...begun }) }
  const begin = () => ({ on: stack.slice(-3), lead: 0 })
  /** Item i, and so each one under it, at the level of statements. */
  const nameTo = (i) => {
    for (; level <= i; level++) {
      const x = stack[level]
      x.name = fresh()
      Object.assign(x.hole, { t: 'let', name: x.name, e: x.e, there: stack.slice(0, level), on: x.on })
    }
    return stack[i]?.name
  }
  const settled = () => nameTo(stack.length - 1)
  const out = (i) => { const [x] = stack.splice(i, 1); if (i < level) level--; return x }

  /** Whether items `from` up to `k`, which have names, are read where they are by a word that takes what is above too. */
  const inPlace = (from, k) => {
    const { on, lead, again } = stack[k], n = k - from, here = on.length - lead - n
    if (n + lead > 3 || here < 0) return null
    for (let j = 0; j < n; j++) if (on[here + j] !== stack[from + j]) return null
    const also = stack.slice(k).reduce((sum, x) => sum + readsOf(x.e).filter((r) => stack.slice(from, k).some((y) => y.name === r.v)).length, 0)
    // DUP, where it reads x and then x again: the first is the copy
    return also === 0 ? n + lead : also === 1 && n === 1 && lead === 0 && again === stack[from] ? 3 : null
  }
  /** n items off the top, for one word: their expressions, and how what it gives began. */
  const takes = (n) => {
    need(n)
    const from = stack.length - n
    let begun = n && from >= level ? stack[from] : { ...begin(), lead: n }
    while (level > from && level < stack.length) {
      const lead = inPlace(from, level)
      if (lead !== null) { begun = { on: stack[level].on, lead }; break }
      nameTo(level)
      begun = { ...begin(), lead: n }
    }
    const taken = stack.splice(from)
    level = Math.min(level, from)
    return { a: taken.map((x) => x.name === undefined ? x.e : V(x.name)), begun: { on: begun.on, lead: begun.lead, again: begun.again } }
  }

  /** The names a block begins with, each an item: `home` is the place it has, and `of` what may be its value there now. */
  const begins = (names) => names.map((name, place) => { const x = { name, place }; x.home = { place, of: [x] }; return x })
  /** What may be the new value of the name that x is a value of: one of those. */
  const heirs = (x, ...to) => { if (x.home) x.home.of.splice(x.home.of.indexOf(x), 1, ...to); to.forEach((y) => { y.home = x.home }) }
  /** x is dropped from under what was just worked out: that is x's new value. `on`: what lay on top before. */
  const replace = (x, at, on) => {
    const i = stack.length - 1, top = stack[i], before = list.findLast((s) => s.t !== 'hole')
    if (i >= level) { nameTo(i); top.hole.drops = [x.name]; heirs(x, top); return }
    if (before?.t === 'split' && top.half === before && x.half !== before && before.drops.length < 2) {
      before.there = before.there.filter((y) => y !== x)
      // two dropped are the left's old value, then the right's; one is either's
      if (before.drops.push(x.name) === 2) { heirs(top); heirs(x, top) } else heirs(x, stack[i - 1], top)
      return
    }
    stack[i] = { name: fresh() }
    list.push({ t: 'let', name: stack[i].name, e: V(top.name), step: at, as: 'moved', there: stack.slice(0, i), drops: [x.name], on })
    heirs(x, stack[i])
  }

  /**
   * Whether these, the last steps of a block, all moves, copies and drops, are how its end puts in order what it leaves.
   * `under`: how much the stack held as the block began; `first`: whether it is an IF's first arm, which the other follows;
   * `deep`: how much of it an end may copy from.
   */
  const isEnd = (steps, under, first, deep) => {
    const end = stack.slice()
    for (const { k, d } of steps) {
      const i = end.length - 1 - d
      if (i < 0) throw new Under(-i)
      if (k === 'copy') { end.push({ of: end[i] }); continue }
      const [x] = end.splice(i, 1)
      if (k === 'move') end.push(x)
    }
    const made = ending(stack, end, first ? under : Infinity, deep)
    if (!made || made.length !== steps.length || !made.every((m, j) => m.k === steps[j].k && m.d === steps[j].d)) return false
    // the old value of a name goes from under its new one as a statement gives that, before the end; but not where the new one
    // came from an IF, which takes only what it reads
    const now = stack.slice(), i = now.length - 1, given = now.slice(now[i]?.half && now[i - 1]?.half === now[i].half ? -2 : -1).filter((x) => !x.met)
    for (let k = 0; k < steps.length; k++) {
      if (!isDrop(steps, k) && !(steps[k].k === 'drop' && steps[k].d === 1)) break
      const [x] = now.splice(now.length - 1 - steps[k].d, 1), to = x.home && end[x.home.place]
      if (to && !x.home.of.includes(to) && given.includes(to)) return false
      if (steps[k].k === 'move') k++
    }
    return true
  }
  /** Steps as statements; `ends`: they are a block's, whose end the last of them may be. */
  const run = (steps, under, first, ends, deep = 0) => {
    let moves = steps.length, k = 0
    while (ends && moves > 0 && ['copy', 'move', 'drop'].includes(steps[moves - 1].k)) moves--
    for (; k < steps.length; k++) {
      if (ends && k >= moves && isEnd(steps.slice(k), under, first, deep)) break
      // a move from under two or more and the DROP after it are one drop
      try { if (isDrop(steps, k)) { does({ ...steps[k], k: 'drop' }); k++ } else does(steps[k]) } catch (e) { e.at = steps[k].at; throw e }
    }
    settled()
    list.push({ t: 'end', on: stack.slice() })
    // a copy after a drop is the end's own: what nothing reads would go after a statement's. But what is dropped first may be
    // the last statement's, from under the value it gives
    const last = list.findLast((s) => s.t !== 'hole' && s.t !== 'end'), may = { step: last?.step, names: [] }
    let own = false, nth = 0, spare = last?.t === 'split' ? 2 : last?.t === 'let' ? 1 : 0
    for (let j = k; j < steps.length; j++) {
      const s = steps[j], i = stack.length - 1 - s.d, x = stack[i]
      if (s.k !== 'copy') out(i)
      if (s.k === 'drop' || isDrop(steps, j)) {
        if (s.d && spare) { spare--; may.names.push(x.name) } else own = true
        if (s.k === 'move') j++
      } else { stack.push(s.k === 'move' ? x : { name: x.name, own, may: may.names.length ? may : undefined, nth: nth++ }); level++ }
    }
  }
  const does = (s) => {
    const { at } = s
    switch (s.k) {
      case 'lit': work(B(s.d), begin(), at); return
      case 'word': work(s.e, begin(), at); return
      case 'does': { const { a, begun } = takes(s.takes); work(s.f(...a), begun, at); return }
      case 'size': {
        if (!s.kept) { const { a, begun } = takes(1); work(C('SIZE', ...a), begun, at); return }
        need(1)
        const name = settled()
        work(C('SIZE', { ...V(name), copied: true }), { ...begin(), again: stack[stack.length - 1] }, at); return
      }
      case 'count': {
        const loop = around[around.length - 1 - s.out]
        if (loop === undefined) throw new Beyond(s.out ? 'J in no second loop' : 'I in no loop')
        work(V(loop), begin(), at); return
      }
      case 'copy': {
        need(s.d + 1)
        const i = stack.length - 1 - s.d, name = nameTo(i)
        work({ ...V(name), copied: true }, { ...begin(), again: s.d ? undefined : stack[i] }, at, 'copied'); return
      }
      case 'move': {
        need(s.d + 1)
        const i = stack.length - 1 - s.d, name = nameTo(i), begun = begin()
        out(i)
        work(V(name), begun, at, 'moved'); return
      }
      case 'drop': {
        need(s.d + 1)
        if (s.d) nameTo(stack.length - 2); else settled()
        const on = stack.slice(-3), x = out(stack.length - 1 - s.d)
        if (s.d) replace(x, at, on)
        return
      }
      case 'check': { const { a: [e], begun } = takes(1); settled(); list.push({ t: 'verify', e, step: at, there: stack.slice(), on: begun.on }); return }
      case 'sep': settled(); list.push({ t: 'codesep', step: at, there: stack.slice(), on: stack.slice(-3) }); return
      case 'split': {
        const { a: [of, where], begun } = takes(2)
        settled()
        const split = { t: 'split', left: fresh(), right: fresh(), of, at: where, step: at, there: stack.slice(), drops: [], on: begun.on }
        list.push(split)
        stack.push({ name: split.left, half: split }, { name: split.right, half: split })
        level += 2
        return
      }
      case 'multi': {
        const count = (d, what) => {
          need(d + 1)
          const x = stack[stack.length - 1 - d], n = x.name === undefined ? numberIn(x.e) : undefined
          if (n === undefined || n < 0n || n > 1000n) throw new Beyond(`CHECKMULTISIG with a number of ${what} worked out as the script runs`)
          return Number(n)
        }
        const keys = count(0, 'keys'), sigs = count(keys + 1, 'signatures')
        if (count(keys + sigs + 2, 'signatures') !== 0) throw new Beyond('CHECKMULTISIG, where the item it takes and ignores is not 0')
        const { a, begun } = takes(keys + sigs + 3)
        work({ t: 'multisig', sigs: a.slice(1, 1 + sigs), keys: a.slice(2 + sigs, 2 + sigs + keys) }, begun, at); return
      }
      case 'if': return branch(s)
      case 'do': return loop(s)
    }
  }
  /** Names given those values all at once, as one statement after another. */
  const meet = (into, from, at, own = []) => {
    const gives = (name, v, own) => list.push({ t: 'let', name, e: V(v), step: at, as: 'met', there: [], own: own === true, may: own?.names && own })
    let left = into.map((name, k) => [name, from[k], own[k]]).filter(([a, b]) => a !== b)
    while (left.length) {
      const k = left.findIndex(([a]) => !left.some(([, b]) => b === a))
      if (k >= 0) { const [[a, b, own]] = left.splice(k, 1); gives(a, b, own); continue }
      const t = fresh(), b = left[0][1]
      gives(t, b)
      left = left.map(([a, x, own]) => [a, x === b ? t : x, own])
    }
  }
  const block = (steps, start, first, deep) => {
    const was = list, outer = within
    within = start.length
    list = []
    stack = begins(start)
    level = stack.length
    run(steps, start.length, first, true, deep)
    const made = { list, ends: stack.map((x) => x.name), changed: stack.map((x, k) => x.place !== k), own: stack.map((x) => x.own || x.may), nth: stack.map((x) => x.nth) }
    list = was
    within = outer
    return made
  }
  /** The statements `f` gives, put at the end of those. */
  const atEnd = (ss, f) => { const was = list; list = ss; f(); list = was }
  const back = (into, changed) => {
    stack = into.map((name, k) => { if (!changed[k]) return stack[k]; const x = { name, met: true }; if (stack[k]) heirs(stack[k], x); return x })
    level = stack.length
  }
  const branch = (s) => {
    const { a: [c], begun } = takes(1)
    settled()
    // NOTIF is an IF that turns a flag over, or one with nothing in its first arm; with nothing in either it is the other way round
    const none = !s.arms[0].length && !s.arms[1].length, turned = none ? !s.not && isFlag(c) : s.not && (isFlag(c) || s.second), [one, two] = s.not && !turned ? [s.arms[1], s.arms[0]] : s.arms
    const held = stack, start = stack.map((x) => x.name), a = block(one, start, true, within), b = block(two, start, false, within)
    stack = held
    if (a.ends.length !== b.ends.length) throw new Beyond('an IF whose arms leave different depths')
    // a place both arms leave alone keeps its name; what else they leave in one place is one name's: that place's, or a new one
    const changed = a.ends.map((_, k) => a.changed[k] || b.changed[k]), at = changed.indexOf(true)
    const meets = a.ends.map((_, k) => start[k] ?? fresh())
    for (const arm of [a, b]) atEnd(arm.list, () => meet(meets, arm.ends, s.end - 1, arm.own))
    list.push({ t: 'if', cond: turned ? C('NOT', c) : c, then: a.list, else: b.list, step: s.at, end: s.end, floor: at < 0 ? start.length : Math.min(at, start.length), start, meets, changed, left: [a.ends, b.ends], nth: [a.nth, b.nth], own: [a.own, b.own], on: begun.on })
    back(meets, changed)
  }
  const loop = (s) => {
    settled()
    const start = stack.map((x) => x.name), name = `#${++count}`
    around.push(name)
    const held = stack, body = block(s.body, start, false, 0)
    around.pop()
    stack = held
    if (body.ends.length !== start.length) throw new Beyond('a loop whose passes change how much the stack holds')
    const { changed } = body, at = changed.indexOf(true)
    atEnd(body.list, () => meet(start, body.ends, s.end - 1))
    list.push({ t: 'for', name, passes: s.n, body: body.list, step: s.at, end: s.end, floor: at < 0 ? start.length : at, start, changed, on: held.slice(-3) })
    back(start, changed)
  }

  run(steps, 0, false, leaves)
  return { prog: solid(list), left: stack.map((x) => x.name) }
}
/**
 * What the compiler writes to bring a block's stack to these items: drops, the nearest the top first, then moves. Null where
 * it would not: what an IF's first arm leaves above `under` stays in the order it lies in, what it copies last; and it
 * copies only from the lowest `deep` items.
 */
function ending(from, end, under, deep) {
  const now = from.slice(), out = [], put = (k, d) => {
    out.push({ k, d })
    const last = (n) => out.slice(-n).every((m) => m.k === 'move' && m.d === n - 1) && out.length >= n
    if (last(2)) out.length -= 2
    else if (last(3)) out.length -= 3
  }
  let least = -1
  for (const x of end.slice(under)) {
    const i = from.indexOf(x), order = i < 0 ? from.length + from.indexOf(x.of) : i
    if (order < least) return null
    least = order
  }
  for (let i = now.length - 1; i >= 0; i--) {
    if (end.includes(now[i])) continue
    const d = now.length - 1 - i
    if (d > 1) put('move', d)
    put('drop', d > 1 ? 0 : d)
    now.splice(i, 1)
    i = now.length
  }
  let k = 0
  while (k < end.length && now[k] === end[k]) k++
  for (const x of end.slice(k)) {
    const i = now.indexOf(x), d = now.length - 1 - (i < 0 ? now.indexOf(x.of) : i)
    if (i < 0) { if (now.indexOf(x.of) >= deep || x.of.place === undefined) return null; put('copy', d) }
    else { if (d) put('move', d); now.splice(i, 1) }
    now.push(x)
  }
  return out
}
/** Whether the steps at k drop an item from under two or more: d ROLL DROP. NIP is the one word for it under one. */
const isDrop = (steps, k) => steps[k]?.k === 'move' && steps[k].d > 1 && steps[k + 1]?.k === 'drop' && steps[k + 1].d === 0
/** Statements without the places nothing was named in, and of what lies under each, or on top, its name alone. */
const solid = (ss) => ss.filter((s) => s.t !== 'hole').map((s) => ({ ...s, on: s.on?.map((x) => x.name), ...(s.t === 'if' ? { then: solid(s.then), else: solid(s.else) } : s.t === 'for' ? { body: solid(s.body) }
  : s.there ? { there: s.there.map(({ name }) => ({ name })) } : {}) }))

// ── NAMES ────────────────────────────────────────────────────────────────────────────────────────────────────────────
/** An expression with each name in it, and each part of it from the inside out, as `f` gives it. */
function mapE(e, f) {
  const of = (x) => mapE(x, f)
  return f(e.t === 'bin' ? { ...e, l: of(e.l), r: of(e.r) } : e.t === 'neg' ? { ...e, e: of(e.e) } : e.t === 'call' ? { ...e, a: e.a.map(of) }
    : e.t === 'multisig' ? { ...e, sigs: e.sigs.map(of), keys: e.keys.map(of) } : e)
}
/** Statements, each with its expressions as `f` gives them and what is in it mapped already, as `g` gives it: one, or a list. */
function mapS(ss, f, g = (s) => s) {
  const E = (e) => mapE(e, f)
  return ss.flatMap((s) => g(s.t === 'let' || s.t === 'verify' || s.t === 'notbefore' ? { ...s, e: E(s.e) } : s.t === 'split' ? { ...s, of: E(s.of), at: E(s.at) }
    : s.t === 'if' ? { ...s, cond: E(s.cond), then: mapS(s.then, f, g), else: mapS(s.else, f, g) } : s.t === 'for' ? { ...s, body: mapS(s.body, f, g) }
    : s.t === 'signed' ? { ...s, key: E(s.key) }
    : s.t === 'output' ? { ...s, withs: s.withs.map((w) => ({ ...w, e: E(w.e) })), ...(s.holding ? { holding: E(s.holding) } : {}) } : s))
}
/** The names an expression reads; kept, as a program read in many ways has the same ones. */
const NAMES = new WeakMap()
const namesIn = (e) => { let all = NAMES.get(e); if (!all) NAMES.set(e, all = [...new Set(readsOf(e).map((x) => x.v))]); return all }

/**
 * Which names cannot be one: a name given a value while another's is still to be read, or still lies where the compiler
 * would drop it, from the floor up. Followed from the end back, each name a bit. Marks each value nothing reads, `dead`, and
 * each copy in `gone`, the compiler's own, that nothing reads, `lost`. → { ids: each name's number, `names` first, wide, near: a
 * row of `wide` words for each name, with a bit for each it cannot be; told by one of the two }
 */
function clashes(prog, names, after, gone) {
  const ids = new Map(), add = (n) => { if (!ids.has(n)) ids.set(n, ids.size) }
  names.forEach(add)
  const number = (ss) => {
    for (const s of ss) {
      if (s.t === 'let') add(s.name)
      else if (s.t === 'split') { add(s.left); add(s.right) }
      else if (s.t === 'if') { s.meets.forEach(add); number(s.then); number(s.else) }
      else if (s.t === 'for') { s.start.forEach(add); number(s.body) }
    }
  }
  number(prog)
  const wide = (ids.size + 31) >> 5, near = new Int32Array(ids.size * wide), HELD = wide << 5
  const set = (row, at, i) => { row[at + (i >> 5)] |= 1 << i }, has = (row, i) => (row[i >> 5] >>> i & 1) === 1, drop = (row, i) => { row[i >> 5] &= ~(1 << i) }
  const clash = (a, b) => set(near, ids.get(a) * wide, ids.get(b))
  // L: the names still to be read, and after them those whose value a new one is to drop: until then that is still theirs
  const walk = (ss, end, floor) => {
    const L = end.slice()
    const reads = (e) => { for (const n of namesIn(e)) { const i = ids.get(n); if (i !== undefined) set(L, 0, i) } }
    const gives = (name, there, but) => {
      const at = ids.get(name) * wide, b = but === null ? undefined : ids.get(but), kept = b !== undefined && has(L, b)
      if (kept) drop(L, b)
      for (let w = 0; w < wide; w++) near[at + w] |= L[w] | L[wide + w]
      if (kept) set(L, 0, b)
      for (let k = floor; k < there.length; k++) { const i = ids.get(there[k].name); if (i !== undefined) set(near, at, i) }
    }
    const given = (...names) => names.forEach((n) => { drop(L, ids.get(n)); drop(L, HELD + ids.get(n)) })
    const holds = (s) => s.drops?.forEach((n) => { if (ids.has(n)) set(L, 0, HELD + ids.get(n)) })
    /** What is so as a block ends that brings `places`: what they hold; what others hold lies there all the while, as those do. */
    const into = (places) => {
      const M = L.slice().fill(0, wide)
      for (const n of places) { const i = HELD + ids.get(n); if (has(L, i)) { set(M, 0, i); drop(L, i) } }
      for (const n of places) for (let w = 0; w < wide; w++) near[ids.get(n) * wide + w] |= L[wide + w]
      return M
    }
    const before = (...heads) => { for (let w = 0; w < L.length; w++) L[w] = heads.reduce((all, head) => all | head[w], w < wide ? 0 : L[w]) }
    for (let k = ss.length - 1; k >= 0; k--) {
      const s = ss[k]
      if (s.t === 'let') {
        // the compiler's own: it brings up what nothing reads too, and nothing goes from under that; a 0 is a name's that lies nowhere
        const own = (s.as || s.zero) && s.as !== 'met' && !!gone?.has(key(s)), i = ids.get(s.name)
        s.dead = !has(L, i)
        s.lost = own && s.dead && s.as === 'copied'
        gives(s.name, own && s.as ? [] : s.there, s.as === 'met' || (own && s.as) ? s.e.v : null)
        given(s.name)
        holds(s)
        if (!own || !s.dead) reads(s.e)
      } else if (s.t === 'split') {
        clash(s.left, s.right)
        gives(s.left, s.there, null)
        gives(s.right, s.there, null)
        given(s.left, s.right)
        holds(s)
        reads(s.of)
        reads(s.at)
      } else if (s.t === 'verify') reads(s.e)
      else if (s.t === 'if') {
        const end = into(s.meets.filter((_, j) => s.changed[j]))
        before(walk(s.then, end, s.floor), walk(s.else, end, s.floor))
        // what it has in a new place was read by neither arm, or it had come up
        for (const x of s.start.slice(floor, s.floor)) if (has(L, ids.get(x))) s.meets.slice(s.start.length).forEach((m) => clash(m, x))
        reads(s.cond)
      } else if (s.t === 'for') {
        const end = into(s.start.filter((_, j) => s.changed[j]))
        for (let more = true; more;) {
          const head = walk(s.body, end, s.floor)
          more = false
          for (let w = 0; w < end.length; w++) { if (head[w] & ~end[w]) more = true; end[w] |= head[w] }
          if (!more) before(head)
        }
      }
    }
    return L
  }
  const end = new Int32Array(2 * wide)
  for (const n of after) if (ids.has(n)) set(end, 0, ids.get(n))
  walk(prog, end, 0)
  for (const a of names) for (const b of names) if (a !== b) clash(a, b)
  return { ids, wide, near }
}
const NONE = new Set(), TRIES = 4000
/** The new places of an IF to which the ends of both arms copy a name, each another. */
const twoCopies = (s) => s.meets.map((_, j) => j).filter((j) => j >= s.start.length && s.nth.every((arm) => arm[j] !== undefined) && s.left[0][j] !== s.left[1][j])
const key = (s) => s.as && s.as !== 'met' ? `${s.as} ${s.step}` : `zero ${s.step}`
/**
 * The statements with x and y one name for each x = y where that can be, and without those that then say nothing: each 'met',
 * and each move, copy and zero in `gone`, the compiler's own, by its key. `after`: the names read after them; `turned`: the IFs
 * whose new places take the other arm's name; `why`: also those that could not be one. → { prog, left: the names of `after` now,
 * lost: the compiler's copies that nothing reads, zeros: the names of its zeros, apart }
 */
function tidy(raw, names, after, gone, turned = NONE, why = false) {
  const { ids, wide, near } = clashes(raw, names, after, gone), all = [...ids.keys()], up = all.map((_, i) => i), of = new Int32Array(near.length)
  for (let i = 0; i < up.length; i++) of[i * wide + (i >> 5)] = 1 << i
  const first = why && near.slice()
  const find = (n) => { let i = ids.get(n); while (up[i] !== i) i = up[i]; return i }, root = (n) => ids.has(n) ? all[find(n)] : n
  /** Whether two names, or what has become of them, can be one. */
  const fit = (a, b) => { for (let w = 0; w < wide; w++) if (near[a * wide + w] & of[b * wide + w] || near[b * wide + w] & of[a * wide + w]) return false; return true }
  const copies = [], splits = [], news = [], met = [], sure = [], arms = [], both = [], metIn = (ss) => ss.filter((s) => s.as === 'met').map((s) => [s.name, s.e.v, s.own])
  mapS(raw, (e) => e, (s) => {
    if (s.t === 'split') splits.push(s); else if (s.drops) news.push(s)
    if (s.as) (s.as === 'met' ? met : copies).push(s)
    else if (s.t === 'for') sure.push(...metIn(s.body))
    else if (s.t === 'if') {
      const from = [s.then, s.else].map(metIn), old = new Set(s.start)
      sure.push(...from.flat().filter(([m, , own]) => own || old.has(m)))
      for (const m of s.meets.slice(s.start.length)) arms.push([m, ...from.flat().filter(([x]) => x === m).map(([, v]) => v)])
      for (const arm of s.left) arm.forEach((v, j) => { if (arm.indexOf(v, s.start.length) < j && arm.lastIndexOf(v) === j && j > s.start.length) both.push([s.meets[j], v]) })
      both.push(...twoCopies(s).map((j) => [s.meets[j], s.left[(s.nth[1][j] > s.nth[0][j]) === turned.has(s.step) ? 0 : 1][j]]))
    }
    return s
  })
  /** x and y one name, where that can be: one that was there first where there is one. → whether they are */
  const join = (x, y) => {
    const a = find(x), b = find(y)
    if (a === b || !fit(a, b)) return a === b
    const [keep, goes] = a < names.length ? [a, b] : [b, a]
    up[goes] = keep
    for (let w = 0; w < wide; w++) { near[keep * wide + w] |= near[goes * wide + w]; of[keep * wide + w] |= of[goes * wide + w] }
    return true
  }
  // sure: the new value of a name whose old one is dropped from under it; what an arm or a pass leaves in a place that has a
  // name; the two a SPLIT gives where two are dropped, the left's first; and what the compiler itself moves or copies
  for (const s of news) join(s.name, s.drops[0])
  for (const [m, v] of sure) join(m, v)
  for (const { left, right, drops: [x, y] } of splits) if (y) { join(left, x); join(right, y) }
  for (const s of copies) if (gone.has(key(s))) join(s.name, s.e.v)
  // likely: of two names the arms' ends copy to a new place, the one copied later; a new place, and what both arms leave there,
  // where those three can be one; one dropped from under a SPLIT's two
  for (const [m, v] of both) join(m, v)
  for (const same of arms.reverse()) if (same.every((x) => same.every((y) => find(x) === find(y) || fit(find(x), find(y))))) same.forEach((x) => join(same[0], x))
  for (const { left, right, drops: [x, y] } of splits) if (x && !y && root(right) !== root(x)) join(left, x) || join(right, x)
  for (const s of met) join(s.name, s.e.v)
  const lost = [], zeros = new Set()
  const prog = mapS(raw, (e) => e.t === 'var' ? { ...e, v: root(e.v), raw: e.v } : e, (s) => {
    if (s.t === 'end') return []
    if (s.lost) lost.push({ name: s.name, step: s.step, lost: true })
    if (s.zero && gone.has(key(s))) zeros.add(s.name)
    const t = s.t === 'let' ? { ...s, name: root(s.name), raw: s.name } : s.t === 'split' ? { ...s, left: root(s.left), right: root(s.right) }
      : s.t === 'if' || s.t === 'for' ? { ...s, start: s.start.map(root), began: s.start, ends: s.meets ?? s.start, ...(s.meets ? { meets: s.meets.map(root) } : {}) } : s
    if (s.drops) t.was = s.drops.map(root)
    if (s.there) t.under = s.there.map((x) => root(x.name))
    if (s.t === 'split') t.raws = [s.left, s.right]; else if (s.t === 'let') t.raws = [s.name]
    if (t.t === 'let' && t.as && t.e.t === 'var' && t.e.v === t.name && (t.as === 'met' || gone.has(key(s)))) return []
    if (t.t === 'let' && t.as && t.as !== 'met' && gone.has(key(s))) t.own = 'gone'
    return t.t === 'let' && !t.as && t.zero && gone.has(key(s)) ? [] : t
  })
  const apart = []
  if (why) {
    const meant = (n) => all.filter((x) => find(x) === find(n)), not = (a, b) => first[a * wide + (b >> 5)] >>> b & 1
    for (const s of [...met, ...copies.filter((s) => gone.has(key(s)))]) if (root(s.name) !== root(s.e.v)) for (const a of meant(s.name)) for (const b of meant(s.e.v)) {
      if (not(ids.get(a), ids.get(b)) || not(ids.get(b), ids.get(a))) apart.push({ name: a, step: s.step, old: true }, { name: b, step: s.step, old: true })
    }
  }
  return { prog, left: after.map(root), lost, zeros, apart }
}
/**
 * The keys of what may go, in groups, each what lies side by side right before a block: one IF's moves, one loop's moves,
 * copies and zeros. The compiler brings up only what the block gives a value, so what lies from its floor on; and it copies
 * only what lies under the floor of the block it is in.
 */
function mayGo(raw) {
  const groups = []
  const walk = (ss, floor) => {
    let group = []
    for (const s of ss) {
      if (s.zero || s.as === 'moved' || (s.as === 'copied' && s.there.findLastIndex((x) => x.name === s.e.v) < floor)) { group.push(s); continue }
      if (s.t === 'if' || s.t === 'for') {
        const up = s.start.slice(s.floor), from = group.findLastIndex((x) => !up.includes(x.name)) + 1
        if (from < group.length) groups.push(group.slice(from).map(key))
      }
      group = []
      if (s.t === 'if') { walk(s.then, s.floor); walk(s.else, s.floor) } else if (s.t === 'for') walk(s.body, s.floor)
    }
  }
  walk(raw, 0)
  return groups
}
/** Marks the zeros right before a loop that nothing reads: where a name has no value yet, the compiler puts them there. */
function markZeros(ss) {
  ss.forEach((s, k) => {
    if (s.t === 'for') for (let j = k - 1; j >= 0 && ss[j].t === 'let' && (ss[j].as || (ss[j].dead && numberIn(ss[j].e) === 0n)); j--) if (!ss[j].as) ss[j].zero = true
    if (s.t === 'if') { markZeros(s.then); markZeros(s.else) } else if (s.t === 'for') markZeros(s.body)
  })
}

/**
 * What the script does that the statements do not account for, each a name and the chunk it is wanted at: the program had a
 * statement there, or near it, that wrote nothing.
 *   (plain)   it is copied where the last read would move it; or brought up before an IF or a loop, and read by nothing there
 *   later     an IF leaves it in a new order or a new place, and nothing after reads it
 *   given     an IF or a loop brings it up, and gives it no value
 *   from      both arms of an IF leave it in a new place, and neither gives it a value: one of them does. Of IFs in IFs, the
 *             innermost. `own`: whether each arm copied it there itself; `place`: which place it is
 *   cond      what an IF tests was worked out before something else was brought up: it had a name
 *   before    a loop's zeros come in the order its passes first give those names a value, and these do not
 *   old       it has a new value while the old one still lies there, or its old one goes as another name gets a value
 *   goes      its old value goes as that statement gives the new one, not at the block's end
 */
function unread(prog, after, zeros = NONE) {
  const wants = new Map(), inner = new Set(), two = new Set()
  mapS(prog, (e) => e, (s) => { if (s.as === 'met' || s.own === 'gone') two.add(`${s.name} ${s.e.v}`).add(`${s.e.v} ${s.name}`); return s })
  const want = (name, step, more = {}) => wants.set(`${step} ${name} ${Object.keys(more)}`, { name, step, ...more })
  const lifted = (s, given) => { for (let j = s.floor; j < s.start.length; j++) if (!given.has(s.start[j])) { want(s.ends[j], s.step, { given: true }); return } }
  const walk = (ss, end, under) => {
    const L = new Set(end)
    const reads = (s, ...es) => {
      const all = es.flatMap((e) => readsOf(e)).reverse(), seen = new Set()
      for (const r of all) { if (r.copied && !L.has(r.v) && !seen.has(r.v) && !under.has(r.raw)) want(r.raw, s.step); seen.add(r.v) }
      seen.forEach((v) => L.add(v))
    }
    for (let k = ss.length - 1; k >= 0; k--) {
      const s = ss[k], floor = s.start && new Set(s.began.slice(0, s.floor))
      const now = s.t === 'split' ? [s.left, s.right] : [s.name]
      s.drops?.forEach((x, j) => {
        if (s.drops.length === now.length ? s.was[j] === now[j] : now.includes(s.was[j])) return
        want(x, s.step, { old: true })
        s.raws.forEach((n) => want(n, s.step, { old: true }))
      })
      if (s.as === 'met') {
        want(s.raws[0], s.step, { old: true })
        s.may?.names.forEach((n) => want(n, s.may.step, { goes: true }))
      }
      if (s.as !== 'met') now.forEach((n) => s.under?.forEach((m, j) => { if (two.has(`${n} ${m}`)) want(s.there[j].name, s.step, { goes: true }) }))
      if (s.t === 'let') { L.delete(s.name); reads(s, s.e) }
      else if (s.t === 'split') { L.delete(s.left); L.delete(s.right); reads(s, s.of, s.at) }
      else if (s.t === 'verify') reads(s, s.e)
      else if (s.t === 'if') {
        s.meets.forEach((m, j) => { if ((s.changed[j] || j >= s.floor) && !L.has(m)) want(s.ends[j], s.step, { later: true }) })
        if (s.floor < s.start.length && s.cond.t !== 'var') want('', s.step, { cond: true })
        const given = assignedBy([s])
        lifted(s, given)
        const a = walk(s.then, L, floor), b = walk(s.else, L, floor)
        s.meets.forEach((m, j) => {
          if (j < s.start.length || (given.has(m) && !s.start.includes(m))) return
          if (!s.left.some((arm) => inner.has(arm[j]))) want(s.ends[j], s.step, { from: s.left[0][j], own: s.own.map((arm) => arm[j] === true), place: j })
          inner.add(s.ends[j])
        })
        L.clear(); a.forEach((v) => L.add(v)); b.forEach((v) => L.add(v))
        reads(s, s.cond)
        for (let j = s.floor; j < s.start.length; j++) if (!L.has(s.start[j])) want(s.began[j], s.step)
      } else if (s.t === 'for') {
        const was = [...wants]
        for (let size = -1; size !== L.size;) { size = L.size; walk(s.body, L, floor).forEach((v) => L.add(v)) }
        wants.clear()
        was.forEach(([k, w]) => wants.set(k, w))
        s.start.forEach((m, j) => { if (s.changed[j] && !L.has(m)) want(s.ends[j], s.step) })
        const given = assignedBy(s.body), order = [...given]
        lifted(s, given)
        // it starts names at 0 in the order its body first gives them a value
        const from = s.began.filter((n) => zeros.has(n)), at = (n) => order.indexOf(s.start[s.began.indexOf(n)])
        from.forEach((n, j) => { if (j && at(from[j - 1]) > at(n)) want(from[j - 1], s.step, { before: s.start[s.began.indexOf(n)] }) })
        const head = walk(s.body, L, floor)
        L.clear()
        head.forEach((v) => L.add(v))
      }
    }
    return L
  }
  walk(prog, after, new Set())
  return [...wants.values()].sort((a, b) => a.step - b.step)
}

/** Statements for the compiler: what it reads of each, and a FOR from 0, by 1. */
const counted = (ss) => ss.map((s) => s.t === 'let' ? { t: 'let', name: s.name, e: s.e } : s.t === 'split' ? { t: 'split', left: s.left, right: s.right, of: s.of, at: s.at }
  : s.t === 'if' ? { t: 'if', cond: s.cond, then: counted(s.then), else: counted(s.else) }
  : s.t === 'for' ? { t: 'for', name: s.name, from: N(0), to: N(s.passes - 1), step: null, body: counted(s.body) } : s.t === 'verify' ? { t: 'verify', e: s.e } : { t: s.t })
/** A chunk as one word, to compare. */
const wordOf = (c) => `${c.op} ${c.count ?? ''} ${c.data ?? ''}`
/** The first place at which two lists part; Infinity where they are the same. */
function parting(a, b) {
  const n = Math.max(a.length, b.length)
  for (let k = 0; k < n; k++) if (a[k] !== b[k]) return k
  return Infinity
}
/** How many go and come to make one list of the other, or `most` where that is more. */
function apart(a, b, most) {
  const far = new Int32Array(2 * most + 3), mid = most + 1
  for (let d = 0; d < most; d++) for (let k = -d; k <= d; k += 2) {
    let x = k === -d || (k !== d && far[mid + k - 1] < far[mid + k + 1]) ? far[mid + k + 1] : far[mid + k - 1] + 1, y = x - k
    while (x < a.length && y < b.length && a[x] === b[y]) { x++; y++ }
    far[mid + k] = x
    if (x >= a.length && y >= b.length) return d
  }
  return most
}

/** Whether an expression joins an output to others, or is the first of them: eight bytes of satoshis, then a script. */
const areOutputs = (e) => e.f === 'CAT' && (e.a[0].f === 'NUM2BIN' || (e.a[1].f === 'CAT' && e.a[1].a[0].f === 'NUM2BIN'))
/** The first part of an expression, which is worked out first. */
const first = (e) => e.t === 'bin' ? e.l : e.t === 'neg' ? e.e : e.t === 'call' ? e.a[0] : undefined
/** An expression with v in place of its first part, or of the first part of that, and so on: `part`. */
const withFirst = (e, part, v) => e === part ? v : e.t === 'bin' ? { ...e, l: withFirst(e.l, part, v) } : e.t === 'neg' ? { ...e, e: withFirst(e.e, part, v) } : { ...e, a: [withFirst(e.a[0], part, v), ...e.a.slice(1)] }
/**
 * Finds the statements that wrote nothing. A reading is { raw: statements with each value its own name, gone: the moves,
 * copies and zeros taken for the compiler's, turned, ends, leave }; `goes` tells how far its chunks are the script's, `at`, and
 * how many words differ, `off`; `want` what it does not account for; `does` whether one with the same chunks will do.
 * It goes on from the reading with the fewest words different, by every change to it that accounts for something; where none
 * is better, from the next that waits; and with two changes at once where none waits. `from`: the readings to start from.
 * → one that will do, or null
 */
function mended(from, names, goes, want, does) {
  let count = 0, left = TRIES
  const anew = () => `still${++count}`
  /**
   * Each change to `now` that may account for w. t = x goes where x is on top, and what was x is t from there on; with it the one
   * or two over x, where it lies under those (SWAP SWAP is nothing); at a block's end, where x is on top or next to it (OVER
   * DROP); or before x = f(x), where x is copied for t and then moved (DUP SWAP is DUP). In a block x stays x, as what comes
   * after the block knows it by that name.
   */
  function* edits(now, w) {
    /** `list` in place of the list `ss`. */
    const swap = (ss, list) => {
      const into = (x) => x === ss ? list : x.map((s) => s.t === 'if' ? { ...s, then: into(s.then), else: into(s.else) } : s.t === 'for' ? { ...s, body: into(s.body) } : s)
      return { raw: into(now.raw) }
    }
    const last = []
    /** x = y, as the program said it. */
    const still = (name, from) => ({ t: 'let', name, e: V(from), there: [] })
    /**
     * The statements `lets` put in at k, and in what follows there each name as `as` has it, but where the block ends; `reads`:
     * what the next one reads stays; `from`: where what follows begins, if not at k.
     */
    const put = (ss, k, lets, as, reads, from = k) => {
      const rest = ss.slice(from), then = as ? renamed(rest, (n) => as.get(n) ?? n).map((s, j) => s.as === 'met' ? { ...s, name: rest[j].name } : s) : rest
      if (reads) for (const part of ['e', 'of', 'at', 'cond']) if (rest[0][part]) then[0][part] = rest[0][part]
      return { ...swap(ss, [...ss.slice(0, k), ...lets, ...then]), ...(as && ss === now.raw ? { ends: now.ends.map((n) => as.get(n) ?? n) } : {}) }
    }
    /** `here`: the statement it is wanted at, where that comes next; `open`: whether what comes after that one comes here. */
    function* place(ss, k, inside, arm, here, open) {
      const x = w.name, { on } = ss[k], at = on.lastIndexOf(x), d = at < 0 ? Infinity : on.length - 1 - at, up = on.slice(at)
      const say = (names, reads) => { const as = new Map(names.map((n) => [n, anew()])); return put(ss, k, names.map((n) => still(as.get(n), n)), as, reads) }
      if (w.cond) {
        // what it tests had been worked out before, and had a name
        if (here?.t !== 'if') return
        const c = anew(), turned = here.cond.t === 'call' && here.cond.f === 'NOT', [e] = turned ? here.cond.a : [here.cond]
        yield swap(ss, [...ss.slice(0, k), { ...still(c), e, step: w.step }, { ...here, cond: turned ? C('NOT', V(c)) : V(c) }, ...ss.slice(k + 1)])
        return
      }
      if (w.from) {
        if (inside?.step === w.step && !w.own[arm]) {
          // and so do those the arm copied before it
          const nth = inside.nth[arm], lets = nth.map((n, j) => j).filter((j) => nth[j] <= nth[w.place]).sort((a, b) => nth[a] - nth[b]).map((j) => still(inside.meets[j], inside.left[arm][j]))
          yield swap(ss, [...ss.slice(0, k), ...lets, ...ss.slice(k).filter((s) => s.as !== 'met' || !lets.some((t) => t.name === s.name))])
        }
        // both arms say it
        if (here?.t === 'if' && !w.own.includes(true)) yield swap(ss, ss.with(k, { ...here, ...Object.fromEntries(['then', 'else'].map((arm) => [arm, here[arm].map((s) => s.as === 'met' && s.name === x ? { ...s, as: undefined } : s)])) }))
        return
      }
      if (w.before) {
        // a value given sooner is that name's
        if (here?.t === 'for') for (const n of assignedBy(here.body)) if (n !== x) yield { raw: renamed(now.raw, (m) => m === n ? x : m) }
        return
      }
      if (w.lost) { if (inside && open && d < 3) yield put(ss, k, [still(anew(), x)]); return }
      if (w.goes) { if (here?.there) yield swap(ss, ss.with(k, { ...here, drops: [...here.drops ?? [], x], there: here.there.filter((y) => y.name !== x) })); return }
      // moved to the top as the block ends, and dropped there: no new value's old one
      const over = here ?? (w.old ? ss[k] : null)
      if (over?.drops?.includes(x)) {
        const without = (x) => { const drops = over.drops.filter((y) => y !== x); return { ...over, drops: drops.length || over.t === 'split' ? drops : undefined, there: [...over.there, { name: x }] } }
        yield swap(ss, [...ss.slice(0, k), without(x), still(anew(), x), ...ss.slice(k + 1)])
        // of a SPLIT's two the second: the right half went on to another name, whose old value that is
        if (over.t === 'split' && over.drops.length > 1) { const c = anew(), [, y] = over.drops; yield put(ss, k, [without(y), { ...still(c, over.right), drops: [y] }], new Map([[over.right, c]]), false, k + 1) }
      }
      if (here && !w.old) {
        // before x is moved: the copy is another name's, which that statement leaves alone or gives a new value
        if (d < 1) { yield put(ss, k, [still(anew(), x)]); yield say([x], true) }
      }
      if (!w.old && (here || open)) {
        // while that statement is worked out, after a first part of it, which then has a name: what was joined sooner first. In one
        // that comes later, after the outputs so far, where more are joined to them
        const s = ss[k], part = ['e', 'of', 'cond'].find((p) => s[p]), under = s.there?.map((y) => y.name) ?? s.start ?? [], parts = []
        if (under.lastIndexOf(x) >= Math.max(0, under.length - 2)) for (let e = part === 'of' ? s.of : part && first(s[part]); e; e = first(e)) {
          if (here ? readsOf(e).some((r) => r.v === x && r.copied) : areOutputs(e)) parts.push(e)
        }
        for (const e of parts.sort((a, b) => (b.f === 'CAT') - (a.f === 'CAT'))) last.push(() => {
          const c = anew(), over = under.slice(under.lastIndexOf(x) + 1)
          return swap(ss, [...ss.slice(0, k), { ...still(c), e, step: s.step }, still(anew(), x), ...over.map((n) => still(n, n)), { ...s, [part]: withFirst(s[part], e, V(c)) }, ...ss.slice(k + 1)])
        })
      }
      if (!open || at < 0) return
      const ends = inside && ss[k].t === 'end'
      if (ends || (inside && !d)) yield put(ss, k, [still(x, x)])
      // what is on top went on to x, whose old value that drops; and was then given what x has
      if (ends && w.old && d) for (const back of [true, false]) { const c = anew(), y = on.at(-1); yield put(ss, k, [{ ...still(c, y), drops: [x] }, ...(back ? [still(y, c)] : [])], new Map([[y, c]])) }
      if (d > 2) return
      if (!inside) { yield say(up); return }
      yield put(ss, k, [still(anew(), x)])
      if (w.old) yield say([x])
      if (d && !ends) yield put(ss, k, up.map((n) => still(n, n)))
    }
    let past = false
    /** `held`: the block is in that statement; `round`: a loop brings what comes after that one here. */
    function* walk(ss, inside, arm, held, round) {
      for (const [k, s] of ss.entries()) {
        const here = s.step === w.step && s.as !== 'met'
        if (s.on) yield* place(ss, k, inside, arm, here ? s : null, w.old || (w.given ? held : round || past || (held && !w.later)))
        if (s.t === 'end') return
        if (s.t === 'if') { yield* walk(s.then, s, 0, held || here, round); yield* walk(s.else, s, 1, held || here, round) }
        else if (s.t === 'for') yield* walk(s.body, s, 0, held || here, round || (s.step < w.step && w.step < s.end))
        if (here) past = true
      }
    }
    yield* walk(now.raw, null, 0, false, false)
    for (const edit of last) yield edit()
  }
  /** Of each group another part: from any place in it on; and of two arms' copies the other's name. */
  function* turns(now) {
    for (const g of now.groups) for (let from = 0; from <= g.length; from++) {
      if (g.every((k, j) => now.gone.has(k) === j >= from)) continue
      const gone = new Set(now.gone), more = new Set(), none = new Set()
      g.forEach((k, j) => j < from ? gone.delete(k) : gone.add(k))
      yield { gone }
      // a 0 of the compiler's is no value yet: what brings it up further in may be the compiler's too
      mapS(now.raw, (e) => e, (s) => {
        if (s.zero ? gone.has(key(s)) : s.as && s.as !== 'met' && none.has(s.e.v)) { none.add(s.name); if (!gone.has(key(s))) more.add(key(s)) }
        return s
      })
      if (more.size) yield { gone: new Set([...gone, ...more]) }
    }
    const ifs = []
    mapS(now.raw, (e) => e, (s) => { if (s.t === 'if' && twoCopies(s).length) ifs.push(s.step); return s })
    for (const step of ifs) { const turned = new Set(now.turned); if (!turned.delete(step)) turned.add(step); yield { turned } }
  }
  /** Every change to `now`: one, or two at once of what is wanted at one place or of one name. */
  function* changes(now, two) {
    const wants = want(now)
    if (!two) { for (const w of wants) yield* edits(now, w); yield* turns(now); return }
    for (const [i, a] of wants.entries()) for (const b of wants.slice(i + 1)) {
      if (a.step === b.step || a.name === b.name) for (const one of edits(now, a)) for (const other of edits({ ...now, ...one }, b)) yield { ...one, ...other }
    }
  }
  const nearer = (a, b) => a.off - b.off || b.at - a.at, waits = from.toSorted(nearer), ended = [], seen = new Set()
  for (let turn = false; left > 0; turn = !turn) {
    // a script's end can be read in two ways: each has its turn
    const two = !waits.length, all = two ? ended.sort(nearer) : waits, [now] = all.splice(Math.max(0, all.findIndex((w) => w.leave === turn)), 1)
    if (!now) return null
    if (!two) { const what = told(now); if (seen.has(what)) continue; seen.add(what) }
    const next = []
    for (const change of changes(now, two)) {
      const made = { ...now, ...change }
      Object.assign(made, goes(made, now))
      if (made.at === Infinity && does(made)) return made
      if (made.at < Infinity && nearer(made, now) < 0) next.push(made)
      if (--left <= 0) break
    }
    if (next.length) { waits.push(...next); waits.sort(nearer) } else if (!two) ended.push(now)
  }
  return null
}
/** What a reading says, to know one again: what its statements give and read, each name by where it first comes. */
function told({ leave, raw, gone, turned }) {
  const ids = new Map(), out = [leave, ...gone, '/', ...turned], put = (...names) => names.forEach((n) => { if (!ids.has(n)) ids.set(n, ids.size); out.push(ids.get(n)) })
  const walk = (ss) => {
    for (const s of ss) {
      out.push(s.t, s.step, s.as)
      if (s.t === 'let') put(s.name, ...namesIn(s.e))
      else if (s.t === 'split') put(s.left, s.right, ...namesIn(s.of), ...namesIn(s.at))
      else if (s.t === 'verify') put(...namesIn(s.e))
      else if (s.t === 'if') { put(...namesIn(s.cond)); walk(s.then); out.push('else'); walk(s.else); out.push('end') } else if (s.t === 'for') { walk(s.body); out.push('end') }
      if (s.drops) { out.push('drops'); put(...s.drops) }
    }
  }
  walk(raw)
  return out.join(' ')
}
/** Statements with every name in them as `named` has it. */
const renamed = (ss, named) => mapS(ss, (e) => e.t === 'var' ? { ...e, v: named(e.v) } : e, (s) => ({ ...s, ...(s.t === 'let' ? { name: named(s.name) } : {}),
  ...(s.t === 'split' ? { left: named(s.left), right: named(s.right) } : {}), ...(s.drops ? { drops: s.drops.map(named) } : {}), ...(s.there ? { there: s.there.map((x) => ({ name: named(x.name) })) } : {}), ...(s.on ? { on: s.on.map(named) } : {}),
  ...(s.start ? { start: s.start.map(named) } : {}), ...(s.meets ? { meets: s.meets.map(named), left: s.left.map((arm) => arm.map(named)) } : {}) }))

/**
 * The statements of some chunks, as few as the compiler makes the same chunks of. `names`: what the stack holds first;
 * `asks`: whether what is left there may have been asked for, which a covenant never does; `fits`: whether those statements
 * will do, where they make the same chunks. → { prog, left, leave: whether `left` has to be asked for, at: the first chunk
 * they make otherwise, Infinity where there is none, rest: the first chunk BASIC has no word for, -1 where there is none, why }
 */
function read(chunks, names, asks = true, fits = () => true) {
  let { steps, rest, why } = blocksOf(chunks), best = null
  // what BASIC has no word for is seen in some places only as the words run
  try { statementsOf(steps, names, false) } catch (e) {
    if (!(e instanceof Beyond)) throw e
    steps = steps.filter((s) => s.at < e.at)
    rest = e.at
    why = e.message
  }
  const body = rest < 0 ? chunks : chunks.slice(0, rest)
  /** One way to take them, and whether what is left is asked for: its statements, and how far the script stays the same. */
  const way = (leave) => {
    const { prog, left } = statementsOf(steps, names, leave), ends = leave ? left : []
    if (new Set(ends).size !== ends.length) return null
    // a zero is the compiler's where nothing reads it, and what the compiler brings up for an inner loop reads nothing either
    let groups = [], all = new Set()
    for (let size = -1; size !== all.size;) {
      size = all.size
      clashes(prog, names, ends, all)
      markZeros(prog)
      groups = mayGo(prog)
      all = new Set(groups.flat())
    }
    return { leave, ends, groups, raw: prog, gone: all, turned: NONE }
  }
  const ways = [way(false), asks && way(true)].filter(Boolean)
  const words = body.map(wordOf)
  /** How far the script stays the same, read so, Infinity where it is the same; and how much it differs, where that counts. */
  const goes = (w, than) => {
    const { prog, left } = tidy(w.raw, names, w.ends, w.gone, w.turned)
    let at = 0, off = Infinity
    try {
      const made = chunksOf(counted(prog), names, { leave: w.leave ? left : null }).ops.map(wordOf)
      at = parting(made, words)
      if (at < Infinity) off = apart(made, words, Math.min(200, than?.off ?? 200))
    } catch { /* BASIC refuses it */ }
    if (!best || at > best.at) best = { prog, left, leave: w.leave, at }
    return { at, off }
  }
  const want = (w) => {
    const now = tidy(w.raw, names, w.ends, w.gone, w.turned, true), all = [...unread(now.prog, now.left, now.zeros), ...now.lost]
    for (const x of now.apart) if (!all.some((y) => y.old && y.name === x.name)) all.push(x)
    return all
  }
  const bare = (prog) => mapS(prog, (e) => e.t === 'var' ? V(e.v) : e), does = (w) => fits(bare(tidy(w.raw, names, w.ends, w.gone, w.turned).prog))
  // of two that will do, the one that says it in fewer statements
  const said = (w) => { let n = 0; mapS(tidy(w.raw, names, w.ends, w.gone, w.turned).prog, (e) => e, (s) => { n++; return s }); return n }
  const [all] = ways.filter((w) => Object.assign(w, goes(w)).at === Infinity && does(w)).sort((a, b) => said(a) - said(b))
  const w = all ?? mended(ways.filter((w) => w.at < Infinity).flatMap((w) => { const none = { ...w, gone: NONE }; return [w, { ...none, ...goes(none) }] }), names, goes, want, does)
  if (w) {
    best = null
    goes(w)
    // all of a part gone at once, or half of it and then the other
    const go = (part) => {
      const more = part.flat().filter((k) => !w.gone.has(k))
      if (!more.length) return
      const now = { ...w, gone: new Set([...w.gone, ...more]) }
      if (goes(now).at === Infinity && does(now)) { w.gone = now.gone; best = null; goes(w); return }
      if (part.length > 1) { const half = part.length >> 1; go(part.slice(0, half)); go(part.slice(half)) }
      else if (more.length > 1) go(more.map((k) => [k]))
    }
    if (w !== all && w.groups.length) go(w.groups)
  }
  return { ...best, prog: bare(best.prog), rest, why }
}

// ── FOR ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
/** What an expression is, where it is a loop's counter alone as the compiler brings it to what a program calls it. */
function counterIn(e, name) {
  const by = (x) => x.t === 'var' && x.v === name ? 1n : x.t === 'bin' && x.op === '*' && x.l.t === 'var' && x.l.v === name && numberIn(x.r) > 1n ? numberIn(x.r) : null
  if (by(e)) return [0n, by(e)]
  if (e.t === 'neg' && by(e.e)) return [0n, -by(e.e)]
  if (e.t !== 'bin' || (e.op !== '+' && e.op !== '-')) return null
  const l = numberIn(e.l), r = numberIn(e.r)
  if (r > 0n && by(e.l)) return [e.op === '+' ? r : -r, by(e.l)]
  return e.op === '-' && l !== undefined && by(e.r) ? [l, -by(e.r)] : null
}
/** FORs as they are written: each counter from the number, and by the step, that every reading of it has; then named. */
function loops(prog, taken) {
  const readsIn = (ss) => { const n = new Map(); eachE(ss, (e) => readsOf(e).forEach((r) => n.set(r.v, (n.get(r.v) ?? 0) + 1))); return n }, all = readsIn(prog)
  const LETTERS = ['i', 'j', 'k', 'l', 'm', 'n'].filter((x) => !taken.has(x))
  const walk = (ss, depth) => ss.map((s) => {
    if (s.t === 'if') return { ...s, then: walk(s.then, depth), else: walk(s.else, depth) }
    if (s.t !== 'for') return s
    let forms = null                                       // those every reading of it is, the longest last
    const inner = walk(s.body, depth + 1)
    const look = (e, above) => {
      if (e.t === 'var') {
        if (e.v !== s.name) return
        const here = [e, ...above.slice(-2).reverse()].map((x) => counterIn(x, s.name)).filter(Boolean).map((x) => x.join(' '))
        forms = forms ? forms.filter((x) => here.includes(x)) : here
        return
      }
      const next = [...above, e]
      if (e.t === 'bin') { look(e.l, next); look(e.r, next) } else if (e.t === 'neg') look(e.e, next)
      else if (e.t === 'call') e.a.forEach((x) => look(x, next)); else if (e.t === 'multisig') [...e.sigs, ...e.keys].forEach((x) => look(x, next))
    }
    eachE(inner, (e) => look(e, []))
    const name = LETTERS[depth] ?? `i${depth + 1}`, form = forms?.[forms.length - 1]
    const [from, step] = form ? form.split(' ').map(BigInt) : [1n, 1n]
    const put = (e) => counterIn(e, s.name)?.join(' ') === form ? V(name) : e.t === 'bin' ? { ...e, l: put(e.l), r: put(e.r) } : e.t === 'neg' ? { ...e, e: put(e.e) }
      : e.t === 'call' ? { ...e, a: e.a.map(put) } : e.t === 'multisig' ? { ...e, sigs: e.sigs.map(put), keys: e.keys.map(put) } : e
    let body = form ? wholeE(inner, put) : inner
    // a counter kept for loops further in than J reaches: they read it by its own name
    const kept = body[0]
    if (kept?.t === 'let' && kept.e.t === 'var' && kept.e.v === name && all.has(kept.name) && readsIn(body).get(kept.name) === all.get(kept.name) && onlyDeep(body.slice(1), kept.name)) body = mapS(body.slice(1), (e) => e.t === 'var' && e.v === kept.name ? V(name) : e)
    return { t: 'for', name, from: N(from), to: N(from + step * BigInt(s.passes - 1)), step: step === 1n ? null : N(step), body, passes: s.passes }
  })
  return walk(prog, 0)
}
/** Each whole expression of some statements, seen or changed. */
function wholeE(ss, f) {
  return ss.map((s) => s.t === 'let' || s.t === 'verify' ? { ...s, e: f(s.e) } : s.t === 'split' ? { ...s, of: f(s.of), at: f(s.at) }
    : s.t === 'if' ? { ...s, cond: f(s.cond), then: wholeE(s.then, f), else: wholeE(s.else, f) } : s.t === 'for' ? { ...s, body: wholeE(s.body, f) } : s)
}
const eachE = (ss, f) => { wholeE(ss, (e) => { f(e); return e }) }
/** Whether a name is given no value here, and read only in loops two or more further in. */
function onlyDeep(ss, name, deep = 0) {
  return ss.every((s) => {
    if ((s.t === 'let' && s.name === name) || (s.t === 'split' && (s.left === name || s.right === name))) return false
    const here = s.t === 'let' || s.t === 'verify' ? [s.e] : s.t === 'split' ? [s.of, s.at] : s.t === 'if' ? [s.cond] : []
    if (deep < 2 && here.some((e) => namesIn(e).includes(name))) return false
    return s.t === 'if' ? onlyDeep(s.then, name, deep) && onlyDeep(s.else, name, deep) : s.t === 'for' ? onlyDeep(s.body, name, deep + 1) : true
  })
}

// ── INPUTS ───────────────────────────────────────────────────────────────────────────────────────────────────────────
const isCall = (e, f) => e?.t === 'call' && e.f === f
const isVar = (e, v) => e?.t === 'var' && (v === undefined || e.v === v)
const alike = (a, b) => JSON.stringify(a, (_, v) => typeof v === 'bigint' ? `${v}n` : v) === JSON.stringify(b, (_, v) => typeof v === 'bigint' ? `${v}n` : v)
/** SIZE(x) against a number: { of: x, n }, or null. */
const sizeCheck = (s, op) => s?.t === 'verify' && s.e.t === 'bin' && s.e.op === op && isCall(s.e.l, 'SIZE') && numberIn(s.e.r) !== undefined ? { of: s.e.l.a[0], n: Number(numberIn(s.e.r)) } : null
/** The sizes a script first holds its INPUTs to, in their order, as INPUT x$32 and INPUT x%2 say it: { k, bytes, width } for each. */
function sizesFirst(prog, names) {
  const held = []
  for (const s of prog) {
    const exact = sizeCheck(s, '='), most = sizeCheck(s, '<='), name = (exact ?? most)?.of
    const k = name?.t === 'var' ? names.findIndex((n, j) => j > (held.at(-1)?.k ?? -1) && n === name.v) : -1
    if (k < 0 || (exact ? exact.n < 1 : most.n < 1 || most.n > 8)) break
    held.push({ k, bytes: !!exact, width: (exact ?? most).n })
  }
  return held
}
/** The names whose bytes some statements read, and those they read as numbers, or through BIN2NUM. */
function kindsIn(ss) {
  const asBytes = new Set(), asNumber = new Set()
  mapReadings(ss, () => 'bytes', (e, as) => {
    if (isCall(e, 'BIN2NUM') && e.a[0].t === 'var' && as === 'bytes') { asNumber.add(e.a[0].v); return e }
    if (e.t === 'var' && as !== 'either') (as === 'bytes' ? asBytes : asNumber).add(e.v)
  })
  return { asBytes, asNumber }
}
/** INPUTs as they are written, { name, bytes, width }: a number where nothing reads its bytes; `plainly`, all of them bytes. */
function inputsOf(names, held, asBytes, plainly) {
  const inputs = names.map((name) => ({ name, bytes: true, width: null }))
  for (const { k, bytes, width } of held) {
    if (!bytes && (plainly || asBytes.has(names[k]))) break
    Object.assign(inputs[k], { bytes, width })
  }
  return inputs
}
const sized = (inputs) => inputs.filter((i) => i.width !== null).length
/** A number that the compiler reads through BIN2NUM, read by its name alone. */
const unbound = (ss, numbers) => mapReadings(ss, (name) => numbers.has(name) ? 'number' : 'bytes', (e, as) => as === 'bytes' && isCall(e, 'BIN2NUM') && e.a[0].t === 'var' && numbers.has(e.a[0].v) ? e.a[0] : undefined)

// ── A COVENANT'S WORDS ───────────────────────────────────────────────────────────────────────────────────────────────

/**
 * A covenant's statements with its words put back: SIGNED BY, NOT BEFORE and its OUTPUTs; then its INPUTs and DIM, each
 * with its kind and width. Null where they are not a covenant's as the compiler writes one.
 * `brought`, `layout`: the names of what a tick brings, and its fields, { name, width, at, data }; `length`, the script's.
 */
function covenantOf(prog, brought, layout, length, plainly) {
  const field = new Map(layout.map((f) => [f.name, f])), ahead = lengthBytes(length), total = ahead + length

  // the outputs: what HASH256(…) = OUTPUTS_HASH, the last of it, was made of
  const end = prog[prog.length - 1]
  if (end?.t !== 'let' || !isCall(end.e, 'SAMEBYTES') || !isCall(end.e.a[0], 'HASH256') || !isVar(end.e.a[1], 'OUTPUTS_HASH')) return null
  const units = [{ from: 0, to: ahead + layout[0].at - 1 }]
  for (const f of layout) units.push({ from: ahead + f.at - 1, to: ahead + f.at, width: f.width }, { from: ahead + f.at, to: ahead + f.at + f.width, f })
  units.push({ from: units[units.length - 1].to, to: total })
  /** A piece cut from SCRIPTCODE: the bytes of it, [from, to]; else null. */
  const cutIn = (e) => {
    if (isVar(e, 'SCRIPTCODE')) return [0, total]
    if (e.t !== 'call' || !isVar(e.a[0], 'SCRIPTCODE')) return null
    const [a, b] = e.a.slice(1).map((x) => Number(numberIn(x) ?? -1n))
    return e.f === 'LEFT' ? [0, a] : e.f === 'RIGHT' ? [total - a, total] : e.f === 'SUBSTR' ? [a, a + b] : null
  }
  /** One output: { value, puts: [field, what it is written as] }, or null. */
  const outputIn = (e) => {
    if (!isCall(e, 'CAT') || !isCall(e.a[0], 'NUM2BIN') || numberIn(e.a[0].a[1]) !== 8n) return null
    const pieces = []
    let s = e.a[1]
    for (; isCall(s, 'CAT') && !cutIn(s); s = s.a[0]) pieces.unshift(s.a[1])
    pieces.unshift(s)
    const puts = []
    let u = 0
    for (const x of pieces) {
      const cut = cutIn(x), at = units[u]
      if (cut) {
        if (!at || cut[0] !== at.from) return null
        while (u < units.length && units[u].to <= cut[1]) u++
        if (units[u - 1]?.to !== cut[1]) return null
      } else if (at?.width && x.t === 'bytes' && same(x.d, [at.width])) u++
      else if (at?.f) { puts.push([at.f, x]); u++ } else return null
    }
    return u === units.length ? { value: e.a[0].a[0], puts } : null
  }
  /** Outputs joined one after another: { from: the name of those before, or null, outs }, or null. */
  const outputsIn = (e) => {
    if (e.t === 'var') return { from: e.v, outs: [] }
    const one = outputIn(e)
    if (one) return { from: null, outs: [one] }
    const last = isCall(e, 'CAT') && outputIn(e.a[1]), before = last && outputsIn(e.a[0])
    return before ? { from: before.from, outs: [...before.outs, last] } : null
  }
  const last = outputsIn(end.e.a[0].a[0])
  if (!last) return null
  // the names the outputs so far are kept by, each made from the one before
  const holds = new Set([last.from])
  for (let size = 0; size !== holds.size;) { size = holds.size; mapS(prog, (e) => e, (s) => { if (s.t === 'let' && holds.has(s.name)) { const made = outputsIn(s.e); if (made?.from) holds.add(made.from) } return s }) }
  let whole = true, signed = false
  const signature = brought[0]
  const signs = (s) => s.t === 'verify' && isCall(s.e, 'ED25519SIG') && isVar(s.e.a[0], signature) && isCall(s.e.a[2], 'HASH256') && isVar(s.e.a[2].a[0], 'PREIMAGE')
  const word = (ss, count) => {
    const out = []
    for (const s of ss) {
      if (s === end || (s.t === 'let' && holds.has(s.name))) {
        const made = s === end ? last : outputsIn(s.e)
        if (!made || (made.from !== null && !holds.has(made.from))) { whole = false; continue }
        if (made.from === null && count) whole = false
        made.outs.forEach((o) => out.push({ t: 'output', n: count++, withs: [], ...o }))
      } else if (signs(s)) { signed = true; out.push({ t: 'signed', key: s.e.a[1] }) }
      else if (s.t === 'verify' && s.e.t === 'bin' && s.e.op === '>=' && isVar(s.e.l, 'NSEQUENCE')) out.push({ t: 'notbefore', e: s.e.r })
      else if (s.t === 'if') { const a = word(s.then, count), b = word(s.else, count); out.push({ ...s, then: a.out, else: b.out }); count = a.count === b.count ? a.count : NaN }
      else if (s.t === 'for') out.push({ ...s, body: word(s.body, count).out })
      else out.push(s)
    }
    return { out, count }
  }
  let said = word(prog, 0).out
  if (!whole) return null

  // what a tick brings: the signature, where SIGNED BY takes it and nothing else does, then the INPUTs
  const readOf = (ss, name) => { let n = 0; const see = (e) => { if (isVar(e, name)) n++; return e }; mapS(ss.map(plain), see); return n }
  if (signed && readOf(said, signature)) return null
  const names = signed ? brought.slice(1) : brought, held = sizesFirst(said, names)

  // each field's kind and each INPUT's: % where nothing reads its bytes but through BIN2NUM, and it is written as a number
  const numberPut = ([f, x]) => isCall(x, 'NUM2BIN') && numberIn(x.a[1]) === BigInt(f.width)
  const bytesPut = new Set()
  const outs = []
  mapS(said, (e) => e, (s) => { if (s.t === 'output') outs.push(s); return s })
  for (const { puts } of outs) for (const put of puts) if (!isVar(put[1], put[0].name) && !numberPut(put)) bytesPut.add(put[0].name)
  const { asBytes, asNumber } = kindsIn(mapS(said.slice(held.length), (e) => e, (s) => s.t === 'output' ? [{ t: 'verify', e: bin('=', s.value, N(0)) }, ...s.puts.filter(([f, x]) => !isVar(x, f.name)).map(([, x]) => ({ t: 'let', name: '_', e: x }))] : s))
  const written = new Set(outs.flatMap((o) => o.puts.filter(numberPut).map(([f]) => f.name)))
  const asItStands = new Set(outs.flatMap((o) => o.puts.filter(([f, x]) => isVar(x, f.name)).map(([f]) => f.name)))
  for (const f of layout) {
    f.bytes = bytesPut.has(f.name) || asBytes.has(f.name) || !(asNumber.has(f.name) || (written.has(f.name) && f.width <= 8)) || (plainly && asItStands.has(f.name))
      || !same(fixedWidth(numberOf(f.data), f.width), f.data)
  }
  const inputs = inputsOf(names, held, asBytes, plainly)
  said = said.slice(sized(inputs))
  const numbers = new Set([...layout, ...inputs].filter((x) => !x.bytes).map((x) => x.name))

  // WITH, TICKED and HOLDING, and the checks that the compiler makes for them gone
  said = unbound(mapS(said, (e) => e, (s) => s.t !== 'output' ? s : { t: 'output', n: s.n, value: s.value,
    withs: s.puts.map(([f, x]) => ({ name: f.name, e: !f.bytes && isCall(x, 'NUM2BIN') ? x.a[0] : x })) }), numbers)
  const start = new Map([...layout, ...inputs].map((x) => [x.name, x.bytes ? x.width : null]))
  const widths = widthsAt(said, start, new Map(), (s) => s.t === 'output')
  const nexts = (e) => e.t === 'bin' && e.op === '=' && isVar(e.l, 'NSEQUENCE') && e.r.t === 'bin' && e.r.op === '+' && isVar(e.r.l, 'TXVALUE') && numberIn(e.r.r) === 1n
  const checksGone = (ss, ticked) => {
    const out = []
    for (const s of ss) {
      if (s.t === 'if') { const a = checksGone(s.then, ticked), b = checksGone(s.else, ticked); out.push({ ...s, then: a.out, else: b.out }); ticked = a.ticked && b.ticked; continue }
      if (s.t !== 'output') { out.push(s); continue }
      const width = widths.get(s)
      for (const { name, e } of [...s.withs].reverse()) {
        const f = field.get(name)
        if (!f.bytes || width(e) === f.width) continue
        const c = sizeCheck(out[out.length - 1], '=')
        if (!c || c.n !== f.width || !alike(c.of, e)) { whole = false; break }
        out.pop()
      }
      const value = s.value, o = { t: 'output', n: s.n, ticked: false, withs: s.withs }
      if (isVar(value, 'NSEQUENCE') && (ticked || (out[out.length - 1]?.t === 'verify' && nexts(out[out.length - 1].e)))) { if (!ticked) out.pop(); ticked = o.ticked = true }
      else if (!isVar(value, 'TXVALUE')) o.holding = value
      out.push(o)
    }
    return { out, ticked }
  }
  said = checksGone(said, false).out
  return whole ? { prog: said, inputs, layout, signed } : null
}
/** An output not yet in its words, as statements that read what it reads. */
const plain = (s) => s.t === 'if' ? { ...s, then: s.then.map(plain), else: s.else.map(plain) } : s.t === 'for' ? { ...s, body: s.body.map(plain) }
  : s.t === 'output' ? { ...s, withs: [...s.puts.map(([f, e]) => ({ name: f.name, e })), { name: '_', e: s.value }] } : s

// ── THE TEXT ─────────────────────────────────────────────────────────────────────────────────────────────────────────
const BINDS = { OR: 1, AND: 2, '=': 3, '<>': 3, '<': 3, '>': 3, '<=': 3, '>=': 3, '+': 4, '-': 4, '*': 5, '/': 5, '^': 6 }
/** Bytes as they are written: in quotes where they are text, four or more of them, as fewer look like it by chance; else in hex. */
const literal = (d) => !d.length ? '0' : d.length >= 4 && d.every(isText) ? `"${d.map((x) => String.fromCharCode(x)).join('')}"` : `&H${hex(d)}`
/** An expression as it is written, in brackets where what is around it binds tighter than `least`. */
function textOf(e, least = 0) {
  switch (e.t) {
    case 'num': return `${e.v}`
    case 'bytes': return literal(e.d)
    case 'var': return e.v
    case 'neg': return e.e.t === 'var' || e.e.t === 'call' ? `-${textOf(e.e)}` : `-(${textOf(e.e)})`
    case 'call': return `${e.f}(${e.a.map((x) => textOf(x)).join(', ')})`
    case 'multisig': return `CHECKMULTISIG(${e.sigs.map((x) => textOf(x)).join(', ')} BY ${e.keys.map((x) => textOf(x)).join(', ')})`
  }
  const b = BINDS[e.op], text = `${textOf(e.l, e.op === '^' ? b + 1 : b)} ${e.op} ${textOf(e.r, e.op === '^' ? b : b + 1)}`
  return b < least ? `(${text})` : text
}
/** Statements as they read best: each literal a number where it is read as one, FMUL and FDIV, TXID. */
function dressed(prog, withAs) {
  const S = 1n << 32n, used = new Map()
  mapReadings(prog, withAs, (e, as) => { if (e.t === 'var') used.set(e.v, (used.get(e.v) ?? new Set()).add(as)) })
  const big = (v) => v >= 65536n && !(v & (v - 1n)) ? bin('^', N(2), N(v.toString(2).length - 1)) : N(v)
  const number = (e) => { const v = numberIn(e); return v === undefined ? e : big(v) }
  const words = mapS(prog, (e) => {
    if (isCall(e, 'LEFT') && isVar(e.a[0], 'OUTPOINT') && numberIn(e.a[1]) === 32n) return V('TXID')
    if (e.t === 'bin' && e.op === '/' && e.l.t === 'bin' && e.l.op === '*') {
      if (numberIn(e.r) === S) return C('FMUL', e.l.l, e.l.r)
      if (numberIn(e.l.r) === S) return C('FDIV', e.l.l, e.r)
    }
    return e
  })
  const read = mapReadings(words, withAs, (e, as) => e.t === 'num' ? big(e.v) : e.t !== 'bytes' ? undefined : as === 'number' || (as === 'either' && e.d.length <= 8) ? number(e) : e)
  // a literal that a name keeps is what the name is read as
  return mapS(read, (e) => e, (s) => {
    if (s.t !== 'let' || (s.e.t !== 'bytes' && s.e.t !== 'num')) return s
    const as = used.get(s.name)
    return { ...s, e: as?.has('bytes') || (!as?.has('number') && s.e.t === 'bytes' && s.e.d.length > 4) ? s.e : number(s.e) }
  })
}
/** Statements as lines. */
function linesOf(prog, indent = '') {
  const out = [], in2 = `${indent}  `
  const line = (s) => s.t === 'let' ? `${s.name} = ${textOf(s.e)}` : s.t === 'split' ? `${s.left}, ${s.right} = SPLIT(${textOf(s.of)}, ${textOf(s.at)})` : s.t === 'verify' ? `VERIFY ${textOf(s.e)}`
    : s.t === 'codesep' ? 'CODESEPARATOR' : s.t === 'signed' ? `SIGNED BY ${textOf(s.key)}` : s.t === 'notbefore' ? `NOT BEFORE ${textOf(s.e)}`
    : s.t === 'output' ? `OUTPUT ${s.n} = THIS${s.ticked ? ' TICKED' : ''}${s.withs.length ? ` WITH ${s.withs.map((w) => `${w.name} = ${textOf(w.e)}`).join(', ')}` : ''}${s.holding ? ` HOLDING ${textOf(s.holding)}` : ''}` : null
  for (const s of prog) {
    if (s.t === 'if') {
      const short = s.then.length === 1 && s.else.length <= 1 ? [...s.then, ...s.else].map(line) : [null]
      const one = short.includes(null) ? null : `IF ${textOf(s.cond)} THEN ${short.join(' ELSE ')}`
      if (one && one.length + indent.length <= 110) { out.push(indent + one); continue }
      let arm = s
      out.push(`${indent}IF ${textOf(arm.cond)} THEN`, ...linesOf(arm.then, in2))
      while (arm.else.length === 1 && arm.else[0].t === 'if') { arm = arm.else[0]; out.push(`${indent}ELSE IF ${textOf(arm.cond)} THEN`, ...linesOf(arm.then, in2)) }
      if (arm.else.length) out.push(`${indent}ELSE`, ...linesOf(arm.else, in2))
      out.push(`${indent}END IF`)
    } else if (s.t === 'for') {
      out.push(`${indent}FOR ${s.name} = ${textOf(s.from)} TO ${textOf(s.to)}${s.step ? ` STEP ${textOf(s.step)}` : ''}`, ...linesOf(s.body, in2), `${indent}NEXT`)
    } else out.push(indent + line(s))
  }
  return out
}
/** The names made up here, t1, t2 … in the order they are first given. */
function renumber(prog, taken) {
  const to = new Map()
  let n = 0
  const give = (name) => { if (taken.has(name) || to.has(name) || name.startsWith('#')) return; do n++; while (taken.has(`t${n}`)); to.set(name, `t${n}`) }
  const walk = (ss) => ss.forEach((s) => { if (s.t === 'let') give(s.name); else if (s.t === 'split') { give(s.left); give(s.right) } else if (s.t === 'if') { walk(s.then); walk(s.else) } else if (s.t === 'for') walk(s.body) })
  walk(prog)
  const of = (name) => to.get(name) ?? name
  return { of, prog: mapS(prog, (e) => e.t === 'var' ? V(of(e.v)) : e, (s) => s.t === 'let' ? { ...s, name: of(s.name) } : s.t === 'split' ? { ...s, left: of(s.left), right: of(s.right) } : s) }
}

// ── A SCRIPT ─────────────────────────────────────────────────────────────────────────────────────────────────────────
/** A name as DIM and INPUT write it, with its kind and its width. */
const declared = (x) => `${x.name}${x.bytes ? '$' : '%'}${x.width ?? ''}`
/** Names for `n` things: those given, then `f1`, `f2` … for the rest. */
const named = (given, n, letter) => Array.from({ length: n }, (_, k) => given?.[k] ?? `${letter}${k + 1}`)
/** Whether what is compiled is this script, every byte. */
const isScript = (compiled, script) => { try { return same(Array.from(compiled().script), script) } catch { return false } }

/** What a jetForth 4 script says: see the head of this file. */
export function unbasic(script, names = {}) {
  const b = Array.from(script)
  if (!same(b.slice(0, DECLARATION.length), DECLARATION)) throw new Error('unbasic: the script does not start with VER JF 4: 62 04 00 4A 46')
  const given = [...names.fields ?? [], ...names.inputs ?? []]
  if (given.length) compileBasic(`VERSION JF 4\nINPUT ${given.map((n) => `${n}$`).join(', ')}\n`)       // refuses what can be no name
  const { chunks, cut } = fromBytes(b.slice(DECLARATION.length))
  const covenant = cut < 0 ? readCovenant(chunks, b, names) : null
  return covenant ?? readProgram(chunks, b, cut < 0 ? -1 : cut + DECLARATION.length, names)
}

/** A script that starts as a covenant does: its fields pushed, then DEPTH held to how many things there are. */
function readCovenant(chunks, script, names) {
  let n = 0
  while (chunks[n]?.data && chunks[n].op <= 0x4b) n++
  const all = chunks[n + 1] && pushed(chunks[n + 1]), brings = all ? Number(numberIn(B(all)) ?? -1n) - n : -1
  if (!n || chunks[n]?.op !== JF4.DEPTH || chunks[n + 2]?.op !== JF4.NUMEQUALVERIFY || brings < 1 || brings > 900) return null
  let at = DECLARATION.length
  const layout = named(names.fields, n, 'f').map((name, k) => { const { data } = chunks[k], f = { name, width: data.length, at: at + 1, data }; at += 1 + f.width; return f })
  // what a tick brings goes by its place, until it is known whether the first of it is the signature: that has no name in BASIC
  const brought = Array.from({ length: brings }, (_, k) => `@${k}`)
  const taken = new Set([...layout.map((f) => f.name), ...named(names.inputs, brings, 'in')])
  let says = null
  const fits = (prog) => {
    let left = 200
    for (let many = 0; many <= layout.length && !says && left > 0; many++) for (const p of itsOwn(prog, layout.map((f) => f.name), many)) {
      if ((says = covenantSaid(loops(p, taken), brought, layout, script, names, taken)) || --left <= 0) break
    }
    return !!says
  }
  try { read(chunks.slice(n + 3), [...brought, ...layout.map((f) => f.name)], false, fits) } catch (e) { if (!(e instanceof Beyond || e instanceof Under)) throw e }
  return says
}
/**
 * A covenant's statements, where they give a field a value, which every OUTPUT would carry, with that value another name's:
 * for `many` of the fields, each way it may have been.
 */
function* itsOwn(prog, fields, many) {
  if (!many) { yield prog; return }
  for (const [k, f] of fields.entries()) for (const p of apartFrom(prog, f, `its ${f}`)) yield* itsOwn(p, fields.slice(k + 1), many - 1)
}
/**
 * Statements with x for the value they give f, and for f from there on: x = f may have stood before the one that gives it, or
 * sooner, where f lay on top and so nothing is written for it; or that one gave x its first value; or, of an IF or a loop, one
 * within did, and an arm that gives f none may end with x = f.
 */
function* apartFrom(ss, f, x) {
  const k = ss.findIndex((s) => assignedBy([s]).has(f)), still = { t: 'let', name: x, e: V(f) }, as = (ss) => renamed(ss, (n) => n === f ? x : n)
  if (k < 0) return
  for (let j = k; j >= 0; j--) if (j === k || ss[j].on?.at(-1) === f) yield [...ss.slice(0, j), still, ...as(ss.slice(j))]
  const s = ss[k], within = function* () {
    if (s.t === 'let') yield { ...s, name: x }
    else if (s.t === 'split') yield { ...s, left: s.left === f ? x : s.left, right: s.right === f ? x : s.right }
    else if (s.t === 'for') for (const body of apartFrom(s.body, f, x)) yield { ...s, body }
    else {
      const [one, two] = [s.then, s.else].map((arm) => assignedBy(arm).has(f) ? [...apartFrom(arm, f, x)] : [arm, [...arm, still]])
      for (const a of one) for (const b of two) yield { ...s, then: a, else: b }
    }
  }
  for (const made of within()) yield [...ss.slice(0, k), made, ...as(ss.slice(k + 1))]
}
/** A covenant's statements as its text, which compiles to this script; or null. */
function covenantSaid(prog, brought, layout, script, names, taken) {
  for (const plainly of [false, true]) {
    const c = covenantOf(prog, brought, layout.map((f) => ({ ...f })), script.length, plainly)
    if (!c) return null
    const to = new Map(named(names.inputs, c.inputs.length, 'in').map((name, k) => [c.inputs[k].name, name]))
    const said = renumber(renamed(c.prog, (x) => to.get(x) ?? x), taken).prog
    const state = Object.fromEntries(c.layout.map((f) => [f.name, f.bytes ? f.data : numberOf(f.data)])), bytes = new Map(c.layout.map((f) => [f.name, f.bytes]))
    const inputs = c.inputs.map((i) => ({ ...i, name: to.get(i.name) }))
    const head = ['VERSION JF 4', `DIM ${c.layout.map(declared).join(', ')}`, ...(inputs.length ? [`INPUT ${inputs.map(declared).join(', ')}`] : [])]
    // a field given the value it has, WITH owner = owner: said only where the script was written so
    const same = []
    mapS(said, (e) => e, (s) => { if (s.t === 'output') s.withs.forEach((w) => { if (isVar(w.e, w.name)) same.push(w) }); return s })
    let text
    const good = (kept) => {
      const prog = mapS(said, (e) => e, (s) => s.t === 'output' ? { ...s, withs: s.withs.filter((w) => !same.includes(w) || kept.has(w)) } : s)
      text = [...head, ...linesOf(dressed(prog, (name) => bytes.get(name) ? 'bytes' : 'number'))].join('\n') + '\n'
      return isScript(() => compileCovenant(text, { state }), script)
    }
    const kept = new Set()
    if (!good(kept)) {
      same.forEach((w) => kept.add(w))
      if (!good(kept)) continue
      for (const w of same) { kept.delete(w); if (!good(kept)) kept.add(w) }
      good(kept)
    }
    return { text, same: true, kind: 'covenant', state, notes: [] }
  }
  return null
}

/**
 * Any script as a program: what it reads from under its own pushes its INPUTs; from the first word on that BASIC has none for,
 * its words as they are. Where no BASIC is found that makes these bytes, it is its words from the start.
 */
function readProgram(chunks, script, cut, names) {
  const notes = cut < 0 ? [] : [`from byte ${cut} on, no word is whole`]
  for (let brings = 0; cut < 0 && brings <= 1000;) {
    const inputs = named(names.inputs, brings, 'in'), taken = new Set(inputs)
    let r
    try { r = read(chunks, inputs) } catch (e) {
      if (e instanceof Under) { brings += e.more; continue }
      throw e
    }
    if (r.rest >= 0) notes.push(r.why)
    if (r.at < Infinity) { notes.push('no BASIC was found that makes these bytes'); break }
    const { prog, of } = renumber(loops(r.prog, taken), taken), tail = r.rest < 0 ? [] : asLines(chunks.slice(r.rest))
    const held = sizesFirst(prog, inputs), { asBytes } = kindsIn(prog.slice(held.length))
    for (const plainly of [false, true]) for (const leave of r.leave ? [null, r.left.map(of)] : [null]) {
      const all = plainly ? inputsOf(inputs, [], asBytes) : inputsOf(inputs, held, asBytes), numbers = new Set(all.filter((i) => !i.bytes).map((i) => i.name))
      const lines = linesOf(dressed(unbound(prog.slice(sized(all)), numbers), (name) => numbers.has(name) ? 'number' : 'bytes'))
      const text = ['VERSION JF 4', ...(brings ? [`INPUT ${all.map(declared).join(', ')}`] : []), ...lines, ...tail].join('\n') + '\n'
      if (isScript(() => compileBasic(text, leave ? { leave } : {}), script)) return { text, same: true, kind: 'program', ...(leave ? { leave } : {}), notes }
    }
    break
  }
  const text = listing(script), same = isScript(() => compileBasic(text), script)
  if (!same && cut < 0) notes.push('BASIC cannot write its every byte: a push or a count is longer than it need be, or a byte is no word')
  return { text, same, kind: 'program', notes }
}
