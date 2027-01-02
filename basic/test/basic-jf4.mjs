// © 2027 sun-dive. Apache License 2.0 - see LICENSE.
// The compiler basic-jf4.mjs, held to what its programs say, by both of jetForth 4's judges: the same verdict from each.
//   node basic/test/basic-jf4.mjs [programs=4000] [seed=20270101]
//
//   two covenants        a thread only its owner carries on, and one whose details its owner changes: their scripts word
//                        by word, and whole ticks, each rule broken on purpose
//   at random            programs and covenants nobody wrote (random-jf4.mjs). What each is to do is worked out from its
//                        statements, and the script must do that: leave those values, or refuse for that reason; take the
//                        tick whose outputs are the ones the program names, and refuse it with any one thing changed
//   loops                every FOR from, to and STEP a small number, and the counters of four loops one inside another
//   the words            those that read the tick, signatures, CODESEPARATOR, and a script's own words on OP lines
//   text in quotes       every character there is, and what stands around one: the bytes that &H writes, or refused
//   against 0.1          every program above and every saved one, compiled by 0.1 as it was released, from git: the same bytes
//   in fewer bytes       runs of words before and after `shorter`
//   the saved programs   those of grafverse-corpus, compiled by 1.5 beta too: the same values from both, or refused by both
//   refusals             what the compiler will not compile, and how it says so
//   limits               the most words and bytes, and one more
import fs from 'node:fs'
import zlib from 'node:zlib'
import { createHash, generateKeyPairSync, sign as nodeSign } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { parseBasic, compileBasic, compileCovenant, covenantUnlock, push, toBytes, op, shorter, FUNCTION, WORD, OPERATOR, BASIC_JF4_VERSION, JF4_NVERSION } from '../basic-jf4.mjs'
import { JF4, jf4Name } from '../../tools/ops-jf4.mjs'
import { readCovenant } from '../../tools/interpreter-jf4.mjs'
import { preimage as preimageOf } from '../../tools/preimage.mjs'
import { runScript } from '../../tools/spend-sv.mjs'
import { jfCrypto } from '../../tools/jf-crypto.mjs'
import { compileBasic as compile15, toBytes as bytes15 } from '../basic-sv-1.5-beta.mjs'
import { makePrograms, runBasic, judgeScripts, judgeTicks, makeTick, saysSo, Stops, TooBig, MAY_SAY, JF4_TICK, OWNER, STRANGER, hex, sha256, hash256, bytesOf, numberIn, inBytes, le } from './random-jf4.mjs'

const N = Number(process.argv[2] ?? 4000), SEED = Number(process.argv[3] ?? 20270101)
let pass = 0, fail = 0
const shown = new Map()
/** A check: a group of them shows its first five failures. */
const check = (ok, what, group = what) => {
  if (ok) { pass++; return true }
  fail++
  shown.set(group, (shown.get(group) ?? 0) + 1)
  if (shown.get(group) <= 5) console.log(`  ✗ ${what}`)
  return false
}
const line = (what) => console.log(`  ${what}`)
const wordsOf = (ops) => ops.map((c) => c.data ? `<${c.data.length}>` : jf4Name(c.op) + (c.count === undefined ? '' : ` ${c.count}`)).join(' ')
const short = (x) => JSON.stringify(x, (_, v) => typeof v === 'bigint' ? `${v}` : v)?.slice(0, 400)
const tally = (list) => Object.entries(list.reduce((t, k) => ({ ...t, [k]: (t[k] ?? 0) + 1 }), {})).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${n} ${k}`).join(', ')

check(BASIC_JF4_VERSION === '0.2' && JF4_NVERSION === JF4_TICK, 'the version')

// ── TWO COVENANTS ────────────────────────────────────────────────────────────────────────────────────────────────────
const BASE = `VERSION JF 4
DIM owner$32
SIGNED BY owner
OUTPUT 0 = THIS TICKED
`
const DETAILS = `VERSION JF 4
DIM owner$32, details$32
INPUT packed$
SIGNED BY owner
VERIFY SIZE(packed) <= 1687
OUTPUT 0 = THIS TICKED WITH details = SHA256(packed)
`
{
  const { bytes } = makePrograms(SEED)
  const base = compileCovenant(BASE, { state: { owner: OWNER.pub } }), old = bytes(32), channel = compileCovenant(DETAILS, { state: { owner: OWNER.pub, details: old } })
  check(base.script.length === 56 && wordsOf(base.ops) === '<32> DEPTH 2 NUMEQUALVERIFY PREIMAGE HASH256 ED25519-CHECKSIGVERIFY ' +
    'NSEQUENCE TXVALUE 1+ NUMEQUALVERIFY NSEQUENCE 8 NUM2BIN SCRIPTCODE CAT HASH256 OUTPUTS-HASH EQUAL', `the first is ${base.script.length} bytes: ${wordsOf(base.ops)}`)
  check(channel.script.length === 112 && wordsOf(channel.ops) === '<32> <32> DEPTH 4 NUMEQUALVERIFY 3 ROLL ROT PREIMAGE HASH256 ED25519-CHECKSIGVERIFY ' +
    'OVER SIZE NIP <2> <= VERIFY NSEQUENCE TXVALUE 1+ NUMEQUALVERIFY NSEQUENCE 8 NUM2BIN SCRIPTCODE <1> LEFT 3 ROLL SHA256 CAT SCRIPTCODE <1> RIGHT CAT CAT HASH256 OUTPUTS-HASH EQUAL',
  `the second is ${channel.script.length} bytes: ${wordsOf(channel.ops)}`)
  const COUNT = 'NUMEQUALVERIFY failed', SIGNATURE = 'ED25519-CHECKSIGVERIFY failed', SIZE = ': VERIFY failed', OUTPUTS = 'the covenant did not leave a true item on top'
  /** `cov` with the field so changed, as a script. */
  const withField = (cov, name, value) => { const s = [...cov.script], f = cov.layout.find((x) => x.name === name); s.splice(f.at, f.width, ...value); return s }
  const cases = []
  const ask = (what, want, cov, t, outputs, more) => cases.push(makeTick(cov, t, outputs, more).then((made) => ({ ...made, what, want })))
  for (const [which, cov, values, next] of [['the owner\'s', base, {}, [...base.script]], ['details\'s', channel, { packed: bytes(1687) }, null]]) {
    const t = { value: 7n, sequence: 8, tip: bytes(32), index: 0, signer: OWNER, values }
    const on = next ?? withField(channel, 'details', sha256(values.packed)), out = (value = 8n, locking = on) => ({ value, locking })
    ask(`${which}: as it should be`, true, cov, t, [out()])
    ask(`${which}: signed by another`, SIGNATURE, cov, { ...t, signer: STRANGER }, [out()])
    ask(`${which}: no signature`, SIGNATURE, cov, t, [out()], { brings: () => covenantUnlock(cov, { inputs: values }) })
    ask(`${which}: its signature over the preimage, not HASH256 of it`, SIGNATURE, cov, t, [out()], { brings: (_, pre) => covenantUnlock(cov, { signature: OWNER.sign(pre), inputs: values }) })
    ask(`${which}: an item under what it brings`, COUNT, cov, t, [out()], { brings: (signature) => [...toBytes([push(bytes(1000))]), ...covenantUnlock(cov, { signature, inputs: values })] })
    ask(`${which}: an item over what it brings`, COUNT, cov, t, [out()], { brings: (signature) => [...covenantUnlock(cov, { signature, inputs: values }), 0x51] })
    ask(`${which}: a value skipped`, OUTPUTS, cov, t, [out(9n)])
    ask(`${which}: the same value again`, OUTPUTS, cov, t, [out(7n)])
    ask(`${which}: an nSequence past it`, COUNT, cov, { ...t, sequence: 9 }, [out(9n)])
    ask(`${which}: another owner in the next output`, OUTPUTS, cov, t, [out(8n, on.map((x, k) => k >= cov.layout[0].at && k < cov.layout[0].at + 32 ? STRANGER.pub[k - cov.layout[0].at] : x))])
    ask(`${which}: a byte after it`, OUTPUTS, cov, t, [out(8n, [...on, 0x61])])
    ask(`${which}: a second output`, OUTPUTS, cov, t, [out(), out(1n)])
    ask(`${which}: the covenant gone`, OUTPUTS, cov, t, [out(8n, [0x51])])
  }
  const t = { value: 0n, sequence: 1, tip: bytes(32), index: 0, signer: OWNER, values: { packed: [1, 2, 3] } }, on = withField(channel, 'details', sha256([1, 2, 3]))
  ask('details\'s: others in the output than it brings', OUTPUTS, channel, t, [{ value: 1n, locking: withField(channel, 'details', sha256([1, 2, 4])) }])
  ask('details\'s: others brought once it is signed', OUTPUTS, channel, t, [{ value: 1n, locking: on }], { brings: (signature) => covenantUnlock(channel, { signature, inputs: { packed: [1, 2, 4] } }) })
  ask('details\'s: a byte too many', SIZE, channel, { ...t, values: { packed: bytes(1688) } }, [{ value: 1n, locking: on }])
  ask('details\'s: none', true, channel, { ...t, values: { packed: [] } }, [{ value: 1n, locking: withField(channel, 'details', sha256([])) }])
  ask('details\'s: the output as it was', OUTPUTS, channel, t, [{ value: 1n, locking: [...channel.script] }])
  const made = await Promise.all(cases), got = await judgeTicks(made)
  got.forEach((r, k) => check(made[k].want === true ? r.accepted : r.accepted === false && (r.error ?? OUTPUTS).endsWith(made[k].want), `${made[k].what}: ${short(r)}`))
  line(`two covenants, 56 and 112 bytes: ${made.length} ticks, ${got.filter((r) => r.accepted).length} taken and ${got.filter((r) => !r.accepted).length} refused, each for its own reason`)
}

// ── AT RANDOM ────────────────────────────────────────────────────────────────────────────────────────────────────────
/** What the statements do: { stack }, { stops: why }, or null where it is too much to work out here. */
function meant(run) {
  try { return run() } catch (e) { if (e instanceof Stops) return { stops: e.message }; if (e instanceof TooBig) return null; throw e }
}
const usedWords = new Set()
/** Every word of BASIC's a program's statements use. */
const noteWords = (x) => {
  if (Array.isArray(x)) x.forEach(noteWords)
  else if (x && typeof x === 'object') { if (x.t === 'call') usedWords.add(x.f); if (x.t === 'bin') usedWords.add(x.op); if (x.t === 'var') usedWords.add(x.v); if (x.t === 'neg') usedWords.add('neg'); Object.values(x).forEach(noteWords) }
}
{
  const g = makePrograms(SEED), cases = []
  let skipped = 0
  for (let k = 0; k < N; k++) {
    const p = g.program(), prog = parseBasic(p.src)
    let c
    try { c = compileBasic(p.src, p.env) } catch (e) { check(false, `refused: ${e.message}\n${p.src}`, 'program'); continue }
    noteWords(prog)
    check(c.words === readCovenant(c.script).steps, `it counts ${c.words} words, and the judge ${readCovenant(c.script).steps}\n${p.src}`, 'words')
    // a name nothing gave another value is left as the tick pushed it
    const want = meant(() => { const r = runBasic(prog, { names: p.names, consts: p.env.consts }); return { stack: p.env.leave.map((n) => hex(r.names.get(n) === p.names[n] ? p.values[n] : r.names.get(n))) } })
    if (!want) { skipped++; continue }
    cases.push({ src: p.src, want, lock: c.script, unlocking: covenantUnlock({ inputs: c.inputs }, { inputs: p.values }) })
  }
  const got = await judgeScripts(cases)
  got.forEach((r, k) => {
    const { want, src } = cases[k]
    check(want.stops ? !r.stack && saysSo(want.stops, r.error ?? '') : JSON.stringify(r.stack) === JSON.stringify(want.stack), `a program that should give ${short(want)} gives ${short(r)}\n${src}`, 'program')
  })
  line(`${cases.length} programs: ${cases.filter((c) => c.want.stack).length} leave the values they should, ${cases.filter((c) => c.want.stops).length} refuse for the reason they should (${skipped} too big to work out)`)
}
{
  const g = makePrograms(SEED + 1), honest = [], changed = []
  let skipped = 0, nexts = 0
  for (let k = 0; k < N / 2; k++) {
    const p = g.covenant(), prog = parseBasic(p.src)
    let c
    try { c = compileCovenant(p.src, p.env) } catch (e) { check(false, `refused: ${e.message}\n${p.src}`, 'covenant'); continue }
    noteWords(prog)
    check(c.words === readCovenant(c.script).steps, `it counts ${c.words} words, and the judge ${readCovenant(c.script).steps}\n${p.src}`, 'words')
    check(c.layout.every((f) => hex(c.script.slice(f.at, f.at + f.width)) === hex(f.bytes ? p.env.state[f.name] : inBytes(p.env.state[f.name], f.width))), `its fields are not where it says\n${p.src}`, 'layout')
    const t = g.tickFor(p), does = (x) => meant(() => runBasic(prog, { names: x.names, consts: p.env.consts, script: [...c.script], layout: c.layout }, { ...x, signer: x.signer.pub }))
    const want = does(t)
    if (!want) { skipped++; continue }
    const say = { src: p.src, want }
    if (want.stops) { honest.push({ ...await makeTick(c, t, [{ value: t.value + 1n, locking: [...c.script] }]), ...say }); continue }
    honest.push({ ...await makeTick(c, t, want.outputs), ...say })
    // the output is the covenant this program makes of the state it leaves
    const next = want.outputs[0].locking, state = Object.fromEntries(c.layout.map((f) => { const b = next.slice(f.at, f.at + f.width); return [f.name, f.bytes ? b : numberIn(b)] }))
    check(hex(compileCovenant(p.src, { ...p.env, state }).script) === hex(next), `its next output is not the covenant of the state it leaves\n${p.src}`, 'next')
    nexts++
    // and with one thing changed
    const outs = want.outputs, j = g.int(0, outs.length - 1), other = (f) => outs.map((o, i) => i === j ? f(o) : o)
    const long = c.inputs.find((i) => i.width !== null && (i.bytes || i.width < 8))
    const ways = {
      'a byte of an output': [t, other((o) => { const at = g.int(0, o.locking.length - 1); return { ...o, locking: o.locking.map((x, i) => i === at ? x ^ 1 << g.int(0, 7) : x) } })],
      'an output\'s value': [t, other((o) => ({ ...o, value: o.value ^ 1n }))],
      'an output more': [t, [...outs, { value: 0n, locking: [0x51] }]],
      ...(outs.length > 1 ? { 'an output fewer': [t, outs.slice(0, -1)] } : {}),
      ...(want.ticked ? { 'another nSequence': [{ ...t, sequence: t.sequence + 1 }, outs] } : {}),
      ...(want.signed ? { 'a stranger\'s signature': [{ ...t, signer: STRANGER }, outs] } : {}),
      'an item under': [t, outs, { brings: (signature) => [0x00, ...covenantUnlock(c, { signature, inputs: t.values })] }],
      'an item over': [t, outs, { brings: (signature) => [...covenantUnlock(c, { signature, inputs: t.values }), 0x00] }],
      ...(long ? { 'an INPUT too long': [{ ...t, values: { ...t.values, [long.name]: [...t.values[long.name], ...Array(long.width + 1 - t.values[long.name].length).fill(0)] } }, outs] } : {}),
    }
    for (const way of g.shuffled(Object.keys(ways)).slice(0, 2)) changed.push({ ...await makeTick(c, ...ways[way]), src: p.src, way })
  }
  const got = await judgeTicks([...honest, ...changed])
  got.forEach((r, k) => {
    if (k < honest.length) { const { want, src } = honest[k]; check(want.stops ? r.accepted === false && MAY_SAY.test(r.error ?? '') : r.accepted, `a tick that should ${want.stops ? `be refused (${want.stops})` : 'be taken'} gives ${short(r)}\n${src}`, 'covenant') }
    else { const { way, src } = changed[k - honest.length]; check(r.accepted === false && (r.stack || MAY_SAY.test(r.error)), `a tick with ${way} changed gives ${short(r)}\n${src}`, 'changed') }
  })
  line(`${honest.length} covenants: ${honest.filter((c) => !c.want.stops).length} ticks taken with the outputs the program names, ${honest.filter((c) => c.want.stops).length} refused as it says (${skipped} too big); ${nexts} next outputs the same as compiled`)
  line(`${changed.length} of those ticks with one thing changed, all refused: ${tally(changed.map((c) => c.way))}`)
}

// ── LOOPS ────────────────────────────────────────────────────────────────────────────────────────────────────────────
{
  const cases = []
  const add = (src, inputs = {}) => {
    const c = compileBasic(src, { leave: ['list', 'n'] }), r = runBasic(parseBasic(src), { names: { list: [], n: [], ...inputs } })
    cases.push({ src, want: [hex(r.names.get('list')), hex(r.names.get('n'))], lock: c.script, unlocking: [] })
  }
  for (let from = -4; from <= 4; from++) for (let to = -4; to <= 4; to++) for (const step of [1, -1, 2, -2, 3, -3])
    add(`VERSION JF 4\nlist = LEFT(&H00, 0)\nn = 1\nFOR i = ${from} TO ${to}${step === 1 ? '' : ` STEP ${step}`}\nlist = CAT(list, NUM2BIN(i, 2))\nn = n * 3 - i\nNEXT\n`)
  const sweep = cases.length, { int, pick } = makePrograms(SEED + 2)
  // four, one inside another: each counter read at every depth it can be
  for (let k = 0; k < 300; k++) {
    const names = ['i', 'j', 'k', 'l'], body = (d) => Array.from({ length: int(1, 2) }, () => pick([() => `n = n * ${int(-3, 3)} + ${names[int(0, d)]}`, () => `list = CAT(list, NUM2BIN(${names[int(0, d)]}, 1))`, () => `n = n - ${names[int(0, d)]} * ${names[int(0, d)]}`])())
    const loop = (d) => { const s = pick([1, 1, 2, -1, -3]), from = int(-5, 5); return [`FOR ${names[d]} = ${from} TO ${from + s * int(0, 2)} STEP ${s}`, ...body(d), ...(d < 3 ? loop(d + 1) : []), ...body(d), 'NEXT'] }
    add(`VERSION JF 4\nlist = LEFT(&H00, 0)\nn = 1\n${loop(0).join('\n')}\n`)
  }
  const got = await judgeScripts(cases)
  got.forEach((r, k) => check(JSON.stringify(r.stack) === JSON.stringify(cases[k].want), `a loop that should give ${cases[k].want} gives ${short(r)}\n${cases[k].src}`, 'loop'))
  line(`${sweep} FORs, every start, end and STEP of a few, and ${cases.length - sweep} of four loops one inside another`)
}

// ── THE WORDS ────────────────────────────────────────────────────────────────────────────────────────────────────────
const secp = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' }), p = publicKey.export({ format: 'der', type: 'spki' }).subarray(-65)
  return { pub: [p[64] & 1 ? 3 : 2, ...p.subarray(1, 33)], sign: (m) => [...nodeSign('sha256', Uint8Array.from(sha256(m)), privateKey), 1] }
}
{
  const TIP = sha256([7]), KEYS = [secp(), secp(), secp()], cases = []
  const preimage = (lock, code = lock) => [...preimageOf({ entry: { version: JF4_TICK, inputs: [{ prevEntry: TIP, index: 3, unlocking: [], sequence: 4000000000 }], outputs: [{ value: 8n, locking: lock }], locktime: 1900000000 }, inputIndex: 0, scriptCode: code, value: 2n ** 63n })]
  /** A program, what it is brought from its preimage, and what it should leave, or the words it is refused with. */
  const ask = (src, brings, want, { leave, at } = {}) => {
    const c = compileBasic(`VERSION JF 4\n${src}\n`, { leave }), pre = preimage([...c.script])
    noteWords(parseBasic(`VERSION JF 4\n${src}\n`))
    const signed = at === undefined ? pre : preimage([...c.script], [...c.script.slice(c.script.length - at)])
    cases.push({ src, want: typeof want === 'function' ? want(pre, c) : want, lock: c.script, preimage: pre, unlocking: toBytes(brings(signed).map(push)) })
  }
  const n = (v) => hex(bytesOf(BigInt(v)))
  // the tick's own, each the part of the preimage it is
  ask('a = TXID\nb = OUTPOINT\nc = TXVALUE\nd = NSEQUENCE\ne = LOCKTIME\nf = PREVOUTS_HASH\ng = SEQUENCES_HASH\nh = OUTPUTS_HASH', () => [],
    (pre) => [hex(TIP), hex([...TIP, 3, 0, 0, 0]), n(2n ** 63n), n(4000000000), n(1900000000), hex(pre.slice(4, 36)), hex(pre.slice(36, 68)), hex(pre.slice(-40, -8))], { leave: [...'abcdefgh'] })
  ask('a = PREIMAGE\nb = SCRIPTCODE', () => [], (pre) => [hex(pre), hex(pre.slice(104, -52))], { leave: ['a', 'b'] })
  ask('a = DEPTH\nb = DEPTH\nc = DEPTH + DEPTH', () => [[9], [9]], [n(9), n(9), n(2), n(3), n(4 + 5)])
  ask('INPUT p$\na = SIZE(SCRIPTCODE)\nCODESEPARATOR\nb = SCRIPTCODE', () => [[5]], (pre, c) => { const code = [...c.script.slice(c.script.lastIndexOf(JF4.CODESEPARATOR) + 1)]; return [hex([5]), n(c.script.length + 1), hex([code.length, ...code])] })
  // signatures
  const [A, B, D] = KEYS
  ask('INPUT sig$, key$\nok = CHECKSIG(sig, key)', (pre) => [A.sign(pre), A.pub], [n(1)], { leave: ['ok'] })
  ask('INPUT sig$, key$\nok = CHECKSIG(sig, key)', (pre) => [A.sign(pre), B.pub], [n(0)], { leave: ['ok'] })
  ask('INPUT sig$, key$\nVERIFY CHECKSIG(sig, key)', (pre) => [A.sign(pre), B.pub], 'CHECKSIGVERIFY failed')
  ask('INPUT sig$, key$\nCODESEPARATOR\nok = CHECKSIG(sig, key)', (pre) => [A.sign(pre), A.pub], [n(1)], { leave: ['ok'], at: 1 })
  ask('INPUT sig$, key$\nCODESEPARATOR\nok = CHECKSIG(sig, key)', () => [A.sign([1, 2, 3]), A.pub], [n(0)], { leave: ['ok'] })
  ask('INPUT s1$, s2$, a$, b$, c$\nok = CHECKMULTISIG(s1, s2 BY a, b, c)', (pre) => [A.sign(pre), D.sign(pre), A.pub, B.pub, D.pub], [n(1)], { leave: ['ok'] })
  ask('INPUT s1$, s2$, a$, b$, c$\nok = CHECKMULTISIG(s1, s2 BY a, b, c)', (pre) => [D.sign(pre), A.sign(pre), A.pub, B.pub, D.pub], [n(0)], { leave: ['ok'] })
  ask('INPUT s1$, a$\nVERIFY CHECKMULTISIG(s1 BY a)', (pre) => [D.sign(pre), A.pub], 'CHECKMULTISIGVERIFY failed')
  ask('INPUT sig$, key$, m$\nok = ED25519SIG(sig, key, m)', () => [OWNER.sign([1, 2, 3]), OWNER.pub, [1, 2, 3]], [n(1)], { leave: ['ok'] })
  ask('INPUT sig$, key$, m$\nok = ED25519SIG(sig, key, m)', () => [OWNER.sign([1, 2, 3]), OWNER.pub, [1, 2, 4]], [n(0)], { leave: ['ok'] })
  // how an expression is read: what binds tightest, and from which side
  for (const [e, v] of [['1 + 2 * 3', 7], ['10 - 4 - 3', 3], ['100 / 10 / 5', 2], ['2 * 3 ^ 2', 18], ['2 ^ 3 ^ 2', 512], ['-2 ^ 2', 4], ['-(2 ^ 2)', -4], ['7 - -3', 10], ['1 + 1 = 2', 1], ['1 = 1 AND 2 > 3', 0], ['1 OR 0 AND 0', 1],
    ['NOT 0 + 5', 6], ['7 / 2 * 2', 6], ['-7 / 2', -3], ['NEGATE(4) + 1', -3], ['MOD(-7, 4)', -3], ['&H05 + 1', 6], ['SIZE(&H0a0b) * 3', 6], ['1_000_000 / 7', 142857], ['FMUL(3 * 2 ^ 32, 2 ^ 31)', 6442450944], ['FDIV(1, 4)', 1073741824], ['K * K', 49]])
    cases.push({ src: e, want: [n(v)], lock: compileBasic(`VERSION JF 4\na = ${e}\n`, { consts: { K: 7 } }).script, unlocking: [] })
  // what is known as the program compiles is worked out there as the script would work it out: e ^ 1 is a number in it
  const g = makePrograms(SEED + 6), K = { K: 7n, BIG: 2n ** 70n + 3n, MINUS: -300n }
  const e = (d) => d === 0 || g.chance(0.2) ? g.pick([...Object.keys(K), `${g.int(-3, 20)}`, '1000003', '(2 ^ 33)']) : g.pick([
    () => `(${e(d - 1)} ${g.pick(['+', '-', '*', '/', '=', '<>', '<', '>', '<=', '>=', 'AND', 'OR'])} ${e(d - 1)})`, () => `-(${e(d - 1)})`, () => `${g.pick(['ABS', 'NEGATE', 'NOT'])}(${e(d - 1)})`,
    () => `${g.pick(['MIN', 'MAX', 'MOD', 'FMUL', 'FDIV'])}(${e(d - 1)}, ${e(d - 1)})`, () => `WITHIN(${e(d - 1)}, ${e(d - 1)}, ${e(d - 1)})`, () => `(${e(d - 1)} ^ ${g.int(0, 3)})`])()
  /** A script of it, or null where the compiler sees a division by zero. */
  const made = (x) => { try { return compileBasic(`VERSION JF 4\na = ${x}\n`, { consts: K }) } catch (why) { if (!/division by zero/.test(why.message)) throw why; return null } }
  let zero = 0
  for (let k = 0; k < 600; k++) {
    const x = e(3), run = made(x)?.script, known = made(`(${x}) ^ 1`)
    if (!known) { zero++; if (run) cases.push({ src: x, want: 'division by zero', lock: run, unlocking: [] }); continue }
    check(known.ops.length === 1, `${x} is not worked out`, 'known')
    const value = known.ops[0].data ?? (known.ops[0].op === 0 ? [] : known.ops[0].op === 0x4f ? [0x81] : [known.ops[0].op - 0x50])
    cases.push({ src: `${x}, worked out as it compiles`, want: [hex(value)], lock: run, unlocking: [] })
  }
  line(`600 expressions worked out as the program compiles, ${zero} of them a division by zero: each what the script makes of it`)
  // each way a line may be written
  cases.push({ src: 'line numbers, colons, REM and LET', want: [n(3), n(5), n(8)], unlocking: [], lock: compileBasic('\n5 VERSION JF 4\n10 a = 1 : b = 2 \' and\n20 LET c = a + b REM so on : c = 0\n\n30 let d = c + 5 : IF a THEN b = 5 : REM the rest\n', { leave: ['c', 'b', 'd'] }).script })
  cases.push({ src: 'a CODESEPARATOR before a colon', want: [n(3)], unlocking: [], lock: compileBasic('VERSION JF 4\nCODESEPARATOR : a = 3\n').script })
  for (const x of [0, 1, 2]) cases.push({ src: `a one-line IF on a block's ELSE, on ${x}`, want: [n([30, 10, 20][x])], lock: compileBasic('VERSION JF 4\nINPUT x%\nIF x = 1 THEN\n a = 10\nELSE IF x = 2 THEN a = 20 ELSE a = 30\nEND IF\n', { leave: ['a'] }).script, unlocking: toBytes([push(bytesOf(BigInt(x)))]) })
  const chain = 'VERSION JF 4\nINPUT x%\nIF x = 1 THEN\n a = 10\nELSE IF x = 2 THEN\n a = 20\nELSE IF x = 3 THEN\n a = 30\nELSE\n IF x = 4 THEN a = 40 ELSE IF x = 5 THEN a = 50 ELSE a = 60\nENDIF\n'
  for (let x = 0; x < 8; x++) cases.push({ src: `${chain} on ${x}`, want: [n([60, 10, 20, 30, 40, 50, 60, 60][x])], lock: compileBasic(chain, { leave: ['a'] }).script, unlocking: toBytes([push(bytesOf(BigInt(x)))]) })
  // a script's own words, after the program
  const asWritten = compileBasic('VERSION JF 4\nINPUT a$, b$\nc = a + b\nOP DO 20\nOP 1+ \' one more each time\n50 OP LOOP\nPUSH &H0a0b0c REM three bytes\nPUSH -1\nPUSH 1000\nOP CALL 23\nOP RETURN\nOP 2DROP\nOP EXIT\n')
  check(wordsOf(asWritten.ops) === '+ DO 20 1+ LOOP <3> -1 <2> CALL 23 RETURN 2DROP EXIT' && asWritten.stack === null && asWritten.words === null, `OP and PUSH lines: ${wordsOf(asWritten.ops)}`)
  cases.push({ src: 'OP and PUSH lines', want: [n(27), '0a0b0c'], lock: asWritten.script, unlocking: toBytes([push([3]), push([4])]) })
  const abort = compileBasic('VERSION JF 4\nINPUT a%\nOP ABORT" &H6e6f74206d696e65\nPUSH 5\n').script
  cases.push({ src: 'OP ABORT"', want: ['05'], lock: abort, unlocking: [0x00] }, { src: 'OP ABORT", true', want: 'ABORT: not mine', lock: abort, unlocking: [0x51] })
  const OP = compileBasic('VERSION JF 4\nOP = 5\nx = OP + 1\n', { leave: ['OP', 'x'] })
  cases.push({ src: 'a variable named OP', want: [n(5), n(6)], lock: OP.script, unlocking: [] })
  const got = await judgeScripts(cases)
  got.forEach((r, k) => check(typeof cases[k].want === 'string' ? !r.stack && r.error?.endsWith(cases[k].want) : JSON.stringify(r.stack) === JSON.stringify(cases[k].want), `${cases[k].src}: should give ${short(cases[k].want)}, gives ${short(r)}`))
  const never = [...Object.keys(FUNCTION), ...Object.keys(OPERATOR), ...Object.keys(WORD), 'SIZE', 'FMUL', 'FDIV', '^', 'neg', 'TXID'].filter((w) => !usedWords.has(w))
  check(never.length === 0, `words of BASIC's that no program here uses: ${never.join(' ')}`)
  line(`the words: ${cases.length} scripts, each leaving what it should`)
}

// ── TEXT IN QUOTES ───────────────────────────────────────────────────────────────────────────────────────────────────
{
  const made = (src, env) => hex(compileBasic(`VERSION JF 4\n${src}\n`, env).script), said = (src) => { try { return made(src) } catch (e) { return e.message } }
  const plain = Array.from({ length: 95 }, (_, k) => 32 + k).filter((x) => x !== 34), all = String.fromCharCode(...plain)
  for (let x = 0; x < 256; x++) {
    const got = said(`x = "${String.fromCharCode(x)}"`)
    const want = plain.includes(x) ? made(`x = &H${hex([x])}`) : x === 34 || x === 10 ? 'text in quotes ends with a " on the line it starts on' : 'is not plain ASCII, as text in quotes is: write its bytes with &H'
    check(plain.includes(x) ? got === want : got.startsWith('BASIC: ') && got.endsWith(want), `the character ${x} in quotes: ${got}`, 'a character')
  }
  check(made(`x = "${all}"`) === made(`x = &H${hex([...Buffer.from(all)])}`), 'all of them together')
  const same = [
    ['x = ""', 'x = 0'], ['x = "it\'s : REM OP" \' said "so', `x = &H${hex([...Buffer.from("it's : REM OP")])}`], ['x = SIZE("foen")+1:y="a"', 'x = SIZE(&H666f656e) + 1\ny = &H61'], ['REM "\nx = 1 \' "', 'x = 1'],
    ['INPUT p$\nVERIFY SAMEBYTES(CAT("foen", p), "foenjam")', 'INPUT p$\nVERIFY SAMEBYTES(CAT(&H666f656e, p), &H666f656e6a616d)'], ['PUSH "foenjam"', 'PUSH &H666f656e6a616d'], ['x = ")" + "("', 'x = &H29 + &H28'],
  ]
  for (const [a, b] of same) check(said(a) === made(b), `${a}: ${said(a)}`)
  for (const [src, want] of [['x = "foen', 'BASIC: "foen: text in quotes ends with a "'], ['x = foen"', 'BASIC: ": text in quotes ends'], ['x = "na\u00efve"', 'BASIC: "\u00ef" is not plain ASCII'], ['x = "\u{1f600}"', 'BASIC: "\u{1f600}" is not plain ASCII'],
    ['x = \u201cfoen\u201d', 'BASIC: what is "\u201c"?'], ['x = "a" "b"', 'BASIC: "b" cannot start a statement'], ['"a" = 5', 'BASIC: "a" cannot start a statement'], ['x = (1 "a"', 'BASIC: expected ), found "a"']])
    check(said(src).startsWith(want), `${src}: ${said(src)}`)
  // a program with each literal of its own that is text put in quotes
  const g = makePrograms(SEED + 7)
  let put = 0
  for (let k = 0; k < N / 4; k++) {
    const p = g.program(), quoted = p.src.replace(/&H([0-9a-f]+)/g, (was, h) => { const d = [...Buffer.from(h, 'hex')]; return d.every((x) => plain.includes(x)) ? (put++, `"${String.fromCharCode(...d)}"`) : was })
    check(hex(compileBasic(quoted, p.env).script) === hex(compileBasic(p.src, p.env).script), `in quotes another script:\n${quoted}`, 'quoted')
  }
  check(put > N / 40, `only ${put} literals were text`)
  line(`text in quotes: 256 characters, ${same.length} ways it may stand, and ${put} literals of programs at random: the bytes that &H writes`)
}

// ── AGAINST 0.1 ──────────────────────────────────────────────────────────────────────────────────────────────────────
// Rule 3: a new version, proved against the old one. 0.1 is read from git as it was released
{
  const REV = 'abcf3f4', url = (s) => `data:text/javascript;base64,${Buffer.from(s).toString('base64')}`
  const show = (path) => { try { return execFileSync('git', ['-C', fileURLToPath(new URL('../..', import.meta.url)), 'show', `${REV}:${path}`], { stdio: ['ignore', 'pipe', 'ignore'] }).toString() } catch { return null } }
  const src = show('basic/basic-jf4.mjs'), ops = show('tools/ops-jf4.mjs')
  if (src === null || ops === null) line(`against 0.1: not run, as ${REV} is not in this repository`)
  else {
    const was = await import(url(src.replace("'../tools/ops-jf4.mjs'", `'${url(ops)}'`)))
    check(was.BASIC_JF4_VERSION === '0.1', `${REV} holds ${was.BASIC_JF4_VERSION}`)
    /** What a compiler makes of a program: its script, or its words. */
    const of = (f, src, env) => { try { return hex(f(src, env).script) } catch (e) { return e.message } }
    const count = { programs: 0, covenants: 0, saved: 0 }
    const both = (what, f, src, env) => { count[what]++; const a = of(was[f], src, env), b = of({ compileBasic, compileCovenant }[f], src, env); check(a === b, `0.1 makes ${a.slice(0, 200)}, and this ${b.slice(0, 200)}\n${src.slice(0, 300)}`, 'against 0.1') }
    const g = makePrograms(SEED), h = makePrograms(SEED + 1)
    for (let k = 0; k < N; k++) { const p = g.program(); both('programs', 'compileBasic', p.src, p.env) }
    for (let k = 0; k < N / 2; k++) { const p = h.covenant(); both('covenants', 'compileCovenant', p.src, p.env) }
    for (const c of JSON.parse(zlib.gunzipSync(fs.readFileSync(new URL('./grafverse-corpus/corpus.json.gz', import.meta.url)))).calls.filter((x) => x.fn === 'compileBasic'))
      both('saved', 'compileBasic', 'VERSION JF 4\n' + c.src, { stack: c.env.stack ?? [], consts: c.env.consts ?? {} })
    line(`against 0.1: ${count.programs} programs, ${count.covenants} covenants and ${count.saved} saved programs, each the same bytes, or refused in the same words`)
  }
}

// ── IN FEWER BYTES ───────────────────────────────────────────────────────────────────────────────────────────────────
{
  const { int, pick, chance, bytes } = makePrograms(SEED + 3), cases = []
  const number = (v) => push(bytesOf(BigInt(v)))
  const some = () => pick([
    () => [number(int(0, 3)), op(pick([JF4.PICK, JF4.ROLL]))], () => [number(int(0, 2)), op(JF4[pick(['+', '-', '=', '<>', '<', '>'])])], () => [number(pick([0, 1, 2, 3, 4, 8, 64, 128, 256, 1024, 2 ** 40, -4])), op(JF4[pick(['*', '*', '/'])])],
    () => [op(JF4[pick(['DUP', 'SWAP', 'OVER', 'DROP', 'NIP', 'SIZE', 'DUP', 'SWAP'])])], () => [op(JF4[pick(['EQUAL', '=', '0=', '<', 'NEGATE', 'ROT'])])], () => [op(JF4.DUP), op(JF4.SIZE), op(JF4.NIP)], () => [op(JF4.DUP), op(JF4['=']), op(JF4.VERIFY)],
    () => [op(JF4.OVER), op(JF4.OVER), op(JF4.EQUAL), op(JF4['0=']), op(JF4.VERIFY)], () => [number(0), op(JF4[pick(['>', '<', '='])])],
  ])()
  const list = (d) => Array.from({ length: int(1, 9) }, () => d < 3 && chance(0.12)
    ? [op(pick([JF4['=']  , JF4.SIZE, JF4['0>']])), ...(chance(0.5) ? [op(JF4['0='])] : []), op(pick([JF4.IF, JF4.IF, JF4.NOTIF])), ...(chance(0.7) ? list(d + 1) : []), ...(chance(0.7) ? [op(JF4.ELSE), ...(chance(0.7) ? list(d + 1) : [])] : []), op(JF4.ENDIF)] : some()).flat()
  const DECLARED = [0x62, 0x04, 0x00, 0x4a, 0x46]
  let before = 0, after = 0
  for (let k = 0; k < N; k++) {
    const chunks = list(0), small = shorter(chunks), unlocking = toBytes(Array.from({ length: 24 }, () => chance(0.8) ? number(int(-9, 300)) : push(bytes(int(0, 4)))))
    const a = [...DECLARED, ...toBytes(chunks)], b = [...DECLARED, ...toBytes(small)]
    before += a.length; after += b.length
    check(JSON.stringify(shorter(small)) === JSON.stringify(small), `made shorter twice: ${wordsOf(chunks)}`, 'shorter')
    cases.push({ lock: a, unlocking, chunks, small }, { lock: b, unlocking })
  }
  const got = await judgeScripts(cases)
  const end = (r) => r.stack ? r.stack.join(' ') : 'refused'
  for (let k = 0; k < got.length; k += 2) check(!got[k].differ && !got[k + 1].differ && end(got[k]) === end(got[k + 1]), `${wordsOf(cases[k].chunks)} became ${wordsOf(cases[k].small)}: ${short(got[k])} and ${short(got[k + 1])}`, 'shorter')
  line(`${N} runs of words, ${before} bytes made ${after}: each leaves what it left`)
}

// ── THE SAVED PROGRAMS ───────────────────────────────────────────────────────────────────────────────────────────────
{
  const doc = JSON.parse(zlib.gunzipSync(fs.readFileSync(new URL('./grafverse-corpus/corpus.json.gz', import.meta.url))))
  const { int, pick, bytes } = makePrograms(SEED + 4), cases = []
  let programs = 0, refused = 0, was = 0, is = 0
  for (const c of doc.calls.filter((x) => x.fn === 'compileBasic')) {
    const names = c.env.stack ?? [], consts = c.env.consts ?? {}
    let a, b, why
    try { a = compile15(c.src, c.env) } catch { a = null }
    const leave = a && [...new Set(a.stack)]
    try { b = compileBasic('VERSION JF 4\n' + c.src, { stack: names, consts, ...(leave ? { leave } : {}) }) } catch (e) { b = null; why = e.message }
    if (!a) { refused++; check(!b || /FOR|IF|2 \^ r/.test(c.src), `1.5 beta refuses it, and version 4 takes it\n${c.src.slice(0, 300)}`, 'saved'); continue }
    if (!check(b, `version 4 refuses it: ${why}\n${c.src.slice(0, 300)}`, 'saved')) continue
    programs++
    was += bytes15(a.ops).length; is += b.script.length
    for (let k = 0; k < (names.length ? 12 : 1); k++) {
      const brings = toBytes(names.map(() => push(pick([() => bytesOf(BigInt(int(-20, 200))), () => bytesOf(BigInt(int(0, 9))), () => bytesOf(BigInt(int(0, 1))), () => bytesOf(BigInt(int(1000, 2 ** 31))), () => bytes(4), () => bytes(20), () => bytes(32), () => bytes(33)])())))
      cases.push({ src: c.src, leave, stack: a.stack, lock: b.script, unlocking: brings, old: Uint8Array.from([...brings, ...bytes15(a.ops)]) })
    }
  }
  const got = await judgeScripts(cases)
  let same = 0
  for (const [k, c] of cases.entries()) {
    const r = got[k], s = await runScript(c.old, jfCrypto), want = s.stack && c.leave.map((n) => hex(s.stack[c.stack.lastIndexOf(n)]))
    if (want) same++
    check(!r.differ && (want ? JSON.stringify(r.stack) === JSON.stringify(want) : !r.stack), `the SV set leaves ${short(want ?? s.error)}, and version 4 ${short(r)}\n${c.src.slice(0, 300)}`, 'saved')
  }
  line(`${programs} saved programs, ${cases.length} runs beside 1.5 beta's on the SV set: ${same} leave the same values, ${cases.length - same} refused by both; ${refused} that 1.5 beta refuses`)
}

// ── REFUSALS ─────────────────────────────────────────────────────────────────────────────────────────────────────────
{
  const P = 'VERSION JF 4\n', D = `${P}DIM a%2, k$32\n`, I = `${D}INPUT x%\n`, END = '\nOUTPUT 0 = THIS\n', state = { a: 1, k: Array(32).fill(0) }
  const basic = (src, want, env) => [src, want, () => compileBasic(src, env)], covenant = (src, want, env = { state }) => [src, want, () => compileCovenant(src, env)]
  const cases = [
    basic(`${P}x = &H123\n`, 'a hex literal is whole BYTES'), basic(`${P}x = &H\n`, 'a hex literal is whole BYTES'), basic(`${P}x = 1.5\n`, '1.5 is not a whole number'), basic(`${P}x = 3 @ 4\n`, 'what is "@"?'),
    basic(`${P}OP NOSUCH\n`, 'OP NOSUCH: OP is one word of jetForth 4'), basic(`${P}OP DO\n`, 'OP DO: OP is one word'), basic(`${P}OP 1+ 5\n`, 'OP 1+ 5: OP is one word'), basic(`${P}OP\n`, 'OP: OP is one word'),
    basic(`${P}x = (1 + 2\n`, 'expected ), found the end of the line'), basic(`${P}x 5\n`, 'expected =, found 5'), basic(`${P}x =`, 'an expression ends early, at the end'), basic(`${P}x = \ny = 1\n`, 'an expression ends early, at the end of the line'),
    basic(`${P}x = CHECKMULTISIG(1, 2)\n`, 'the keys follow BY'), basic(`${P}x = CHECKMULTISIG(1, 2 BY 3)\n`, '2 signatures but 1 keys'), basic(`${P}x = )\n`, ') cannot start an expression'), basic(`${P}x = 1 + THEN\n`, 'THEN cannot start an expression'),
    basic(`${P}IF 1 THEN OP DUP\n`, 'expected =, found DUP'), basic(`${P}IF 1 THEN x = 1 : OP DUP\n`, 'OP DUP writes a word as it is: it cannot sit inside an IF'), basic(`${P}IF 1 THEN PUSH 5\n`, 'PUSH writes a push as it is: it cannot sit inside an IF'),
    basic(`${P}IF 1 THEN INPUT x%\n`, 'INPUT names what a tick brings: it cannot sit inside an IF'), covenant(`${I}IF 1 THEN DIM b%1${END}`, 'DIM lays out the state at the head of the script: it cannot sit inside an IF'),
    basic(`${P}IF 1 THEN FOR i = 1 TO 2\n`, 'a FOR cannot open inside a one-line IF'), basic(`${P}x = 1\nNEXT\n`, 'a NEXT with no FOR to close'), basic(`${P}x = 1\nEND IF\n`, 'END IF with no open IF block'), basic(`${P}x = 1\nENDIF\n`, 'ENDIF with no open IF block'),
    covenant(`${I}NOT FINAL${END}`, 'NOT FINAL: a tick\'s sequence is its own number'), basic(`${P}VERSION JF 4\n`, 'VERSION is said once'), basic(`${P}) = 3\n`, ') cannot start a statement'), basic(`${P}ELSE\n`, 'ELSE cannot start a statement'),
    basic(`${P}OP DO many\n`, 'OP DO many: a whole number follows it'), basic(`${P}OP CALL 2147483648\n`, 'a whole number follows it, 0 to 2147483647'), basic(`${P}OP ABORT" no\n`, 'its message follows it, as &H bytes'),
    basic(`${P}LET 5 = 3\n`, 'LET wants a variable name'), basic(`${P}a, 5 = SPLIT(&H01, 1)\n`, 'two names on the left, and the second is missing'), basic(`${P}a, a = SPLIT(&H01, 1)\n`, 'the halves need different names'), basic(`${P}a, b = CAT(&H01, &H02)\n`, 'needs SPLIT(bytes, at) on the right'),
    basic(`${P}IF 1 THEN\nx = 1\n`, 'an IF written as a block has to be closed by END IF'), basic(`${P}IF 1 THEN\nx = 1\nEND\n`, 'END on its own: did you mean END IF?'), basic(`${P}IF 1\nx = 1\n`, 'expected THEN, found the end of the line'),
    covenant(`${P}DIM 5\n`, 'DIM wants a name'), covenant(`${P}DIM a${END}`, 'DIM a needs a width'), covenant(`${P}DIM a$0${END}`, 'DIM a: the width is a whole number of bytes from 1 to 75'), covenant(`${P}DIM a%76${END}`, 'from 1 to 75'), covenant(`${P}DIM a%${END}`, 'from 1 to 75'),
    basic(`${P}INPUT a$, 5\n`, 'INPUT wants a name'), basic(`${P}INPUT a\n`, 'INPUT a needs a sigil'), basic(`${P}INPUT a%9\n`, 'INPUT a%9: the width is a whole number of bytes from 1 to 8'), basic(`${P}INPUT a$0\n`, 'INPUT a$0: the width'), basic(`${P}INPUT a$500001\n`, 'from 1 to 500000'),
    basic(`${P}FOR 5 = 1 TO 2\nNEXT\n`, 'FOR wants a counter name'), basic(`${P}FOR i = 1 TO 2\nx = i\n`, 'FOR i is never closed by a NEXT'), basic(`${P}FOR i = 1 TO 2\nNEXT j\n`, 'NEXT j closes a FOR j, but the open loop is i'), basic(`${P}FOR i = 1, 2\nNEXT\n`, 'expected TO, found ,'),
    covenant(`${I}OUTPUT 0 = PAY 5 TO k\n`, 'not settled yet'), covenant(`${I}OUTPUT 0 = k\n`, 'OUTPUT 0 = THIS [TICKED]'), covenant(`${I}OUTPUT 0 = THIS WITH 5 = 6\n`, 'THIS WITH wants a field'), covenant(`${I}OUTPUT 0 = THIS WITH a = 1, a = 2\n`, 'THIS WITH sets a twice'),
    covenant(`${I}OUTPUT 0 = THIS TICKED HOLDING 5\n`, 'TICKED already says what it holds'), covenant(`${I}OUTPUT 0 = THIS HOLDING 5 TICKED\n`, 'expected =, found the end of the line'),
    basic('x = 1\n', 'names its version first: VERSION JF 4'), basic('', 'names its version first'), basic('VERSION JF 3\n', 'VERSION JF 3: this compiler writes jetForth 4'), basic('VERSION SV 1\nx = 1\n', 'VERSION SV 1: this compiler'), basic('VERSION JF 4 x = 1\n', 'this compiler writes jetForth 4'),
    basic(`${P}x = 2 ^ (1 / 0)\n`, 'a division by zero the compiler can already see'), basic(`${P}x = 2 ^ -1\n`, '2 ^ -1: a negative power'), basic(`${P}x = 2 ^ 5000\n`, 'a number that long'), basic(`${P}INPUT y%\nx = 3 ^ y\n`, '2 ^ n is the one it can do then'), basic(`${P}INPUT y%\nx = y ^ 2\n`, '^ is worked out as the program compiles'),
    basic(`${P}x = SPLIT(&H0102, 1)\n`, 'SPLIT gives TWO values'), basic(`${P}x = WOBBLE(1)\n`, 'no such word: WOBBLE'), basic(`${P}x = PICK(1)\n`, 'no such word: PICK'), basic(`${P}x = SHA256(1, 2)\n`, 'SHA256 takes 1 value, not 2'), basic(`${P}x = CAT(1)\n`, 'CAT takes 2 values, not 1'), basic(`${P}x = FMUL(1)\n`, 'FMUL takes 2 values'), basic(`${P}x = SIZE()\n`, 'SIZE takes 1 value, not 0'),
    basic(`${P}K = 1\n`, 'K is a compile-time constant and cannot be assigned', { consts: { K: 1 } }), basic(`${P}FOR i = 1 TO 2\ni = 5\nNEXT\n`, 'i is a FOR\'s counter, which the loop keeps'), basic(`${P}DEPTH = 5\n`, 'DEPTH is a word, and cannot be assigned'), basic(`${P}TXID, b = SPLIT(&H01, 1)\n`, 'TXID is a word'),
    basic(`${P}FOR i = 1 TO 2\nFOR i = 1 TO 2\nNEXT\nNEXT\n`, 'FOR i is already open'), basic(`${P}FOR K = 1 TO 2\nNEXT\n`, 'FOR K would hide the constant K', { consts: { K: 1 } }), basic(`${P}x = 1\nFOR x = 1 TO 2\nNEXT\n`, 'FOR x would hide the variable x'), basic(`${P}FOR DEPTH = 1 TO 2\nNEXT\n`, 'FOR DEPTH would hide the word DEPTH'),
    basic(`${P}INPUT n%\nFOR i = 1 TO n\nNEXT\n`, 'its end has to be a number as the program compiles'), basic(`${P}INPUT n%\nFOR i = n TO 5\nNEXT\n`, 'its start has to be'), basic(`${P}INPUT n%\nFOR i = 1 TO 5 STEP n\nNEXT\n`, 'its STEP has to be'), basic(`${P}FOR i = 1 TO 5 STEP 0\nNEXT\n`, 'STEP 0: a counter that never moves'), basic(`${P}FOR i = 1 TO 1000000\nNEXT\n`, 'FOR i goes round 1000000 times'),
    basic(`${P}y = x\n`, 'x is read but nothing gives it a value'), basic(`${P}INPUT c%\nIF c THEN x = 1\ny = x\n`, 'x is read where it may have no value yet'), basic(`${P}FOR i = 1 TO 2\ny = x\nx = i\nNEXT\n`, 'x is read where it may have no value yet'), basic(`${P}x = 1\n`, 'z is read where it may have no value yet', { leave: ['z'] }),
    basic(`${P}INPUT DEPTH%\n`, 'DEPTH is a word, and cannot be a name of the program\'s'), basic(`${P}INPUT K%\n`, 'K is a compile-time constant too', { consts: { K: 1 } }), basic(`${P}INPUT a%, a%\n`, 'a is named twice'), covenant(`${D}INPUT a%${END}`, 'a is named twice'), basic(`${P}INPUT a%\n`, 'a is named twice', { stack: ['a'] }),
    basic(`${P}x = K\n`, 'the constant K is 1.5, and wants a whole number', { consts: { K: 1.5 } }), basic(`${P}x = K\n`, 'give one past 2^53 as a BigInt', { consts: { K: 2 ** 60 } }),
    ...[['DIM a%1', 'DIM'], ['OUTPUT 0 = THIS', 'OUTPUT'], ['SIGNED BY k', 'SIGNED BY'], ['NOT BEFORE 5', 'NOT BEFORE']].flatMap(([s, w]) => [basic(`${P}${s}\n`, `${w} is a covenant's`), ...(w === 'DIM' ? [] : [basic(`${P}IF 1 THEN\n${s}\nEND IF\n`, `${w} is a covenant's`)])]),
    basic(`${P}x = 1\nINPUT y%\n`, 'every INPUT comes before the first statement that runs'), basic(`${P}OP DUP\nx = 1\n`, 'OP and PUSH lines come last'), basic(`${P}IF 1 THEN\nOP DUP\nEND IF\n`, 'OP and PUSH lines come last'), basic(`${P}PUSH 1 + 1\n`, 'PUSH takes a number, &H bytes or text in quotes'),
    covenant(`${I}x = 1${END}`, 'no value for the field k', { state: { a: 1 } }), covenant(`${I}x = 1${END}`, 'k is a $ field: it wants 32 bytes', { state: { a: 1, k: 5 } }), covenant(`${I}x = 1${END}`, 'k is 31 bytes, but DIM says 32', { state: { a: 1, k: Array(31).fill(0) } }),
    covenant(`${I}x = 1${END}`, 'a = 32768 does not fit in 2 bytes, which hold up to 32767', { state: { ...state, a: 32768 } }), covenant(`${I}x = 1${END}`, 'a = -32768 does not fit', { state: { ...state, a: -32768 } }), covenant(`${I}x = 1${END}`, 'the field a is 1.5, and wants a whole number', { state: { ...state, a: 1.5 } }),
    covenant(`${I}OUTPUT 0 = THIS WITH x = 5\n`, 'x is not one of the DIM fields'), covenant(`${I}FOR i = 0 TO 1\nOUTPUT 0 = THIS\nNEXT\n`, 'inside a FOR would name the same output on every pass'), covenant(`${I}OUTPUT 1 = THIS\n`, 'OUTPUT 1 on a path that has named 0'),
    covenant(`${I}OUTPUT 0 = THIS\nIF x THEN OUTPUT 1 = THIS\nOUTPUT 2 = THIS\n`, 'arms name different numbers of outputs'), covenant(`${I}OUTPUT 0 = THIS\nOUTPUT 0 = THIS\n`, 'OUTPUT 0 on a path that has named 1'),
    covenant(`${I}CODESEPARATOR${END}`, 'after a CODESEPARATOR'), covenant(`${I}IF x THEN CODESEPARATOR${END}`, 'after a CODESEPARATOR'), covenant(`${I}FOR i = 1 TO 2\nCODESEPARATOR\nNEXT${END}`, 'after a CODESEPARATOR'),
    covenant(`${I}IF x THEN OUTPUT 0 = THIS\n`, 'a way through the program names no OUTPUT'), covenant(`${I}VERIFY x\n`, 'a covenant names its outputs'), covenant(`${I}x = 1\nDIM b%1${END}`, 'every DIM comes before'), covenant(`${I}x = 1\nINPUT y%${END}`, 'every INPUT comes before'),
    covenant(`${I}OP DUP${END}`, 'OP and PUSH write a script as it is'), covenant(`${I}PUSH 5${END}`, 'OP and PUSH write a script as it is'), covenant(`${P}INPUT x%${END}`, 'a covenant has at least one DIM'), covenant(P, 'a covenant has at least one DIM'), covenant(`${D}VERIFY a${END}`, 'a covenant says what a tick brings'),
    covenant(`${I}FOR i = 1 TO x\na = 5\nNEXT${END}`, 'its end has to be a number as the program compiles'), covenant(`${I}VERIFY LOCKTIME > 5${END}`, 'LOCKTIME: a tick\'s lock time is 0'), covenant(`${I}OUTPUT 0 = THIS WITH a = LOCKTIME\n`, 'LOCKTIME: a tick\'s lock time is 0'),
    ['an INPUT the covenant has not', 'the covenant has no INPUT z', () => covenantUnlock(compileCovenant(`${I}VERIFY x${END}`, { state }), { inputs: { z: 1 } })], ['half an INPUT', 'the INPUT x is 0.5, and wants a whole number', () => covenantUnlock(compileCovenant(`${I}VERIFY x${END}`, { state }), { inputs: { x: 0.5 } })],
  ]
  for (const [src, want, run] of cases) {
    let said = null
    try { run() } catch (e) { said = e.message }
    check(said?.startsWith('BASIC: ') && said.includes(want), `${JSON.stringify(src)}: expected "${want}", got ${said === null ? 'a script' : `"${said}"`}`)
  }
  check(hex(covenantUnlock(compileCovenant(`${D}INPUT x%, p$3, q$\nSIGNED BY k\nVERIFY x${END}`, { state }))) === '0000' + '03000000' + '00', 'INPUTs not given are zeros')
  line(`${cases.length} programs refused, each in its words`)
}

// ── LIMITS ───────────────────────────────────────────────────────────────────────────────────────────────────────────
{
  const refusal = (f) => { try { f(); return null } catch (e) { return e.message } }
  // a pass of these is I, +, LOOP: with the two words before it, 500,000 when it goes round 166,666 times
  const sum = (n) => `VERSION JF 4\nx = 0\nFOR i = 0 TO ${n - 1}\nx = x + i\nNEXT\n`, most = compileBasic(sum(166666))
  check(most.words === 500000, `the most words: ${most.words}`)
  check(refusal(() => compileBasic(sum(166667)))?.includes('can run 500003 words, and a tick is judged in at most 500000'), 'a word past the most')
  const [r] = await judgeScripts([{ lock: most.script, unlocking: [] }])
  check(r.stack?.[0] === hex(bytesOf(166666n * 166665n / 2n)) && r.steps === 500000, `as many as that, run: ${short(r)}`)
  const long = (n) => `VERSION JF 4\nx = &H${'00'.repeat(n)}\n`, at = 500000 - 5 - 5
  check(compileBasic(long(at)).script.length === 500000 && refusal(() => compileBasic(long(at + 1)))?.includes('the script is 500001 bytes, and may be 500000'), 'the most bytes, and one more')
  // a covenant's length written in 1 byte and in 3, and its fields at every place its script can be cut
  const g = makePrograms(SEED + 5), ticks = []
  for (let pad = 1; pad <= 75; pad++) for (const k of [0, 2, 3]) {
    const src = `VERSION JF 4\nDIM a$${pad}, n%3, b$32\nINPUT x%\nSIGNED BY b\n${Array.from({ length: k }, (_, i) => `VERIFY SIZE(&H${'00'.repeat(36 + i)}) = ${36 + i}`).join('\n')}\nOUTPUT 0 = THIS TICKED WITH n = n + x\n`
    const c = compileCovenant(src, { state: { a: g.bytes(pad), n: pad, b: OWNER.pub } }), t = { value: 1n, sequence: 2, tip: g.bytes(32), index: 0, signer: OWNER, values: { x: 5 } }
    const next = [...c.script]
    next.splice(c.layout[1].at, 3, ...le(pad + 5, 3))
    ticks.push({ ...await makeTick(c, t, [{ value: 2n, locking: next }]), length: c.script.length })
  }
  const got = await judgeTicks(ticks), lengths = ticks.map((t) => t.length)
  got.forEach((x, k) => check(x.accepted, `a covenant of ${lengths[k]} bytes carried on: ${short(x)}`, 'length'))
  check([250, 251, 252, 253, 254, 255].every((n) => lengths.includes(n)), `covenants either side of 253 bytes: ${lengths.filter((n) => n > 245 && n < 260).sort().join(' ')}`)
  line(`500,000 words and 500,000 bytes, and one more; ${ticks.length} covenants of ${Math.min(...lengths)} to ${Math.max(...lengths)} bytes carried on`)
}

console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [BASIC for jetForth 4, both judges]`)
process.exit(fail === 0 ? 0 : 1)
