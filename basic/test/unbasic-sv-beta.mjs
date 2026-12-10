// © 2026 sun-dive — Apache License 2.0.
// unbasic-sv-beta.mjs (1.1 beta): without its options it reads every script in unbasic-sv's corpus as unbasic-sv.mjs
// does; and readCovenant reads a covenant basic-sv-beta.mjs compiles back with its words. A reading is held to its
// text, and compiled again it must give the covenant's own bytes.
//   node basic/test/unbasic-sv-beta.mjs
import fs from 'node:fs'
import zlib from 'node:zlib'
import * as beta from '../unbasic-sv-beta.mjs'
import * as sv from '../unbasic-sv.mjs'
import { compileBasic, compileState, compileCovenant, toBytes } from '../basic-sv-beta.mjs'

const here = new URL('.', import.meta.url).pathname
let pass = 0, fail = 0
const bad = []
const check = (ok, what) => { if (ok) pass++; else { fail++; bad.push(what) } }
const same = (x, y) => JSON.stringify(x) === JSON.stringify(y)

// 1. unbasic-sv's corpus, read by both
const doc = JSON.parse(zlib.gunzipSync(fs.readFileSync(here + 'grafverse-corpus/unbasic-corpus.json.gz')))
const compilerCorpus = JSON.parse(zlib.gunzipSync(fs.readFileSync(here + 'grafverse-corpus/corpus.json.gz')))
const chunksOf = s => s.map(([op, hex]) => hex === undefined ? { op } : { op, data: [...Buffer.from(hex, 'hex')] })
const scripts = doc.scripts.map(s => {
  if (Array.isArray(s)) return chunksOf(s)
  const c = compilerCorpus.calls[s.compiled]
  return (c.fn === 'compileBasic' ? compileBasic(c.src, c.env) : compileState(c.src, c.env))[s.field]
})
const idioms = doc.idioms.map(set => set.map(i => ({ ...i, chunks: chunksOf(i.chunks) })))
let differWithMarks = 0
for (const [i, c] of doc.calls.entries()) {
  const opts = c.opts && { ...c.opts, ...(c.opts.idioms !== undefined ? { idioms: idioms[c.opts.idioms] } : {}) }
  const f = c.fn === 'unbasic' ? 'unbasic' : 'unbasicListing'
  check(same(beta[f](scripts[c.script], opts), sv[f](scripts[c.script], opts)), `#${i} ${f}: the beta reads it otherwise`)
  if (!same(beta[f](scripts[c.script], { ...opts, marks: true }), sv[f](scripts[c.script], opts))) differWithMarks++
}

// `marks`: where an inner IF's declarations go in above an outer IF, the outer IF's arm assignments stay below the
// lines they read. Without it (unbasic-sv, grafverse) they land that many lines early: `t5 = t1` above `t1 = a + c`.
const assignedFirst = (lines) => {
  const seen = new Set()
  for (const l of lines) {
    const m = l.match(/^\s*(t\d+) = (.*)$/)
    if (((m ? m[2] : l).match(/\bt\d+\b/g) ?? []).some(r => !seen.has(r))) return false
    if (m) seen.add(m[1])
  }
  return true
}
for (const src of [
  'x = a * 2\nIF a > 1 THEN\n  x = a + c\nELSE\n  IF b > 1 THEN\n    x = b + c\n  ELSE\n    x = c * 3\n  END IF\nEND IF\nVERIFY x > 0',
  'x = a * 2\ny = b * 2\nIF a > 1 THEN\n  x = a + c\n  y = b + c\nELSE\n  IF b > 1 THEN\n    x = b + 1\n  ELSE\n    y = c + 1\n  END IF\nEND IF\nVERIFY x > y',
]) {
  const stack = ['a', 'b', 'c'], ops = compileBasic(src, { stack }).ops
  check(assignedFirst(beta.unbasic(ops, { stack, marks: true }).lines), `marks: a name read before it is assigned:\n${beta.unbasic(ops, { stack, marks: true }).lines.join('\n')}`)
  check(!assignedFirst(sv.unbasic(ops, { stack }).lines), 'unbasic-sv was expected to read this nested IF out of order')
}

// 2. a covenant read back with its words
const t = fs.readFileSync(here + 'basic-sv-beta.mjs', 'utf8')
const from = t.indexOf('const SRC = `') + 'const SRC = `'.length
const SRC = t.slice(from, t.indexOf('`', from))
const STATE = { phase: 1, holder: Array(33).fill(2), owner: Array(33).fill(3), fee: 500, reward: 200, born: Array(32).fill(0), ready: 1_800_000_000 }
const NAMES = { fields: ['phase', 'holder', 'owner', 'fee', 'reward', 'born', 'ready'], inputs: ['spend', 'newHolder'] }
const READ_BACK = `DIM phase%1, holder$33, owner$33, fee%4, reward%4, born$32, ready%5
INPUT spend%1, newHolder$33
t1 = born
IF SAMEBYTES(born, NUM2BIN(0, 32)) THEN
  t1 = TXID
END IF
IF spend = 1 THEN
  OUTPUT 0 = THIS WITH born = t1
  OUTPUT 1 = THIS WITH holder = newHolder, born = NUM2BIN(0, 32)
  OUTPUT 2 = PAY fee TO owner
  OUTPUT 3 = PAY reward TO holder
ELSE
  SIGNED BY holder
  IF spend = 2 THEN
    OUTPUT 0 = THIS WITH holder = newHolder, born = t1
  ELSE
    NOT BEFORE ready
    OUTPUT 0 = THIS WITH phase = 2, born = t1
  END IF
END IF
`
const script = compileCovenant(SRC, { state: STATE }).script
const back = beta.readCovenant(script, NAMES)
check(back.text === READ_BACK, `the test covenant reads back as:\n${back.text ?? back.why}`)
check(same(back.state, STATE), 'the state read back is not the state compiled')
check(back.signed === true, 'the reading did not find the signature')

// compiled again, a reading gives the covenant's own bytes (where the bytes carry all it says); it reads the same
// again; nothing of the frame shows
const ROUND = [
  [SRC, STATE, NAMES],
  ['DIM k$33\nINPUT x$\nOUTPUT 0 = THIS WITH k = x\n', { k: Array(33).fill(2) }, { fields: ['k'], inputs: ['x'] }],
  // a field set in place leaves no mark in the bytes: it reads as `t1 = n + 1`, `OUTPUT 0 = THIS WITH n = t1`
  ['DIM n%2\nn = n + 1\nOUTPUT 0 = THIS\n', { n: 7 }, { fields: ['n'] }, false],
  ['DIM k$33, n%4\nINPUT x$33\nSIGNED BY k\nOUTPUT 0 = PAY n TO x\nOUTPUT 1 = THIS WITH k = x\n', { k: Array(33).fill(2), n: 9 }, { fields: ['k', 'n'], inputs: ['x'] }],
  ['DIM at%5\nNOT BEFORE at + 600\nOUTPUT 0 = THIS WITH at = at + 600\n', { at: 1_800_000_000 }, { fields: ['at'] }],
  ['DIM n%2\nINPUT a%1\nIF a = 1 THEN\n  OUTPUT 0 = THIS WITH n = 1\nELSE IF a = 2 THEN\n  OUTPUT 0 = THIS WITH n = 2\nELSE\n  OUTPUT 0 = THIS WITH n = 3\nEND IF\n',
    { n: 0 }, { fields: ['n'], inputs: ['a'] }],
  ['DIM b$32\nOUTPUT 0 = THIS WITH b = TXID\nOUTPUT 1 = THIS\n', { b: Array(32).fill(0) }, { fields: ['b'] }],
]
const FRAME_NAMES = /\b(OUTS|VALUE|LOCKTIME|SEQUENCE|PRE|SUF|OUTPUTS_HASH|spenderOutputs|SIGNATURE)\b|CAT\(/
for (const [src, state, names, exact = true] of ROUND) {
  const bytes = compileCovenant(src, { state }).script
  const r = beta.readCovenant(bytes, names)
  const id = JSON.stringify(src.slice(0, 50))
  if (!r.text) { check(false, `${id}: no reading (${r.why} ${r.stoppedAt ?? ''})`); continue }
  check(!FRAME_NAMES.test(r.text), `${id}: the frame shows in its reading:\n${r.text}`)
  let again
  try { again = compileCovenant(r.text, { state }).script } catch (e) { check(false, `${id}: its reading does not compile: ${e.message}\n${r.text}`); continue }
  if (exact) check(same([...again], [...bytes]), `${id}: its reading compiles to other bytes:\n${r.text}`)
  check(beta.readCovenant(again, names).text === r.text, `${id}: the reading reads otherwise the second time`)
}

// without names, each slot has its place's name
const plain = beta.readCovenant(script)
check(plain.text?.startsWith('DIM f0%1, f1$33, f2$33, f3%4, f4%4, f5$32, f6%5\nINPUT in1%1, in2$33\n') && plain.text.includes('SIGNED BY f1'),
  `read without names:\n${plain.text ?? plain.why}`)
// a script that is not such a covenant is not read as one: a plain script, and the frame without its two reads
check(beta.readCovenant(toBytes(compileBasic('x = 1 + 2', { stack: [] }).ops)).text === null, 'a plain script read as a covenant')
{
  const ch = beta.fromBytes(script)
  const firstRead = ch.findIndex((c, i) => i > 7 && c.op === 0 && ch[i + 1]?.op === 0x79)               // `0 PICK`: the first read
  const roll = ch.findIndex((c, i) => i > firstRead && c.op === 0x7a)                                   // `n ROLL`: the preimage, past the reads
  const lookalike = [...ch.slice(0, firstRead), { op: 0 }, ...ch.slice(roll)]
  check(roll > 0 && firstRead > 0 && beta.readCovenant(toBytes(lookalike)).text === null, 'a frame without its reads was read as a covenant')
}

for (const b of bad.slice(0, 20)) console.log('  ✗ ' + b)
if (bad.length > 20) console.log(`  … ${bad.length - 20} more`)
console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [unbasic-sv 1.1 beta: ${doc.calls.length} readings as unbasic-sv ` +
  `reads them (${differWithMarks} read otherwise with marks); ${ROUND.length} covenants read back with their words, ` +
  `${ROUND.filter(r => r[3] !== false).length} of them compiling again to their own bytes]`)
process.exitCode = fail === 0 ? 0 : 1
