// © 2026 sun-dive — Apache License 2.0.
// unbasic-sv-1.2-beta.mjs (1.2 beta): a script 1.1 beta reads to its end it reads the same; readCovenant reads a
// covenant back with its words, as 1.1 beta does; the readings settled for 1.2 beta are held to their text; and, given
// the BSV node's own script tests, every script in them reads to its end.
//   node basic/test/unbasic-sv-1.2-beta.mjs [script_tests.json]
import fs from 'node:fs'
import zlib from 'node:zlib'
import * as v12 from '../unbasic-sv-1.2-beta.mjs'
import * as v11 from '../unbasic-sv-beta.mjs'
import { compileBasic, compileState, compileCovenant, toBytes } from '../basic-sv-beta.mjs'

const here = new URL('.', import.meta.url).pathname
let pass = 0, fail = 0
const bad = []
const check = (ok, what) => { if (ok) pass++; else { fail++; bad.push(what) } }
const same = (x, y) => JSON.stringify(x) === JSON.stringify(y)
const hex = (s) => Uint8Array.from(Buffer.from(s.replace(/\s/g, ''), 'hex'))

// 1. the corpus: a script 1.1 beta reads to its end, 1.2 beta reads the same; one 1.1 beta stopped at, it reads on
const doc = JSON.parse(zlib.gunzipSync(fs.readFileSync(here + 'grafverse-corpus/unbasic-corpus.json.gz')))
const compilerCorpus = JSON.parse(zlib.gunzipSync(fs.readFileSync(here + 'grafverse-corpus/corpus.json.gz')))
const chunksOf = s => s.map(([op, h]) => h === undefined ? { op } : { op, data: [...Buffer.from(h, 'hex')] })
const scripts = doc.scripts.map(s => {
  if (Array.isArray(s)) return chunksOf(s)
  const c = compilerCorpus.calls[s.compiled]
  return (c.fn === 'compileBasic' ? compileBasic(c.src, c.env) : compileState(c.src, c.env))[s.field]
})
const idioms = doc.idioms.map(set => set.map(i => ({ ...i, chunks: chunksOf(i.chunks) })))
// 1.2 beta never assigns a value to itself nor writes an ELSE with nothing under it, his call: "there is no reason to
// assign a value to itself"; so 1.1 beta's reading is held without those, and a listing without its line numbers
const tidy = (lines) => {
  const out = lines.filter(l => !/^(\S+) = \1$/.test(l.trim()))
  return out.filter((l, k) => !(l.trim() === 'ELSE' && (out[k + 1] ?? '').trim() === 'END IF'))
}
const kept = (r, old = false) => {
  if (typeof r === 'string') { const ls = r.split('\n').map(l => l.replace(/^\s*\d+ /, '')); return (old ? tidy(ls) : ls).join('\n') }
  return { lines: old ? tidy(r.lines) : r.lines, stack: r.stack, warnings: r.warnings }
}
let sameAs11 = 0, readOn = 0
const differ = []
for (const [i, c] of doc.calls.entries()) {
  const opts = c.opts && { ...c.opts, ...(c.opts.idioms !== undefined ? { idioms: idioms[c.opts.idioms] } : {}) }
  const f = c.fn === 'unbasic' ? 'unbasic' : 'unbasicListing'
  const old = v11[f](scripts[c.script], opts), now = v12[f](scripts[c.script], opts)
  const stopped = typeof old === 'string' ? old.includes('⚠ STOPPED:') : old.stoppedAt !== undefined
  if (stopped) { readOn++; check(typeof now === 'string' || now.stoppedAt === undefined, `#${i}: 1.2 beta stopped`); continue }
  if (same(kept(old, true), kept(now))) { sameAs11++; continue }
  differ.push(i)
}
// the readings 1.2 beta gives otherwise, each where 1.1 beta read the script wrongly:
//   arms   an IF whose arms leave different depths, matched from the top as what follows reads them (1.1 beta matched
//          them from the bottom, so the top it read was not the script's)
//   push   a short push that is not a number's own form, read as its bytes (1.1 beta read 00 as 0, an empty push)
//   0xbc   no opcode on BSV (1.1 beta read Bitcoin Cash's REVERSEBYTES)
//   else   a second ELSE to one IF, which BSV refuses since Genesis
//   noelse an IF with no ELSE whose arm changes a slot: the arm's value under IF, the old one under ELSE (1.1 beta and
//          1.0 wrote them the other way round: `IF DROP 5 ENDIF` read as "if p, x stays")
const OTHERWISE = {
  1550: 'noelse',
  11: 'arms', 12: 'arms', 30: 'arms', 34: 'arms', 35: 'arms', 1554: 'arms', 1555: 'arms', 1557: 'arms', 1558: 'arms', 1568: 'arms',
  31: 'push', 32: 'push', 33: 'push', 36: 'push', 38: 'push', 40: 'push', 1531: 'push', 1534: 'push', 1536: 'push',
  1259: '0xbc', 1260: '0xbc', 1261: '0xbc', 1548: '0xbc', 1565: 'else',
}
check(same(differ.map(String), Object.keys(OTHERWISE)), `corpus readings 1.1 beta reads to the end that 1.2 beta reads otherwise, ` +
  `against those it should: #${differ.filter(i => !OTHERWISE[i]).join(', #') || '(none more)'}; not otherwise: ` +
  `#${Object.keys(OTHERWISE).filter(i => !differ.includes(Number(i))).join(', #') || '(none)'}`)
for (const i of differ) {
  const c = doc.calls[i], text = JSON.stringify(v12[c.fn === 'unbasic' ? 'unbasic' : 'unbasicListing'](scripts[c.script], c.opts && { ...c.opts, ...(c.opts.idioms !== undefined ? { idioms: idioms[c.opts.idioms] } : {}) }))
  if (OTHERWISE[i] === '0xbc') check(text.includes('OP 0xbc'), `#${i}: 0xbc is not read as no opcode`)
  if (OTHERWISE[i] === 'else') check(text.includes('a second ELSE'), `#${i}: the second ELSE is not refused`)
  if (OTHERWISE[i] === 'push') check(/&H[0-9a-f]{2,12}\b/.test(text), `#${i}: no short push read as its bytes`)
  if (OTHERWISE[i] === 'noelse') check(/IF p THEN\\n\s*\d*\s+x = 5\\n\s*\d*\s*END IF/.test(text) && !text.includes('ELSE'), `#${i}: reads ${text}`)
}

// `marks`, as 1.1 beta holds it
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
  check(assignedFirst(v12.unbasic(ops, { stack, marks: true }).lines), `marks: a name read before it is assigned`)
}

// 2. a covenant read back with its words, as 1.1 beta's test holds it
const t = fs.readFileSync(here + 'basic-sv-beta.mjs', 'utf8')
const from = t.indexOf('const SRC = `') + 'const SRC = `'.length
const SRC = t.slice(from, t.indexOf('`', from))
const STATE = { phase: 1, holder: Array(33).fill(2), owner: Array(33).fill(3), fee: 500, reward: 200, born: Array(32).fill(0), ready: 1_800_000_000 }
const NAMES = { fields: ['phase', 'holder', 'owner', 'fee', 'reward', 'born', 'ready'], inputs: ['spend', 'newHolder'] }
const script = compileCovenant(SRC, { state: STATE }).script
const back = v12.readCovenant(script, NAMES)
check(back.text === v11.readCovenant(script, NAMES).text && back.text !== null, `the test covenant reads back otherwise:\n${back.text ?? back.why}`)
check(same(back.state, STATE) && back.signed === true, 'the state or the signature read back is not the one compiled')
const ROUND = [
  [SRC, STATE, NAMES],
  ['DIM k$33\nINPUT x$\nOUTPUT 0 = THIS WITH k = x\n', { k: Array(33).fill(2) }, { fields: ['k'], inputs: ['x'] }],
  ['DIM n%2\nn = n + 1\nOUTPUT 0 = THIS\n', { n: 7 }, { fields: ['n'] }, false],
  ['DIM k$33, n%4\nINPUT x$33\nSIGNED BY k\nOUTPUT 0 = PAY n TO x\nOUTPUT 1 = THIS WITH k = x\n', { k: Array(33).fill(2), n: 9 }, { fields: ['k', 'n'], inputs: ['x'] }],
  ['DIM at%5\nNOT BEFORE at + 600\nOUTPUT 0 = THIS WITH at = at + 600\n', { at: 1_800_000_000 }, { fields: ['at'] }],
  ['DIM n%2\nINPUT a%1\nIF a = 1 THEN\n  OUTPUT 0 = THIS WITH n = 1\nELSE IF a = 2 THEN\n  OUTPUT 0 = THIS WITH n = 2\nELSE\n  OUTPUT 0 = THIS WITH n = 3\nEND IF\n',
    { n: 0 }, { fields: ['n'], inputs: ['a'] }],
  ['DIM b$32\nOUTPUT 0 = THIS WITH b = TXID\nOUTPUT 1 = THIS\n', { b: Array(32).fill(0) }, { fields: ['b'] }],
]
for (const [src, state, names, exact = true] of ROUND) {
  const bytes = compileCovenant(src, { state }).script
  const r = v12.readCovenant(bytes, names)
  const id = JSON.stringify(src.slice(0, 50))
  check(r.text !== null && r.text === v11.readCovenant(bytes, names).text, `${id}: read otherwise than 1.1 beta reads it`)
  if (!r.text) continue
  let again
  try { again = compileCovenant(r.text, { state }).script } catch (e) { check(false, `${id}: its reading does not compile: ${e.message}`); continue }
  if (exact) check(same([...again], [...bytes]), `${id}: its reading compiles to other bytes`)
}
check(v12.readCovenant(script).text === v11.readCovenant(script).text, 'read without names, otherwise than 1.1 beta')
check(v12.readCovenant(toBytes(compileBasic('x = 1 + 2', { stack: [] }).ops)).text === null, 'a plain script read as a covenant')

// 3. the readings settled for 1.2 beta, held to their text
const READ = [
  ['pay-to-key-hash', '76a9 14' + '11'.repeat(20) + '88ac', [
    'INPUT sig$, key$',
    'VERIFY SAMEBYTES(HASH160(key), &H' + '11'.repeat(20) + ')',
    't1 = CHECKSIG(sig, key)']],
  ['2-of-3 multisig', '52 21' + '02'.repeat(33) + ' 21' + '03'.repeat(33) + ' 21' + '04'.repeat(33) + ' 53 ae', [
    'INPUT dummy$, sig1$, sig2$',
    'REM CHECKMULTISIG also takes dummy, and ignores it',
    `t1 = CHECKMULTISIG(sig1, sig2 BY &H${'02'.repeat(33)}, &H${'03'.repeat(33)}, &H${'04'.repeat(33)})`]],
  // hash or signature: the second input is a preimage on one arm and the signature on the other, so it has no role name
  ['hash-or-signature', '63 a9 14' + '22'.repeat(20) + ' 88 21' + '02'.repeat(33) + ' 67 21' + '03'.repeat(33) + ' 68 ac', [
    'INPUT sig$, in2$, in1$',
    't1 = 0',
    't2 = 0',
    'IF in1 THEN',
    '  VERIFY SAMEBYTES(HASH160(in2), &H' + '22'.repeat(20) + ')',
    '  t1 = sig',
    '  t2 = &H' + '02'.repeat(33),
    'ELSE',
    '  t1 = in2',
    '  t2 = &H' + '03'.repeat(33),
    'END IF',
    't3 = CHECKSIG(t1, t2)']],
  // Miniscript's or_d: X, or else Z: `X IFDUP NOTIF Z ENDIF`
  ['IFDUP NOTIF', '21' + '02'.repeat(33) + ' ac 73 64 21' + '03'.repeat(33) + ' ac 68', null],
  ['IFDUP of a pushed value', '55 73 93 5a 87', ['t1 = SAMEBYTES(5 + 5, 10)']],
  ['a PICK at a computed depth', '51 52 93 79', ['t1 = PICK(1 + 2)']],
  ['a ROLL at a computed depth', '51 52 93 7a 93', ['REM a ROLL at a depth worked out as the script runs (1 + 2): from here, one opcode a line', 'OP ROLL', 'OP ADD']],
  ['the Chronicle words', '03616263 51 52 b3 03616263 52 b4 b5 87', null],
  ['VERIF', '04 02000000 65 51 67 00 68', ['IF SAMEBYTES(&H02000000, VER) THEN']],
  ['a NOP', 'b0 51', ['OP NOP1']],
  ['0xbc', '51 bc', ['OP 0xbc']],
  ['an empty PUSHDATA1', '4c00 51 87', ['t1 = SAMEBYTES(0, 1)']],
  ['a push past the end', '51 4c05 0102', ['REM a push that runs past the end of the script: the script fails here: from here, one opcode a line']],
]
for (const [what, h, want] of READ) {
  let r
  try { r = v12.unbasic(v12.fromBytes(hex(h))) } catch (e) { check(false, `${what}: it threw ${e.message}`); continue }
  const text = r.lines.join('\n')
  if (want) check(want.every(w => r.lines.includes(w) || text.includes(w)), `${what} reads:\n${text}\n  stack ${JSON.stringify(r.stack)}`)
  else check(r.listedFrom === undefined, `${what} went to a plain listing:\n${text}`)
}
{
  // the IFDUP NOTIF: its first signature is X's, the second Z's; the arm Z is not taken keeps X's result
  const r = v12.unbasic(v12.fromBytes(hex(READ[3][1])))
  check(r.listedFrom === undefined && r.lines.some(l => l.startsWith('IF NOT(')) && r.inputs.length === 2, `IFDUP NOTIF reads:\n${r.lines.join('\n')}`)
}

// 4. every script in the BSV node's own tests reads to its end, given the file; the plain listings counted by reason
const node = process.argv[2]
let nodeNote = 'the node\'s script tests not given'
if (node && fs.existsSync(node)) {
  const names = Object.fromEntries(Object.entries(v12.NAMES).map(([c, n]) => [n.slice(3), Number(c)]))
  Object.assign(names, { NOP2: 0xb1, NOP3: 0xb2, NOP4: 0xb3, NOP5: 0xb4, NOP6: 0xb5, NOP7: 0xb6, NOP8: 0xb7 })
  const snumOf = (n) => { if (n === 0n) return []; const neg = n < 0n; let x = neg ? -n : n; const o = []; while (x > 0n) { o.push(Number(x & 0xffn)); x >>= 8n } if (o[o.length - 1] & 0x80) o.push(neg ? 0x80 : 0); else if (neg) o[o.length - 1] |= 0x80; return o }
  const push = (d) => d.length <= 75 ? [d.length, ...d] : d.length <= 0xff ? [0x4c, d.length, ...d] : [0x4d, d.length & 0xff, d.length >> 8, ...d]
  const parse = (s) => s.trim().split(/\s+/).filter(Boolean).flatMap(w => {
    if (/^-?\d+$/.test(w)) { const n = BigInt(w); return n === 0n ? [0] : n === -1n ? [0x4f] : n >= 1n && n <= 16n ? [0x50 + Number(n)] : push(snumOf(n)) }
    if (w.startsWith('0x')) return [...Buffer.from(w.slice(2), 'hex')]
    if (w.startsWith("'")) return push([...Buffer.from(w.slice(1, -1))])
    const k = names[w.replace(/^OP_/, '')]
    if (k === undefined) throw new Error(`unknown word ${w}`)
    return [k]
  })
  const tests = JSON.parse(fs.readFileSync(node, 'utf8')).filter(r => r.length >= 5).map(r => (Array.isArray(r[0]) ? r.slice(1) : r))
  const why = {}
  let read = 0
  for (const [, sig, pub] of tests) for (const s of [sig, pub]) {
    const r = v12.unbasic(v12.fromBytes(Uint8Array.from(parse(String(s)))))
    read++
    if (r.listedFrom !== undefined) { const m = r.lines.find(l => l.trim().startsWith('REM ') && l.includes('one opcode a line')).trim().replace(/\(.*\)/, '(…)'); why[m] = (why[m] ?? 0) + 1 }
  }
  const listed = Object.values(why).reduce((a, b) => a + b, 0)
  nodeNote = `the node's ${read} scripts all read to the end, ${read - listed} of them as BASIC throughout`
  for (const [m, k] of Object.entries(why).sort((x, y) => y[1] - x[1])) console.log(`  ${String(k).padStart(4)}  ${m.slice(4, 120)}`)
}

for (const b of bad.slice(0, 20)) console.log('  ✗ ' + b)
if (bad.length > 20) console.log(`  … ${bad.length - 20} more`)
console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [unbasic-sv 1.2 beta: ${sameAs11} corpus readings as 1.1 beta ` +
  `reads them, ${readOn} read on where 1.1 beta stopped; ${ROUND.length} covenants read back as 1.1 beta reads them; ` +
  `${READ.length} settled readings; ${nodeNote}]`)
process.exitCode = fail === 0 ? 0 : 1
