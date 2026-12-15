// © 2026 sun-dive — Apache License 2.0.
// unbasic-sv-1.3-beta.mjs (1.3 beta) against unbasic-sv-1.2-beta.mjs (1.2 beta).
//   node basic/test/unbasic-sv-1.3-beta.mjs [script_tests.json]
//   mainnet   every reading of the corpus (grafverse-corpus), as unbasic and as a listing, is 1.2 beta's, line for line,
//             with the same stack and warnings; given the BSV node's own script tests, so is every script in them
//   thread    the same scripts with a thread's declaration, D1 01 00 53 56, ahead of them: VERSION SV 1, then 1.2 beta's
//             reading; and the declaration alone, or a script that only begins as one, is no declaration
// The covenants, mainnet and thread, read back with their words in basic/test/basic-sv-1.3-beta.mjs.
import fs from 'node:fs'
import zlib from 'node:zlib'
import * as v13 from '../unbasic-sv-1.3-beta.mjs'
import * as v12 from '../unbasic-sv-1.2-beta.mjs'
import { compileBasic, compileState } from '../basic-sv-beta.mjs'

const here = new URL('.', import.meta.url).pathname
let pass = 0, fail = 0
const bad = []
const check = (ok, what) => { if (ok) pass++; else { fail++; bad.push(what) } }
const same = (x, y) => JSON.stringify(x) === JSON.stringify(y)
const DECLARATION = [{ op: 0xd1 }, { op: 1, data: [0x00] }, { op: 0x53 }, { op: 0x56 }]

// the corpus, as the 1.2 beta test builds it
const doc = JSON.parse(zlib.gunzipSync(fs.readFileSync(here + 'grafverse-corpus/unbasic-corpus.json.gz')))
const compilerCorpus = JSON.parse(zlib.gunzipSync(fs.readFileSync(here + 'grafverse-corpus/corpus.json.gz')))
const chunksOf = s => s.map(([op, h]) => h === undefined ? { op } : { op, data: [...Buffer.from(h, 'hex')] })
const scripts = doc.scripts.map(s => {
  if (Array.isArray(s)) return chunksOf(s)
  const c = compilerCorpus.calls[s.compiled]
  return (c.fn === 'compileBasic' ? compileBasic(c.src, c.env) : compileState(c.src, c.env))[s.field]
})
const idioms = doc.idioms.map(set => set.map(i => ({ ...i, chunks: chunksOf(i.chunks) })))
/** A listing's lines without their numbers: a thread's are one line further on. An empty script's listing has none */
const unnumbered = (t) => t === '' ? [] : t.split('\n').map(l => l.replace(/^\s*\d+ /, ''))

let mainnetSame = 0, threadSame = 0
for (const [i, c] of doc.calls.entries()) {
  const opts = c.opts && { ...c.opts, ...(c.opts.idioms !== undefined ? { idioms: idioms[c.opts.idioms] } : {}) }
  const f = c.fn === 'unbasic' ? 'unbasic' : 'unbasicListing'
  const old = v12[f](scripts[c.script], opts), now = v13[f](scripts[c.script], opts)
  const plain = (r) => typeof r === 'string' ? r : { lines: r.lines, stack: r.stack, inputs: r.inputs, warnings: r.warnings, listedFrom: r.listedFrom }
  check(same(plain(now), plain(old)), `#${i}: read otherwise than 1.2 beta reads it`)
  if (same(plain(now), plain(old))) mainnetSame++
  const t = v13[f]([...DECLARATION, ...scripts[c.script]], opts)
  const right = typeof old === 'string'
    ? same(unnumbered(t), ['VERSION SV 1', ...unnumbered(old)])
    : same(t.lines, ['VERSION SV 1', ...old.lines]) && same(t.stack, old.stack) && same(t.warnings, old.warnings) && t.target === 'thread'
  check(right, `#${i}: with the declaration ahead, not VERSION SV 1 and 1.2 beta's reading`)
  if (right) threadSame++
}

// no declaration: alone (it is the program, nothing after it), or a script that only begins as one
{
  const alone = v13.unbasic(DECLARATION)
  check(same(alone.lines, ['VERSION SV 1']) && alone.target === 'thread', `the declaration alone reads ${JSON.stringify(alone.lines)}`)
  for (const [what, chunks] of [['00 where 00 is pushed', [{ op: 0xd1 }, { op: 0x00 }, { op: 0x53 }, { op: 0x56 }]],
    ['SV 2', [{ op: 0xd1 }, { op: 1, data: [0x00] }, { op: 0x53 }, { op: 0x57 }]], ['D1 alone', [{ op: 0xd1 }]]]) {
    const r = v13.unbasic(chunks), r12 = v12.unbasic(chunks)
    check(r.target !== 'thread' && same(r.lines, r12.lines), `${what}: read as a declaration: ${JSON.stringify(r.lines)}`)
  }
}

// every script in the BSV node's own tests reads as 1.2 beta reads it, given the file, and the same after a declaration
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
  let read = 0, alike = 0
  for (const [, sig, pub] of tests) for (const s of [sig, pub]) {
    const b = Uint8Array.from(parse(String(s)))
    const now = v13.unbasic(v13.fromBytes(b)), old = v12.unbasic(v12.fromBytes(b))
    const t = v13.unbasic(v13.fromBytes(Uint8Array.from([0xd1, 0x01, 0x00, 0x53, 0x56, ...b])))
    read++
    if (same(now.lines, old.lines) && same(now.stack, old.stack) && same(t.lines, ['VERSION SV 1', ...old.lines])) alike++
  }
  check(alike === read, `the node's scripts: ${read - alike} of ${read} read otherwise than 1.2 beta reads them`)
  nodeNote = `the node's ${read} scripts read as 1.2 beta reads them, and the same after a declaration`
}

for (const b of bad.slice(0, 20)) console.log('  ✗ ' + b)
if (bad.length > 20) console.log(`  … ${bad.length - 20} more`)
console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [unbasic-sv 1.3 beta: ${mainnetSame} corpus readings as 1.2 beta ` +
  `reads them, ${threadSame} with a thread's declaration ahead as VERSION SV 1 and the same reading; ${nodeNote}]`)
process.exitCode = fail === 0 ? 0 : 1
