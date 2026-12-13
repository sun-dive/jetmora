// © 2026 sun-dive — Apache License 2.0.
// unbasic-sv.mjs against grafverse's decompiler at work: every script grafverse's own tests read, and the extras
// (recorded in grafverse-corpus/unbasic-corpus.json.gz by record-unbasic.mjs, since retired), must read the same, line for line, with
// the same stack, warnings and stop, and the same listing. Its opcode names must be the old library's table, and agree
// with the SV interpreter's (server/ops-sv.php) wherever both name an opcode. fromBytes must give back every corpus
// script from its bytes, and refuse a push that runs past the end.
//   node basic/test/unbasic-sv.mjs
import fs from 'node:fs'
import zlib from 'node:zlib'
import crypto from 'node:crypto'
import { unbasic, unbasicListing, readScriptNum, fromBytes, NAMES } from '../unbasic-sv.mjs'
import { toBytes, compileBasic, compileState } from '../basic-sv.mjs'

const here = new URL('.', import.meta.url).pathname
let pass = 0, fail = 0
const bad = []
const check = (ok, what) => { if (ok) pass++; else { fail++; bad.push(what) } }
const same = (x, y) => JSON.stringify(x) === JSON.stringify(y)
const doc = JSON.parse(zlib.gunzipSync(fs.readFileSync(here + 'grafverse-corpus/unbasic-corpus.json.gz')))

// the opcode names: the old library's table exactly, and the SV interpreter's where both name one
check(same(Object.keys(NAMES), Object.keys(doc.names)), 'the named opcode numbers differ from the old table')
for (const [c, name] of Object.entries(doc.names)) check(NAMES[c] === name, `opcode ${c}: ${NAMES[c]}, old table ${name}`)
const php = fs.readFileSync(new URL('../../server/ops-sv.php', import.meta.url), 'utf8')
const sv = Object.fromEntries([...php.matchAll(/'(OP_[A-Z0-9_]+)'\s*=>\s*(0x[0-9a-fA-F]+|\d+)/g)].map(m => [m[1], Number(m[2])]))
const byName = Object.fromEntries(Object.entries(NAMES).map(([c, n]) => [n, Number(c)]))
let shared = 0
for (const [name, code] of Object.entries(sv)) {
  if (byName[name] === undefined) continue
  shared++
  check(byName[name] === code, `${name}: unbasic-sv ${byName[name]}, ops-sv.php ${code}`)
}
// every opcode the reader names in its source is in its table: an unknown one would be a silent `undefined` key
const src = fs.readFileSync(new URL('../unbasic-sv.mjs', import.meta.url), 'utf8')
for (const [, name] of src.matchAll(/OP\.(OP_[A-Z0-9_]+)/g)) check(byName[name] !== undefined, `the source names ${name}, which the table lacks`)

// readScriptNum
for (const [hex, want] of doc.readScriptNum) {
  const got = readScriptNum([...Buffer.from(hex, 'hex')])
  check(typeof want === 'string' ? String(got) === want : got === want, `readScriptNum ${hex.slice(0, 40)}: ${got}, old ${want}`)
}

// every reading
const chunksOf = s => s.map(([op, hex]) => hex === undefined ? { op } : { op, data: [...Buffer.from(hex, 'hex')] })
// a script named in the compiler corpus is compiled again by basic-sv, and must be the one recorded
const compilerCorpus = JSON.parse(zlib.gunzipSync(fs.readFileSync(here + 'grafverse-corpus/corpus.json.gz')))
const compact = chunks => chunks.map(c => c.data === undefined ? [c.op] : [c.op, Buffer.from(c.data).toString('hex')])
const scripts = doc.scripts.map((s, i) => {
  if (Array.isArray(s)) return chunksOf(s)
  const c = compilerCorpus.calls[s.compiled]
  const j = JSON.stringify(compact((c.fn === 'compileBasic' ? compileBasic(c.src, c.env) : compileState(c.src, c.env))[s.field]))
  check(crypto.createHash('sha256').update(j).digest('hex') === s.sha256, `script ${i}: basic-sv's ${s.field} of corpus call ${s.compiled} is not the script recorded`)
  return chunksOf(JSON.parse(j))
})
const idioms = doc.idioms.map(set => set.map(i => ({ ...i, chunks: chunksOf(i.chunks) })))
const digest = v => { const j = JSON.stringify(v); return { sha256: crypto.createHash('sha256').update(j).digest('hex'), bytes: Buffer.byteLength(j) } }
let stopped = 0, lines = 0
for (const [i, c] of doc.calls.entries()) {
  const opts = c.opts && { ...c.opts, ...(c.opts.idioms !== undefined ? { idioms: idioms[c.opts.idioms] } : {}) }
  const chunks = scripts[c.script]
  const id = `#${i} ${c.fn} script ${c.script} (${chunks.length} opcodes)`
  let r, err
  try { r = c.fn === 'unbasic' ? unbasic(chunks, opts) : unbasicListing(chunks, opts) } catch (e) { err = String(e.message) }
  if (c.error !== undefined) { check(err === c.error, `${id}: the old one threw "${c.error}", this ${err ?? 'did not'}`); continue }
  if (err !== undefined) { check(false, `${id}: threw "${err}"`); continue }
  const d = digest(r)
  check(d.sha256 === c.out.sha256 && d.bytes === c.out.bytes,
    `${id}: ${d.bytes} B ${d.sha256.slice(0, 12)}, the old one ${c.out.bytes} B ${c.out.sha256.slice(0, 12)}` +
    (c.fn === 'unbasic' ? `; this one reads ${JSON.stringify(r).slice(0, 160)}` : ''))
  if (c.fn === 'unbasic') { if (r.stoppedAt) stopped++; lines += r.lines.length }
  else { if (r.includes('REM  ⚠ STOPPED:')) stopped++; lines += r.split('\n').filter(l => /^ *\d+ /.test(l)).length }
}

// fromBytes: every corpus script a parse could have produced comes back from its bytes
const parsed = ch => ch.data === undefined
  ? ch.op === 0 || ch.op > 0x4e
  : (ch.op >= 1 && ch.op <= 0x4b && ch.data.length === ch.op) || (ch.op === 0x4c && ch.data.length < 0x100)
    || (ch.op === 0x4d && ch.data.length < 0x10000) || ch.op === 0x4e
let trips = 0
for (const s of scripts) {
  if (!s.every(parsed)) continue
  trips++
  check(same(fromBytes(toBytes(s)), s), `fromBytes: script of ${s.length} opcodes does not come back from its bytes`)
}
for (const hex of ['05010203', '4c', '4c0301', '4d01', '4d0100', '4e000000', '4e01000000', '4effffffff00']) {
  let err
  try { fromBytes(Buffer.from(hex, 'hex')) } catch (e) { err = e.message }
  check(err !== undefined && /runs past the end/.test(err), `fromBytes ${hex}: ${err ?? 'no refusal'}`)
}
check(same(fromBytes(Buffer.from('4c00004d000001ff4e0000000000', 'hex')),
  [{ op: 0x4c, data: [] }, { op: 0 }, { op: 0x4d, data: [] }, { op: 1, data: [0xff] }, { op: 0x4e, data: [] }, { op: 0 }]),
  'fromBytes: empty PUSHDATA pushes')

for (const b of bad.slice(0, 20)) console.log('  ✗ ' + b)
if (bad.length > 20) console.log(`  … ${bad.length - 20} more`)
console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [unbasic-sv against grafverse's decompiler: ` +
  `${doc.calls.length} readings of ${scripts.length} scripts, ${lines.toLocaleString('en-US')} lines, ${stopped} stops; ` +
  `${Object.keys(NAMES).length} opcode names, ${shared} shared with ops-sv.php; fromBytes on ${trips} scripts]`)
process.exitCode = fail === 0 ? 0 : 1
