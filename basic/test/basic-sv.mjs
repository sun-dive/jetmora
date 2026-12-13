// © 2026 sun-dive — Apache License 2.0.
// basic-sv.mjs against grafverse's BASIC 1.0 at work: every program grafverse's own tests compile (recorded in
// grafverse-corpus/corpus.json.gz by record.mjs, since retired) must give the same script, byte for byte, the same stack model, the
// same assigned names and unroll count, or the same refusal, word for word. And basic-sv's opcode numbers must be
// the SV interpreter's (server/ops-sv.php).
//   node basic/test/basic-sv.mjs
import fs from 'node:fs'
import zlib from 'node:zlib'
import crypto from 'node:crypto'
import { compileBasic, compileState, toBytes, OP } from '../basic-sv.mjs'

const here = new URL('.', import.meta.url).pathname
let pass = 0, fail = 0
const bad = []
const check = (ok, what) => { if (ok) pass++; else { fail++; bad.push(what) } }

// the opcode table against the SV interpreter's
const php = fs.readFileSync(new URL('../../server/ops-sv.php', import.meta.url), 'utf8')
const sv = Object.fromEntries([...php.matchAll(/'(OP_[A-Z0-9_]+)'\s*=>\s*(0x[0-9a-fA-F]+|\d+)/g)].map(m => [m[1], Number(m[2])]))
for (const [name, code] of Object.entries(OP)) check(sv[name] === code, `opcode ${name}: basic-sv ${code}, ops-sv.php ${sv[name]}`)

// the corpus
const doc = JSON.parse(zlib.gunzipSync(fs.readFileSync(here + 'grafverse-corpus/corpus.json.gz')))
const digest = chunks => {
  const b = toBytes(chunks)
  return { sha256: crypto.createHash('sha256').update(b).digest('hex'), bytes: b.length }
}
const same = (x, y) => JSON.stringify(x) === JSON.stringify(y)
let refusals = 0, scripts = 0, bytes = 0
for (const [i, c] of doc.calls.entries()) {
  const id = `#${i} ${c.fn} ${JSON.stringify(c.src.slice(0, 50))}`
  let r, err
  try { r = c.fn === 'compileBasic' ? compileBasic(c.src, c.env) : compileState(c.src, c.env) }
  catch (e) { err = String(e.message) }
  if (c.error !== undefined) {
    refusals++
    check(err === c.error, `${id}: grafverse refused "${c.error.slice(0, 80)}", basic-sv ${err === undefined ? 'compiled it' : `refused "${err.slice(0, 80)}"`}`)
    continue
  }
  if (err !== undefined) { check(false, `${id}: basic-sv refused "${err.slice(0, 100)}"`); continue }
  for (const k of ['ops', 'peel', 'body', 'rebuild']) {
    if (!c.out[k]) continue
    const d = digest(r[k])
    check(d.sha256 === c.out[k].sha256 && d.bytes === c.out[k].bytes, `${id} ${k}: ${d.bytes} B ${d.sha256.slice(0, 12)}, grafverse ${c.out[k].bytes} B ${c.out[k].sha256.slice(0, 12)}`)
    if (k === 'ops') { scripts++; bytes += d.bytes }
  }
  check(same(r.stack, c.out.stack), `${id}: stack model differs`)
  if (c.out.assigned) check(same(r.assigned, c.out.assigned), `${id}: assigned differs`)
  if (c.out.unrolled !== undefined) check(r.unrolled === c.out.unrolled, `${id}: unrolled ${r.unrolled}, grafverse ${c.out.unrolled}`)
  if (c.out.layout) check(same(r.layout, c.out.layout), `${id}: layout differs`)
}

for (const b of bad.slice(0, 20)) console.log('  ✗ ' + b)
if (bad.length > 20) console.log(`  … ${bad.length - 20} more`)
console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [basic-sv against grafverse BASIC 1.0: ` +
  `${scripts} scripts, ${bytes.toLocaleString('en-US')} bytes, ${refusals} refusals; the opcode table against ops-sv.php]`)
process.exitCode = fail === 0 ? 0 : 1
