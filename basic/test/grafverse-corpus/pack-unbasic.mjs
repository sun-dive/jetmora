// © 2026 sun-dive — Apache License 2.0.
// Packs what record-unbasic.mjs wrote into unbasic-corpus.json.gz. Each script is stored once and called by index. A
// script the compiler corpus gives (corpus.json.gz) is named by its call and field instead of stored, and the test
// compiles it again with basic-sv, which gives grafverse's bytes (test/basic-sv.mjs); its SHA-256 is kept to check that.
// Each reading is kept as the SHA-256 and length of its JSON.
//   node pack-unbasic.mjs <recorded.jsonl> <out.json.gz>
import fs from 'node:fs'
import zlib from 'node:zlib'
import crypto from 'node:crypto'
import { compileBasic, compileState } from '../../basic-sv.mjs'

const [input, output] = process.argv.slice(2)
const sha = s => crypto.createHash('sha256').update(s).digest('hex')
export const compact = chunks => chunks.map(c => c.data === undefined ? [c.op] : [c.op, Buffer.from(c.data).toString('hex')])

// the compiler corpus's scripts, by their compact JSON
const corpus = JSON.parse(zlib.gunzipSync(fs.readFileSync(new URL('corpus.json.gz', import.meta.url))))
const compiled = new Map()
for (const [i, c] of corpus.calls.entries()) {
  if (c.error !== undefined) continue
  const r = c.fn === 'compileBasic' ? compileBasic(c.src, c.env) : compileState(c.src, c.env)
  for (const field of ['ops', 'peel', 'body', 'rebuild']) {
    if (!Array.isArray(r[field])) continue
    const j = JSON.stringify(compact(r[field]))
    if (!compiled.has(j)) compiled.set(j, { compiled: i, field, sha256: sha(j) })
  }
}

const L = fs.readFileSync(input, 'utf8').trim().split('\n').map(JSON.parse)
const scripts = [], sIdx = new Map(), idioms = [], iIdx = new Map()
const intern = (tab, map, v, as = v) => {
  const k = JSON.stringify(v)
  if (!map.has(k)) { map.set(k, tab.length); tab.push(as) }
  return map.get(k)
}
const calls = [], nums = []
for (const l of L) {
  if (l.names) continue
  if (l.fn === 'readScriptNum') { nums.push([l.data, l.out]); continue }
  const c = { fn: l.fn, script: intern(scripts, sIdx, l.chunks, compiled.get(JSON.stringify(l.chunks)) ?? l.chunks) }
  if (l.opts !== undefined) {
    c.opts = {}
    if (l.opts.stack !== undefined) c.opts.stack = l.opts.stack
    if (l.opts.idioms !== undefined) c.opts.idioms = intern(idioms, iIdx, l.opts.idioms)
  }
  if (l.error !== undefined) c.error = l.error
  else { const j = JSON.stringify(l.out); c.out = { sha256: sha(j), bytes: Buffer.byteLength(j) } }
  calls.push(c)
}
const doc = {
  what: "grafverse's decompiler at work: every script its own tests read (test/unbasic.ts, test/reader-presets.ts) and " +
    'the extras from extras-unbasic.mjs, with the names and idioms each was read with, and the reading as the SHA-256 ' +
    'and length of its JSON (record-unbasic.mjs again gives it in full); names is the opcode table it reads names ' +
    'from; a script is stored as [op] or [op, hex] chunks, or named as a call and field of corpus.json.gz',
  decompiler: 'grafverse mint/src/unbasic.ts (file last changed 3ffdcaa; recorded at grafverse e17b931)',
  recorded: '10 Dec 2026, by record-unbasic.mjs',
  names: L.find(l => l.names).names, idioms, scripts, readScriptNum: nums, calls,
}
fs.writeFileSync(output, zlib.gzipSync(JSON.stringify(doc), { level: 9 }))
const named = scripts.filter(s => !Array.isArray(s)).length
console.log(`${scripts.length} scripts (${named} named in corpus.json.gz), ${calls.length} readings → ${fs.statSync(output).size} B`)
