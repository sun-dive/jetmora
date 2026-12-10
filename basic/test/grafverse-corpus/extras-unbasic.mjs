// © 2026 sun-dive — Apache License 2.0.
// Scripts grafverse's own tests never read, so the decompiler corpus reaches every opcode number and every branch: read
// here by grafverse's own decompiler through record-unbasic.mjs, so what is recorded is still the old code's answer.
//   CORPUS_OUT=<file.jsonl> node --experimental-strip-types --no-warnings --import ./record-unbasic.mjs ./extras-unbasic.mjs
// 1. every program in corpus.json.gz, compiled by grafverse's BASIC 1.0 and read back with its own stack names;
// 2. every opcode number 0-255 alone, on an empty stack, on six names, and on six computed values;
// 3. push data of every length class, and the IF, altstack, PICK and idiom cases one by one.
import fs from 'node:fs'
import zlib from 'node:zlib'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const GRAF = path.join(process.env.HOME, 'Documents/GitHub/grafverse/mint/src')
const { unbasicListing, readScriptNum } = await import(pathToFileURL(path.join(GRAF, 'unbasic.ts')).href)
const { compileBasic, compileState } = await import(pathToFileURL(path.join(GRAF, 'basic.ts')).href)

const op = c => ({ op: c })
const push = d => ({ op: d.length <= 75 ? d.length : d.length <= 255 ? 0x4c : 0x4d, data: d })
const read = (chunks, opts) => unbasicListing(chunks, opts)   // it prints the lines, stack, warnings and stop
let n = 0

// 1. the compiler corpus, read back
const corpus = JSON.parse(zlib.gunzipSync(fs.readFileSync(new URL('corpus.json.gz', import.meta.url))))
for (const c of corpus.calls) {
  if (c.error !== undefined) continue
  const r = c.fn === 'compileBasic' ? compileBasic(c.src, c.env) : compileState(c.src, c.env)
  for (const k of ['ops', 'peel', 'body', 'rebuild']) {
    if (!Array.isArray(r[k])) continue
    read(r[k], { stack: c.env?.stack ?? [] }); n++
  }
}

// 2. every opcode number, alone
const NAMED = ['a', 'b', 'c', 'd', 'e', 'f']
const COMPUTED = [op(0x93), op(0x94), op(0x95), op(0x96), op(0x7e), op(0xa3)]   // ADD SUB MUL DIV CAT MIN
const SIX = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l']
for (let c = 0; c < 256; c++) {
  read([op(c)], { stack: [] })
  read([op(c)], { stack: NAMED })
  read([...COMPUTED, op(c)], { stack: SIX })                   // six computed values: every shuffle materialises
  read([push([2]), op(c), op(0x76)], { stack: NAMED })         // a depth for PICK and ROLL, and a DUP after
  n += 4
}

// 3. push data, by length and sign
for (const d of [[], [0], [1], [0x7f], [0x80], [0xff], [0x00, 0x80], [1, 2, 3, 4, 5, 6], [1, 2, 3, 4, 5, 0x86],
  [1, 2, 3, 4, 5, 6, 7], Array(75).fill(9), Array(76).fill(0xab), Array(300).fill(0xcd)]) {
  read([push(d)], {}); n++
  readScriptNum(d)
}
read([{ op: 0x4c, data: [5] }, { op: 0x4d, data: [] }, { op: 0, data: [] }], {}); n++
for (const c of [0x4f, 0x51, 0x60, 0x00]) { read([op(c), op(c), op(0x93)]); n++ }        // no opts at all
read([op(0xbc)], { stack: ['x'] }); n++                                                    // REVERSE

// IF structures
const IF = 0x63, NOTIF = 0x64, ELSE = 0x67, ENDIF = 0x68, ADD = 0x93, DROP = 0x75, TOALT = 0x6b, FROMALT = 0x6c
const CASES = [
  [[op(IF), op(0x51), op(ELSE), op(0x52), op(ENDIF)], ['p']],
  [[op(IF), op(DROP), op(0x55), op(ENDIF)], ['x', 'p']],                                  // no ELSE, changed
  [[op(NOTIF), op(DROP), op(0x55), op(ELSE), op(ENDIF)], ['x', 'p']],
  [[op(IF), op(0x7c), op(ELSE), op(ENDIF)], ['x', 'y', 'p']],                             // SWAP in one arm
  [[op(IF), op(0x51), op(ADD), op(ELSE), op(0x52), op(ADD), op(ENDIF), op(0x76)], ['x', 'p']],
  [[op(IF), op(IF), op(DROP), op(0x53), op(ELSE), op(DROP), op(0x54), op(ENDIF), op(ELSE), op(DROP), op(0x55), op(ENDIF)],
    ['x', 'q', 'p']],                                                                       // nested: the hoist
  [[op(IF), op(IF), op(DROP), op(0x53), op(ENDIF), op(ENDIF), op(0x76)], ['x', 'q', 'p']],
  [[op(IF), op(0x51), op(ELSE), op(ENDIF), op(DROP)], ['p']],                             // uneven, read after
  [[op(IF), op(0x51), op(ELSE), op(ENDIF)], ['p']],                                       // uneven, last opcode
  [[op(IF), op(TOALT), op(ELSE), op(ENDIF), op(0x61)], ['x', 'p']],                       // uneven altstack
  [[op(TOALT), op(IF), op(FROMALT), op(ELSE), op(FROMALT), op(ENDIF)], ['x', 'p']],       // both arms pop it
  [[op(TOALT)], ['x']], [[op(FROMALT)], ['x']],
  [[op(IF), op(0x51)], ['p']], [[op(ELSE)], ['p']], [[op(ENDIF)], ['p']],
  [[op(IF), op(0x51), op(ELSE), op(0x52), op(ELSE), op(0x53), op(ENDIF)], ['p']],
  [[op(IF), op(0x51), op(ELSE), op(0x52), op(ENDIF), op(IF), op(0x53), op(ELSE), op(0x54), op(ENDIF)], ['p', 'q']],
  [[op(IF), op(0x93), op(0x52), op(ELSE), op(0x94), op(0x53), op(ENDIF)], ['x', 'y', 'p']],
  [[push([0x00, 0x01]), op(IF), op(0x51), op(ENDIF)], []],
]
for (const [chunks, stack] of CASES) { read(chunks, { stack }); n++ }

// PICK and ROLL at every depth, constant and computed
for (const c of [0x79, 0x7a]) {
  for (let d = 0; d < 9; d++) { read([push(d ? [d] : []), op(c)], { stack: NAMED }); n++ }
  for (const d of [[0x81], [0x01, 0x80]]) { read([push(d), op(c)], { stack: NAMED }); n++ }
  read([op(0x93), op(c)], { stack: NAMED }); n++
  read([op(0x56), op(c)], { stack: NAMED.slice(0, 3) }); n++
  read([op(0x56), op(c)], {}); n++
}

// idioms: shape, exact, pops, say and push
const PRE = [push([1, 2]), op(0x7f), op(0x77)]
const IDIOMS = [
  { name: 'PAIR', chunks: PRE, pops: 1, push: 'PAIR($0)' },
  { name: 'SAID', chunks: [push([7, 7, 7]), op(0x75)], pops: 0, say: 'REM said $0\nREM twice' },
  { name: 'EXACT', chunks: [push([9]), op(0x7c)], pops: 2, push: 'X($0)', exact: true },
  { name: 'BOTH', chunks: [op(0x76), op(0x93)], pops: 1, say: 'S $0', push: 'P($0)' },
]
for (const chunks of [PRE, [push([3, 4]), op(0x7f), op(0x77)], [push([3]), op(0x7f), op(0x77)],
  [push([7, 7, 7]), op(0x75)], [push([9]), op(0x7c)], [push([8]), op(0x7c)], [op(0x76), op(0x93)],
  [op(0x51), ...PRE, op(0x76)], [push([1, 2]), op(0x7f)]]) {
  for (const stack of [[], ['x'], ['x', 'y']]) { read(chunks, { stack, idioms: IDIOMS }); n++ }
}
read(PRE, { stack: ['x'], idioms: [] }); n++
// the same opcode with a different push length: only a PUSHDATA push, or a push of no bytes, can differ
const LONG = [{ name: 'LONG', chunks: [push(Array(76).fill(1)), op(0x75)], pops: 0, say: 'REM long' },
  { name: 'ZERO', chunks: [op(0), op(0x75)], pops: 0, say: 'REM zero' }]
for (const chunks of [[push(Array(76).fill(2)), op(0x75)], [push(Array(77).fill(1)), op(0x75)],
  [op(0), op(0x75)], [{ op: 0, data: [] }, op(0x75)], [{ op: 0x4c, data: [] }, op(0x75)]]) {
  read(chunks, { stack: ['x'], idioms: LONG }); n++
}

console.log(`${n} extra scripts read by grafverse's decompiler`)
