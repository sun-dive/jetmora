// © 2026 sun-dive — Apache License 2.0.
// Records grafverse's decompiler at work, as the reference unbasic-sv.mjs must match: every script grafverse's own tests
// read, with the names and idioms they read it with, and the reading (or the error) the old decompiler gave. grafverse
// is run, never edited: a Node hook hands every importer of its `mint/src/unbasic.ts` a thin wrapper that calls the real
// one and writes a line. The first line is the opcode name table of the library the old decompiler reads names from.
//
//   node --experimental-strip-types --no-warnings --import ./record-unbasic.mjs <grafverse test>   (CORPUS_OUT=<file.jsonl>)
//
// A chunk is written as [op] or [op, hex]: a push of no bytes keeps its empty data, since an idiom tells them apart.
import { registerHooks, createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import path from 'node:path'

const GRAF = path.join(process.env.HOME, 'Documents/GitHub/grafverse/mint')
const UNBASIC = pathToFileURL(path.join(GRAF, 'src/unbasic.ts')).href
const WRAP = 'grafverse-unbasic-recorder:wrap'

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === WRAP) return { url: WRAP, shortCircuit: true }
    const r = next(specifier, context)
    if (r.url === UNBASIC) return { url: WRAP, shortCircuit: true }    // `?real` is what the wrapper itself imports
    return r
  },
  load(url, context, next) {
    if (url !== WRAP) return next(url, context)
    const sdk = pathToFileURL(createRequire(path.join(GRAF, 'package.json')).resolve('@bsv/sdk')).href
    const source = `
      import * as real from ${JSON.stringify(UNBASIC + '?real')}
      import { OP } from ${JSON.stringify(sdk)}
      import fs from 'node:fs'
      export * from ${JSON.stringify(UNBASIC + '?real')}
      const out = process.env.CORPUS_OUT
      const write = line => { if (out) fs.appendFileSync(out, JSON.stringify(line) + '\\n') }
      {
        const names = {}
        for (const [k, v] of Object.entries(OP)) if (typeof v === 'number' && !(v in names)) names[v] = k
        write({ names })
      }
      const hex = d => Buffer.from(d).toString('hex')
      const ch = cs => cs.map(c => c.data === undefined ? [c.op] : [c.op, hex(c.data)])
      const opt = o => {
        if (!o) return o
        const r = {}
        if (o.stack !== undefined) r.stack = o.stack
        if (o.idioms !== undefined) r.idioms = o.idioms.map(i => ({ ...i, chunks: ch(i.chunks) }))
        return r
      }
      function rec(fn, chunks, opts, run) {
        try {
          const r = run()
          write({ fn, chunks: ch(chunks), opts: opt(opts), out: r })
          return r
        } catch (e) {
          write({ fn, chunks: ch(chunks), opts: opt(opts), error: String(e && e.message || e) })
          throw e
        }
      }
      export function unbasic(chunks, opts) { return rec('unbasic', chunks, opts, () => real.unbasic(chunks, opts)) }
      export function unbasicListing(chunks, opts) {
        return rec('unbasicListing', chunks, opts, () => real.unbasicListing(chunks, opts))
      }
      export function readScriptNum(d) {
        const r = real.readScriptNum(d)
        write({ fn: 'readScriptNum', data: hex(d), out: Number.isFinite(r) ? r : String(r) })   // JSON has no Infinity
        return r
      }
    `
    return { format: 'module', source, shortCircuit: true }
  },
})
