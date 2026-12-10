// © 2026 sun-dive — Apache License 2.0.
// Records grafverse's BASIC 1.0 at work, as the reference basic-sv.mjs must match: every program grafverse's own tests
// compile, with its settings, and the bytes (or the error) the old compiler gave. grafverse is run, never edited: a
// Node hook hands every importer of its `mint/src/basic.ts` a thin wrapper that calls the real one and writes a line.
//
//   node --experimental-strip-types --no-warnings --import ./record.mjs <grafverse test>     (CORPUS_OUT=<file.jsonl>)
//
// The old compiler's chunks are turned into bytes by its own library, so the reference is wholly the old code's.
import { registerHooks, createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import path from 'node:path'

const GRAF = path.join(process.env.HOME, 'Documents/GitHub/grafverse/mint')
const BASIC = pathToFileURL(path.join(GRAF, 'src/basic.ts')).href
const WRAP = 'grafverse-basic-recorder:wrap'

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === WRAP) return { url: WRAP, shortCircuit: true }
    const r = next(specifier, context)
    if (r.url === BASIC) return { url: WRAP, shortCircuit: true }      // `?real` is what the wrapper itself imports
    return r
  },
  load(url, context, next) {
    if (url !== WRAP) return next(url, context)
    const sdk = pathToFileURL(createRequire(path.join(GRAF, 'package.json')).resolve('@bsv/sdk')).href
    const source = `
      import * as real from ${JSON.stringify(BASIC + '?real')}
      import { LockingScript } from ${JSON.stringify(sdk)}
      import fs from 'node:fs'
      export * from ${JSON.stringify(BASIC + '?real')}
      const out = process.env.CORPUS_OUT
      const hex = chunks => Buffer.from(new LockingScript(chunks).toBinary()).toString('hex')
      function rec(fn, src, env, run) {
        let line
        try {
          const r = run()
          const res = { stack: r.stack, ...(r.assigned ? { assigned: r.assigned } : {}), ...(r.unrolled !== undefined ? { unrolled: r.unrolled } : {}) }
          for (const k of ['ops', 'peel', 'body', 'rebuild']) if (Array.isArray(r[k])) res[k] = hex(r[k])
          if (r.layout) res.layout = r.layout
          line = { fn, src, env, out: res }
          if (out) fs.appendFileSync(out, JSON.stringify(line) + '\\n')
          return r
        } catch (e) {
          line = { fn, src, env, error: String(e && e.message || e) }
          if (out) fs.appendFileSync(out, JSON.stringify(line) + '\\n')
          throw e
        }
      }
      export function compileBasic(src, env) { return rec('compileBasic', src, env, () => real.compileBasic(src, env)) }
      export function compileState(src, env) { return rec('compileState', src, env, () => real.compileState(src, env)) }
    `
    return { format: 'module', source, shortCircuit: true }
  },
})
