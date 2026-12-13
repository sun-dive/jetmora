// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// Nothing in this repository runs or loads @bsv/sdk, or grafverse's code, whose modules load it. Every tracked code
// file is read for an import, a require, a dynamic import or a script tag that reaches either; one found fails this.
// The frozen vectors made with the SDK are data, not code, and are not read here. Each pattern is first shown to
// catch a planted example of its form: a check that cannot hit proves nothing.
//   node tools/verify-no-sdk.mjs
import { readFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'

const ROOT = new URL('..', import.meta.url).pathname
const CODE = /\.(mjs|cjs|js|mts|ts|php|html|htm)$/
const REACH = String.raw`[^'"\`]*(bsv[/-]sdk|grafverse)`
const PATTERNS = [
  ['an import from it', new RegExp(String.raw`\bfrom\s*['"\`]${REACH}`)],
  ['a dynamic import of it', new RegExp(String.raw`\bimport\s*\(\s*['"\`]${REACH}`)],
  ['a require of it', new RegExp(String.raw`\brequire(_once)?\s*\(?\s*['"\`]${REACH}`)],
  ['a script tag for it', /<script[^>]*src\s*=\s*['"][^'"]*bsv[/-]sdk/],
  ['a dynamic import from a path to grafverse or the SDK', /\bimport\s*\(\s*`\$\{(MINT|GRAF|SDK)\}/],
  ['the BSV_SDK setting', /\bBSV_SDK\b/],
]
const PLANTED = [
  "import { Hash } from '@bsv/sdk'", "await import('../../grafverse/mint/node_modules/@bsv/sdk/dist/esm/mod.js')",
  "const x = require('@bsv/sdk')", '<script src="https://unpkg.com/@bsv/sdk@1.0.0/dist/sdk.js"></script>',
  'const L = await import(`${MINT}/src/betaLane.ts`)', 'const SDK = process.env.BSV_SDK',
]
let pass = 0, fail = 0
const bad = []
for (const [i, [what, re]] of PATTERNS.entries()) {
  if (re.test(PLANTED[i])) pass++; else { fail++; bad.push(`the check for ${what} misses its planted example`) }
}

// a line that is a comment is prose ("nothing was copied from `@bsv/sdk`"), not code
const comment = (line) => /^\s*(\/\/|\/\*|\*|#)/.test(line)
// this file's own patterns and planted examples are the one place the names stand in code
const SELF = 'tools/verify-no-sdk.mjs'
const files = execFileSync('git', ['-C', ROOT, 'ls-files'], { encoding: 'utf8' }).split('\n').filter((f) => CODE.test(f) && f !== SELF)
for (const f of files) {
  const lines = readFileSync(ROOT + f, 'utf8').split('\n')
  lines.forEach((line, k) => {
    if (comment(line)) return
    for (const [what, re] of PATTERNS) if (re.test(line)) { fail++; bad.push(`${f}:${k + 1}: ${what}: ${line.trim().slice(0, 100)}`) }
  })
}
if (!bad.length) pass++
for (const b of bad.slice(0, 20)) console.log('  ✗ ' + b)
console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [${files.length} code files: none loads @bsv/sdk or grafverse's code]`)
process.exitCode = fail === 0 ? 0 : 1
