// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// ★★★ THE ACID TEST. A REAL covenant (the lane, 212 lines of BASIC, the physics of a slot car), compiled ONCE and
// executed on THREE independent implementations:
//
//   · the SV set (server/interpreter-sv.php), on BSV-numbered bytes: graded by the BSV node's own tests and mainnet
//   · ours (tools/interpreter.mjs), on the same program transcoded to jetmora numbering
//   · the JavaScript reference, which is not a Script interpreter at all: its answers recorded from grafverse
//
// The lane, its constants and the reference's answers are grafverse's, recorded by tools/acid-record.mjs (since retired) into
// tools/acid-lane.json. The compiler is this repository's own, basic/basic-sv.mjs (1.0), and must give the bytes
// grafverse's compiler gave. Agreement across all three is evidence. Disagreement names which one is wrong.
// ⇒ doc §2b: H(source) · H(input) → H(output). Run anywhere, same answer.
//   node tools/acid.mjs
import fs from 'node:fs'
import { execFileSync } from 'node:child_process'
import { evaluate } from './interpreter.mjs'
import { serialize } from './serialize.mjs'
import { push } from './ops.mjs'
import { bsvToJetmora, jetmoraOnly } from './transcode.mjs'
import { stackHash } from './hash.mjs'
import { compileState } from '../basic/basic-sv.mjs'

const hex = b => Buffer.from(b).toString('hex')
const LANE = JSON.parse(fs.readFileSync(new URL('./acid-lane.json', import.meta.url), 'utf8'))

const toNum = n => {
  n = BigInt(n); if (n === 0n) return []
  const neg = n < 0n; let x = neg ? -n : n; const o = []
  while (x > 0n) { o.push(Number(x & 0xffn)); x >>= 8n }
  if (o[o.length-1] & 0x80) o.push(neg ? 0x80 : 0); else if (neg) o[o.length-1] |= 0x80
  return o
}
const fixed = (n, w) => {
  n = BigInt(n); const neg = n < 0n; let x = neg ? -n : n
  const o = new Array(w).fill(0)
  for (let i = 0; i < w && x > 0n; i++, x >>= 8n) o[i] = Number(x & 0xffn)
  if (neg) o[w - 1] |= 0x80
  return o
}

const HEADER = LANE.header, SUFFIX = LANE.suffix
const fieldOffset = HEADER.length + 1

// ⚠ 'scriptCode' is NOT declared in the stack. `compileState` accounts for it itself; naming it makes the compiler
//   believe the stack is one deeper than it is and every OP_PICK index comes out wrong.
//   ★ Both interpreters refused IDENTICALLY when it was — agreement on a failure is still agreement,
//   and that is how the harness bug was found rather than mistaken for a divergence.
const st = compileState(LANE.src, { fieldOffset, consts: LANE.consts, stack: LANE.stack })
const bsvOps = st.ops, jetOps = bsvToJetmora(bsvOps)
const bsvBytes = serialize(bsvOps), jetBytes = serialize(jetOps)
const renumbered = bsvOps.filter((c, i) => c.op !== jetOps[i].op).length
const layout = st.layout.map((f) => ({ name: f.name, width: f.width, ...(f.bytes ? { bytes: true } : {}) }))
const asGrafverse = hex(bsvBytes) === LANE.bytes && JSON.stringify(layout) === JSON.stringify(LANE.layout)

console.log('\nACID TEST — the lane covenant, three implementations\n')
console.log(`  source      ${LANE.src.split('\n').length} lines of BASIC, ${Object.keys(LANE.consts).length} constants (grafverse ${LANE.grafverse.slice(0, 7)})`)
console.log(`  compiled    ${bsvBytes.length} B · ${bsvOps.length} opcodes · ${st.layout.length} state fields, by basic/basic-sv.mjs: ` +
  (asGrafverse ? 'the bytes and layout grafverse\'s compiler gave' : '⚠ NOT the bytes or layout grafverse\'s compiler gave'))
console.log(`  transcoded  ${renumbered} opcodes renumbered · jetmora-only: ${[...new Set(jetmoraOnly(jetOps))].join(',')}`)
console.log(`  same length ${bsvBytes.length === jetBytes.length ? 'yes' : 'NO'}\n`)

const scriptCodeFor = v => {
  const out = [...HEADER]
  for (const f of st.layout) out.push(f.width, ...(f.bytes ? v[f.name] : fixed(v[f.name] ?? 0, f.width)))
  return [...out, ...SUFFIX]
}
/** Read a named field back out of a rebuilt scriptCode, using the compiler's own layout. */
function readField(sc, name) {
  let off = fieldOffset
  for (const f of st.layout) {
    if (f.name === name) {
      const b = sc.slice(off, off + f.width)
      let v = 0n
      for (let i = f.width - 1; i >= 0; i--) v = (v << 8n) | BigInt(i === f.width - 1 ? (b[i] & 0x7f) : b[i])
      return (b[f.width - 1] & 0x80) ? -v : v
    }
    off += 1 + f.width
  }
  throw new Error(`no field ${name}`)
}

/** Each case's pushes and the lock, as one script, run by the SV set in one PHP process: { ok, stack } or { ok, why }. */
function runBsv(scripts) {
  const php = `require $argv[1]; $out = [];
    foreach (json_decode(stream_get_contents(STDIN), true) as $h) {
      try { $out[] = ['ok' => true, 'stack' => array_map('bin2hex', (new InterpreterSV())->run(hex2bin($h)))]; }
      catch (Throwable $e) { $out[] = ['ok' => false, 'why' => $e->getMessage()]; } }
    echo json_encode($out);`
  return JSON.parse(execFileSync('php', ['-r', php, new URL('../server/interpreter-sv.php', import.meta.url).pathname],
    { input: JSON.stringify(scripts.map(hex)), maxBuffer: 1 << 28 }).toString())
}
const initials = LANE.cases.map(c =>
  [...LANE.inputs.map(n => toNum(/^th/.test(n) ? c.throttle : 0)), toNum(0), toNum(1), scriptCodeFor(c.fields)])
// ⚠ the real push encoder: the scriptCode is ~92 bytes and [len, ...data] is only valid below 76
const bsv = runBsv(initials.map(init => [...init.flatMap(d => d.length ? push(d) : [0x00]), ...bsvBytes]))

let pass = 0, fail = asGrafverse ? 0 : 1, refAgree = 0, refDiff = 0
for (const [k, c] of LANE.cases.entries()) {
  let mine
  try { mine = evaluate(jetBytes, { stack: initials[k] }) } catch (e) { mine = { ok: false, error: 'threw: ' + e.message } }
  const theirs = bsv[k].ok ? bsv[k].stack : null

  const mh = mine?.ok ? stackHash(mine.stack.map(hex)) : null
  const th2 = theirs ? stackHash(theirs) : null
  const bothRefused = !mine?.ok && !theirs
  const ok = (mh && th2 && mh === th2) || bothRefused

  let note = ''
  if (ok && bothRefused) note = 'both refused — agreement'
  else if (ok) {
    note = mh.slice(0, 16) + '…'
    const ref = c.reference
    if (ref.error) { refDiff++; note += `  ⚠ ref threw: ${ref.error}` }
    else {
      const rebuilt = mine.stack[mine.stack.length - 1]
      const gv = readField(rebuilt, 'v'), gs = readField(rebuilt, 'section')
      if (gv === BigInt(ref.v) && gs === BigInt(ref.section)) { refAgree++; note += '  ref ✓' }
      else { refDiff++; note += `  ⚠ ref: v ${gv} vs ${ref.v}, sec ${gs} vs ${ref.section}` }
    }
  }
  console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${c.state.padEnd(13)} ${c.trigger.padEnd(14)} ${note}`)
  if (!ok) {
    console.log(`        jet  ${mine?.ok ? `ok(${mine.stack.length} items, ${mine.ops} ops)` : 'refused: ' + mine?.error}`)
    console.log(`        bsv  ${theirs ? `ok(${theirs.length} items)` : 'refused: ' + bsv[k].why}`)
  }
  ok ? pass++ : fail++
}
console.log(`\n  ${pass} pass, ${fail} fail   ·   JS reference: ${refAgree} agree, ${refDiff} differ\n`)
if (fail || refDiff) process.exitCode = 1
