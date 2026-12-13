// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// Records what the acid test (tools/acid.mjs) takes from grafverse's lane, so the test itself runs on this
// repository's own code alone: the lane's BASIC, its inputs and constants, the bytes grafverse's compiler gives it,
// and the JavaScript reference's answer for each of the 15 cases. grafverse is run, never edited. Its modules load
// @bsv/sdk when imported; what is recorded here (text, numbers, and the reference's fixed-point physics) uses none of it.
//   node --experimental-strip-types tools/acid-record.mjs        (BASIC=<grafverse/mint>; writes tools/acid-lane.json)
import fs from 'node:fs'
import { execFileSync } from 'node:child_process'
import { serialize } from './serialize.mjs'

const MINT = process.env.BASIC ?? new URL('../../grafverse/mint', import.meta.url).pathname   // grafverse beside this repository
const L = await import(`${MINT}/src/betaLane.ts`)
const { compileState } = await import(`${MINT}/src/basic.ts`)
const commit = execFileSync('git', ['-C', MINT, 'rev-parse', 'HEAD']).toString().trim()
if (execFileSync('git', ['-C', MINT, 'status', '--short', 'src']).toString().trim()) throw new Error('grafverse\'s mint/src has changes: record from a commit')

// the frame around the state, as the acid test lays it: two bytes before the first field's push, three after
const header = [0x01, 0x50], suffix = [0x51, 0x52, 0x93]
const inputs = L.laneInputNames()
const consts = L.laneConsts(L.BETA_LANE_REGS, L.AURORA_FIG8)
const stack = [...inputs, 'spenderOutputs', 'newValue']
const st = compileState(L.LANE_SRC, { fieldOffset: header.length + 1, consts, stack })

// ⚠ v and t are FIXED POINT at S = 2^32: L.f gives them
const STATES = [
  ['crawl',        { v: L.f(0.2), section: 0, fuel: 40000, t: 0 }],
  ['cruising',     { v: L.f(0.9), section: 0, fuel: 40000, t: 3000 }],
  ['into a bend',  { v: L.f(0.6), section: 1, fuel: 30000, t: 9000 }],
  ['fast at bend', { v: L.f(1.5), section: 1, fuel: 30000, t: 9000 }],
  ['late race',    { v: L.f(0.8), section: 3, fuel: 500,   t: 60000, lap: 2 }],
]
const TRIGGERS = [['full throttle', 16], ['half throttle', 8], ['lifted', 0]]
const cases = []
for (const [state, partial] of STATES) for (const [trigger, throttle] of TRIGGERS) {
  const fields = { phase: 1, eng: 14, tyr: 10, dia: 10, lap: 0, ...partial, raceId: new Array(32).fill(9), driver: new Array(24).fill(3) }
  let reference
  try { const r = L.laneSection(fields, throttle, throttle); reference = { v: Number(r.v), section: Number(r.section) } }
  catch (e) { reference = { error: String(e.message).split('\n')[0] } }
  cases.push({ state, trigger, throttle, fields, reference })
}

const out = {
  about: 'What tools/acid.mjs takes from grafverse\'s lane (mint/src/betaLane.ts), recorded by tools/acid-record.mjs: grafverse run, never edited.',
  grafverse: commit,
  header, suffix, src: L.LANE_SRC, inputs, consts, stack,
  layout: st.layout.map((f) => ({ name: f.name, width: f.width, ...(f.bytes ? { bytes: true } : {}) })),
  bytes: Buffer.from(serialize(st.ops)).toString('hex'),
  cases,
}
fs.writeFileSync(new URL('./acid-lane.json', import.meta.url), JSON.stringify(out, null, 1) + '\n')
console.log(`recorded the lane from grafverse ${commit.slice(0, 7)}: ${out.bytes.length / 2} bytes, ${st.layout.length} state fields, ${cases.length} cases`)
