// © 2026 sun-dive — Apache License 2.0.
// basic-sv-1.5-beta.mjs (1.5 beta) against basic-sv-1.4-beta.mjs (1.4 beta).
//   node basic/test/basic-sv-1.5-beta.mjs
//
//   1.4 beta's test  test/basic-sv-1.4-beta.mjs run whole with 1.5 beta and its reader in 1.4 beta's place, each of
//                    its compileCovenant and compileBasic calls given to 1.4 beta too: every check it makes passes, as
//                    many as it makes on 1.4 beta, and every program gives 1.4 beta's bytes and stack model, or the same
//                    refusal in the same words
//   the words        covenants that use LOCKTIME, NOT FINAL and THIS … HOLDING, one beside NOT BEFORE: each read back
//                    with the words and compiled again to its bytes; on BSV mainnet, spent as they should be and in ways
//                    they refuse, judged by both judges (tools/spend-sv.mjs, and basic/test/spend-sv.php under php -n):
//                    the lock time recorded as it is, one off by a second either way, past 2^31, a block height, a final
//                    sequence, LOCKTIME without NOT FINAL; an output holding the sats stated, the spent output's, one more
//   refusals         LOCKTIME and NOT FINAL in a thread's covenant, LOCKTIME assigned, a field or INPUT named LOCKTIME:
//                    each refused in its words; THIS … HOLDING in a thread's covenant compiled, read back and compiled
//                    again to its bytes; a value named holding on the line after a THIS, 1.4 beta's bytes
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { createHash, generateKeyPairSync, sign as nodeSign } from 'node:crypto'
import * as v15 from '../basic-sv-1.5-beta.mjs'
import * as v14 from '../basic-sv-1.4-beta.mjs'
import * as reader from '../unbasic-sv-1.5-beta.mjs'
import { verifySpend, bip143Preimage, serializeTx } from '../../tools/spend-sv.mjs'
import { jfCrypto } from '../../tools/jf-crypto.mjs'

const SPEND_PHP = new URL('./spend-sv.php', import.meta.url).pathname
let pass = 0, fail = 0
const bad = []
const check = (ok, what) => { if (ok) pass++; else { fail++; bad.push(what) } }
const hex = (b) => Buffer.from(b).toString('hex')
const sha256 = (b) => createHash('sha256').update(Buffer.from(b)).digest()
const sha256d = (b) => [...sha256(sha256(b))]

check(v15.BASIC_SV_VERSION === '1.5 beta', 'the version is 1.5 beta')
check(JSON.stringify(v15.OP) === JSON.stringify(v14.OP), 'the opcode table is not 1.4 beta\'s')

// ── 1.4 beta's own test, on 1.5 beta: each of its compiles given to 1.4 beta too ─────────────────────────────────────
const TEST14 = new URL('./basic-sv-1.4-beta.mjs', import.meta.url)
const at = (rel) => new URL(rel, TEST14).href
const rep = (s, from, to, n = 1) => {
  const found = s.split(from).length - 1
  if (found !== n) throw new Error(`1.4 beta's test is not as this test knows it: wanted ${n} of ${JSON.stringify(from.slice(0, 60))}, found ${found}`)
  return s.split(from).join(to)
}
const TWIN = `import * as __v15 from '${at('../basic-sv-1.5-beta.mjs')}'
import * as __v14 from '${at('../basic-sv-1.4-beta.mjs')}'
const __twins = { same: 0, differ: [] }
const __bytes = (r) => Buffer.from(r.script ?? __v14.toBytes(r.ops)).toString('hex')
const __twin = (fn) => (src, env) => {
  let a, b, ea, eb
  try { a = __v15[fn](src, env) } catch (e) { ea = e }
  try { b = __v14[fn](src, env) } catch (e) { eb = e }
  const alike = ea || eb ? !!ea && !!eb && ea.message === eb.message
    : __bytes(a) === __bytes(b) && JSON.stringify(a.stack ?? null) === JSON.stringify(b.stack ?? null)
      && JSON.stringify(a.assigned ?? null) === JSON.stringify(b.assigned ?? null)
  if (alike) __twins.same++; else __twins.differ.push(fn + ' ' + JSON.stringify(String(src).slice(0, 70)))
  if (ea) throw ea
  return a
}
const v14 = { ...__v15, compileCovenant: __twin('compileCovenant'), compileBasic: __twin('compileBasic') }
process.on('exit', () => console.log('TWINS ' + JSON.stringify({ same: __twins.same, differ: __twins.differ.length, first: __twins.differ.slice(0, 3) })))
`
let t = fs.readFileSync(TEST14, 'utf8')
t = rep(t, "import * as v14 from '../basic-sv-1.4-beta.mjs'\n", TWIN)
t = rep(t, "from '../unbasic-sv-1.4-beta.mjs'", `from '${at('../unbasic-sv-1.5-beta.mjs')}'`)
t = t.replace(/from '(\.\.?\/[^']+)'/g, (_, rel) => `from '${at(rel)}'`)
t = rep(t, 'import.meta.url', `'${TEST14.href}'`, 3)
t = rep(t, "check(v14.BASIC_SV_VERSION === '1.4 beta', 'the version is 1.4 beta')", "check(v14.BASIC_SV_VERSION === '1.5 beta', 'the version is 1.5 beta')")
const run = (file) => {
  try { return { out: execFileSync(process.execPath, [file], { maxBuffer: 1 << 26 }).toString(), code: 0 } }
  catch (e) { return { out: String(e.stdout ?? ''), code: e.status ?? 1 } }
}
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-sv-1.5-'))
let on15, on14
try {
  fs.writeFileSync(path.join(dir, 'basic-sv-1.4-beta-test-on-1.5.mjs'), t)
  on15 = run(path.join(dir, 'basic-sv-1.4-beta-test-on-1.5.mjs'))
} finally { fs.rmSync(dir, { recursive: true, force: true }) }
on14 = run(TEST14.pathname)
const tally = (r) => r.out.match(/(\d+) passed, (\d+) failed/)
const t15 = tally(on15), t14 = tally(on14)
check(on15.code === 0 && t15?.[2] === '0', `1.4 beta's test on 1.5 beta: ${t15?.[0] ?? 'no result'}${on15.code ? `, exit ${on15.code}` : ''}` +
  on15.out.split('\n').filter(l => l.includes('✗')).slice(0, 5).map(l => '\n' + l).join(''))
check(t14 && t15 && t15[1] === t14[1], `1.4 beta's test makes ${t15?.[1]} checks on 1.5 beta and ${t14?.[1]} on 1.4 beta`)
const twins = JSON.parse(on15.out.match(/^TWINS (.*)$/m)?.[1] ?? 'null')
check(twins !== null && twins.differ === 0 && twins.same > 0, `1.4 beta's test's programs: ${twins
  ? `${twins.differ} of ${twins.same + twins.differ} other than 1.4 beta's bytes or refusal: ${twins.first.join('; ')}` : 'not counted'}`)

// ── the words: covenants that use them, read back, and spent on BSV mainnet ──────────────────────────────────────────
const keyPair = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' })
  const s = publicKey.export({ format: 'der', type: 'spki' }), p = s.subarray(s.length - 65)
  return { priv: privateKey, pub: [p[64] & 1 ? 3 : 2, ...p.subarray(1, 33)] }
}
const HOLDER = keyPair(), STRANGER = keyPair()
const CLOCK = 'DIM at%5\nNOT FINAL\nVERIFY LOCKTIME >= at + 600\nOUTPUT 0 = THIS WITH at = LOCKTIME\n'
const COUNTER = 'DIM n%2\nOUTPUT 0 = THIS WITH n = n + 1 HOLDING n + 1\n'
const FIXED = 'DIM k$33\nSIGNED BY k\nOUTPUT 0 = THIS HOLDING 1000\n'
const FINALITY = 'DIM k$33\nNOT FINAL\nOUTPUT 0 = THIS\n'
const UNHELD = 'DIM at%5\nOUTPUT 0 = THIS WITH at = LOCKTIME\n'
const BESIDE = `DIM at%5, n%2
INPUT spend%1
IF spend = 1 THEN
  NOT BEFORE at + 600
  OUTPUT 0 = THIS WITH at = at + 600
ELSE
  NOT FINAL
  VERIFY LOCKTIME >= at + 60
  OUTPUT 0 = THIS WITH at = LOCKTIME, n = n + 1 HOLDING n + 1
END IF
`
const T0 = 1_800_000_000
const K = { k: HOLDER.pub }

// each read back with its words, then compiled again to its bytes
const READINGS = [
  ['CLOCK', CLOCK, { at: T0 }, { fields: ['at'] }, /^DIM at%5\nNOT FINAL\nVERIFY LOCKTIME >= at \+ 600\nOUTPUT 0 = THIS WITH at = LOCKTIME\n$/],
  ['COUNTER', COUNTER, { n: 5 }, { fields: ['n'] }, /^DIM n%2\nOUTPUT 0 = THIS WITH n = n \+ 1 HOLDING n \+ 1\n$/],
  ['FIXED', FIXED, K, { fields: ['k'] }, /^DIM k\$33\nSIGNED BY k\nOUTPUT 0 = THIS HOLDING 1000\n$/],
  ['FINALITY', FINALITY, K, { fields: ['k'] }, /^DIM k\$33\nNOT FINAL\nOUTPUT 0 = THIS\n$/],
  ['UNHELD', UNHELD, { at: T0 }, { fields: ['at'] }, /^DIM at%5\nOUTPUT 0 = THIS WITH at = LOCKTIME\n$/],
  ['BESIDE', BESIDE, { at: T0, n: 2 }, { fields: ['at', 'n'], inputs: ['spend'] }, /NOT BEFORE at \+ 600\n[\s\S]*NOT FINAL\n[\s\S]*HOLDING n \+ 1\n/],
]
let readBack = 0
for (const [name, src, state, names, want] of READINGS) {
  const bytes = v15.compileCovenant(src, { state }).script, r = reader.readCovenant(bytes, names)
  let again
  try { again = r.text != null && hex(v15.compileCovenant(r.text, { state }).script) === hex(bytes) } catch (e) { again = e.message }
  const right = r.text != null && want.test(r.text) && again === true
  check(right, `${name}: read back as ${JSON.stringify(r.text ?? r.why)}, compiled again: ${again}`)
  if (right) readBack++
}

// spent on BSV mainnet: each output's state is the covenant compiled with it, as a wallet writes it
const PREV = Uint8Array.from(sha256('the transaction the covenant sits in'))
const FUNDING = Uint8Array.from(sha256('a funding transaction'))
const THIS = (src, state, value) => ({ value: BigInt(value), script: Uint8Array.from(v15.compileCovenant(src, { state }).script) })
/** A spend, its funding input's nSequence counted down until the covenant input's digest fits. */
function spendOf(o) {
  const amount = BigInt(o.amount ?? 1)
  const cov = v15.compileCovenant(o.src, { state: o.state }), lock = Uint8Array.from(cov.script)
  const tx = { version: 2, locktime: o.locktime ?? 0, outputs: o.outs,
    inputs: [{ txid: PREV, vout: 0, script: new Uint8Array(0), sequence: o.sequence ?? 0xfffffffe },
      { txid: FUNDING, vout: 1, script: new Uint8Array(0), sequence: 0xffffffff }] }
  for (let tries = 1; !v15.digestFits(sha256d(bip143Preimage(tx, 0, lock, amount, 0x41))); tries++) {
    if (tries === 1000) throw new Error(`${o.what}: no digest that fits in 1,000 tries`)
    tx.inputs[1].sequence--
  }
  const pre = bip143Preimage(tx, 0, lock, amount, 0x41)
  const sig = o.signer ? [...nodeSign('sha256', sha256(pre), o.signer.priv), 0x41] : []
  const unlocking = Uint8Array.from(v15.toBytes(v15.covenantUnlock(cov, { sig, inputs: o.inputs ?? {}, spenderOutputs: [], preimage: [...pre] })))
  tx.inputs[0].script = unlocking
  return { tx, lock, unlocking, amount }
}
const clock = (o) => ({ src: CLOCK, state: { at: T0 }, ...o })
const counter = (o) => ({ src: COUNTER, state: { n: 5 }, amount: 5, ...o })
const fixed = (o) => ({ src: FIXED, state: K, signer: HOLDER, ...o })
const finality = (o) => ({ src: FINALITY, state: K, outs: [THIS(FINALITY, K, 1)], ...o })
const beside = (o) => ({ src: BESIDE, state: { at: T0, n: 2 }, ...o })
const SPENDS = [
  ['CLOCK: lock time at + 600, recorded', true, clock({ locktime: T0 + 600, outs: [THIS(CLOCK, { at: T0 + 600 }, 1)] })],
  ['CLOCK: a later lock time, recorded', true, clock({ locktime: T0 + 9999, outs: [THIS(CLOCK, { at: T0 + 9999 }, 1)] })],
  ['CLOCK: a lock time one short', false, clock({ locktime: T0 + 599, outs: [THIS(CLOCK, { at: T0 + 599 }, 1)] })],
  ['CLOCK: one more recorded than its lock time', false, clock({ locktime: T0 + 600, outs: [THIS(CLOCK, { at: T0 + 601 }, 1)] })],
  ['CLOCK: one less recorded than its lock time', false, clock({ locktime: T0 + 700, outs: [THIS(CLOCK, { at: T0 + 699 }, 1)] })],
  ['CLOCK: a final sequence', false, clock({ locktime: T0 + 600, sequence: 0xffffffff, outs: [THIS(CLOCK, { at: T0 + 600 }, 1)] })],
  ['CLOCK: a block height for its lock time', false, clock({ locktime: 900_000, outs: [THIS(CLOCK, { at: 900_000 }, 1)] })],
  ['CLOCK: a lock time past 2^31, recorded', true, clock({ state: { at: 2_200_000_000 }, locktime: 2_200_000_600, outs: [THIS(CLOCK, { at: 2_200_000_600 }, 1)] })],
  ['COUNTER: n + 1, holding n + 1', true, counter({ outs: [THIS(COUNTER, { n: 6 }, 6)] })],
  ['COUNTER: holding the spent output\'s 5', false, counter({ outs: [THIS(COUNTER, { n: 6 }, 5)] })],
  ['COUNTER: holding one more', false, counter({ outs: [THIS(COUNTER, { n: 6 }, 7)] })],
  ['COUNTER: n kept', false, counter({ outs: [THIS(COUNTER, { n: 5 }, 6)] })],
  ['FIXED: holding 1000', true, fixed({ outs: [THIS(FIXED, K, 1000)] })],
  ['FIXED: holding 999', false, fixed({ outs: [THIS(FIXED, K, 999)] })],
  ['FIXED: holding the spent output\'s 1', false, fixed({ outs: [THIS(FIXED, K, 1)] })],
  ['FIXED: signed by a stranger', false, fixed({ signer: STRANGER, outs: [THIS(FIXED, K, 1000)] })],
  ['FINALITY: a sequence not final', true, finality({})],
  ['FINALITY: sequence 0', true, finality({ sequence: 0 })],
  ['FINALITY: a final sequence', false, finality({ sequence: 0xffffffff })],
  ['UNHELD: LOCKTIME without NOT FINAL, a final sequence: any lock time taken', true,
    { src: UNHELD, state: { at: T0 }, sequence: 0xffffffff, locktime: 4_000_000_000, outs: [THIS(UNHELD, { at: 4_000_000_000 }, 1)] }],
  ['BESIDE: NOT BEFORE at + 600', true, beside({ inputs: { spend: 1 }, locktime: T0 + 600, outs: [THIS(BESIDE, { at: T0 + 600, n: 2 }, 1)] })],
  ['BESIDE: NOT BEFORE, a lock time one short', false, beside({ inputs: { spend: 1 }, locktime: T0 + 599, outs: [THIS(BESIDE, { at: T0 + 600, n: 2 }, 1)] })],
  ['BESIDE: LOCKTIME recorded, holding n + 1', true, beside({ inputs: { spend: 2 }, locktime: T0 + 60, outs: [THIS(BESIDE, { at: T0 + 60, n: 3 }, 3)] })],
  ['BESIDE: LOCKTIME recorded, holding the spent output\'s', false, beside({ inputs: { spend: 2 }, locktime: T0 + 60, outs: [THIS(BESIDE, { at: T0 + 60, n: 3 }, 1)] })],
  ['BESIDE: LOCKTIME, a final sequence', false, beside({ inputs: { spend: 2 }, locktime: T0 + 60, sequence: 0xffffffff, outs: [THIS(BESIDE, { at: T0 + 60, n: 3 }, 3)] })],
]
const built = SPENDS.map(([what, want, o]) => ({ what, want, ...spendOf({ what, ...o }) }))
const php = JSON.parse(execFileSync('php', ['-n', SPEND_PHP, 'judge'], { maxBuffer: 1 << 26,
  input: JSON.stringify(built.map(b => ({ tx: hex(serializeTx(b.tx)), input: 0, lock: hex(b.lock), amount: Number(b.amount), unlock: hex(b.unlocking) }))) }).toString())
let spendsRight = 0
for (const [k, b] of built.entries()) {
  const js = await verifySpend({ unlocking: b.unlocking, lock: b.lock, tx: b.tx, input: 0, amount: b.amount, crypto: jfCrypto })
  const right = js.valid === b.want && php[k].ok === b.want
  check(right, `${b.what}: JavaScript ${js.valid ? 'valid' : `refused (${js.error})`}, PHP ${php[k].ok ? 'valid' : `refused (${php[k].error})`}, wanted ${b.want ? 'valid' : 'refused'}`)
  if (right) spendsRight++
}

// ── refusals, and THIS … HOLDING on a thread ─────────────────────────────────────────────────────────────────────────
const REFUSED = [
  ['LOCKTIME in a thread\'s covenant', 'VERSION SV 1\nDIM at%5\nOUTPUT 0 = THIS WITH at = LOCKTIME\n', { at: T0 }, /^BASIC: LOCKTIME: a tick's lock time is 0/],
  ['NOT FINAL in a thread\'s covenant', 'VERSION SV 1\nDIM k$33\nNOT FINAL\nOUTPUT 0 = THIS\n', K, /^BASIC: NOT FINAL: a tick's sequence is its index/],
  ['LOCKTIME assigned', 'DIM at%5\nLOCKTIME = 5\nOUTPUT 0 = THIS WITH at = LOCKTIME\n', { at: T0 }, /^BASIC: LOCKTIME is the covenant's own, and cannot be assigned/],
  ['a field named LOCKTIME', 'DIM LOCKTIME%5\nOUTPUT 0 = THIS\n', { LOCKTIME: T0 }, /^BASIC: LOCKTIME is the covenant's own/],
  ['an INPUT named LOCKTIME', 'DIM at%5\nINPUT LOCKTIME%5\nOUTPUT 0 = THIS\n', { at: T0 }, /^BASIC: LOCKTIME is the covenant's own/],
]
let refused = 0
for (const [what, src, state, want] of REFUSED) {
  let e = null
  try { v15.compileCovenant(src, { state }) } catch (x) { e = x.message }
  check(e !== null && want.test(e), `${what}: ${e ?? 'compiled'}`)
  if (e !== null && want.test(e)) refused++
}
{
  const src = 'VERSION SV 1\n' + COUNTER, bytes = v15.compileCovenant(src, { state: { n: 5 } }).script
  const r = reader.readCovenant(bytes, { fields: ['n'] })
  let again
  try { again = r.text != null && hex(v15.compileCovenant(r.text, { state: { n: 5 } }).script) === hex(bytes) } catch (e) { again = e.message }
  check(r.text === 'VERSION SV 1\n' + COUNTER && again === true, `HOLDING in a thread's covenant: read back as ${JSON.stringify(r.text ?? r.why)}, compiled again: ${again}`)
}
{
  const src = 'DIM n%2\nOUTPUT 0 = THIS WITH n = 1\nholding = n + 2\nVERIFY holding > 2\n'
  const a = hex(v15.compileCovenant(src, { state: { n: 1 } }).script), b = hex(v14.compileCovenant(src, { state: { n: 1 } }).script)
  check(a === b, 'a value named holding on the line after a THIS: not 1.4 beta\'s bytes')
}

for (const b of bad) console.log('  ✗ ' + b)
console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [basic-sv 1.5 beta: 1.4 beta's test on it ${t15?.[1] ?? '?'} passed of ` +
  `${t14?.[1] ?? '?'}, its ${twins ? twins.same + twins.differ : '?'} compiles 1.4 beta's bytes or refusals ${twins?.differ === 0 ? 'every one' : 'NOT every one'}; ` +
  `${readBack} of ${READINGS.length} covenants with the words read back and compiled again to their bytes; ${spendsRight} of ${SPENDS.length} mainnet ` +
  `spends judged as they should be by both judges; ${refused} of ${REFUSED.length} refusals in their words; THIS … HOLDING on a thread]`)
process.exitCode = fail === 0 ? 0 : 1
