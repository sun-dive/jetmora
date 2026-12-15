// © 2026 sun-dive — Apache License 2.0.
// basic-sv-1.3-beta.mjs (1.3 beta) against basic-sv-1.2-beta.mjs (1.2 beta), and for a jetmora thread.
//   node basic/test/basic-sv-1.3-beta.mjs
//
//   mainnet   every program in the corpus (grafverse-corpus, grafverse's BASIC 1.0 at work) and the covenants 1.2
//             beta's test compiles: 1.2 beta's bytes and stack model, or the same refusal in the same words
//   thread    the same programs with VERSION SV 1 first: the declaration, D1 01 00 53 56, then 1.2 beta's bytes. The
//             test covenant's ticks, built by tools/thread.mjs's tick and judged by both services' judges, the
//             JavaScript one and CovenantThread::judge (tools/judge-run.php): replicate, transfer and ready, each as
//             it should be and each wrong in a way that matters on a thread (a PAY to a mainnet lock, BSV's type byte
//             0x41, a tick index one short), and the largest tick index
//   reading   a thread's covenants read back with VERSION SV 1 and their words, and compile again to their bytes; a
//             mainnet covenant reads as 1.2 beta reads it
//   refused   VERSION anything but SV 1, said late or badly, and in compileState; no compiled script holds a NOP
import fs from 'node:fs'
import zlib from 'node:zlib'
import { execFileSync } from 'node:child_process'
import { createHash, generateKeyPairSync, sign as nodeSign } from 'node:crypto'
import * as v13 from '../basic-sv-1.3-beta.mjs'
import * as v12 from '../basic-sv-1.2-beta.mjs'
import * as reader from '../unbasic-sv-1.3-beta.mjs'
import * as reader12 from '../unbasic-sv-1.2-beta.mjs'
import { tick, judge } from '../../tools/thread.mjs'
import { versionBuild } from '../../tools/dispatch.mjs'
import { parseEntry } from '../../tools/entry.mjs'

const here = new URL('.', import.meta.url).pathname
const JUDGE_RUN = new URL('../../tools/judge-run.php', import.meta.url).pathname
let pass = 0, fail = 0
const bad = []
const check = (ok, what) => { if (ok) pass++; else { fail++; bad.push(what) } }
const hex = (b) => Buffer.from(b).toString('hex')
const sha256 = (b) => createHash('sha256').update(Buffer.from(b)).digest()
const DECL = 'd101005356'
const NOPS = [0xb0, 0xb1, 0xb2, 0xb8, 0xb9]
let nopsWritten = 0
/** The opcodes a script runs, its pushes stepped over; a NOP among them is counted */
const noNop = (b) => {
  for (let i = 0; i < b.length;) {
    const c = b[i++]
    if (c >= 1 && c <= 75) { i += c; continue }
    if (c >= 0x4c && c <= 0x4e) { const w = c === 0x4c ? 1 : c === 0x4d ? 2 : 4; let n = 0; for (let k = w - 1; k >= 0; k--) n = n * 256 + b[i + k]; i += w + n; continue }
    if (NOPS.includes(c)) { nopsWritten++; return }
  }
}

check(v13.BASIC_SV_VERSION === '1.3 beta', 'the version is 1.3 beta')
check(JSON.stringify(v13.OP) === JSON.stringify(v12.OP), 'the opcode table is not 1.2 beta\'s')
check(hex(v13.SV1_DECLARATION) === DECL && v13.THREAD_SCOPE === 0x01 && v13.COVENANT_SCOPE === 0x41,
  'the declaration is D1 01 00 53 56, a thread\'s type byte 0x01, BSV\'s 0x41')

// ── the corpus: mainnet as 1.2 beta compiles it; with VERSION SV 1, the declaration and the same bytes ──────────────
const doc = JSON.parse(zlib.gunzipSync(fs.readFileSync(here + 'grafverse-corpus/corpus.json.gz')))
let calls = 0, mainnetSame = 0, threadSame = 0, refusedSame = 0
const compiled = (m, fn, src, env) => { try { return { r: m[fn](src, env) } } catch (e) { return { err: e.message } } }
for (const [i, c] of doc.calls.entries()) {
  calls++
  const id = `#${i} ${c.fn} ${JSON.stringify(c.src.slice(0, 50))}`
  const a = compiled(v12, c.fn, c.src, c.env), b = compiled(v13, c.fn, c.src, c.env)
  if (a.err !== undefined) { check(b.err === a.err, `${id}: 1.2 beta refuses it (${a.err.slice(0, 60)}), 1.3 beta: ${b.err ?? 'compiles it'}`); if (b.err === a.err) refusedSame++; continue }
  if (b.err !== undefined) { check(false, `${id}: 1.3 beta refuses it: ${b.err.slice(0, 100)}`); continue }
  const ba = hex(v12.toBytes(a.r.ops)), bb = hex(v13.toBytes(b.r.ops))
  const sameModel = JSON.stringify(a.r.stack) === JSON.stringify(b.r.stack) && JSON.stringify(a.r.assigned) === JSON.stringify(b.r.assigned)
  check(ba === bb && sameModel, `${id}: other bytes or another stack model than 1.2 beta's`)
  if (ba === bb && sameModel) mainnetSame++
  noNop(v13.toBytes(b.r.ops))
  if (c.fn !== 'compileBasic') continue
  const t = compiled(v13, 'compileBasic', 'VERSION SV 1\n' + c.src, c.env)
  const tb = t.r ? hex(v13.toBytes(t.r.ops)) : null
  check(tb === DECL + ba && t.r.target === 'thread' && JSON.stringify(t.r.stack) === JSON.stringify(a.r.stack),
    `${id}: with VERSION SV 1, not the declaration and 1.2 beta's bytes: ${t.err ?? tb?.slice(0, 40)}`)
  if (tb === DECL + ba) threadSame++
}

// ── the covenants 1.2 beta's test compiles, mainnet ───────────────────────────────────────────────────────────────
const SRC = `DIM phase%1, holder$33, owner$33, fee%4, reward%4, born$32, ready%5
INPUT spend%1, newHolder$33
birth = born
IF SAMEBYTES(born, NUM2BIN(0, 32)) THEN birth = TXID
IF spend = 1 THEN
  OUTPUT 0 = THIS WITH born = birth
  OUTPUT 1 = THIS WITH holder = newHolder, born = NUM2BIN(0, 32)
  OUTPUT 2 = PAY fee TO owner
  OUTPUT 3 = PAY reward TO holder
ELSE
  SIGNED BY holder
  IF spend = 2 THEN
    OUTPUT 0 = THIS WITH holder = newHolder, born = birth
  ELSE
    NOT BEFORE ready
    OUTPUT 0 = THIS WITH phase = 2, born = birth
  END IF
END IF
`
const keyPair = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' })
  const s = publicKey.export({ format: 'der', type: 'spki' }), p = s.subarray(s.length - 65)
  return { priv: privateKey, pub: [p[64] & 1 ? 3 : 2, ...p.subarray(1, 33)] }
}
const HOLDER = keyPair(), OWNER = keyPair(), NEW = keyPair(), STRANGER = keyPair()
const ZERO32 = new Array(32).fill(0)
const base = { phase: 1, holder: HOLDER.pub, owner: OWNER.pub, fee: 500, reward: 200, born: ZERO32, ready: 5 }
const NAMES = { fields: ['phase', 'holder', 'owner', 'fee', 'reward', 'born', 'ready'], inputs: ['spend', 'newHolder'] }
const ROUND = [
  [SRC, base, NAMES],
  ['DIM k$33\nINPUT x$\nOUTPUT 0 = THIS WITH k = x\n', { k: Array(33).fill(2) }, { fields: ['k'], inputs: ['x'] }],
  ['DIM k$33, n%4\nINPUT x$33\nSIGNED BY k\nOUTPUT 0 = PAY n TO x\nOUTPUT 1 = THIS WITH k = x\n', { k: Array(33).fill(2), n: 9 }, { fields: ['k', 'n'], inputs: ['x'] }],
  ['DIM at%5\nNOT BEFORE at + 600\nOUTPUT 0 = THIS WITH at = at + 600\n', { at: 1_800_000_000 }, { fields: ['at'] }],
  ['DIM n%2\nINPUT a%1\nIF a = 1 THEN\n  OUTPUT 0 = THIS WITH n = 1\nELSE IF a = 2 THEN\n  OUTPUT 0 = THIS WITH n = 2\nELSE\n  OUTPUT 0 = THIS WITH n = 3\nEND IF\n', { n: 0 }, { fields: ['n'], inputs: ['a'] }],
  ['DIM b$32\nOUTPUT 0 = THIS WITH b = TXID\nOUTPUT 1 = THIS\n', { b: Array(32).fill(0) }, { fields: ['b'] }],
]
for (const [src, state, names] of ROUND) {
  const id = JSON.stringify(src.slice(0, 40))
  const b13 = v13.compileCovenant(src, { state }).script, b12 = v12.compileCovenant(src, { state }).script
  check(hex(b13) === hex(b12), `${id}: the mainnet covenant's bytes are not 1.2 beta's`)
  check(reader.readCovenant(b13, names).text === reader12.readCovenant(b12, names).text, `${id}: read otherwise than 1.2 beta reads it`)
  noNop(b13)
}

// ── a thread's covenant: its ticks, judged by both judges ─────────────────────────────────────────────────────────
const TSRC = 'VERSION SV 1\n' + SRC
const SV1 = versionBuild('SV', 1)
const GENESIS = [...sha256('a thread whose genesis is the covenant')]
const lockOf = (state) => Uint8Array.from(v13.compileCovenant(TSRC, { state }).script)
const COV = v13.compileCovenant(TSRC, { state: base }), LOCK = Uint8Array.from(COV.script)
const hash160 = (b) => [...createHash('ripemd160').update(sha256(b)).digest()]
/** An SV pay-to-key-hash lock, as PAY writes it on a thread; and the mainnet one, without the declaration */
const svPay = (pub) => Uint8Array.from([0xd1, 0x01, 0x00, 0x53, 0x56, 0x76, 0xa9, 0x14, ...hash160(pub), 0x88, 0xac])
const mainnetPay = (pub) => Uint8Array.from([0x76, 0xa9, 0x14, ...hash160(pub), 0x88, 0xac])
const u64 = (v) => { const o = []; let x = BigInt(v); for (let k = 0; k < 8; k++) { o.push(Number(x & 0xffn)); x >>= 8n } return o }
const outBytes = (o) => [...u64(o.value), o.locking.length, ...o.locking]
/** A tick's signature: node signs SHA-256 of what it is given, so given SHA-256 of the preimage it signs HASH256 of it */
const signOver = (pre, k, type = 0x01) => [...nodeSign('sha256', sha256(pre), k.priv), type]

const rep = (o = {}) => [
  { value: 0n, locking: lockOf({ ...base, born: GENESIS }) },
  { value: 0n, locking: lockOf({ ...base, holder: o.holder ?? NEW.pub, born: ZERO32 }) },
  { value: BigInt(o.fee ?? 500), locking: (o.pay ?? svPay)(OWNER.pub) },
  { value: 200n, locking: svPay(HOLDER.pub) },
]
const xfer = () => [{ value: 0n, locking: lockOf({ ...base, holder: NEW.pub, born: GENESIS }) }]
const ready = () => [{ value: 0n, locking: lockOf({ ...base, phase: 2, born: GENESIS }) }]
const TICKS = [
  ['replicate', true, { spend: 1, outs: rep() }],
  ['replicate, the owner\'s fee one short', false, { spend: 1, outs: rep({ fee: 499 }) }],
  ['replicate, the fee paid to a mainnet pay-to-key-hash lock, which no thread\'s judge can judge', false, { spend: 1, outs: rep({ pay: mainnetPay }) }],
  ['replicate, the copy for someone else', false, { spend: 1, outs: rep({ holder: OWNER.pub }) }],
  ['replicate, an output of the spender\'s own after them', true, { spend: 1, outs: rep(), spender: [{ value: 7n, locking: svPay(HOLDER.pub) }] }],
  ['transfer, signed by the holder, type byte 0x01', true, { spend: 2, outs: xfer(), signer: HOLDER }],
  ['transfer, signed with BSV\'s type byte, 0x41', false, { spend: 2, outs: xfer(), signer: HOLDER, type: 0x41 }],
  ['transfer, signed by a stranger', false, { spend: 2, outs: xfer(), signer: STRANGER }],
  ['transfer, not signed', false, { spend: 2, outs: xfer() }],
  ['ready, at tick index 5, NOT BEFORE 5', true, { spend: 3, outs: ready(), signer: HOLDER, sequence: 5 }],
  ['ready, at tick index 4', false, { spend: 3, outs: ready(), signer: HOLDER, sequence: 4 }],
  ['ready, at the largest tick index, ffffffff, read as unsigned', true, { spend: 3, outs: ready(), signer: HOLDER, sequence: 0xffffffff }],
]
const built = []
for (const [what, want, o] of TICKS) {
  const spender = o.spender ?? []
  const t = await tick(GENESIS, 0, LOCK, 0n, [...o.outs, ...spender], o.sequence ?? 1, (pre) => {
    const sig = o.signer ? signOver(pre, o.signer, o.type) : []
    return Uint8Array.from(v13.toBytes(v13.covenantUnlock(COV, { sig, inputs: { spend: o.spend, newHolder: NEW.pub },
      spenderOutputs: spender.flatMap(outBytes), preimage: [...pre] })))
  }, SV1)
  built.push({ what, want, t })
}
const php = JSON.parse(execFileSync('php', [JUDGE_RUN, 'judge'], { maxBuffer: 1 << 28,
  input: JSON.stringify(built.map(b => ({ entry: hex(b.t.bytes), input: 0, lock: hex(LOCK), value: '0000000000000000' }))) }).toString())
let ticksRight = 0
for (const [k, b] of built.entries()) {
  // no verdict (a lock that declares no version, crypto missing) is a wrong answer here, never a stop
  let js
  try { js = await judge(parseEntry(b.t.bytes), 0, LOCK, 0n) } catch (e) { js = { accepted: null, error: `no verdict: ${e.message}` } }
  const p = php[k]
  const why = (v) => v.accepted ? 'accepted' : v.noVerdict ? `no verdict: ${v.message}` : v.thrown ? `${v.thrown}: ${v.message}`
    : v.error ? (typeof v.error === 'string' && /^[0-9a-f]+$/.test(v.error) ? Buffer.from(v.error, 'hex').toString() : v.error) : 'refused, false on top'
  const right = js.accepted === b.want && p.accepted === b.want
  check(right, `${b.what}: JavaScript ${why(js)}, PHP ${why(p)}, wanted ${b.want ? 'accepted' : 'refused'}`)
  if (right) ticksRight++
}

// ── a thread's covenants read back with their words, and compile again to their bytes ─────────────────────────────
let readBack = 0
for (const [src, state, names] of ROUND) {
  const id = JSON.stringify(src.slice(0, 40))
  const bytes = v13.compileCovenant('VERSION SV 1\n' + src, { state }).script
  check(hex(bytes).startsWith(DECL), `${id}: a thread's covenant does not start with the declaration`)
  noNop(bytes)
  const r = reader.readCovenant(bytes, names)
  if (!r.text) { check(false, `${id}: not read back as a covenant: ${r.why}`); continue }
  check(r.text.startsWith('VERSION SV 1\n') && r.target === 'thread', `${id}: read back without VERSION SV 1`)
  let again
  try { again = v13.compileCovenant(r.text, { state }).script } catch (e) { check(false, `${id}: its reading does not compile: ${e.message}`); continue }
  check(hex(again) === hex(bytes), `${id}: its reading compiles to other bytes`)
  if (hex(again) === hex(bytes)) readBack++
}
{
  const r = reader.readCovenant(LOCK, NAMES)
  check(/\n\s*NOT BEFORE ready\n/.test(r.text ?? '') && /\n\s*OUTPUT 2 = PAY fee TO owner\n/.test(r.text ?? ''),
    `the test covenant reads NOT BEFORE and PAY back as words: ${r.text?.slice(0, 80) ?? r.why}`)
}
// a thread's program reads VERSION SV 1 first, then as 1.2 beta reads it
{
  const src = 'INPUT a%2\nok = a + 1'
  const t = reader.unbasic(v13.compileBasic('VERSION SV 1\n' + src).ops).lines, m = reader12.unbasic(v12.compileBasic(src).ops).lines
  check(JSON.stringify(t) === JSON.stringify(['VERSION SV 1', ...m]), `a thread's program read back: ${JSON.stringify(t)}`)
}

// ── what 1.3 beta refuses ─────────────────────────────────────────────────────────────────────────────────────────
for (const [src, why, fn = 'compileBasic'] of [
  ['VERSION JF 3\nx = 1', 'this compiler writes Bitcoin Script'], ['VERSION SV 2\nx = 1', 'this compiler writes Bitcoin Script'],
  ['VERSION sv 1\nx = 1', 'VERSION names an instruction set'], ['VERSION SV\nx = 1', 'VERSION names an instruction set'],
  ['VERSION SV 1 x\nx = 1', 'VERSION names an instruction set'], ['x = 1\nVERSION SV 1', 'VERSION is said once'],
  ['VERSION SV 1\nVERSION SV 1\nx = 1', 'VERSION is said once'], ['VERSION SV 1\nDIM n%2\nn = n + 1', 'VERSION names the whole', 'compileState'],
]) {
  let err
  try { fn === 'compileState' ? v13.compileState(src, { fieldOffset: 2 }) : v13.compileBasic(src, { stack: [] }) } catch (e) { err = e.message }
  check(err?.includes(why), `${JSON.stringify(src)}: ${err ?? 'compiled'}`)
}
// a line number before VERSION, as before any statement, and a name called version, as 1.2 beta takes it
check(hex(v13.toBytes(v13.compileBasic('10 VERSION SV 1\n20 x = 1', { stack: [] }).ops)).startsWith(DECL), 'a line number before VERSION SV 1')
check(hex(v13.toBytes(v13.compileBasic('version = 5\nok = version', { stack: [] }).ops)) === hex(v12.toBytes(v12.compileBasic('version = 5\nok = version', { stack: [] }).ops)),
  'a variable called version is compiled as 1.2 beta compiles it')
check(nopsWritten === 0, `${nopsWritten} compiled scripts hold a NOP`)

for (const b of bad.slice(0, 20)) console.log('  ✗ ' + b)
if (bad.length > 20) console.log(`  … ${bad.length - 20} more`)
console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [basic-sv 1.3 beta: ${calls} corpus programs, ${mainnetSame} ` +
  `compiled as 1.2 beta compiles them and ${refusedSame} refused in the same words, ${threadSame} for a thread as the declaration ` +
  `and the same bytes; ${ROUND.length} covenants as 1.2 beta's; the test covenant on a thread, ${ticksRight} of ${TICKS.length} ticks ` +
  `judged as they should be by both judges; ${readBack} thread covenants read back and compiled again to their bytes]`)
process.exitCode = fail === 0 ? 0 : 1
