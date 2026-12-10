// © 2026 sun-dive — Apache License 2.0.
// basic-sv-beta.mjs (1.1 beta) against basic-sv.mjs (1.0): every program in 1.0's corpus (grafverse-corpus/corpus.json.gz,
// grafverse's BASIC 1.0 at work) must give the beta the same script, byte for byte, the same stack model, the same
// assigned names and unroll count, or the same refusal, word for word; and the two opcode tables must be the same.
//   node basic/test/basic-sv-beta.mjs
import fs from 'node:fs'
import zlib from 'node:zlib'
import crypto from 'node:crypto'
import { execFileSync } from 'node:child_process'
import * as beta from '../basic-sv-beta.mjs'
import * as v10 from '../basic-sv.mjs'
const { compileCovenant, covenantUnlock, toBytes } = beta
const OP_UNKNOWN = beta.OP.OP_NOSUCH                       // undefined: what a missing table entry gives

const here = new URL('.', import.meta.url).pathname
let pass = 0, fail = 0
const bad = []
const check = (ok, what) => { if (ok) pass++; else { fail++; bad.push(what) } }
const same = (x, y) => JSON.stringify(x) === JSON.stringify(y)

check(beta.BASIC_SV_VERSION === '1.1 beta' && v10.BASIC_SV_VERSION === '1.0', 'versions: 1.0 and 1.1 beta')
for (const [name, code] of Object.entries(v10.OP)) check(beta.OP[name] === code, `opcode ${name}: 1.0 ${code}, the beta ${beta.OP[name]}`)
const opsSv = fs.readFileSync(new URL('../../server/ops-sv.php', import.meta.url), 'utf8')
const sv = Object.fromEntries([...opsSv.matchAll(/'(OP_[A-Z0-9_]+)'\s*=>\s*(0x[0-9a-fA-F]+|\d+)/g)].map(m => [m[1], Number(m[2])]))
for (const [name, code] of Object.entries(beta.OP)) check(sv[name] === code, `opcode ${name}: the beta ${code}, ops-sv.php ${sv[name]}`)

// 1.0's corpus, through the beta
const doc = JSON.parse(zlib.gunzipSync(fs.readFileSync(here + 'grafverse-corpus/corpus.json.gz')))
const digest = chunks => {
  const b = beta.toBytes(chunks)
  return { sha256: crypto.createHash('sha256').update(b).digest('hex'), bytes: b.length }
}
let refusals = 0, scripts = 0
for (const [i, c] of doc.calls.entries()) {
  const id = `#${i} ${c.fn} ${JSON.stringify(c.src.slice(0, 50))}`
  let r, err
  try { r = c.fn === 'compileBasic' ? beta.compileBasic(c.src, c.env) : beta.compileState(c.src, c.env) }
  catch (e) { err = String(e.message) }
  if (c.error !== undefined) {
    refusals++
    check(err === c.error, `${id}: 1.0 refused "${c.error.slice(0, 80)}", the beta ${err === undefined ? 'compiled it' : `refused "${err.slice(0, 80)}"`}`)
    continue
  }
  if (err !== undefined) { check(false, `${id}: the beta refused "${err.slice(0, 100)}"`); continue }
  for (const k of ['ops', 'peel', 'body', 'rebuild']) {
    if (!c.out[k]) continue
    const d = digest(r[k])
    check(d.sha256 === c.out[k].sha256 && d.bytes === c.out[k].bytes, `${id} ${k}: ${d.bytes} B, 1.0 ${c.out[k].bytes} B`)
    if (k === 'ops') scripts++
  }
  check(same(r.stack, c.out.stack), `${id}: stack model differs`)
  if (c.out.assigned) check(same(r.assigned, c.out.assigned), `${id}: assigned differs`)
  if (c.out.unrolled !== undefined) check(r.unrolled === c.out.unrolled, `${id}: unrolled ${r.unrolled}, 1.0 ${c.out.unrolled}`)
  if (c.out.layout) check(same(r.layout, c.out.layout), `${id}: layout differs`)
}

// ── the covenant words, judged by the SV interpreter ─────────────────────────────────────────────────
// A test covenant with three spends: 1 replicates (anyone; this token back with `born` written from TXID, a copy for
// newHolder, the fee to the owner and the reward to the holder), 2 transfers (signed by the holder), 3 readies (signed,
// not before `ready`). Each is made as it should be, then broken one way at a time; spend-sv.php makes the preimage
// and signatures and runs it.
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
const php = (mode, cases) => JSON.parse(execFileSync('php', [here + 'spend-sv.php', mode], { input: JSON.stringify(cases) }).toString())
const hex = (b) => Buffer.from(b).toString('hex')
const priv = (n) => Buffer.alloc(32, n)
const pubOf = (k) => { const e = crypto.createECDH('secp256k1'); e.setPrivateKey(k); return [...e.getPublicKey(null, 'compressed')] }
const u32 = (n) => [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]
const u64 = (n) => { const b = []; let x = BigInt(n); for (let i = 0; i < 8; i++) { b.push(Number(x & 0xffn)); x >>= 8n } return b }
const varint = (n) => n < 253 ? [n] : n < 0x10000 ? [0xfd, n & 0xff, n >> 8] : [0xfe, ...u32(n)]
const outBytes = (o) => [...u64(o.value), ...varint(o.script.length), ...o.script]
const txBytes = (t) => [...u32(2), ...varint(t.inputs.length),
  ...t.inputs.flatMap(i => [...i.txid, ...u32(i.vout), 0, ...u32(i.sequence)]),
  ...varint(t.outputs.length), ...t.outputs.flatMap(outBytes), ...u32(t.locktime)]
const p2pkh = (pub) => [0x76, 0xa9, 0x14, ...crypto.createHash('ripemd160').update(crypto.createHash('sha256').update(Buffer.from(pub)).digest()).digest(), 0x88, 0xac]

const HOLDER = priv(1), STRANGER = priv(9)
const holderPub = pubOf(HOLDER), ownerPub = pubOf(priv(2)), newPub = pubOf(priv(3))
const T0 = 1_800_000_000
const base = { phase: 1, holder: holderPub, owner: ownerPub, fee: 500, reward: 200, born: new Array(32).fill(0), ready: T0 }
const script = (state, src = SRC) => [...compileCovenant(src, { state }).script]
const PREV = [...crypto.createHash('sha256').update('the spent output').digest()]
const change = { value: 1000, script: p2pkh(holderPub) }

/** A spend of the covenant `src` in `state`, holding `amount` sats, with these outputs, the change after them. */
function spend(name, want, { src = SRC, amount = 1, state = base, outs, inputs, signer, locktime = 0, sequence = 0xfffffffe, tamper, spender = [change], spenderBytes }) {
  return { name, want, src, amount, state, outs, inputs, signer, locktime, sequence, tamper, spender, spenderBytes: spenderBytes ?? spender.flatMap(outBytes) }
}
const repOuts = (s, o = {}) => [
  { value: o.value ?? 1, script: script({ ...s, born: o.born ?? PREV }) },
  { value: o.value ?? 1, script: script({ ...s, holder: o.holder ?? newPub, born: new Array(32).fill(0) }) },
  { value: o.fee ?? s.fee, script: p2pkh(ownerPub) },
  { value: o.reward ?? s.reward, script: p2pkh(o.rewardTo ?? s.holder) },
]
// a field set from an INPUT of any length: only the output's own width check stands between it and the next script
const SRC2 = 'DIM k$33\nINPUT x$\nOUTPUT 0 = THIS WITH k = x\n'
const xferOuts = (s, o = {}) => [{ value: 1, script: script({ ...s, holder: o.holder ?? newPub, born: o.born ?? PREV }) }]
const readyOuts = (s) => [{ value: 1, script: script({ ...s, phase: 2, born: PREV }) }]
const HEIGHT = 900_000
/* 34 bytes for a 33-byte field: the stated output would run one byte long, its 34th byte an opcode in the next
   token's script (here OP_RETURN), the last byte of the code spilling into the next output's value. The spender shapes
   that next output so the bytes still line up, and pushes it less its first byte: only the width check refuses it. */
const INJECT = (() => {
  const L = script({ k: newPub }, SRC2), x = [...newPub, 0x6a]
  const long = [0x21, ...x, ...L.slice(34)]
  const out0 = { value: 1, script: long.slice(0, L.length) }
  const out1 = { value: long[long.length - 1], script: p2pkh(holderPub) }
  return spend('a field set from an input, 34 bytes, its last an opcode', false, {
    src: SRC2, state: { k: holderPub }, outs: [out0], spender: [out1], spenderBytes: outBytes(out1).slice(1), inputs: { x },
  })
})()
const SPENDS = [
  spend('replicate', true, { outs: repOuts(base), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: the fee one sat short', false, { outs: repOuts(base, { fee: 499 }), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: the reward one sat short', false, { outs: repOuts(base, { reward: 199 }), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: the reward to the new holder', false, { outs: repOuts(base, { rewardTo: newPub }), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: the copy for someone else', false, { outs: repOuts(base, { holder: ownerPub }), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: born as the txid is displayed', false, { outs: repOuts(base, { born: PREV.slice().reverse() }), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: born already written, kept', true, { state: { ...base, born: new Array(32).fill(7) }, outs: repOuts({ ...base, born: new Array(32).fill(7) }, { born: new Array(32).fill(7) }), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: no change output', true, { outs: repOuts(base), inputs: { spend: 1, newHolder: newPub }, spender: [] }),
  spend('replicate: a 5-sat token, its copies 5 sats', true, { amount: 5, outs: repOuts(base, { value: 5 }), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: a 5-sat token, its copies 1 sat', false, { amount: 5, outs: repOuts(base), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: a stated output missing', false, { outs: repOuts(base).slice(0, 2), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: newHolder 32 bytes', false, { outs: repOuts(base), inputs: { spend: 1, newHolder: newPub.slice(1) } }),
  spend('replicate: spend, 1 written in two bytes', false, { outs: repOuts(base), inputs: { spend: [1, 0], newHolder: newPub } }),
  spend('transfer', true, { outs: xferOuts(base), inputs: { spend: 2, newHolder: newPub }, signer: HOLDER }),
  spend('transfer: the preimage\'s lock time altered', false, { outs: xferOuts(base), inputs: { spend: 2, newHolder: newPub }, signer: HOLDER, tamper: true }),
  spend('transfer: signed by a stranger', false, { outs: xferOuts(base), inputs: { spend: 2, newHolder: newPub }, signer: STRANGER }),
  spend('transfer: not signed', false, { outs: xferOuts(base), inputs: { spend: 2, newHolder: newPub } }),
  spend('transfer: to someone other than newHolder', false, { outs: xferOuts(base, { holder: ownerPub }), inputs: { spend: 2, newHolder: newPub }, signer: HOLDER }),
  spend('ready: at its time', true, { outs: readyOuts(base), inputs: { spend: 3 }, signer: HOLDER, locktime: T0 }),
  spend('ready: one second early', false, { outs: readyOuts(base), inputs: { spend: 3 }, signer: HOLDER, locktime: T0 - 1 }),
  spend('ready: a final sequence', false, { outs: readyOuts(base), inputs: { spend: 3 }, signer: HOLDER, locktime: T0, sequence: 0xffffffff }),
  spend('ready: at a block height', true, { state: { ...base, ready: HEIGHT }, outs: readyOuts({ ...base, ready: HEIGHT }), inputs: { spend: 3 }, signer: HOLDER, locktime: HEIGHT }),
  spend('ready: a height, answered by a time', false, { state: { ...base, ready: HEIGHT }, outs: readyOuts({ ...base, ready: HEIGHT }), inputs: { spend: 3 }, signer: HOLDER, locktime: 600_000_000 }),
  spend('ready: a lock time past 2038', true, { state: { ...base, ready: 2_200_000_000 }, outs: readyOuts({ ...base, ready: 2_200_000_000 }), inputs: { spend: 3 }, signer: HOLDER, locktime: 2_200_000_001 }),
  spend('ready: past 2038, early', false, { state: { ...base, ready: 2_200_000_000 }, outs: readyOuts({ ...base, ready: 2_200_000_000 }), inputs: { spend: 3 }, signer: HOLDER, locktime: 2_199_999_999 }),
  spend('ready: the last height, answered by the first time', false, { state: { ...base, ready: 499_999_999 }, outs: readyOuts({ ...base, ready: 499_999_999 }), inputs: { spend: 3 }, signer: HOLDER, locktime: 500_000_000 }),
  spend('ready: an unused input of the wrong width', false, { outs: readyOuts(base), inputs: { spend: 3, newHolder: [1, 2, 3, 4, 5] }, signer: HOLDER, locktime: T0 }),
  spend('a field set from an input, 33 bytes', true, { src: SRC2, state: { k: holderPub }, outs: [{ value: 1, script: script({ k: newPub }, SRC2) }], inputs: { x: newPub } }),
  INJECT,
]
const built = SPENDS.map(s => {
  const lock = script(s.state, s.src)
  const tx = {
    inputs: [{ txid: PREV, vout: 0, sequence: s.sequence }, { txid: new Array(32).fill(0x55), vout: 1, sequence: 0xffffffff }],
    outputs: [...s.outs, ...s.spender], locktime: s.locktime,
  }
  return { s, lock, tx }
})
const prepared = php('prepare', built.map(b => ({
  tx: hex(txBytes(b.tx)), input: 0, lock: hex(b.lock), amount: b.s.amount, sigs: b.s.signer ? [{ key: hex(b.s.signer) }] : [],
})))
const judged = php('judge', built.map((b, i) => {
  const cov = compileCovenant(b.s.src, { state: b.s.state })
  const pre = [...Buffer.from(prepared[i].preimage, 'hex')]
  if (b.s.tamper) pre[pre.length - 6] ^= 1                   // in nLockTime, which this spend's program never reads
  const unlock = toBytes(covenantUnlock(cov, {
    sig: prepared[i].sigs[0] ? [...Buffer.from(prepared[i].sigs[0], 'hex')] : [],
    inputs: b.s.inputs, spenderOutputs: b.s.spenderBytes, preimage: pre,
  }))
  return { tx: hex(txBytes(b.tx)), input: 0, lock: hex(b.lock), amount: b.s.amount, unlock: hex(unlock) }
}))
let accepted = 0, refused = 0
built.forEach((b, i) => {
  const j = judged[i]
  check(j.ok === b.s.want, `${b.s.name}: ${j.ok ? 'accepted' : `refused (${j.error})`}, wanted ${b.s.want ? 'accepted' : 'refused'}`)
  if (j.ok) check(j.depth === 1, `${b.s.name}: leaves ${j.depth} items, wanted the one result`)
  if (b.s.want) accepted++; else refused++
})
const size = compileCovenant(SRC, { state: base }).script.length

// what a covenant's program may not say, refused when it is compiled
const D = 'DIM n%2, k$33\n'
const REFUSE = [
  [D + 'OUTPUT 1 = THIS', 'outputs are numbered 0, 1, 2'],
  [D + 'OUTPUT 0 = THIS\nOUTPUT 0 = THIS', 'outputs are numbered 0, 1, 2'],
  [D + 'INPUT a%1\nIF a = 1 THEN\nOUTPUT 0 = THIS\nEND IF\nOUTPUT 1 = THIS', 'arms state different numbers'],
  [D + 'FOR i = 1 TO 2\nOUTPUT 0 = THIS\nNEXT i', 'inside a FOR'],
  [D + 'n = 1\nINPUT a%1', 'every INPUT comes before'],
  [D + 'OUTPUT 0 = THIS WITH m = 1', 'not one of the DIM fields'],
  [D + 'OUTPUT 0 = THIS WITH n = 1, n = 2', 'sets n twice'],
  [D + 'TXID = 1', 'cannot be assigned'],
  [D + 'INPUT n%1', 'named twice'],
  ['DIM TXID$32', 'the covenant\'s own'],
  ['INPUT a%1\nOUTPUT 0 = PAY 1 TO a', 'at least one DIM'],
  [D + 'INPUT a%9', 'from 1 to 8'],
  [D + 'OUTPUT 0 = PAY 1', 'expected TO'],
]
for (const [src, why] of REFUSE) {
  let err
  try { compileCovenant(src, { state: { n: 1, k: new Array(33).fill(2) } }) } catch (e) { err = e.message }
  check(err?.includes(why), `refuse ${JSON.stringify(src.slice(D.length))}: ${err ?? 'compiled'}`)
}
// an ELSE IF chain, closed by one END IF, is the IFs nested in each ELSE: the same bytes
const H = 'DIM n%2, k$33\nINPUT a%1\n'
const A1 = 'OUTPUT 0 = THIS WITH n = 1\n', A2 = 'OUTPUT 0 = THIS WITH n = 2\n', A3 = 'OUTPUT 0 = THIS WITH n = 3\n'
const CHAINS = [
  [H + `IF a = 1 THEN\n${A1}ELSE IF a = 2 THEN\n${A2}ELSE\n${A3}END IF\n`,
    H + `IF a = 1 THEN\n${A1}ELSE\nIF a = 2 THEN\n${A2}ELSE\n${A3}END IF\nEND IF\n`],
  [H + `IF a = 1 THEN\n${A1}ELSE IF a = 2 THEN\n${A2}ELSE IF a = 3 THEN\n${A3}END IF\nVERIFY a > 0\n`,
    H + `IF a = 1 THEN\n${A1}ELSE\nIF a = 2 THEN\n${A2}ELSE\nIF a = 3 THEN\n${A3}END IF\nEND IF\nEND IF\nVERIFY a > 0\n`],
  [H + `n = 0\nIF a = 1 THEN\nn = 1\nELSE IF a = 2 THEN n = 2\nEND IF\n${A1}`,
    H + `n = 0\nIF a = 1 THEN\nn = 1\nELSE\nIF a = 2 THEN n = 2\nEND IF\n${A1}`],
]
const st2 = { state: { n: 1, k: new Array(33).fill(2) } }
for (const [chain, nested] of CHAINS) {
  check(same([...compileCovenant(chain, st2).script], [...compileCovenant(nested, st2).script]), `the chain ${JSON.stringify(chain.slice(H.length, H.length + 60))} is not its nested IFs`)
}
let twoEnds
try { compileCovenant(H + `IF a = 1 THEN\n${A1}ELSE IF a = 2 THEN\n${A2}END IF\nEND IF\n`, st2) } catch (e) { twoEnds = e.message }
check(twoEnds?.includes('an ELSE IF chain is closed by one END IF'), `a chain closed twice: ${twoEnds ?? 'compiled'}`)

// the words are a covenant's only: elsewhere a program compiles, or is refused, word for word as 1.0 has it
const outcome = (m, src) => { try { return { ops: m.compileBasic(src, { stack: ['THIS', 'PAY', 'k'] }).ops } } catch (e) { return { error: e.message } } }
for (const src of ['INPUT = 1', 'OUTPUT = 2', 'x = THIS + PAY', 'INPUT x$33', 'OUTPUT 0 = THIS', 'SIGNED BY k', 'NOT BEFORE 5', 'x = TXID',
  'k = 0\nIF THIS = 1 THEN\nk = 1\nELSE IF THIS = 2 THEN\nk = 2\nEND IF\nEND IF', 'IF THIS = 1 THEN\nk = 1\nELSE IF THIS = 2 THEN\nk = 2\nEND IF']) {
  check(same(outcome(beta, src), outcome(v10, src)), `compileBasic ${JSON.stringify(src)}: not as 1.0`)
}
// an opcode with no number is refused, never written as a zero byte
let numberless
try { toBytes([{ op: OP_UNKNOWN }]) } catch (e) { numberless = e.message }
check(numberless?.includes('an opcode with no number'), `toBytes of an opcode with no number: ${numberless ?? 'written'}`)

for (const b of bad.slice(0, 20)) console.log('  ✗ ' + b)
if (bad.length > 20) console.log(`  … ${bad.length - 20} more`)
console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [basic-sv 1.1 beta against 1.0: ` +
  `${scripts} scripts, ${refusals} refusals; the covenant words: ${accepted} spends accepted and ${refused} refused, ` +
  `as they should be (the test covenant ${size} bytes)]`)
process.exitCode = fail === 0 ? 0 : 1
