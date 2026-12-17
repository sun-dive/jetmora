// © 2026 sun-dive — Apache License 2.0.
// basic-sv-1.4-beta.mjs (1.4 beta) against basic-sv-1.3-beta.mjs (1.3 beta).
//   node basic/test/basic-sv-1.4-beta.mjs
//
//   keys      the frame's: a·r = 1 (mod n), Q = a·G, r the x of G; the mainnet frame 85 bytes, a thread's 360
//   corpus    every program in the corpus (grafverse-corpus), with and without VERSION SV 1: 1.3 beta's bytes and stack
//             model, or the same refusal in the same words
//   covenants the covenants 1.3 beta's test compiles, mainnet and thread: the state pushed as 1.3 beta pushes it, the
//             fields left there and the preimage brought up from under them, then 1.4 beta's frame; at least 414 bytes
//             fewer on mainnet, 139 on a thread. A mainnet covenant read back as 1.3 beta reads its own (but
//             READS, below), its fields' kinds told from how it writes and reads them; every reading compiled again to its bytes
//   spends    the test covenant and each of the others on BSV mainnet, spent as they should be and in ways they refuse
//             (a % field and a number INPUT read as bytes among them, the INPUT pushed as 0500 too), the covenant
//             ending with its outputs' check on top and the items under it left:
//             each spend built for 1.3 beta and for 1.4 beta (its funding input's nSequence counted down until the digest
//             fits), judged by both judges (tools/spend-sv.mjs, and basic/test/spend-sv.php under php -n): the same
//             verdicts. A 1.4 beta spend whose digest does not fit, and one whose preimage is not its own though its
//             digest fits, refused
//   arms      covenants whose IF arms end alike in each way the compiler has: a value an inner IF gives that the outer
//             keeps under its arms, one assigned and never read, an IF in a FOR, an empty arm, two values given in
//             opposite orders; each read back, mainnet and thread, and spent as above
//   widths    covenants writing $ fields: each word whose width is sure (a hash, NUM2BIN, LEFT, RIGHT, SUBSTR, CAT,
//             BITAND, INVERT), widths joined after an IF, a FOR's trips, a length named as a constant or a name, a field
//             the program sets; the SIZE opcodes each should have, mainnet; each read back, mainnet and thread, and
//             compiled again to its bytes but for two shapes the reader does not give back. Spent as above, with outputs
//             made to fit around a value of another width: refused by the width check, as nothing else would
//   hot       covenants whose INPUTs lie under eleven fields, read often in an IF chain and in two IFs: what each brings
//             up before the IF that reads it, mainnet and thread; each read back and compiled again to its bytes (the
//             search finds the same); spent as above
//   origins   readings that name a value where the script works it out: one worked out before an IF chain and read in
//             one deep arm only, a literal a name holds (copied, moved, or set and never read); each, mainnet and
//             thread, compiled again to its bytes
//   sweep     programs made at random (seeded): nested IFs, an IF in a FOR, names given anew in arms; each smaller than
//             1.3 beta compiles it, and spent as above with the values its BASIC gives, worked out here, and with one
//             byte of them changed
//   frame     the mainnet frame alone on many spends: one whose digest fits taken, every other refused, and every
//             signature it writes has a low S
//   reads     the preimage read for every need, in either order, mainnet and thread, on a real preimage: each name
//             holds its field's bytes
//   ticks     the test covenant on a thread, its ticks judged by both thread judges as 1.3 beta's test judges them
import fs from 'node:fs'
import zlib from 'node:zlib'
import { execFileSync } from 'node:child_process'
import { createHash, createECDH, generateKeyPairSync, sign as nodeSign } from 'node:crypto'
import * as v14 from '../basic-sv-1.4-beta.mjs'
import * as v13 from '../basic-sv-1.3-beta.mjs'
import * as reader from '../unbasic-sv-1.4-beta.mjs'
import * as reader13 from '../unbasic-sv-1.3-beta.mjs'
import { tick, judge } from '../../tools/thread.mjs'
import { versionBuild } from '../../tools/dispatch.mjs'
import { parseEntry } from '../../tools/entry.mjs'
import { verifySpend, bip143Preimage, serializeTx, runScript } from '../../tools/spend-sv.mjs'
import { jfCrypto } from '../../tools/jf-crypto.mjs'

const here = new URL('.', import.meta.url).pathname
const JUDGE_RUN = new URL('../../tools/judge-run.php', import.meta.url).pathname
const SPEND_PHP = new URL('./spend-sv.php', import.meta.url).pathname
let pass = 0, fail = 0
const bad = []
const check = (ok, what) => { if (ok) pass++; else { fail++; bad.push(what) } }
const hex = (b) => Buffer.from(b).toString('hex')
const sha256 = (b) => createHash('sha256').update(Buffer.from(b)).digest()
const sha256d = (b) => [...sha256(sha256(b))]
const hash160 = (b) => [...createHash('ripemd160').update(sha256(b)).digest()]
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
const sameChunk = (x, y) => x.op === y.op && !!x.data === !!y.data && hex(x.data ?? []) === hex(y.data ?? [])
const runAt = (chunks, run) => {
  for (let i = 0; i + run.length <= chunks.length; i++) if (run.every((c, k) => sameChunk(chunks[i + k], c))) return i
  return -1
}

check(v14.BASIC_SV_VERSION === '1.4 beta', 'the version is 1.4 beta')
check(JSON.stringify(v14.OP) === JSON.stringify(v13.OP), 'the opcode table is not 1.3 beta\'s')
check(hex(v14.SV1_DECLARATION) === DECL && v14.THREAD_SCOPE === 0x01 && v14.COVENANT_SCOPE === 0x41,
  'the declaration is D1 01 00 53 56, a thread\'s type byte 0x01, BSV\'s 0x41')

// ── the keys: k = 1 and a = 1/r, so s = z + 1 ────────────────────────────────────────────────────────────────────────
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n
const GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n
const inverse = (x, m) => { let [r0, r1, s0, s1] = [x % m, m, 1n, 0n]; while (r1) { const q = r0 / r1;[r0, r1] = [r1, r0 - q * r1];[s0, s1] = [s1, s0 - q * s1] } return ((s0 % m) + m) % m }
const A = inverse(GX, N)
check(A * GX % N === 1n, 'a·r is not 1 (mod n)')
const ecdh = createECDH('secp256k1')
ecdh.setPrivateKey(Buffer.from(A.toString(16).padStart(64, '0'), 'hex'))
const Q = hex(ecdh.getPublicKey(null, 'compressed'))
const FRAME_C = v14.FRAME.pushTxVerifyOps(v14.COVENANT_SCOPE), FRAME_B = v14.FRAME.pushTxVerifyOps(v14.THREAD_SCOPE)
const keyOf = (f) => hex(f[f.length - 2].data ?? [])          // the push before CHECKSIGVERIFY
check(keyOf(FRAME_C) === Q && keyOf(FRAME_B) === Q && FRAME_C.at(-1).op === v14.OP.OP_CHECKSIGVERIFY,
  'the frames check against a key other than (1/r)·G')
check(hex(FRAME_C[0].data) === `30440220${GX.toString(16)}0220`, 'the mainnet frame\'s signature does not begin 30 44 02 20, r = G\'s x, 02 20')
check(v14.toBytes(FRAME_C).length === 85 && v14.toBytes(FRAME_B).length === 360,
  `the frames are ${v14.toBytes(FRAME_C).length} and ${v14.toBytes(FRAME_B).length} bytes, not 85 and 360`)

// ── the corpus: 1.3 beta's bytes, mainnet and with VERSION SV 1 ──────────────────────────────────────────────────────
const doc = JSON.parse(zlib.gunzipSync(fs.readFileSync(here + 'grafverse-corpus/corpus.json.gz')))
let calls = 0, corpusSame = 0, threadSame = 0, refusedSame = 0
const compiled = (m, fn, src, env) => { try { return { r: m[fn](src, env) } } catch (e) { return { err: e.message } } }
for (const [i, c] of doc.calls.entries()) {
  calls++
  const id = `#${i} ${c.fn} ${JSON.stringify(c.src.slice(0, 50))}`
  const a = compiled(v13, c.fn, c.src, c.env), b = compiled(v14, c.fn, c.src, c.env)
  if (a.err !== undefined) { check(b.err === a.err, `${id}: 1.3 beta refuses it (${a.err.slice(0, 60)}), 1.4 beta: ${b.err ?? 'compiles it'}`); if (b.err === a.err) refusedSame++; continue }
  if (b.err !== undefined) { check(false, `${id}: 1.4 beta refuses it: ${b.err.slice(0, 100)}`); continue }
  const ba = hex(v13.toBytes(a.r.ops)), bb = hex(v14.toBytes(b.r.ops))
  const sameModel = JSON.stringify(a.r.stack) === JSON.stringify(b.r.stack) && JSON.stringify(a.r.assigned) === JSON.stringify(b.r.assigned)
  check(ba === bb && sameModel, `${id}: other bytes or another stack model than 1.3 beta's`)
  if (ba === bb && sameModel) corpusSame++
  noNop(v14.toBytes(b.r.ops))
  if (c.fn !== 'compileBasic') continue
  const t13 = compiled(v13, 'compileBasic', 'VERSION SV 1\n' + c.src, c.env), t14 = compiled(v14, 'compileBasic', 'VERSION SV 1\n' + c.src, c.env)
  const same = t13.r && t14.r && hex(v13.toBytes(t13.r.ops)) === hex(v14.toBytes(t14.r.ops)) && t14.r.target === 'thread'
  check(same, `${id}: with VERSION SV 1, not 1.3 beta's bytes: ${t14.err ?? ''}`)
  if (same) threadSame++
}

// ── the covenants 1.3 beta's test compiles: its chunks, but the frame ────────────────────────────────────────────────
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
  // a % field read as bytes: where it is pushed it is four bytes, 05000000; as the number's own form, 05
  ['DIM n%4\nm = n\nVERIFY SAMEBYTES(n, &H05) AND SIZE(m) = 1\nOUTPUT 0 = THIS WITH n = n + 1\n', { n: 5 }, { fields: ['n'] }],
  // a number INPUT read as bytes: a spend may push 5 as 0500, which BIN2NUM makes 05
  ['DIM n%4\nINPUT a%2\nm = a\nVERIFY SAMEBYTES(a, &H05) AND SIZE(m) = 1\nOUTPUT 0 = THIS WITH n = a + n\n', { n: 1 }, { fields: ['n'], inputs: ['a'] }],
]
// a name that keeps a % field holds BIN2NUM of it in 1.4 beta, so it reads back as a name of its own; 1.3 beta's peel
// had made the field a number already, and its reading showed the copy as the field
const READS = { 'DIM n%4\nm = n\nVERIFY SAMEBYTES(n, &H05) AND SIZE(m) = 1\nOUTPUT 0 = THIS WITH n = n + 1\n':
  'DIM n%4\nt1 = n\nVERIFY SAMEBYTES(n, 5) AND SIZE(t1) = 1\nOUTPUT 0 = THIS WITH n = n + 1\n',
// and so does a name that keeps a number INPUT: 1.3 beta made it a number where the program began
'DIM n%4\nINPUT a%2\nm = a\nVERIFY SAMEBYTES(a, &H05) AND SIZE(m) = 1\nOUTPUT 0 = THIS WITH n = a + n\n':
  'DIM n%4\nINPUT a%2\nt1 = a\nVERIFY SAMEBYTES(a, 5) AND SIZE(t1) = 1\nOUTPUT 0 = THIS WITH n = a + n\n' }
/** true, or what differs (above, covenants) */
function frameSwapped(src, state, thread) {
  const s = (thread ? 'VERSION SV 1\n' : '') + src, scope = thread ? v14.THREAD_SCOPE : v14.COVENANT_SCOPE
  const a = v13.compileCovenant(s, { state }), b = v14.compileCovenant(s, { state })
  const decl = thread ? 4 : 0, fields = a.layout.length
  const head13 = a.ops.slice(0, decl + fields), head14 = b.ops.slice(0, decl + fields)
  if (!head13.every((c, k) => sameChunk(c, head14[k]))) return 'the state is not pushed as 1.3 beta pushes it'
  const O = v14.OP
  const up = fields === 1 ? [{ op: O.OP_SWAP }] : fields === 2 ? [{ op: O.OP_ROT }] : [{ op: O.OP_1 + fields - 1 }, { op: O.OP_ROLL }]
  if (runAt(b.ops, [...up, ...v14.FRAME.pushTxVerifyOps(scope)]) !== decl + fields) return 'the preimage is not brought up to the frame'
  const fewer = thread ? 139 : 414
  if (b.script.length > a.script.length - fewer) return `${a.script.length} → ${b.script.length} bytes, not ${fewer} or more fewer`
  return true
}

let swapped = 0, readSame = 0, readBack = 0
for (const [src, state, names] of ROUND) {
  const id = JSON.stringify(src.slice(0, 40))
  for (const thread of [false, true]) {
    const r = frameSwapped(src, state, thread)
    check(r === true, `${id}${thread ? ', thread' : ''}: ${r}`)
    if (r === true) swapped++
  }
  const b14 = v14.compileCovenant(src, { state }).script, b13 = v13.compileCovenant(src, { state }).script
  noNop(b14)
  const now = reader.readCovenant(b14, names).text, then = READS[src] ?? reader13.readCovenant(b13, names).text
  check(now != null && now === then, `${id}: read otherwise than 1.3 beta reads its own: ${now?.slice(0, 60) ?? reader.readCovenant(b14, names).why}`)
  if (now != null && now === then) readSame++
  let mainnetAgain
  try { mainnetAgain = now != null && hex(v14.compileCovenant(now, { state }).script) === hex(b14) } catch { mainnetAgain = false }
  check(mainnetAgain, `${id}: its mainnet reading compiles to other bytes`)
  if (mainnetAgain) readBack++
  const t = v14.compileCovenant('VERSION SV 1\n' + src, { state }).script
  noNop(t)
  const rt = reader.readCovenant(t, names)
  if (!rt.text) { check(false, `${id}: a thread's not read back: ${rt.why}`); continue }
  let again
  try { again = hex(v14.compileCovenant(rt.text, { state }).script) } catch (e) { again = e.message }
  check(again === hex(t) && rt.text.startsWith('VERSION SV 1\n'), `${id}: a thread's reading compiles to other bytes`)
  if (again === hex(t)) readBack++
}

// ── the test covenant's spends on BSV mainnet, built for each version, judged by both judges ────────────────────────
const AMOUNT = 1n
const PREV = Uint8Array.from(sha256('the transaction the test covenant sits in'))
const FUNDING = Uint8Array.from(sha256('a funding transaction'))
const p2pkh = (pub) => Uint8Array.from([0x76, 0xa9, 0x14, ...hash160(pub), 0x88, 0xac])
const u64 = (v) => { const o = []; let x = BigInt(v); for (let k = 0; k < 8; k++) { o.push(Number(x & 0xffn)); x >>= 8n } return o }
const varint = (n) => n < 253 ? [n] : n < 0x10000 ? [0xfd, n & 0xff, n >> 8] : [0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24]
const outBytes = (o) => [...u64(o.value), ...varint(o.script.length), ...o.script]
const THIS = (v, state, src = SRC) => ({ value: AMOUNT, script: Uint8Array.from(v.compileCovenant(src, { state }).script) })
const PAY = (value, pub) => ({ value: BigInt(value), script: p2pkh(pub) })
const change = PAY(900, HOLDER.pub)
const SPENDS = [
  ['replicate', true, { spend: 1, outs: (v) => [THIS(v, { ...base, born: [...PREV] }), THIS(v, { ...base, holder: NEW.pub }), PAY(500, OWNER.pub), PAY(200, HOLDER.pub)] }],
  ['replicate, the owner\'s fee one short', false, { spend: 1, outs: (v) => [THIS(v, { ...base, born: [...PREV] }), THIS(v, { ...base, holder: NEW.pub }), PAY(499, OWNER.pub), PAY(200, HOLDER.pub)] }],
  ['replicate, the copy for someone else', false, { spend: 1, outs: (v) => [THIS(v, { ...base, born: [...PREV] }), THIS(v, { ...base, holder: OWNER.pub }), PAY(500, OWNER.pub), PAY(200, HOLDER.pub)] }],
  ['replicate, the spender\'s change after', true, { spend: 1, spender: [change], outs: (v) => [THIS(v, { ...base, born: [...PREV] }), THIS(v, { ...base, holder: NEW.pub }), PAY(500, OWNER.pub), PAY(200, HOLDER.pub)] }],
  ['transfer, signed by the holder', true, { spend: 2, signer: HOLDER, outs: (v) => [THIS(v, { ...base, holder: NEW.pub, born: [...PREV] })] }],
  ['transfer, signed by a stranger', false, { spend: 2, signer: STRANGER, outs: (v) => [THIS(v, { ...base, holder: NEW.pub, born: [...PREV] })] }],
  ['transfer, not signed', false, { spend: 2, outs: (v) => [THIS(v, { ...base, holder: NEW.pub, born: [...PREV] })] }],
  ['ready, lock time 5, NOT BEFORE 5', true, { spend: 3, signer: HOLDER, locktime: 5, outs: (v) => [THIS(v, { ...base, phase: 2, born: [...PREV] })] }],
  ['ready, lock time 4', false, { spend: 3, signer: HOLDER, locktime: 4, outs: (v) => [THIS(v, { ...base, phase: 2, born: [...PREV] })] }],
  ['ready, a final sequence', false, { spend: 3, signer: HOLDER, locktime: 5, sequence: 0xffffffff, outs: (v) => [THIS(v, { ...base, phase: 2, born: [...PREV] })] }],
]
/** The most tries a spend is varied for: a digest fits about one time in four, and fails to three times in four. */
const TRIES = 1000
/** A spend for version v; for 1.4 beta its funding input's nSequence counted down until the digest is `fit` or not. */
function spendOf(v, o, { fit = true, own = true } = {}) {
  const cov = v.compileCovenant(o.src ?? SRC, { state: o.state ?? base }), lock = Uint8Array.from(cov.script)
  const spender = o.spender ?? []
  const tx = { version: 2, locktime: o.locktime ?? 0, outputs: [...o.outs(v), ...spender],
    inputs: [{ txid: PREV, vout: 0, script: new Uint8Array(0), sequence: o.sequence ?? 0xfffffffe },
      { txid: FUNDING, vout: 1, script: new Uint8Array(0), sequence: 0xffffffff }] }
  // a preimage not the spend's own: the same spend but its change one sat more, varied until that one fits
  const other = own ? null : { ...tx, outputs: [...tx.outputs.slice(0, -1), { ...tx.outputs.at(-1), value: tx.outputs.at(-1).value + 1n }], inputs: tx.inputs.map(i => ({ ...i })) }
  const pushed = other ?? tx
  let tries = 1
  if (v.digestFits) {
    const fits = () => v.digestFits(sha256d(bip143Preimage(pushed, 0, lock, AMOUNT, 0x41)))
    while (fits() !== fit) {
      if (tries === TRIES) throw new Error(`no digest that ${fit ? 'fits' : 'does not fit'} in ${TRIES} tries: digestFits is wrong`)
      pushed.inputs[1].sequence--; tries++
    }
  }
  const pre = bip143Preimage(pushed, 0, lock, AMOUNT, 0x41), own_ = bip143Preimage(tx, 0, lock, AMOUNT, 0x41)
  const sig = o.signer ? [...nodeSign('sha256', sha256(own_), o.signer.priv), 0x41] : []
  const unlocking = Uint8Array.from(v.toBytes(v.covenantUnlock(cov, { sig, inputs: o.inputs ?? { spend: o.spend, newHolder: NEW.pub },
    spenderOutputs: o.spenderBytes ?? spender.flatMap(outBytes), preimage: [...pre] })))
  tx.inputs[0].script = unlocking
  return { tx, lock, unlocking, tries }
}
const built = []
for (const [what, want, o] of SPENDS) {
  built.push({ what: `1.3 beta: ${what}`, want, ...spendOf(v13, o) })
  built.push({ what: `1.4 beta: ${what}`, want, ...spendOf(v14, o) })
}
// the other covenants: each output's state is the covenant compiled with it, as a wallet writes it
const [, R1, R2, R3, R4, R5, R6, R7] = ROUND.map((r) => r[0])
const B2 = Array(33).fill(2), SIGNED = { src: R2, state: { k: HOLDER.pub, n: 9 }, signer: HOLDER, inputs: { x: NEW.pub } }
const OTHERS = [
  ['k = x', true, { src: R1, state: { k: B2 }, inputs: { x: NEW.pub }, outs: (v) => [THIS(v, { k: NEW.pub }, R1)] }],
  ['k = x, k kept', false, { src: R1, state: { k: B2 }, inputs: { x: NEW.pub }, outs: (v) => [THIS(v, { k: B2 }, R1)] }],
  ['signed by k, PAY n TO x, k = x', true, { ...SIGNED, outs: (v) => [PAY(9, NEW.pub), THIS(v, { k: NEW.pub, n: 9 }, R2)] }],
  ['signed by k, PAY one short', false, { ...SIGNED, outs: (v) => [PAY(8, NEW.pub), THIS(v, { k: NEW.pub, n: 9 }, R2)] }],
  ['signed by k, n changed', false, { ...SIGNED, outs: (v) => [PAY(9, NEW.pub), THIS(v, { k: NEW.pub, n: 8 }, R2)] }],
  ['signed by a stranger', false, { ...SIGNED, signer: STRANGER, outs: (v) => [PAY(9, NEW.pub), THIS(v, { k: NEW.pub, n: 9 }, R2)] }],
  ['at + 600, its lock time', true, { src: R3, state: { at: 1_800_000_000 }, locktime: 1_800_000_600, outs: (v) => [THIS(v, { at: 1_800_000_600 }, R3)] }],
  ['at + 600, a lock time one short', false, { src: R3, state: { at: 1_800_000_000 }, locktime: 1_800_000_599, outs: (v) => [THIS(v, { at: 1_800_000_600 }, R3)] }],
  ['n = 1 for a = 1', true, { src: R4, state: { n: 0 }, inputs: { a: 1 }, outs: (v) => [THIS(v, { n: 1 }, R4)] }],
  ['n = 2 for a = 2', true, { src: R4, state: { n: 0 }, inputs: { a: 2 }, outs: (v) => [THIS(v, { n: 2 }, R4)] }],
  ['n = 3 for a = 7', true, { src: R4, state: { n: 0 }, inputs: { a: 7 }, outs: (v) => [THIS(v, { n: 3 }, R4)] }],
  ['n = 2 for a = 1', false, { src: R4, state: { n: 0 }, inputs: { a: 1 }, outs: (v) => [THIS(v, { n: 2 }, R4)] }],
  ['b = TXID, then THIS', true, { src: R5, state: { b: ZERO32 }, outs: (v) => [THIS(v, { b: [...PREV] }, R5), THIS(v, { b: ZERO32 }, R5)] }],
  ['b = TXID, then THIS with b changed', false, { src: R5, state: { b: ZERO32 }, outs: (v) => [THIS(v, { b: [...PREV] }, R5), THIS(v, { b: [...PREV] }, R5)] }],
  ['a % field read as bytes, n = 5', true, { src: R6, state: { n: 5 }, outs: (v) => [THIS(v, { n: 6 }, R6)] }],
  ['a % field read as bytes, n = 6', false, { src: R6, state: { n: 6 }, outs: (v) => [THIS(v, { n: 7 }, R6)] }],
  ['a number INPUT read as bytes, 5 pushed as 0500', true, { src: R7, state: { n: 1 }, inputs: { a: [0x05, 0x00] }, outs: (v) => [THIS(v, { n: 6 }, R7)] }],
  ['a number INPUT read as bytes, 5 pushed as 05', true, { src: R7, state: { n: 1 }, inputs: { a: 5 }, outs: (v) => [THIS(v, { n: 6 }, R7)] }],
  ['a number INPUT read as bytes, the sum wrong', false, { src: R7, state: { n: 1 }, inputs: { a: [0x05, 0x00] }, outs: (v) => [THIS(v, { n: 5 }, R7)] }],
]
// a $ field read only as a number reads back as a % field: the same bytes either way
{
  const src = 'DIM k$2\nVERIFY k > 0\nOUTPUT 0 = THIS\n', state = { k: [1, 0] }
  const bytes = v14.compileCovenant(src, { state }).script, r = reader.readCovenant(bytes, { fields: ['k'] })
  let again
  try { again = hex(v14.compileCovenant(r.text, { state: { k: 1 } }).script) } catch (e) { again = e.message }
  check(/DIM k%2/.test(r.text ?? '') && again === hex(bytes), `a $ field read only as a number: ${r.text ?? r.why}, compiled again ${again === hex(bytes) ? 'the same' : again}`)
}
for (const [what, want, o] of OTHERS) {
  built.push({ what: `1.3 beta: ${what}`, want, ...spendOf(v13, o) })
  built.push({ what: `1.4 beta: ${what}`, want, ...spendOf(v14, o) })
}

// ── IF arms that end alike: a value an inner IF gives that the outer keeps under its arms (x), one assigned and never
// read (u), an IF in a FOR, an empty arm, two values the arms give in opposite orders ──────────────────────────────────
const J1 = 'DIM n%4\nINPUT a%2, b%2\nx = a\ny = b\nIF a > 2 THEN\n  IF b > 2 THEN x = x + b ELSE y = y + 1\n  VERIFY x > y\nELSE\n  y = 0\nEND IF\nOUTPUT 0 = THIS WITH n = n + y\n'
const J2 = 'DIM n%4\nINPUT a%2\nt = 0\nu = 0\nFOR i = 1 TO 3\n  IF a > i THEN t = t + i\nNEXT i\nIF a = 0 THEN u = 5\nIF a > 2 THEN\nELSE\n  t = t + 10\nEND IF\nOUTPUT 0 = THIS WITH n = n + t\n'
const J3 = 'DIM n%4\nINPUT a%2\np = 1\nq = 2\nIF a > 1 THEN\n  q = a + 1\n  p = a\nELSE\n  p = 2\n  q = 3\nEND IF\nOUTPUT 0 = THIS WITH n = n + p * 10 + q\n'
const JOINS = [
  ['x kept under the outer IF, a = 3, b = 3', true, { src: J1, state: { n: 1 }, inputs: { a: 3, b: 3 }, outs: (v) => [THIS(v, { n: 4 }, J1)] }],
  ['x kept under the outer IF, a = 3, b = 1', true, { src: J1, state: { n: 1 }, inputs: { a: 3, b: 1 }, outs: (v) => [THIS(v, { n: 3 }, J1)] }],
  ['x kept under the outer IF, a = 1', true, { src: J1, state: { n: 1 }, inputs: { a: 1, b: 9 }, outs: (v) => [THIS(v, { n: 1 }, J1)] }],
  ['x kept under the outer IF, a = 3, b = 2: x > y fails', false, { src: J1, state: { n: 1 }, inputs: { a: 3, b: 2 }, outs: (v) => [THIS(v, { n: 4 }, J1)] }],
  ['x kept under the outer IF, the sum wrong', false, { src: J1, state: { n: 1 }, inputs: { a: 3, b: 3 }, outs: (v) => [THIS(v, { n: 3 }, J1)] }],
  ['an IF in a FOR, a = 0', true, { src: J2, state: { n: 1 }, inputs: { a: 0 }, outs: (v) => [THIS(v, { n: 11 }, J2)] }],
  ['an IF in a FOR, a = 2', true, { src: J2, state: { n: 1 }, inputs: { a: 2 }, outs: (v) => [THIS(v, { n: 12 }, J2)] }],
  ['an IF in a FOR, a = 5', true, { src: J2, state: { n: 1 }, inputs: { a: 5 }, outs: (v) => [THIS(v, { n: 7 }, J2)] }],
  ['an IF in a FOR, a = 5, the sum wrong', false, { src: J2, state: { n: 1 }, inputs: { a: 5 }, outs: (v) => [THIS(v, { n: 17 }, J2)] }],
  ['p and q in opposite orders, a = 5', true, { src: J3, state: { n: 1 }, inputs: { a: 5 }, outs: (v) => [THIS(v, { n: 57 }, J3)] }],
  ['p and q in opposite orders, a = 1', true, { src: J3, state: { n: 1 }, inputs: { a: 1 }, outs: (v) => [THIS(v, { n: 24 }, J3)] }],
  ['p and q in opposite orders, a = 5, p and q swapped', false, { src: J3, state: { n: 1 }, inputs: { a: 5 }, outs: (v) => [THIS(v, { n: 66 }, J3)] }],
]
let joinsRead = 0
for (const src of [J1, J2, J3]) {
  for (const s of [src, 'VERSION SV 1\n' + src]) {
    const r = reader.readCovenant(v14.compileCovenant(s, { state: { n: 1 } }).script)
    check(r.text != null && r.listedFrom === undefined, `${JSON.stringify(s.slice(0, 50))}: not read back: ${r.why}`)
    if (r.text != null) joinsRead++
  }
}
for (const [what, want, o] of JOINS) {
  built.push({ what: `1.3 beta: ${what}`, want, ...spendOf(v13, o) })
  built.push({ what: `1.4 beta: ${what}`, want, ...spendOf(v14, o) })
}

// ── widths: a $ field's new value whose width is sure goes unchecked, every other is checked ──────────────────────────
const Z = (n) => Array(n).fill(0)
const WORDS = 'DIM b$32, h$20, c$4, d$4, t$6, e$5\nINPUT x$\nOUTPUT 0 = THIS WITH b = SHA256(x), h = HASH160(x), c = RIGHT(x, 4), ' +
  'd = SUBSTR(x, 1, 4), t = CAT(LEFT(x, 2), &H01020304), e = CAT(INVERT(BITAND(LEFT(x, 4), &HFFFF0000)), &H00)\n'
const JOINED = 'DIM b$32, c$4\nINPUT x$, n%1\ny = TXID\nIF n = 1 THEN y = HASH160(x)\nv = LEFT(x, 4)\nIF n = 2 THEN v = RIGHT(x, 4)\nOUTPUT 0 = THIS WITH b = y, c = v\n'
const RAW = 'DIM b$32, n%2\nVERIFY n > 0 OR SAMEBYTES(b, NUM2BIN(0, 32))\nOUTPUT 0 = THIS WITH b = NUM2BIN(0, 32), n = n + 1\n'
const LOOSE = 'DIM c$4\nINPUT x$\nOUTPUT 0 = THIS WITH c = LEFT(x, 3)\n'
const FLOW = 'DIM c$4, k$3\nINPUT n%1\nz = &H00\nFOR i = 1 TO 3\n  z = CAT(z, NUM2BIN(i, 1))\nNEXT i\ns = 3\nw = NUM2BIN(n, s)\ns = 5\nOUTPUT 0 = THIS WITH c = z, k = w\n'
const SET = 'DIM b$32, k$33, n%2\nINPUT x$\nIF SAMEBYTES(b, NUM2BIN(0, 32)) THEN b = TXID\nk = CAT(LEFT(x, 1), SHA256(x))\nOUTPUT 0 = THIS WITH n = n + 1\nOUTPUT 1 = THIS WITH b = NUM2BIN(0, 32)\n'
const WORDS0 = { b: ZERO32, h: Z(20), c: Z(4), d: Z(4), t: Z(6), e: Z(5) }
// [what, source, state, names, consts, SIZE opcodes on mainnet (the frame's one, a number INPUT's, the program's own,
// the width checks), its reading: compiled again to its bytes (or only read: a shape the reader does not give back)]
const WIDTHS = [
  ['each word\'s width', WORDS, WORDS0, { fields: Object.keys(WORDS0), inputs: ['x'] }, {}, 1, true],
  ['joined: 32 or 20 bytes checked, 4 or 4 not', JOINED, { b: ZERO32, c: Z(4) }, { fields: ['b', 'c'], inputs: ['x', 'n'] }, {}, 3, true],
  ['NUM2BIN to a $ field read as bytes', RAW, { b: ZERO32, n: 0 }, { fields: ['b', 'n'] }, {}, 1, true],
  ['a sure width not the field\'s, checked', LOOSE, { c: Z(4) }, { fields: ['c'], inputs: ['x'] }, {}, 2, true],
  ['the program\'s own check before a sure width', 'DIM b$32\nVERIFY SIZE(TXID) = 32\nOUTPUT 0 = THIS WITH b = TXID\n', { b: ZERO32 }, { fields: ['b'] }, {}, 2, true],
  ['a length named as a constant', 'DIM c$4\nINPUT x$\nOUTPUT 0 = THIS WITH c = LEFT(x, N)\n', { c: Z(4) }, { fields: ['c'], inputs: ['x'] }, { N: 4 }, 1, true],
  ['a FOR\'s trips, a length named and changed after', FLOW, { c: Z(4), k: Z(3) }, { fields: ['c', 'k'], inputs: ['n'] }, {}, 2, false],
  ['a field set in an arm and from a CAT', SET, { b: ZERO32, k: Z(33), n: 1 }, { fields: ['b', 'k', 'n'], inputs: ['x'] }, {}, 1, false],
]
let widthsSized = 0, widthsRead = 0
for (const [what, src, state, names, consts, sizes, again] of WIDTHS) {
  const m = v14.compileCovenant(src, { state, consts }), n = m.ops.filter(c => !c.data && c.op === v14.OP.OP_SIZE).length
  check(n === sizes, `${what}: ${n} SIZE opcodes, not ${sizes}`)
  if (n === sizes) widthsSized++
  for (const s of [src, 'VERSION SV 1\n' + src]) {
    const bytes = v14.compileCovenant(s, { state, consts }).script, r = reader.readCovenant(bytes, names)
    const outputs = (r.text ?? '').split('\n').filter(l => l.trim().startsWith('OUTPUT')).length
    let same = !again
    if (again) try { same = r.text != null && hex(v14.compileCovenant(r.text, { state }).script) === hex(bytes) } catch { same = false }
    check(r.text != null && outputs === (src.match(/OUTPUT/g) ?? []).length && same,
      `${what}${s === src ? '' : ', thread'}: ${r.text == null ? `not read back: ${r.why}` : !same ? 'its reading compiles to other bytes' : 'an output not read as one'}`)
    if (r.text != null && same) widthsRead++
  }
}
const rawRead = reader.readCovenant(v14.compileCovenant(RAW, { state: { b: ZERO32, n: 0 } }).script, { fields: ['b', 'n'] }).text ?? ''
check(rawRead.startsWith('DIM b$32, n%2\n') && rawRead.includes('THIS WITH b = NUM2BIN(0, 32)'), `a $ field written as NUM2BIN and read as bytes, read back as: ${rawRead}`)
{
  // a $ field written only as NUM2BIN and read only as a number reads back as a % field: the same bytes either way
  const src = 'DIM k$4\nVERIFY k >= 0\nOUTPUT 0 = THIS WITH k = NUM2BIN(7, 4)\n', bytes = v14.compileCovenant(src, { state: { k: Z(4) } }).script
  const r = reader.readCovenant(bytes, { fields: ['k'] })
  let again
  try { again = hex(v14.compileCovenant(r.text, { state: { k: 0 } }).script) } catch (e) { again = e.message }
  check(/DIM k%4/.test(r.text ?? '') && /THIS WITH k = 7/.test(r.text ?? '') && again === hex(bytes), `a $ field written only as NUM2BIN: ${r.text ?? r.why}`)
}
/**
 * An output the covenant writes with one field's value of another width, its script made whole again with bytes
 * after it that the spender's outputs supply: what a width check refuses, and nothing else would.
 */
const madeToFit = (v, src, state, field, value) => {
  const cov = v.compileCovenant(src, { state }), k = cov.layout.findIndex(f => f.name === field)
  const at = cov.layout.slice(0, k).reduce((n, f) => n + 1 + f.width, 0) + 1, width = cov.layout[k].width
  const extra = Array(width - value.length).fill(0x51)
  return { out: { value: AMOUNT, script: Uint8Array.from([...cov.script.slice(0, at), ...value, ...cov.script.slice(at + width), ...extra]) },
    bytes: [...extra, ...outBytes(change)] }
}
const X10 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
const words = (x, d = x.slice(1, 5)) => ({ b: [...sha256(x)], h: hash160(x), c: x.slice(-4), d, t: [x[0], x[1], 1, 2, 3, 4], e: [~x[0] & 0xff, ~x[1] & 0xff, 0xff, 0xff, 0] })
const fit = (src, state, inputs, outState, field, value) => ({ src, state, inputs, spender: [change], outs: (v) => [madeToFit(v, src, outState, field, value).out],
  get spenderBytes() { return madeToFit(v14, src, outState, field, value).bytes } })
const SET0 = { b: ZERO32, k: Z(33), n: 1 }, SETK = [9, ...sha256([9, 8, 7])]
const WSPENDS = [
  ['each word\'s width, x of 10 bytes', true, { src: WORDS, state: WORDS0, inputs: { x: X10 }, outs: (v) => [THIS(v, words(X10), WORDS)] }],
  ['each word\'s width, d not x\'s bytes 1 to 4', false, { src: WORDS, state: WORDS0, inputs: { x: X10 }, outs: (v) => [THIS(v, words(X10, X10.slice(0, 4)), WORDS)] }],
  ['each word\'s width, x of 3 bytes: RIGHT(x, 4) fails', false, { src: WORDS, state: WORDS0, inputs: { x: [1, 2, 3] }, outs: (v) => [THIS(v, WORDS0, WORDS)] }],
  ['joined, n = 0: TXID and LEFT', true, { src: JOINED, state: { b: ZERO32, c: Z(4) }, inputs: { x: X10, n: 0 }, outs: (v) => [THIS(v, { b: [...PREV], c: X10.slice(0, 4) }, JOINED)] }],
  ['joined, n = 2: TXID and RIGHT', true, { src: JOINED, state: { b: ZERO32, c: Z(4) }, inputs: { x: X10, n: 2 }, outs: (v) => [THIS(v, { b: [...PREV], c: X10.slice(-4) }, JOINED)] }],
  ['joined, n = 1: a hash of 20 bytes for b, the output made to fit', false,
    fit(JOINED, { b: ZERO32, c: Z(4) }, { x: X10, n: 1 }, { b: ZERO32, c: X10.slice(0, 4) }, 'b', hash160(X10))],
  ['a sure width not the field\'s, the output made to fit', false, fit(LOOSE, { c: Z(4) }, { x: X10 }, { c: Z(4) }, 'c', X10.slice(0, 3))],
  ['k = x, x of 32 bytes, the output made to fit', false, fit(R1, { k: B2 }, { x: Z(32) }, { k: B2 }, 'k', Z(32))],
  ['NUM2BIN to a $ field, b zero', true, { src: RAW, state: { b: ZERO32, n: 0 }, outs: (v) => [THIS(v, { b: ZERO32, n: 1 }, RAW)] }],
  ['NUM2BIN to a $ field, b not zero', false, { src: RAW, state: { b: Z(31).concat(1), n: 0 }, outs: (v) => [THIS(v, { b: ZERO32, n: 1 }, RAW)] }],
  ['a FOR\'s trips, n = 7', true, { src: FLOW, state: { c: Z(4), k: Z(3) }, inputs: { n: 7 }, outs: (v) => [THIS(v, { c: [0, 1, 2, 3], k: [7, 0, 0] }, FLOW)] }],
  ['a FOR\'s trips, c one trip short', false, { src: FLOW, state: { c: Z(4), k: Z(3) }, inputs: { n: 7 }, outs: (v) => [THIS(v, { c: [0, 1, 2, 4], k: [7, 0, 0] }, FLOW)] }],
  ['a field set in an arm and from a CAT', true, { src: SET, state: SET0, inputs: { x: [9, 8, 7] },
    outs: (v) => [THIS(v, { b: [...PREV], k: SETK, n: 2 }, SET), THIS(v, { b: ZERO32, k: SETK, n: 1 }, SET)] }],
  ['a field set from a CAT, x empty: LEFT(x, 1) fails', false, { src: SET, state: SET0, inputs: { x: [] },
    outs: (v) => [THIS(v, { b: [...PREV], k: SET0.k, n: 2 }, SET), THIS(v, SET0, SET)] }],
]
for (const [what, want, o] of WSPENDS) {
  built.push({ what: `1.3 beta: ${what}`, want, ...spendOf(v13, o) })
  built.push({ what: `1.4 beta: ${what}`, want, ...spendOf(v14, o) })
}

// ── values read often from deeper than 16, brought up before the IF that reads them ──────────────────────────────────
const DEEP = 'DIM a$33, b$33, c%8, d%8, e%8, f%8, g%8, h%8, i%8, j%8, k%8\n'
const DEEP0 = { a: Array(33).fill(2), b: Array(33).fill(3), c: 1, d: 2, e: 3, f: 4, g: 5, h: 6, i: 7, j: 8, k: 9 }
const CHAIN = DEEP + 'INPUT s%1, x%2\nIF s = 1 THEN\n  OUTPUT 0 = THIS WITH c = c + x\nELSE IF s = 2 THEN\n  OUTPUT 0 = THIS WITH d = d + x\n' +
  'ELSE IF s = 3 THEN\n  OUTPUT 0 = THIS WITH e = e + x\nELSE\n  VERIFY s = 4\n  OUTPUT 0 = THIS WITH f = f + x\nEND IF\n'
const TWO = DEEP + 'INPUT s%1, x%2, y%2\nIF s = 1 THEN\n  VERIFY x > y\nELSE\n  VERIFY s = 2 AND y > x\nEND IF\n' +
  'IF x + y > 10 THEN\n  OUTPUT 0 = THIS WITH c = c + x + y\nELSE\n  OUTPUT 0 = THIS WITH d = d + x - y + s\nEND IF\n'
// [what, source, the names its INPUTs, what 1.4 beta brings up]
const HOTS = [['an IF chain on s', CHAIN, ['s', 'x'], ['s']], ['two IFs on x and y', TWO, ['s', 'x', 'y'], ['x', 'y']]]
let hotsRight = 0, hotsRead = 0
for (const [what, src, inputs, hot] of HOTS) {
  for (const s of [src, 'VERSION SV 1\n' + src]) {
    const c = v14.compileCovenant(s, { state: DEEP0 }), r = reader.readCovenant(c.script, { fields: Object.keys(DEEP0), inputs })
    check(c.hot.join() === hot.join(), `${what}${s === src ? '' : ', thread'}: brought up [${c.hot}], not [${hot}]`)
    if (c.hot.join() === hot.join()) hotsRight++
    let again
    try { again = r.text != null && hex(v14.compileCovenant(r.text, { state: r.state }).script) === hex(c.script) } catch { again = false }
    check(again, `${what}${s === src ? '' : ', thread'}: its reading compiles to other bytes: ${r.text ?? r.why}`)
    if (again) hotsRead++
  }
}
const deep = (o) => ({ ...DEEP0, ...o })
const HSPENDS = [
  ['s = 1, c + x', true, { src: CHAIN, state: DEEP0, inputs: { s: 1, x: 5 }, outs: (v) => [THIS(v, deep({ c: 6 }), CHAIN)] }],
  ['s = 2, d + x', true, { src: CHAIN, state: DEEP0, inputs: { s: 2, x: 5 }, outs: (v) => [THIS(v, deep({ d: 7 }), CHAIN)] }],
  ['s = 3, e + x', true, { src: CHAIN, state: DEEP0, inputs: { s: 3, x: 5 }, outs: (v) => [THIS(v, deep({ e: 8 }), CHAIN)] }],
  ['s = 4, f + x', true, { src: CHAIN, state: DEEP0, inputs: { s: 4, x: 5 }, outs: (v) => [THIS(v, deep({ f: 9 }), CHAIN)] }],
  ['s = 5: VERIFY s = 4 fails', false, { src: CHAIN, state: DEEP0, inputs: { s: 5, x: 5 }, outs: (v) => [THIS(v, deep({ f: 9 }), CHAIN)] }],
  ['s = 2, but c changed', false, { src: CHAIN, state: DEEP0, inputs: { s: 2, x: 5 }, outs: (v) => [THIS(v, deep({ c: 6 }), CHAIN)] }],
  ['two IFs, s = 1, x 7 > y 5', true, { src: TWO, state: DEEP0, inputs: { s: 1, x: 7, y: 5 }, outs: (v) => [THIS(v, deep({ c: 13 }), TWO)] }],
  ['two IFs, s = 2, y 3 > x 2', true, { src: TWO, state: DEEP0, inputs: { s: 2, x: 2, y: 3 }, outs: (v) => [THIS(v, deep({ d: 3 }), TWO)] }],
  ['two IFs, s = 1, x 2 > y 3 fails', false, { src: TWO, state: DEEP0, inputs: { s: 1, x: 2, y: 3 }, outs: (v) => [THIS(v, deep({ d: 1 }), TWO)] }],
  ['two IFs, s = 2, d one more', false, { src: TWO, state: DEEP0, inputs: { s: 2, x: 2, y: 3 }, outs: (v) => [THIS(v, deep({ d: 4 }), TWO)] }],
]
for (const [what, want, o] of HSPENDS) {
  built.push({ what: `1.3 beta: ${what}`, want, ...spendOf(v13, o) })
  built.push({ what: `1.4 beta: ${what}`, want, ...spendOf(v14, o) })
}

// ── readings that name a value where the script works it out: one read in a deep arm only, a literal a name holds ──────
const DEEPARM = 'DIM n%4, k$32\nINPUT a%1, x$\nh = SHA256(CAT(x, k))\nIF a = 1 THEN\n  OUTPUT 0 = THIS WITH n = n + 1\nELSE IF a = 2 THEN\n' +
  '  OUTPUT 0 = THIS WITH n = n + 2\nELSE\n  IF a = 3 THEN\n    OUTPUT 0 = THIS WITH k = h\n  ELSE\n    VERIFY a = 4\n    OUTPUT 0 = THIS WITH n = 0\n  END IF\nEND IF\n'
const ORIGINS = [
  ['a value worked out before an IF chain, read in one deep arm only', DEEPARM, { n: 1, k: Array(32).fill(7) }, ['a', 'x']],
  ['a literal a name holds, doubled', 'DIM b$8\none = &H0101\none = CAT(one, one)\none = CAT(one, one)\nOUTPUT 0 = THIS WITH b = one\n', { b: Z(8) }, []],
  ['a literal a name holds, moved; one set and never read', 'DIM k$3\nINPUT a%1\ns = 3\nw = NUM2BIN(a, s)\ns = 5\nOUTPUT 0 = THIS WITH k = w\n', { k: Z(3) }, ['a']],
]
let originsRead = 0
for (const [what, src, state, inputs] of ORIGINS) {
  for (const s of [src, 'VERSION SV 1\n' + src]) {
    const bytes = v14.compileCovenant(s, { state }).script, r = reader.readCovenant(bytes, { fields: Object.keys(state), inputs })
    let again
    try { again = r.text != null && hex(v14.compileCovenant(r.text, { state: r.state }).script) === hex(bytes) } catch { again = false }
    check(again, `${what}${s === src ? '' : ', thread'}: its reading compiles to other bytes: ${r.text ?? r.why}`)
    if (again) originsRead++
  }
}

// ── a sweep of programs made at random (seeded): nested IFs, an IF in a FOR, names given anew in arms, VERIFYs in
// them; each spent with the values its BASIC gives, worked out here, and with one byte of them changed ──────────────
let seed = 7
const rnd = (n) => { seed = (seed * 48271) % 2147483647; return seed % n }
const VARS = ['x', 'y', 'z', 'w']
const atomOf = (loop) => rnd(4) === 0 ? String(rnd(9)) : loop && rnd(5) === 0 ? 'i' : ['a', 'b', 'c', ...VARS][rnd(7)]
const exOf = (d, loop) => d === 0 || rnd(3) === 0 ? atomOf(loop) : `(${exOf(d - 1, loop)} ${rnd(3) ? '+' : '-'} ${exOf(d - 1, loop)})`
const condOf = (loop) => {
  const one = () => `${exOf(1, loop)} ${['<', '>', '=', '<>', '<=', '>='][rnd(6)]} ${exOf(1, loop)}`
  return rnd(4) ? one() : `${one()} ${rnd(2) ? 'AND' : 'OR'} ${one()}`
}
function blockOf(depth, n, loop) {
  const out = [], pad = (ss) => ss.map(s => '  ' + s)
  for (let k = 0; k < n; k++) {
    const r = rnd(10)
    if (r < 5 || depth >= 3) out.push(`${VARS[rnd(4)]} = ${exOf(2, loop)}`)
    else if (r === 5) { const e = exOf(1, loop); out.push(`VERIFY ${e} + 1 > ${e}`) }
    else if (r < 9 || loop || depth > 0) {
      out.push(`IF ${condOf(loop)} THEN`, ...pad(blockOf(depth + 1, rnd(4), loop)))
      if (rnd(2)) out.push('ELSE', ...pad(blockOf(depth + 1, rnd(3), loop)))
      out.push('END IF')
    } else out.push('FOR i = 1 TO 2', ...pad(blockOf(depth + 1, 1 + rnd(2), true)), 'NEXT i')
  }
  return out
}
/** The BASIC's own values, worked out here: + and - on whole numbers, a test 1 or 0, an IF's arm by its test. */
function evalBasic(ss, env) {
  const ev = (e) => {
    if (e.t === 'num') return BigInt(e.v)
    if (e.t === 'var') return env[e.v]
    const l = ev(e.l), r = ev(e.r)
    return { '+': l + r, '-': l - r, '=': BigInt(l === r), '<>': BigInt(l !== r), '<': BigInt(l < r), '>': BigInt(l > r),
      '<=': BigInt(l <= r), '>=': BigInt(l >= r), AND: BigInt(l !== 0n && r !== 0n), OR: BigInt(l !== 0n || r !== 0n) }[e.op]
  }
  for (const s of ss) {
    if (s.t === 'let') env[s.name] = ev(s.e)
    else if (s.t === 'verify' && ev(s.e) === 0n) throw new Error('a VERIFY the sweep makes failed')
    else if (s.t === 'if') evalBasic(ev(s.cond) !== 0n ? s.then : s.else, env)
    else if (s.t === 'for') { for (let i = ev(s.from); i <= ev(s.to); i++) { env[s.name] = i; evalBasic(s.body, env) } delete env[s.name] }
  }
}
const SWEEP = 60
const once = new Map()
/** Each version compiles each program and state once, however many spends ask */
const memo = (v) => ({ ...v, compileCovenant: (src, env) => {
  const k = `${v.BASIC_SV_VERSION}\n${src}\n${JSON.stringify(env.state)}`
  if (!once.has(k)) once.set(k, v.compileCovenant(src, env))
  return once.get(k)
} })
const m13 = memo(v13), m14 = memo(v14)
let sweepShrunk = 0, sweep13 = 0, sweep14 = 0
for (let p = 0; p < SWEEP; p++) {
  const body = ['x = a', 'y = b + 1', 'z = c', 'w = 0', ...blockOf(0, 3 + rnd(4), false)].join('\n')
  const src = `DIM n%4\nINPUT a%2, b%2, c%2, k$16\n${body}\nVERIFY SAMEBYTES(CAT(CAT(NUM2BIN(x, 4), NUM2BIN(y, 4)), CAT(NUM2BIN(z, 4), NUM2BIN(w, 4))), k)\nOUTPUT 0 = THIS\n`
  const env = { a: BigInt(rnd(20)), b: BigInt(rnd(20)), c: BigInt(rnd(20)) }
  evalBasic(v14.parseBasic(body + '\n', true), env)
  const k = VARS.flatMap(nm => v14.fixedField(Number(env[nm]), 4))
  const inputs = { a: Number(env.a), b: Number(env.b), c: Number(env.c), k }
  sweep13 += m13.compileCovenant(src, { state: { n: 1 } }).script.length
  sweep14 += m14.compileCovenant(src, { state: { n: 1 } }).script.length
  if (m14.compileCovenant(src, { state: { n: 1 } }).script.length < m13.compileCovenant(src, { state: { n: 1 } }).script.length) sweepShrunk++
  for (const [right, kk] of [[true, k], [false, [...k.slice(0, 15), k[15] ^ 1]]]) {
    const o = { src, state: { n: 1 }, inputs: { ...inputs, k: kk }, outs: (v) => [THIS(v, { n: 1 }, src)] }
    const what = `sweep program ${p} (${right ? 'its values' : 'one byte changed'}):\n${src}`
    built.push({ what: `1.3 beta: ${what}`, want: right, ...spendOf(m13, o) })
    built.push({ what: `1.4 beta: ${what}`, want: right, ...spendOf(m14, o) })
  }
}
check(sweepShrunk === SWEEP, `${SWEEP - sweepShrunk} of the sweep's programs no smaller than 1.3 beta compiles them`)
built.push({ what: '1.4 beta: replicate, its digest left as one that does not fit', want: false, ...spendOf(v14, SPENDS[3][2], { fit: false }) })
built.push({ what: '1.4 beta: replicate, a preimage not its own whose digest fits', want: false, ...spendOf(v14, SPENDS[3][2], { own: false }) })
const phpSpends = JSON.parse(execFileSync('php', ['-n', SPEND_PHP, 'judge'], { maxBuffer: 1 << 28,
  input: JSON.stringify(built.map(b => ({ tx: hex(serializeTx(b.tx)), input: 0, lock: hex(b.lock), amount: Number(AMOUNT), unlock: hex(b.unlocking) }))) }).toString())
let spendsRight = 0, tries14 = 0, built14 = 0
for (const [k, b] of built.entries()) {
  const js = await verifySpend({ unlocking: b.unlocking, lock: b.lock, tx: b.tx, input: 0, amount: AMOUNT, crypto: jfCrypto })
  const right = js.valid === b.want && phpSpends[k].ok === b.want
  check(right, `${b.what}: JavaScript ${js.valid ? 'valid' : `refused (${js.error})`}, PHP ${phpSpends[k].ok ? 'valid' : `refused (${phpSpends[k].error})`}, wanted ${b.want ? 'valid' : 'refused'}`)
  if (right) spendsRight++
  if (b.what.startsWith('1.4 beta') && !b.what.includes('does not fit') && !b.what.includes('not its own')) { tries14 += b.tries; built14++ }
}

// ── the mainnet frame alone: a digest that fits signed, every other refused, every S low ─────────────────────────────
const FRAME_LOCK = Uint8Array.from([...v14.toBytes(FRAME_C), v14.OP.OP_1])
const frameSpend = (i, seq) => ({ version: 2, locktime: 0, outputs: [{ value: 900n, script: p2pkh(NEW.pub) }],
  inputs: [{ txid: Uint8Array.from(sha256(`frame ${i}`)), vout: 0, script: new Uint8Array(0), sequence: seq }] })
let frameRight = 0, fitting = 0, lowS = 0
const FRAMES = 200
for (let i = 0; i < FRAMES; i++) {
  const tx = frameSpend(i, 0xfffffffe)
  const pre = bip143Preimage(tx, 0, FRAME_LOCK, AMOUNT, 0x41), d = sha256d(pre), fits = v14.digestFits(d)
  const unlocking = Uint8Array.from(v14.toBytes([v14.pushData([...pre])]))
  const own = await verifySpend({ unlocking, lock: FRAME_LOCK, tx, input: 0, amount: AMOUNT, crypto: jfCrypto })
  // the same spend with another's preimage, one that fits
  let j = 0, other
  do other = bip143Preimage(frameSpend(i, 0xfffffffd - j++), 0, FRAME_LOCK, AMOUNT, 0x41); while (!v14.digestFits(sha256d(other)))
  const theirs = await verifySpend({ unlocking: Uint8Array.from(v14.toBytes([v14.pushData([...other])])), lock: FRAME_LOCK, tx, input: 0, amount: AMOUNT, crypto: jfCrypto })
  const right = own.valid === fits && !theirs.valid
  if (right) frameRight++
  if (fits) {
    fitting++
    const s = BigInt('0x' + hex(d)) + 1n
    if (s <= N / 2n) lowS++
  }
}
check(frameRight === FRAMES, `the mainnet frame: ${FRAMES - frameRight} of ${FRAMES} spends judged otherwise than their digest says`)
// the edges, each spend varied until its digest is of that kind: [what, the digest's kind, signed]
const EDGES = [
  ['first byte 01', (d) => d[0] === 0x01 && d[31] <= 0x7e, true], ['first byte 7f', (d) => d[0] === 0x7f && d[31] <= 0x7e, true],
  ['last byte 00', (d) => d[31] === 0x00 && d[0] >= 1 && d[0] <= 0x7f, true], ['last byte 7e', (d) => d[31] === 0x7e && d[0] >= 1 && d[0] <= 0x7f, true],
  ['first byte 00, the next from 80', (d) => d[0] === 0x00 && d[1] >= 0x80 && d[31] <= 0x7e, true],
  ['first byte 00, the next below 80', (d) => d[0] === 0x00 && d[1] < 0x80 && d[31] <= 0x7e, false],
  ['first byte 80', (d) => d[0] === 0x80 && d[31] <= 0x7e, false], ['first byte ff', (d) => d[0] === 0xff && d[31] <= 0x7e, false],
  ['last byte 7f', (d) => d[31] === 0x7f && d[0] >= 1 && d[0] <= 0x7f, false], ['last byte 80', (d) => d[31] === 0x80 && d[0] >= 1 && d[0] <= 0x7f, false],
  ['last byte ff', (d) => d[31] === 0xff && d[0] >= 1 && d[0] <= 0x7f, false],
]
// the rarest kind comes about one time in 1,024; past 100 times that, the search is wrong
const edges = EDGES.map(([what, kind, signed], e) => {
  let seq = 0xfffffffe, tx
  for (;;) {
    if (0xfffffffe - seq === 102_400) throw new Error(`no digest with its ${what} in 102,400 tries`)
    tx = frameSpend(1000 + e, seq--)
    if (kind(sha256d(bip143Preimage(tx, 0, FRAME_LOCK, AMOUNT, 0x41)))) break
  }
  const pre = bip143Preimage(tx, 0, FRAME_LOCK, AMOUNT, 0x41)
  const unlocking = Uint8Array.from(v14.toBytes([v14.pushData([...pre])]))
  tx.inputs[0].script = unlocking
  return { what, signed, fits: v14.digestFits(sha256d(pre)), tx, unlocking }
})
const phpEdges = JSON.parse(execFileSync('php', ['-n', SPEND_PHP, 'judge'], { maxBuffer: 1 << 26,
  input: JSON.stringify(edges.map(x => ({ tx: hex(serializeTx(x.tx)), input: 0, lock: hex(FRAME_LOCK), amount: Number(AMOUNT), unlock: hex(x.unlocking) }))) }).toString())
let edgesRight = 0
for (const [k, x] of edges.entries()) {
  const js = await verifySpend({ unlocking: x.unlocking, lock: FRAME_LOCK, tx: x.tx, input: 0, amount: AMOUNT, crypto: jfCrypto })
  const right = x.fits === x.signed && js.valid === x.signed && phpEdges[k].ok === x.signed
  check(right, `a digest with its ${x.what}: digestFits ${x.fits}, JavaScript ${js.valid ? 'valid' : `refused (${js.error})`}, PHP ${phpEdges[k].ok ? 'valid' : `refused (${phpEdges[k].error})`}; wanted ${x.signed ? 'signed' : 'refused'}`)
  if (right) edgesRight++
}
check(lowS === fitting, `${fitting - lowS} signatures with a high S`)
check(fitting > FRAMES / 8 && fitting < FRAMES / 2.5, `${fitting} of ${FRAMES} digests fit; about one in four should`)

// ── the preimage read for every need, in either order, mainnet and thread ───────────────────────────────────────────
// each name its field's bytes: TXID at 68, the script code from 104, and from the last 52 the value, the sequence (a
// thread's tick index, widened with a zero byte), hashOutputs and the lock time (widened with a zero byte)
let readsRight = 0, readsTried = 0
{
  const lock = Uint8Array.from(v14.compileCovenant(SRC, { state: base }).script)
  const tx = { version: 2, locktime: 1_800_000_123, outputs: [{ value: 900n, script: p2pkh(NEW.pub) }],
    inputs: [{ txid: PREV, vout: 3, script: new Uint8Array(0), sequence: 0xfffffff0 }] }
  const pre = [...bip143Preimage(tx, 0, lock, 777n, 0x41)], n = pre.length
  const want = { TXID: pre.slice(68, 100), _sc: pre.slice(104, n - 52), _v8: pre.slice(n - 52, n - 44), _seq: pre.slice(n - 44, n - 40),
    _tick: [...pre.slice(n - 44, n - 40), 0], _ho: pre.slice(n - 40, n - 8), _lock: [...pre.slice(n - 8, n - 4), 0] }
  for (const thread of [false, true]) for (const order of ['walk', 'used']) for (let b = 0; b < 16; b++) {
    const need = { v8: !!(b & 1), txid: !!(b & 4), sc: !!(b & 8), ...(thread ? { tick: !!(b & 2) } : { lock: !!(b & 2), seq: !!(b & 2) }) }
    const asked = [need.txid && 'TXID', need.sc && '_sc', need.v8 && '_v8', thread ? need.tick && '_tick' : need.seq && '_seq', '_ho', need.lock && '_lock'].filter(Boolean)
    const r = v14.FRAME.preimageReads(need, thread, order)
    const run = await runScript(Uint8Array.from(v14.toBytes([v14.pushData(pre), ...r.ops])), jfCrypto)
    const stack = (run.stack ?? []).map((x) => hex(x))
    readsTried++
    const right = r.names.length === asked.length && asked.every((nm) => r.names.includes(nm))
      && stack.length === r.names.length && r.names.every((nm, k) => stack[k] === hex(want[nm]))
    check(right, `the preimage read, ${thread ? 'thread' : 'mainnet'}, ${order}, ${asked.join(' ')}: ${r.names.join(' ')} → ${run.error ?? stack.map((x) => x.slice(0, 8)).join(' ')}`)
    if (right) readsRight++
  }
}

// ── a thread's covenant: its ticks, judged by both thread judges ─────────────────────────────────────────────────────
const TSRC = 'VERSION SV 1\n' + SRC
const SV1 = versionBuild('SV', 1)
const GENESIS = [...sha256('a thread whose genesis is the covenant')]
const lockOf = (state) => Uint8Array.from(v14.compileCovenant(TSRC, { state }).script)
const COV = v14.compileCovenant(TSRC, { state: base }), LOCK = Uint8Array.from(COV.script)
const svPay = (pub) => Uint8Array.from([0xd1, 0x01, 0x00, 0x53, 0x56, 0x76, 0xa9, 0x14, ...hash160(pub), 0x88, 0xac])
const mainnetPay = (pub) => Uint8Array.from([0x76, 0xa9, 0x14, ...hash160(pub), 0x88, 0xac])
const tickOut = (o) => [...u64(o.value), o.locking.length, ...o.locking]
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
const ticks = []
for (const [what, want, o] of TICKS) {
  const spender = o.spender ?? []
  const t = await tick(GENESIS, 0, LOCK, 0n, [...o.outs, ...spender], o.sequence ?? 1, (pre) => {
    const sig = o.signer ? signOver(pre, o.signer, o.type) : []
    return Uint8Array.from(v14.toBytes(v14.covenantUnlock(COV, { sig, inputs: { spend: o.spend, newHolder: NEW.pub },
      spenderOutputs: spender.flatMap(tickOut), preimage: [...pre] })))
  }, SV1)
  ticks.push({ what, want, t })
}
const phpTicks = JSON.parse(execFileSync('php', [JUDGE_RUN, 'judge'], { maxBuffer: 1 << 28,
  input: JSON.stringify(ticks.map(b => ({ entry: hex(b.t.bytes), input: 0, lock: hex(LOCK), value: '0000000000000000' }))) }).toString())
let ticksRight = 0
for (const [k, b] of ticks.entries()) {
  let js
  try { js = await judge(parseEntry(b.t.bytes), 0, LOCK, 0n) } catch (e) { js = { accepted: null, error: `no verdict: ${e.message}` } }
  const p = phpTicks[k]
  const why = (v) => v.accepted ? 'accepted' : v.noVerdict ? `no verdict: ${v.message}` : v.thrown ? `${v.thrown}: ${v.message}`
    : v.error ? (typeof v.error === 'string' && /^[0-9a-f]+$/.test(v.error) ? Buffer.from(v.error, 'hex').toString() : v.error) : 'refused, false on top'
  const right = js.accepted === b.want && p.accepted === b.want
  check(right, `${b.what}: JavaScript ${why(js)}, PHP ${why(p)}, wanted ${b.want ? 'accepted' : 'refused'}`)
  if (right) ticksRight++
}
check(nopsWritten === 0, `${nopsWritten} compiled scripts hold a NOP`)

for (const b of bad.slice(0, 20)) console.log('  ✗ ' + b)
if (bad.length > 20) console.log(`  … ${bad.length - 20} more`)
console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [basic-sv 1.4 beta: frames of 85 bytes (mainnet) and 360 (thread); ` +
  `${calls} corpus programs, ${corpusSame} compiled as 1.3 beta compiles them and ${refusedSame} refused in the same words, ` +
  `${threadSame} with VERSION SV 1 the same; ${swapped} of ${ROUND.length * 2} covenants their state as 1.3 beta pushes it, then ` +
  `1.4 beta's frame, and smaller by at least the frame; ${readSame} read as ` +
  `1.3 beta reads its own, ${readBack} readings, mainnet and thread, compiled again to their bytes; ${joinsRead} of 6 covenants ` +
  `whose IF arms end alike read back; ${widthsSized} of ${WIDTHS.length} covenants with the width checks they should have, ` +
  `${widthsRead} of ${WIDTHS.length * 2} read back, mainnet and thread; ${hotsRight} of ${HOTS.length * 2} covenants with the ` +
  `values brought up they should have, ${hotsRead} read back to their bytes; ${originsRead} of ${ORIGINS.length * 2} readings that name ` +
  `a value where it is worked out compiled again to their bytes; ${SWEEP} programs made at random, ${sweepShrunk} smaller than 1.3 beta compiles them ` +
  `(${sweep13} bytes to ${sweep14}); ${spendsRight} of ${built.length} mainnet ` +
  `spends judged as they should be by both judges, 1.4 beta's after ${(tries14 / built14).toFixed(1)} tries each; the frame alone ` +
  `on ${FRAMES} spends, ${fitting} fitting, every S low, and ${edgesRight} of ${EDGES.length} digests at the edges judged by digestFits and both judges alike; ` +
  `the preimage read ${readsRight} of ${readsTried} ways as it should be; ${ticksRight} of ${TICKS.length} ticks judged as they should be by both judges]`)
process.exitCode = fail === 0 ? 0 : 1
