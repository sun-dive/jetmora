// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// SV revision 1's ticks (spec §3.3) judged in JavaScript and in PHP, which must agree, each case with the verdict the
// rules give it. Written apart (tools/interpreter-sv.mjs, server/interpreter-sv.php), the two are held to each other.
//   node tools/verify-sv-tick.mjs [ticks=3000] [seed=20261215]
//
//   the rules   each rule with cases on both sides of it, every step count pinned at the limit (5,000 accepted, 5,001
//               refused), and the edges the node's rules define: numbers read into 64 bits, results past 10,000 bytes,
//               the shifts' limits. A tick is built once, by the JavaScript writer (tools/thread.mjs's tick), and both
//               services' judges judge its bytes: tools/thread.mjs's judge and CovenantThread::judge
//               (tools/judge-run.php). A case that calls verifyTick itself calls both.
//   at random   ticks nobody wrote, from every opcode, numbers of every form and size, signatures right and wrong,
//               branches and returns: the same verdict, the same stack, and the same kind of refusal (a false item on
//               top, or an error). Where the runs finish, the same count of steps, found by padding the unlocking
//               script with OP_NOPs until the 5,000th step is passed.
// Signatures are node's (node:crypto signs SHA-256 of what it is given, so given SHA-256 of the preimage it signs
// HASH256 of it, as BIP143 does); the judges verify them with tools/secp256k1.mjs and server/secp256k1.php.
import { execFileSync } from 'node:child_process'
import { createHash, generateKeyPairSync, sign as nodeSign } from 'node:crypto'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { tick, judge, OTHER_VERSION } from './thread.mjs'
import { versionBuild } from './dispatch.mjs'
import { parseEntry } from './entry.mjs'
import { preimage as preimageOf } from './preimage.mjs'
import { verifyTick, svBytes, SV1_DECLARATION, cat, compactSize } from './interpreter-sv.mjs'
import { jfCrypto } from './jf-crypto.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const args = process.argv.slice(2)
const N_TICKS = Number(args[0] ?? 3000), SEED = Number(args[1] ?? 20261215)
const hex = b => Buffer.from(b).toString('hex'), unhex = h => Uint8Array.from(Buffer.from(h, 'hex'))
const sha256 = b => Uint8Array.from(createHash('sha256').update(b).digest())
const hash160 = b => Uint8Array.from(createHash('ripemd160').update(sha256(b)).digest())
const le64 = v => { const o = new Uint8Array(8); let x = BigInt(v); for (let k = 0; k < 8; k++) { o[k] = Number(x & 0xffn); x >>= 8n } return o }
let pass = 0, fail = 0
const ok = (c, what) => { c ? pass++ : fail++; console.log(`  ${c ? '✓' : '✗'} ${what}`) }
const php = (mode, cases) => JSON.parse(execFileSync('php', [join(HERE, 'judge-run.php'), mode],
  { input: JSON.stringify(cases), maxBuffer: 1 << 30, stdio: ['pipe', 'pipe', 'inherit'] }).toString())

const D = [...SV1_DECLARATION], SV1 = versionBuild('SV', 1)
const NOP = 0x61, LIMIT = 5000
const rep = (b, n) => Array(n).fill(b)
/** A push of these bytes, in the shortest form. */
const push = b => {
  const n = b.length
  return [...(n <= 75 ? [n] : n <= 0xff ? [0x4c, n] : n <= 0xffff ? [0x4d, n & 0xff, n >> 8]
    : [0x4e, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24]), ...b]
}
const num = v => push([...svBytes(BigInt(v))])
/** The tick's preimage over another script code: 104 bytes before it and 52 after (spec §3). */
const over = (pre, sc) => cat(pre.subarray(0, 104), compactSize(sc.length), Uint8Array.from(sc), pre.subarray(pre.length - 52))

// ── keys: node's, a signature over HASH256 of what is signed ─────────────────────────────────────────────────────────
const keyPair = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' })
  const spki = publicKey.export({ format: 'der', type: 'spki' }), p = spki.subarray(spki.length - 65)
  return { privateKey, pub: Uint8Array.of(p[64] & 1 ? 3 : 2, ...p.subarray(1, 33)) }
}
const KEY = keyPair(), OTHER = keyPair(), THIRD = keyPair()
/** A DER signature by k over HASH256 of m. */
const sign = (m, k = KEY) => Uint8Array.from(nodeSign('sha256', sha256(m), k.privateKey))
const P2PKH = [0x76, 0xa9, 0x14, ...hash160(KEY.pub), 0x88, 0xac]

// ── both judges ──────────────────────────────────────────────────────────────────────────────────────────────────────
const TIP = sha256(Buffer.from('the tip this tick spends'))
/** A tick spending lock, its unlocking script made by unlock from the preimage: its bytes, as both judges take them. */
async function ticked(lock, unlock, version = SV1) {
  const t = await tick(TIP, 0, lock, 1n, [{ value: 1n, locking: [...D, 0x51] }], 1, unlock, version)
  return { entry: hex(t.bytes), input: 0, lock: hex(Uint8Array.from(lock)), value: hex(le64(1)) }
}
/** One form for both answers: its kind (accepted, false, steps, another version, error, no verdict, thrown) and stack. */
function kindOf(r, errorHex) {
  if (r.noVerdict) return { kind: 'no verdict', why: r.message }
  if (r.thrown) return { kind: 'thrown', why: `${r.thrown}: ${r.message}` }
  if (r.accepted) return { kind: 'accepted', stack: r.stack }
  if (r.stack) return { kind: 'false', stack: r.stack }
  const why = errorHex ? Buffer.from(r.error, 'hex').toString() : r.error
  return { kind: why === OTHER_VERSION ? 'another version' : /steps/.test(why) ? 'steps' : 'error', why }
}
const jsKind = v => kindOf({ ...v, stack: v.stack?.map(hex) })
/** Judge ticks with both services' judges: [{ php, js }, ...]. */
async function judgeBoth(ticks) {
  const p = php('judge', ticks.map(({ entry, input, lock, value }) => ({ entry, input, lock, value })))
  const out = []
  for (const [k, t] of ticks.entries()) {
    let js
    try { js = jsKind(await judge(parseEntry(unhex(t.entry)), t.input, unhex(t.lock), 1n)) }
    catch (e) { js = { kind: e?.constructor?.name === 'VersionError' ? 'no verdict' : 'thrown', why: e?.message } }
    out.push({ php: kindOf(p[k], true), js })
  }
  return out
}
/** InterpreterSV::verifyTick on each case, in one PHP process. */
const phpVerify = cases => php('sv-tick', cases.map(c => ({ unlocking: hex(c.unlocking), lock: hex(c.lock),
  preimage: c.preimage ? hex(c.preimage) : null }))).map(r => kindOf(r, false))
/** tools/interpreter-sv.mjs's verifyTick on each case. */
async function jsVerify(cases) {
  const out = []
  for (const c of cases) {
    try { out.push(jsKind(await verifyTick({ unlocking: c.unlocking, lock: c.lock, preimage: c.preimage ?? null, crypto: jfCrypto }))) }
    catch (e) { out.push({ kind: 'thrown', why: `${e?.constructor?.name}: ${e?.message}` }) }
  }
  return out
}
/** verifyTick itself, in both: [{ php, js }, ...]. */
async function verifyBoth(cases) {
  const p = phpVerify(cases), j = await jsVerify(cases)
  return cases.map((_, k) => ({ php: p[k], js: j[k] }))
}
const same = (a, b) => a.kind === b.kind && JSON.stringify(a.stack ?? null) === JSON.stringify(b.stack ?? null)
const show = r => `${r.kind}${r.stack ? ` [${r.stack.join(' ').slice(0, 60)}]` : ''}${r.why ? ` (${r.why.slice(0, 90)})` : ''}`
/** Both judges give this kind, and agree. */
const expect = (r, kind, what) =>
  ok(r.php.kind === kind && same(r.php, r.js), r.php.kind === kind && same(r.php, r.js) ? `${what}: ${kind}`
    : `${what}: expected ${kind}; PHP ${show(r.php)}, JavaScript ${show(r.js)}`)
const one = async (lock, unlock, version) => (await judgeBoth([await ticked(lock, unlock, version)]))[0]
const bytes = b => () => b
/** An unlocking script: a signature over HASH256 of what signs makes of the preimage, its type byte, the key, then after. */
const signed = ({ k = KEY, type = 0x01, signs = p => p, after = [] } = {}) =>
  pre => [...push([...sign(signs(pre), k), type]), ...push(KEY.pub), ...after]
/** At the limit and one step past it: accepted, then refused for its steps. */
async function atLimit(build, what) {
  const [a, b] = await judgeBoth([await build(0), await build(1)])
  const good = a.php.kind === 'accepted' && same(a.php, a.js) && b.php.kind === 'steps' && same(b.php, b.js)
  ok(good, good ? `${what}: 5,000 accepted, 5,001 refused` : `${what}: at the limit PHP ${show(a.php)}, JavaScript ${show(a.js)}; past it PHP ${show(b.php)}, JavaScript ${show(b.js)}`)
}

console.log('── rule 1: the lock declares SV revision 1, and the run steps over the declaration ──')
expect(await one([...D, ...P2PKH], signed()), 'accepted', 'a pay-to-key-hash tick, signed with type 0x01')
expect(await one([...D, ...P2PKH], signed(), versionBuild('JF', 3)), 'another version', 'the same tick naming JF 3')
{
  const zero = over(new Uint8Array(157), [])
  const [r, v] = await verifyBoth([{ unlocking: Uint8Array.of(0x51), lock: Uint8Array.of(0x51) },
    { unlocking: new Uint8Array(0), lock: Uint8Array.from([...D, 0x62, ...push([1, 0, 0x53, 0x56]), 0x87]), preimage: zero }])
  expect(r, 'error', 'verifyTick given a lock without the declaration')
  expect(v, 'false', '...and OP_VER reads the version from the preimage it is given, here none')
}
expect(await one([...D, 0x62, ...push([1, 0, 0x53, 0x56]), 0x87], bytes([0x51])), 'accepted', 'OP_VER pushes the version the entry names, SV 1: 01 00 53 56')
expect(await one([...D, ...push([1, 0, 0x53, 0x56]), 0x65, 0x51, 0x67, 0x00, 0x68], bytes([0x51])), 'accepted', 'OP_VERIF takes the branch for SV 1')
expect(await one([...D, ...push([2, 0, 0x53, 0x56]), 0x65, 0x51, 0x67, 0x00, 0x68], bytes([0x51])), 'false', '...and the other for another version')
expect(await one([...D, ...push([1, 0, 0x53, 0x56, 0]), 0x65, 0x00, 0x67, 0x51, 0x68], bytes([0x51])), 'accepted',
  '...and for 5 bytes that start with the version: it compares 4 bytes, and these are 5')

console.log('\n── rule 2: a signature signs the preimage, type 0x01, over the script code Chronicle gives it ──')
for (const [t, name] of [[0x41, 'ALL|FORKID'], [0x21, 'ALL|CHRONICLE'], [0x81, 'ALL|ANYONECANPAY'], [0x02, 'NONE'], [0x03, 'SINGLE'], [0x00, 'no type']])
  expect(await one([...D, ...P2PKH], signed({ type: t })), 'error', `type 0x${t.toString(16).padStart(2, '0')} (${name})`)
{
  // a 0x00 put before R or S: DER still, but padded, so not strict. From a signature short enough that it stays within
  // 73 bytes with its type byte, so the padding is what refuses it
  const short = pre => { for (;;) { const s = sign(pre); if (s.length <= 70) return s } }
  const pad = (der, which) => {
    const lenR = der[3], r = [...der.subarray(4, 4 + lenR)], s = [...der.subarray(6 + lenR)]
    const R = which === 'R' ? [0, ...r] : r, S = which === 'S' ? [0, ...s] : s
    return [0x30, 4 + R.length + S.length, 0x02, R.length, ...R, 0x02, S.length, ...S]
  }
  for (const which of ['R', 'S'])
    expect(await one([...D, ...P2PKH], pre => [...push([...pad(short(pre), which), 1]), ...push(KEY.pub)]), 'error', `a signature whose ${which} is padded: not strict DER`)
}
expect(await one([...D, ...P2PKH], signed({ k: OTHER })), 'false', 'a signature by another key')
expect(await one([...D, ...P2PKH], signed({ signs: p => { const q = Uint8Array.from(p); q[q.length - 52] ^= 2; return q } })), 'false',
  'a signature over another preimage (its value changed)')
{
  const sep = [...D, 0xab, ...P2PKH]
  expect(await one(sep, signed({ signs: p => over(p, sep.slice(6)) })), 'accepted', 'after an OP_CODESEPARATOR the script code is what follows it')
  expect(await one(sep, signed()), 'false', '...signed over the whole lock instead')
  expect(await one(D, signed({ signs: p => over(p, [0xac, ...D]), after: [0xab, 0xac] })), 'accepted',
    'a signature checked in the unlocking script signs the lock after it (Chronicle)')
  expect(await one(D, signed({ signs: p => over(p, [0xac]), after: [0xab, 0xac] })), 'false', '...signed without the lock')
}
expect(await one([...D, ...push(KEY.pub), 0xac, 0x91], bytes([0x00])), 'accepted', 'an empty signature is false, not an error: OP_CHECKSIG OP_NOT')
expect(await one([...D, ...push([...KEY.pub.slice(0, 32)]), 0xac], pre => push([...sign(pre), 1])), 'error',
  'a key of 32 bytes is neither compressed nor uncompressed')
expect(await one([...D, 0x76, ...push(KEY.pub), 0xad, ...push(KEY.pub), 0xac], pre => push([...sign(pre), 1])), 'accepted',
  'one signature checked twice in the lock')
{
  const ms = [...D, 0x52, ...push(KEY.pub), ...push(OTHER.pub), ...push(THIRD.pub), 0x53, 0xae]
  const sigs = (...ks) => pre => [0x00, ...ks.flatMap(k => push([...sign(pre, k), 1]))]
  expect(await one(ms, sigs(KEY, THIRD)), 'accepted', 'CHECKMULTISIG 2 of 3, in the keys\' order')
  expect(await one(ms, sigs(THIRD, KEY)), 'false', '...out of their order')
  expect(await one(ms, pre => [0x51, ...push([...sign(pre, KEY), 1]), ...push([...sign(pre, THIRD), 1])]), 'accepted',
    '...its extra item need not be empty (no NULLDUMMY for version 2)')
}

console.log('\n── rule 3: the unlocking script may be any script ──')
expect(await one([...D, 0x52, 0x87], bytes([0x51, 0x51, 0x93])), 'accepted', 'OP_1 OP_1 OP_ADD in the unlocking script, then OP_2 OP_EQUAL')
expect(await one([...D, 0x51], bytes([0x00, 0x63, 0x51, 0x67, 0x51, 0x68])), 'accepted', 'an IF in the unlocking script, closed there')
expect(await one([...D, 0x52, 0x87], bytes([0x51, 0x6a, 0xff])), 'false', 'an OP_RETURN ends the unlocking script, and the lock still runs')

console.log('\n── rule 4: the lock runs as a second, separate run ──')
expect(await one([...D, 0x68, 0x51], bytes([0x51, 0x63])), 'error', 'an IF opened in the unlocking script cannot be closed by the lock')
expect(await one([...D, 0x6c], bytes([0x51, 0x6b])), 'error', 'the alt stack does not carry over')
expect(await one([...D, 0x93, 0x53, 0x87], bytes([0x51, 0x52])), 'accepted', 'the main stack does: 1 2, then OP_ADD OP_3 OP_EQUAL')

console.log('\n── rule 5: accepted when the lock leaves a true item on top ──')
expect(await one([...D, 0x51], bytes([0x51, 0x51])), 'accepted', 'three items, the top one true (no clean-stack rule)')
expect(await one([...D, 0x00], bytes([0x51])), 'false', 'the top item zero')
expect(await one([...D, ...push([0x80])], bytes([0x51])), 'false', 'the top item negative zero')
expect(await one([...D, ...push([0, 0, 0x80])], bytes([0x51])), 'false', 'the top item a longer negative zero')
expect(await one([...D, 0x75], bytes([0x51])), 'false', 'nothing left')
expect(await one([...D, 0x51, 0x6a, 0xff, 0xff], bytes([0x51])), 'accepted', 'OP_RETURN ends the lock and the stack stands, whatever follows')
expect(await one([...D, 0x51, 0x63, 0x51, 0x6a, 0x68, 0x00], bytes([0x51])), 'accepted', 'OP_RETURN inside an IF: nothing more runs, and the IF still closes')
expect(await one([...D, 0x51, 0x63, 0x6a, 0x68, 0xba], bytes([0x51])), 'accepted', '...and an opcode after it that does not run is not one that fails')
expect(await one([...D, 0x51, 0x63, 0x6a, 0x68, 0x4c], bytes([0x51])), 'error', '...but a push running past the end still fails the script')
expect(await one([...D, 0x51, 0x63, 0x6a], bytes([0x51])), 'error', '...and so does the IF it leaves open')
expect(await one([...D, 0x51, 0x69, 0xff], bytes([0x51])), 'error', 'an opcode BSV does not run')
for (const op of [0xb0, 0xb1, 0xb2, 0xb8, 0xb9]) expect(await one([...D, op, 0x51], bytes([0x51])), 'error', `upgradable NOP 0x${op.toString(16)}`)
expect(await one([...D, 0x00, 0x63, 0xb0, 0xba, 0x50, 0x68, 0x51], bytes([0x51])), 'accepted', 'those in a branch not taken do not run')

console.log('\n── rule 7: 500,000-byte scripts and 10,000-byte numbers ──')
{
  const skip = total => [...D, 0x00, 0x63, ...rep(NOP, total - D.length - 4), 0x68, 0x51]
  expect(await one(skip(500000), bytes([0x51])), 'accepted', 'a lock of 500,000 bytes, nearly all in a branch not taken')
  expect(await one(skip(500001), bytes([0x51])), 'error', 'a lock of 500,001 bytes')
  const [u] = await verifyBoth([{ unlocking: Uint8Array.from(rep(NOP, 500001)), lock: Uint8Array.from([...D, 0x51]) }])
  expect(u, 'error', 'an unlocking script of 500,001 bytes')
  expect(await one([...D, 0x8b, 0x75, 0x51], bytes(push([1, ...rep(0, 9999)]))), 'accepted', 'OP_1ADD on a 10,000-byte number')
  expect(await one([...D, 0x8b, 0x75, 0x51], bytes(push([1, ...rep(0, 10000)]))), 'error', '...on a 10,001-byte number')
  const big = n => push([...rep(0, n - 1), 0x40])                    // 2^(8n - 2), n bytes
  expect(await one([...D, 0x95, 0x82, ...num(10000), 0x87], bytes([...big(5000), ...big(5000)])), 'accepted',
    'OP_MUL of two 5,000-byte numbers: 10,000 bytes, the most a result may be')
  expect(await one([...D, 0x95, 0x75, 0x51], bytes([...big(5000), ...big(5001)])), 'error', '...and of 5,000 and 5,001 bytes: 10,001, past the limit')
  expect(await one([...D, 0x8b, 0x75, 0x51], bytes(push([...rep(0xff, 9999), 0x7f]))), 'error', 'OP_1ADD past the largest 10,000-byte number')
  expect(await one([...D, 0x8d, 0x75, 0x51], bytes(push([...rep(0, 9999), 0x40]))), 'error', 'OP_2MUL past it')
  // these read numbers, so are held to the limit: a true item of 10,001 bytes is no number
  const long = push([1, ...rep(0, 10000)])
  for (const [op, name, args] of [[0x91, 'OP_NOT', long], [0x92, 'OP_0NOTEQUAL', long],
                                  [0x9a, 'OP_BOOLAND', [0x51, ...long]], [0x9b, 'OP_BOOLOR', [0x51, ...long]]])
    expect(await one([...D, op, 0x75, 0x51], bytes(args)), 'error', `${name} of a 10,001-byte number`)
  expect(await one([...D, 0x9b], bytes([0x51, ...push([1, ...rep(0, 9999)])])), 'accepted', 'OP_BOOLOR of a 10,000-byte one')
  expect(await one([...D, 0x69, 0x51], bytes(long)), 'accepted', 'OP_VERIFY tests an item, and reads no number: 10,001 bytes are true')
}

console.log('\n── the node\'s numbers: into 64 bits, and the shifts\' limits ──')
{
  const data = push([...Buffer.from('abcdef')])
  expect(await one([...D, 0xb3, ...push([...Buffer.from('b')]), 0x87], bytes([...data, ...num(1), ...push([1, ...rep(0, 8)])])), 'accepted',
    'OP_SUBSTR reads 1 written in 9 bytes')
  expect(await one([...D, 0xb3, 0x75, 0x51], bytes([...data, ...num(1), ...push([1, ...rep(0, 9)])])), 'error', '...but not in 10: it does not fit in 64 bits')
  expect(await one([...D, 0xb4, 0x75, 0x51], bytes([...data, ...push([1, ...rep(0, 7), 0x81])])), 'error', 'OP_LEFT of a 9-byte number whose ninth byte is not only a sign')
  expect(await one([...D, 0xb4, 0x82, 0x00, 0x87], bytes([...data, ...push([...rep(0, 8), 0x80])])), 'accepted', 'OP_LEFT of 9 bytes of negative zero: 0')
  expect(await one([...D, 0xb5, 0x75, 0x51], bytes([...data, ...num(2n ** 40n)])), 'error', 'OP_RIGHT of 2^40: past 32 bits, out of range')
  expect(await one([...D, 0xb3, 0x75, 0x51], bytes([...push([]), ...num(0), ...num(0)])), 'error', 'OP_SUBSTR of nothing, from 0 for 0: no byte to begin at')
  expect(await one([...D, 0xb7, ...num(-2), 0x87], bytes([...num(-5), ...num(1)])), 'accepted', 'OP_RSHIFTNUM takes -5 one bit right to -2')
  expect(await one([...D, 0xb7, 0x00, 0x87], bytes([...num(-1), ...num(1)])), 'accepted', '...and -1 to 0')
  expect(await one([...D, 0xb7, 0x00, 0x87], bytes([...num(5), ...num(0x7fffffff)])), 'accepted', '...and 5 by 2^31 - 1 bits to 0')
  expect(await one([...D, 0xb7, 0x75, 0x51], bytes([...num(5), ...num(0x80000000)])), 'error', '...but a shift of 2^31 bits fails')
  expect(await one([...D, 0xb6, 0x82, ...num(10000), 0x87], bytes([...num(1), ...num(79998)])), 'accepted', 'OP_LSHIFTNUM of 1 by 79,998 bits: 10,000 bytes')
  expect(await one([...D, 0xb6, 0x75, 0x51], bytes([...num(1), ...num(79999)])), 'error', '...by 79,999: 10,001')
  expect(await one([...D, 0xb6, 0x00, 0x87], bytes([...num(0), ...num(80007)])), 'accepted', 'OP_LSHIFTNUM of 0 by 80,007 bits: 0')
  expect(await one([...D, 0xb6, 0x75, 0x51], bytes([...num(0), ...num(80008)])), 'error', '...by 80,008: the node refuses what cannot fit before it shifts, even 0')
  expect(await one([...D, 0xb6, ...num(-12), 0x87], bytes([...num(-3), ...num(2)])), 'accepted', 'OP_LSHIFTNUM of -3 by 2: -12')
  expect(await one([...D, 0x8e, ...num(-1), 0x87], bytes(num(-3))), 'accepted', 'OP_2DIV of -3: -1, truncating')
  expect(await one([...D, 0x97, ...num(-1), 0x87], bytes([...num(-7), ...num(3)])), 'accepted', 'OP_MOD of -7 by 3: -1, the dividend\'s sign')
  expect(await one([...D, 0x80, ...push([5, 0, 0, 0x80]), 0x87], bytes([...num(-5), ...num(4)])), 'accepted', 'OP_NUM2BIN of -5 into 4 bytes: 05 00 00 80')
  expect(await one([...D, 0x81, ...num(-5), 0x87], bytes(push([5, 0, 0, 0x80]))), 'accepted', 'OP_BIN2NUM of 05 00 00 80: -5')
  expect(await one([...D, 0x80, 0x75, 0x51], bytes([...num(256), ...num(1)])), 'error', 'OP_NUM2BIN of 256 into 1 byte')
  expect(await one([...D, 0xa5], bytes([...num(1), ...num(1), ...num(5)])), 'accepted', 'OP_WITHIN of 1 in 1 to 5: the minimum is in')
  expect(await one([...D, 0xa5], bytes([...num(5), ...num(1), ...num(5)])), 'false', '...and of 5: the maximum is out')
  expect(await one([...D, 0x79, ...num(8), 0x87], bytes([...num(7), ...num(8), ...push(rep(0, 100))])), 'accepted', 'OP_PICK reads its depth in any form: 0 in 100 bytes')
}

console.log('\n── rule 7: at most 5,000 steps, both runs together ──')
// each case's count is written out: the unlocking script's push of one byte is 1 step, OP_1 is 1, and so on
const filled = (lockBody, nops, unlock = [0x01, 0x01]) => x => ticked([...D, ...lockBody, ...rep(NOP, nops + x)], bytes(unlock))
const b64 = rep(0x01, 64), b63 = rep(0x01, 63)
await atLimit(filled([0x51], 4998), 'one step an opcode: 1 + 1 + 4,998 NOPs')
await atLimit(filled([...push(b63), 0x75, 0x51], 4996), 'a push of 63 bytes is 1 step (63 is not a whole 64), and a drop takes none for its bytes')
await atLimit(filled([...push(b64), 0x75, 0x51], 4995), 'a push of 64 bytes is 2 steps: 1 + 2 + 1 + 1 + 4,995')
await atLimit(filled([...push(b64), 0x76, 0x7c, 0x6d, 0x51], 4992), 'a copy writes its bytes, a move and a drop do not: DUP 2, SWAP 1, 2DROP 1')
await atLimit(filled([...push(b64), ...push(b64), 0x7d, 0x6d, 0x75, 0x51], 4990), 'OP_TUCK copies: 2 steps')
await atLimit(filled([...push(b64), 0x6b, 0x6c, 0x75, 0x51], 4993), 'to the alt stack and back is a move: 1 step each')
await atLimit(filled([...push(b64), 0xa8, 0x75, 0x51], 4993), 'a hash reads its bytes: OP_SHA256 of 64 is 2 steps')
await atLimit(x => ticked([...D, ...rep(NOP, 2499), 0x51], bytes([0x51, ...rep(NOP, 2499 + x)])), 'the two runs count together: 2,500 in each')
await atLimit(filled([...push(b64), 0x82, 0x6d, 0x51], 4994), 'OP_SIZE writes its number, and its item stays where it was: 1 step')
await atLimit(filled([...push(rep(0, 64)), 0x73, 0x75, 0x51], 4994), 'OP_IFDUP of a false item copies nothing: 1 step')
await atLimit(filled([...push(b64), 0x73, 0x6d, 0x51], 4993), '...of a true one, 2')
await atLimit(filled([...push(b64), 0x63, 0x51, 0x68], 4993), 'OP_IF reads what it tests: 2 steps')
await atLimit(filled([...num(3), ...num(4), ...push(rep(0, 64)), 0x79, 0x6d, 0x75, 0x51], 4991),
  'OP_PICK writes what it copies, and its depth, 64 bytes here, costs nothing for them: 1')
await atLimit(filled([...num(3), ...num(4), ...push(rep(0, 64)), 0x7a, 0x6d, 0x51], 4992), 'OP_ROLL is a move, its depth too: 1')
await atLimit(filled([...push(b64), ...push(b63), 0x7e, 0x75, 0x51], 4991), 'OP_CAT reads both and writes 127: 1 + 1 + 0 + 1')
await atLimit(filled([...push(KEY.pub), 0xac, 0x91], 4996, [0x00]), 'an empty signature is not checked, so no preimage is read: 1 + 1 + 1 + 1')
await atLimit(filled([0x00, 0x00, 0x00, 0xae, 0x75, 0x51], 4993), 'CHECKMULTISIG of no keys: 1 itself')
await atLimit(filled([...push(rep(0, 64)), 0x00, 0x00, 0xae, 0x75, 0x51], 4991), '...and it reads its extra item: 64 bytes, 1 more')
await atLimit(x => ticked([...D, ...rep(NOP, 4996 + x)], bytes([0x01, 0x01, 0x00, 0x63, ...rep(NOP, 9000), 0x67, 0x68])),
  'a branch not taken costs nothing, nor its OP_ELSE; the ENDIF of the branch taken costs 1')
{
  const [a, b] = await judgeBoth([await ticked([...D, 0x00, 0x63, ...rep(NOP, 6000), 0x68, 0x51], bytes([0x01, 0x01])),
                                   await ticked([...D, 0x51, 0x63, ...rep(NOP, 6000), 0x68, 0x51], bytes([0x01, 0x01]))])
  expect(a, 'accepted', 'a branch not taken costs nothing: 6,000 NOPs in it')
  expect(b, 'steps', '...and the same branch taken')
}
{
  // a signature check reads its preimage: 104 bytes, the script code and its length, then 52 (spec §3)
  const steps = n => { const lock = 5 + n + 25, pre = 104 + compactSize(lock).length + lock + 52; return 3 + n + 4 + 2 + Math.floor(pre / 64) }
  let n = 4000
  while (steps(n + 1) <= LIMIT) n++
  await atLimit(x => ticked([...D, ...rep(NOP, n + x), ...P2PKH], signed()), `a signature check reads its preimage: ${n} NOPs ahead of pay-to-key-hash take ${steps(n)} steps`)
}

console.log('\n── what the steps bound ──')
{
  let t = performance.now()
  const [r] = await judgeBoth([await ticked([...D, 0x51, ...num(100000000), 0x80], bytes([0x01, 0x01]))])
  expect(r, 'steps', `OP_NUM2BIN of 100,000,000 bytes is refused before it builds them (both judges, ${(performance.now() - t).toFixed(0)} ms)`)
  t = performance.now()
  const [h] = await judgeBoth([await ticked([...D, ...push(b64), ...Array(2000).fill([0x76, 0xa8, 0x75]).flat(), 0x51], bytes([0x01, 0x01]))])
  expect(h, 'steps', `a lock hashing one item again and again is refused at the limit (${(performance.now() - t).toFixed(0)} ms)`)
}

// ── at random ────────────────────────────────────────────────────────────────────────────────────────────────────────
console.log(`\n── ${N_TICKS} ticks at random (seed ${SEED}) ──`)
let st = SEED >>> 0 || 1
const rnd = () => { st ^= st << 13; st >>>= 0; st ^= st >>> 17; st ^= st << 5; st >>>= 0; return st / 2 ** 32 }
const int = (lo, hi) => lo + Math.floor(rnd() * (hi - lo + 1))
const pick = a => a[Math.floor(rnd() * a.length)]
const chance = p => rnd() < p
const rbytes = n => Array.from({ length: n }, () => int(0, 255))
const EDGES = [0n, 1n, -1n, 127n, 128n, 255n, 256n, -128n, -255n, 0x7fffffffn, 0x80000000n, -0x7fffffffn, -0x80000000n,
  (1n << 63n) - 1n, 1n << 63n, -(1n << 63n), (1n << 64n) - 1n, 79998n, 79999n, 80007n, 80008n, 10000n]
/** A number in its shortest form, or a longer one the node reads the same, or negative zero. */
function numberBytes() {
  const r = rnd()
  let v = r < 0.45 ? BigInt(int(-20, 20)) : r < 0.6 ? BigInt(int(-70000, 70000)) : r < 0.75 ? pick(EDGES)
    : BigInt('0x' + Buffer.from(rbytes(r < 0.95 ? int(1, 120) : int(120, 2500))).toString('hex') + '1') * (chance(0.5) ? -1n : 1n)
  const b = [...svBytes(v)]
  if (chance(0.12)) {                                                // padded: the magnitude, zeros, the sign last
    const neg = v < 0n, m = b.length ? [...b] : []
    if (m.length) m[m.length - 1] &= 0x7f
    if (m.length && !(b.at(-1) & 0x7f) && b.length > 1) m.pop()     // the sign had a byte of its own
    const pad = [...m, ...rep(0, int(1, chance(0.8) ? 3 : 12))]
    if (neg) pad[pad.length - 1] |= 0x80
    return pad
  }
  if (chance(0.02)) return pick([[0x80], [0, 0x80], [0, 0, 0, 0x80]])
  return b
}
const ITEM_LENGTHS = [0, 1, 2, 4, 9, 10, 20, 32, 33, 63, 64, 65, 127, 128, 129, 200]
function itemBytes() { return rbytes(chance(0.92) ? pick(ITEM_LENGTHS) : int(200, 3000)) }
// every opcode BSV runs, and a few it does not; the common ones more often
const OPCODES = [0x61, 0x62, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
  0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x8b, 0x8c,
  0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
  0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb3, 0xb4, 0xb5,
  0xb6, 0xb7, 0x4f, 0x51, 0x52, 0x53, 0x60]
const COMMON = [0x76, 0x75, 0x7c, 0x7b, 0x78, 0x93, 0x94, 0x87, 0x7e, 0x7f, 0x82, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0x80, 0x81, 0x79, 0x7a]
const RARE = [0x50, 0x89, 0x8a, 0xb0, 0xb1, 0xb2, 0xb8, 0xb9, 0xba, 0xff]
/** Random code: pushes, opcodes, and now and then a branch, balanced or not. */
function code(len, depth = 0) {
  const s = []
  for (let i = 0; i < len; i++) {
    const r = rnd()
    if (r < 0.28) s.push(...push(numberBytes()))
    else if (r < 0.36) s.push(...(chance(0.15) ? [0x4d, ...(() => { const b = itemBytes(); return [b.length & 0xff, b.length >> 8, ...b] })()] : push(itemBytes())))
    else if (r < 0.42) s.push(int(0x51, 0x60))
    else if (r < 0.47 && depth < 3) {                               // a branch
      s.push(pick([0x63, 0x63, 0x64, 0x65, 0x66]), ...code(int(0, 5), depth + 1))
      if (chance(0.5)) s.push(0x67, ...code(int(0, 5), depth + 1))
      if (chance(0.03)) s.push(0x67)                                 // a second ELSE
      if (chance(0.96)) s.push(0x68)
    } else if (r < 0.48) s.push(pick(RARE))
    else if (r < 0.75) s.push(pick(COMMON))
    else s.push(pick(OPCODES))
  }
  return s
}
/** A random tick: its lock first (the preimage covers it), then the unlocking script, which may sign that preimage. */
function randomTick() {
  const shape = rnd()
  let lockBody
  if (shape < 0.12) lockBody = [...code(int(0, 6)), ...P2PKH, ...code(int(0, 4))]
  else if (shape < 0.2) lockBody = [...code(int(0, 4)), pick([0xac, 0xad]), ...code(int(0, 6))]
  else if (shape < 0.26) lockBody = [0x52, ...push(KEY.pub), ...push(OTHER.pub), ...push(THIRD.pub), 0x53, pick([0xae, 0xaf]), ...code(int(0, 4))]
  else lockBody = code(int(1, 25))
  if (chance(0.3)) lockBody.push(0x51)
  const lock = Uint8Array.from([...D, ...lockBody])
  const entry = { version: SV1, inputs: [{ prevEntry: TIP, index: 0, unlocking: new Uint8Array(0), sequence: int(0, 5) }],
                  outputs: [{ value: 1n, locking: Uint8Array.from([...D, 0x51]) }], locktime: 0 }
  const pre = Uint8Array.from(preimageOf({ entry, inputIndex: 0, scriptCode: lock, value: BigInt(int(0, 1000)) }))
  const good = k => [...sign(pre, k), 1]
  const sigItem = () => pick([good(KEY), good(KEY), good(OTHER), good(THIRD), [...sign(pre.subarray(1), KEY), 1], [], [...good(KEY).slice(0, -1), 0x41], rbytes(72)])
  const body = []
  for (let i = int(0, 12); i > 0; i--) body.push(...(chance(0.6) ? push(numberBytes()) : push(itemBytes())))
  if (shape < 0.2) body.push(...push(sigItem()), ...push(pick([KEY.pub, KEY.pub, OTHER.pub, rbytes(33)])))
  else if (shape < 0.26) body.push(chance(0.9) ? 0x00 : 0x51, ...push(pick([good(KEY), []])), ...push(pick([good(THIRD), good(OTHER), []])))
  const tail = chance(0.25) ? code(int(1, 6)) : []
  if (chance(0.08)) {                                                // a signature checked in the unlocking script
    const rest = code(int(0, 3))                                     // it signs all that follows its separator, and the lock
    body.push(...push([...sign(over(pre, [0xac, ...rest, ...tail, ...lock])), 1]), ...push(KEY.pub), 0xab, 0xac, ...rest)
  }
  body.push(...tail)
  return { body: Uint8Array.from(body), lock, preimage: pre }
}
/** The unlocking script with k NOPs ahead, then an OP_CODESEPARATOR, so no script code depends on k. */
const padded = (t, k) => ({ unlocking: Uint8Array.from([...rep(NOP, k), 0xab, ...t.body]), lock: t.lock, preimage: t.preimage })

const ticks = Array.from({ length: N_TICKS }, randomTick)
const judged = await verifyBoth(ticks.map(t => padded(t, 0)))
const differ = []
const tally = {}
// a refusal by an error is one answer, whichever error: the order in which a failing opcode meets its limits is no
// verdict (an OP_NUM2BIN of more than 2^31 bytes is past both its range and the steps)
const refused = r => r.kind === 'error' || r.kind === 'steps'
for (const [k, r] of judged.entries()) {
  tally[r.php.kind] = (tally[r.php.kind] ?? 0) + 1
  if (!same(r.php, r.js) && !(refused(r.php) && refused(r.js))) differ.push(k)
}
for (const k of differ.slice(0, 6))
  console.log(`    differs, tick ${k}: unlocking ${hex(padded(ticks[k], 0).unlocking).slice(0, 120)}\n      lock ${hex(ticks[k].lock).slice(0, 160)}\n      PHP ${show(judged[k].php)}\n      JS  ${show(judged[k].js)}`)
const differences = {}
for (const k of differ) { const w = `PHP ${judged[k].php.kind}, JavaScript ${judged[k].js.why ?? judged[k].js.kind}`; differences[w] = (differences[w] ?? 0) + 1 }
for (const [w, n] of Object.entries(differences)) console.log(`    ${n} × ${w}`)
ok(differ.length === 0, `${N_TICKS - differ.length} of ${N_TICKS} ticks judged alike (PHP: ${Object.entries(tally).map(([k, n]) => `${n} ${k}`).join(', ')})`)

// the steps, where the runs finish: k NOPs ahead are k steps more, so the largest k still not refused for its steps is
// 5,000 less the tick's own count
const done = judged.map((r, k) => k).filter(k => ['accepted', 'false'].includes(judged[k].php.kind) && same(judged[k].php, judged[k].js))
const lo = { php: done.map(() => 0), js: done.map(() => 0) }, hi = { php: done.map(() => LIMIT + 1), js: done.map(() => LIMIT + 1) }
for (let round = 0; round < 14; round++) {
  for (const [side, run] of [['php', phpVerify], ['js', jsVerify]]) {
    const mids = done.map((_, i) => (lo[side][i] + hi[side][i]) >> 1)
    const rs = await run(done.map((k, i) => padded(ticks[k], mids[i])))
    rs.forEach((r, i) => { if (r.kind === 'steps') hi[side][i] = mids[i]; else lo[side][i] = mids[i] })
  }
}
const stepsOf = side => done.map((_, i) => LIMIT - lo[side][i])
const sp = stepsOf('php'), sj = stepsOf('js')
const stepDiffer = done.map((k, i) => i).filter(i => sp[i] !== sj[i])
for (const i of stepDiffer.slice(0, 6))
  console.log(`    steps differ, tick ${done[i]}: PHP ${sp[i]}, JavaScript ${sj[i]}\n      unlocking ${hex(padded(ticks[done[i]], 0).unlocking).slice(0, 120)}\n      lock ${hex(ticks[done[i]].lock).slice(0, 160)}`)
const spread = sp.length ? `${Math.min(...sp)} to ${Math.max(...sp)}` : 'none'
ok(stepDiffer.length === 0, `${done.length - stepDiffer.length} of ${done.length} finished ticks take the same steps in both (${spread})`)

console.log(`\n${fail ? '❌' : '✅'}  ${pass} passed, ${fail} failed`)
process.exit(fail ? 1 : 0)
