// © 2027 sun-dive. Business Source License 1.1 - see LICENSE.
//
// The costliest ticks jetForth 4's limits allow, each judged whole by both judges and timed.
//   node tools/time-jf4.mjs [words=] [at=4]       words: only the cases whose name holds it · at: how many run at once
// Each case fills the 500,000 steps, or the 100 signature checks, or the 500,000 bytes, with one thing. The times are this
// computer's; the PHP is run as the service runs it, so its own settings count (opcache, jit, memory_limit).
import { spawn } from 'node:child_process'
import { generateKeyPairSync, sign as nodeSign } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import { JF4 } from './ops-jf4.mjs'
import { verifyTick, JF4_DECLARATION } from './interpreter-jf4.mjs'
import { preimage as preimageOf } from './preimage.mjs'
import { versionBuild } from './dispatch.mjs'
import { jfCrypto } from './jf-crypto.mjs'

const SELF = fileURLToPath(import.meta.url), HERE = dirname(SELF)
const hex = b => Buffer.from(b).toString('hex')

// ── programs ─────────────────────────────────────────────────────────────────────────────────────────────────────────
const le = (n, size) => Array.from({ length: size }, (_, k) => Math.floor(n / 256 ** k) % 256)
const push = b => [...(b.length < 0x4c ? [b.length] : b.length < 256 ? [0x4c, b.length] : b.length < 65536 ? [0x4d, ...le(b.length, 2)] : [0x4e, ...le(b.length, 4)]), ...b]
const w = (...names) => names.flatMap(n => typeof n === 'string' ? [JF4[n]] : n)
const small = n => n === 0 ? [0] : n <= 16 ? [0x50 + n] : push(le(n, n < 0x80 ? 1 : n < 0x8000 ? 2 : n < 0x800000 ? 3 : 4))
/** A body to go round as often as 500,000 steps hold: `made` counts how often that is. */
const fill = pass => ({ pass })
/** n bytes, the same ones every run, the last under 0x80: a number that is not negative. */
const bytes = (n, seed = 1) => { const b = []; for (let x = seed; b.length < n;) { x = (x * 1103515245 + 12345) % 2147483648; b.push(x >>> 16 & 0xff) } if (n) b[n - 1] = b[n - 1] & 0x7f | 1; return b }
/** A key and a signature it made of something else: a check takes as long as for the right one. */
const keySig = curve => {
  const { privateKey, publicKey } = curve === 'ed25519' ? generateKeyPairSync(curve) : generateKeyPairSync('ec', { namedCurve: curve })
  const jwk = publicKey.export({ format: 'jwk' }), x = [...Buffer.from(jwk.x, 'base64url')]
  if (curve === 'ed25519') return { key: x, sig: [...nodeSign(null, Buffer.from('another'), privateKey)] }
  return { key: [2 + (Buffer.from(jwk.y, 'base64url')[31] & 1), ...x], sig: [...nodeSign('sha256', Buffer.from('another'), privateKey), 1] }
}
const signed = curve => { const { key, sig } = keySig(curve); return [sig, key] }

/** Each case: what the tick pushes, bytes or a number, and the covenant's code, or a body to fill the steps with. */
const CASES = {
  'simple words: DUP DROP': () => ({ tick: [1], body: fill(w('DUP', 'DROP')) }),
  'an empty loop': () => ({ tick: [1], body: [JF4.DO, ...push(le(499990, 4)), JF4.LOOP] }),
  'CALL and EXIT': () => {
    const loop = at => [JF4.DO, ...push(le(Math.floor(499990 / 33), 4)), ...Array(16).fill([JF4.CALL, 2, ...le(at, 2)]).flat(), JF4.LOOP, JF4.RETURN]
    return { tick: [1], body: [...loop(5 + loop(0).length), JF4.EXIT] }
  },
  'small numbers: 1 +': () => ({ tick: [1], body: fill([0x51, JF4['+']]) }),
  'small numbers: 2DUP * DROP': () => ({ tick: [le(12345, 2), le(54321, 3)], body: fill(w('2DUP', '*', 'DROP')) }),
  'NUM2BIN BIN2NUM': () => ({ tick: [5], body: fill(w([0x58], 'NUM2BIN', 'BIN2NUM')) }),
  'SPLIT CAT': () => ({ tick: [bytes(60)], body: fill(w([0x58], 'SPLIT', 'CAT')) }),
  'ROLL, 990 deep': () => ({ tick: Array(995).fill(1), body: fill([...small(990), JF4.ROLL]) }),
  'PICK, 990 deep': () => ({ tick: Array(995).fill(1), body: fill([...small(990), JF4.PICK, JF4.DROP]) }),
  'HASH160, short': () => ({ tick: [bytes(20)], body: fill([JF4.HASH160]) }),
  'HASH256, short': () => ({ tick: [bytes(32)], body: fill([JF4.HASH256]) }),
  'SHA1, short': () => ({ tick: [bytes(20)], body: fill([JF4.SHA1]) }),
  'HASH256, 300,000 bytes': () => ({ tick: [bytes(300000)], body: fill(w('DUP', 'HASH256', 'DROP')) }),
  '100 CHECKSIG': () => ({ tick: signed('secp256k1'), body: [JF4.DO, ...small(100), ...w('2DUP', 'CHECKSIG', 'DROP'), JF4.LOOP] }),
  '63 CHECKSIG, a covenant of 490,000 bytes': () => ({ tick: signed('secp256k1'), body: [JF4.DO, ...small(63), ...w('2DUP', 'CHECKSIG', 'DROP'), JF4.LOOP, JF4.RETURN, ...bytes(490000)] }),
  'CHECKMULTISIG of 100 keys': () => { const { key, sig } = keySig('secp256k1'); return { tick: [[]], body: [...push(sig), 0x51, ...Array(100).fill(push(key)).flat(), ...small(100), JF4.CHECKMULTISIG, 0x51] } },
  '100 ED25519-CHECKSIG': () => ({ tick: [...signed('ed25519'), bytes(32)], body: [JF4.DO, ...small(100), ...w('3DUP', 'ED25519-CHECKSIG', 'DROP'), JF4.LOOP] }),
  '99 ED25519-CHECKSIG of 150,000 bytes': () => ({ tick: [...signed('ed25519'), bytes(150000)], body: [JF4.DO, ...small(99), ...w('3DUP', 'ED25519-CHECKSIG', 'DROP'), JF4.LOOP] }),
  'NOT of 300,000 bytes': () => ({ tick: [bytes(300000)], body: fill([JF4.INVERT]) }),
  'XOR of 150,000 bytes': () => ({ tick: [bytes(150000)], body: fill(w('DUP', 'XOR')) }),
  'LSHIFTBITS of 300,000 bytes': () => ({ tick: [bytes(300000)], body: fill([0x53, JF4.LSHIFTBITS]) }),
  'LSHIFTBITS of 63 bytes': () => ({ tick: [bytes(63)], body: fill([0x53, JF4.LSHIFTBITS]) }),
  '1,000 items of 30,000 bytes': () => ({ tick: [5], body: [JF4.DO, ...small(990), JF4.DUP, ...small(30000), JF4.NUM2BIN, JF4.SWAP, JF4.LOOP] }),
  'an item of 30,000,000 bytes': () => ({ tick: [5], body: [...push(le(30000000, 4)), JF4.NUM2BIN] }),
  'IFs, 249,990 deep, none taken': () => ({ tick: [1], body: [0, ...Array(249990).fill(JF4.IF), ...Array(249990).fill(JF4.ENDIF), 0x51] }),
  'definitions, 499,900 of them': () => ({ tick: [1], body: [JF4.CALL, 4, ...le(499950, 4), 0x51, JF4.RETURN, ...Array(499960).fill(JF4.EXIT)] }),
  'a chain of 83,000 CALLs, none taken': () => {
    const at = k => 5 + 11 + 6 * k, n = 83000
    return { tick: [1], body: [0, JF4.IF, JF4.CALL, 4, ...le(at(0), 4), JF4.ENDIF, 0x51, JF4.RETURN, ...Array.from({ length: n }, (_, k) => k + 1 < n ? [JF4.CALL, 3, ...le(at(k + 1), 3), JF4.EXIT] : [JF4.EXIT]).flat()] }
  },
  'loops of no passes, 166,000 of them': () => ({ tick: [1], body: Array(166000).fill([JF4.DO, 0, JF4.LOOP]).flat() }),
}
for (const n of [32, 63, 127, 250, 500, 1000, 2500, 5000]) {
  CASES[`+ of ${n} bytes`] = () => ({ tick: [bytes(n, 3), bytes(n, 5)], body: fill(w('2DUP', '+', 'DROP')) })
  CASES[`* of ${n} bytes by ${n}`] = () => ({ tick: [bytes(n, 3), bytes(n, 5)], body: fill(w('2DUP', '*', 'DROP')) })
  CASES[`/MOD of ${2 * n} bytes by ${n}`] = () => ({ tick: [bytes(2 * n, 3), bytes(n, 5)], body: fill(w('2DUP', '/MOD', '2DROP')) })
}
for (const m of [8, 32, 100, 1000]) {
  const n = 9990 - m
  CASES[`* of ${n} bytes by ${m}`] = () => ({ tick: [bytes(n, 3), bytes(m, 5)], body: fill(w('2DUP', '*', 'DROP')) })
  CASES[`/MOD of 9990 bytes by ${m}`] = () => ({ tick: [bytes(9990, 3), bytes(m, 5)], body: fill(w('2DUP', '/MOD', '2DROP')) })
}
CASES['1+ of 9,000 bytes'] = () => ({ tick: [bytes(9000)], body: fill([JF4['1+']]) })
CASES['1+ of 63 bytes'] = () => ({ tick: [bytes(63)], body: fill([JF4['1+']]) })
CASES['2* 2/ of 62 bytes'] = () => ({ tick: [bytes(62)], body: fill(w('2*', '2/')) })
CASES['LSHIFT RSHIFT of 62 bytes'] = () => ({ tick: [bytes(62)], body: fill([0x53, JF4.LSHIFT, 0x53, JF4.RSHIFT]) })
CASES['3DUP WITHIN of 63 bytes'] = () => ({ tick: [bytes(63, 3), bytes(63, 5), bytes(63, 7)], body: fill(w('3DUP', 'WITHIN', 'DROP')) })
CASES['LSHIFT RSHIFT of 9,000 bytes'] = () => ({ tick: [bytes(9000)], body: fill([0x53, JF4.LSHIFT, 0x53, JF4.RSHIFT]) })

/** A case as the judges take it: the covenant, the tick's own script, and the tick's preimage. */
async function made(name) {
  const { tick, body } = CASES[name](), unlocking = Uint8Array.from(tick.flatMap(x => typeof x === 'number' ? small(x) : push(x)))
  const lockOf = code => Uint8Array.from([...JF4_DECLARATION, ...code])
  /** A body written out so many times, so LOOP weighs little, and gone round so often. */
  const loop = (passes, times) => [JF4.DO, ...push(le(passes, 4)), ...Array(times).fill(body.pass).flat(), JF4.LOOP]
  const stepsOf = async code => (await verifyTick({ unlocking, lock: lockOf(code), preimage: null, crypto: jfCrypto })).steps
  let code = body
  if (body.pass) {
    const one = await stepsOf(loop(1, 1)), each = await stepsOf(loop(1, 2)) - one, times = Math.max(1, Math.min(16, Math.floor(400 / each)))
    code = loop(Math.floor((500000 - (one - each - 1)) / (each * times + 1)), times)
  }
  const lock = lockOf(code)
  const entry = { version: versionBuild('JF', 4), locktime: 0, inputs: [{ prevEntry: new Uint8Array(32), index: 0, unlocking: new Uint8Array(), sequence: 1 }], outputs: [{ value: 1n, locking: lock }] }
  return { unlocking, lock, preimage: preimageOf({ entry, inputIndex: 0, scriptCode: lock, value: 0n }) }
}

// ── one case, in a process of its own ────────────────────────────────────────────────────────────────────────────────
const [first, second] = process.argv.slice(2)
if (first === '--js') {
  const c = await made(second), from = process.hrtime.bigint()
  let r
  try { r = await verifyTick({ ...c, crypto: jfCrypto }) } catch (e) { r = { error: e.constructor.name + ': ' + e.message } }
  console.log(JSON.stringify({ ms: Number(process.hrtime.bigint() - from) / 1e6, accepted: !!r.accepted, steps: r.steps, error: r.error, mb: process.resourceUsage().maxRSS / 1024 }))
  process.exit(0)
}

// ── all of them ──────────────────────────────────────────────────────────────────────────────────────────────────────
const option = (n, d) => (process.argv.slice(2).find(a => a.startsWith(`${n}=`)) ?? `${n}=${d}`).slice(n.length + 1)
const names = Object.keys(CASES).filter(n => n.includes(option('words', ''))), AT = Number(option('at', 4))
const run = (cmd, args, input) => new Promise(done => {
  const p = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'] })
  let out = '', err = ''
  p.stdout.on('data', d => { out += d })
  p.stderr.on('data', d => { err += d })
  p.on('close', code => { try { done([].concat(JSON.parse(out))[0]) } catch { done({ failed: `exit ${code} ${(out + err).trim().slice(0, 160)}` }) } })
  p.stdin.on('error', () => {})
  p.stdin.end(input ?? '')
})
const jobs = names.flatMap(n => [
  { n, by: 'js', go: () => run(process.execPath, [SELF, '--js', n]) },
  { n, by: 'php', go: async () => run('php', [join(HERE, 'judge-run.php'), 'jf4-time'], JSON.stringify([Object.fromEntries(Object.entries(await made(n)).map(([k, b]) => [k, hex(b)]))])) },
])
const got = {}
await Promise.all(Array.from({ length: AT }, async () => { for (let j; (j = jobs.shift());) (got[j.n] ??= {})[j.by] = await j.go() }))
const ms = r => r.failed ? 'failed' : r.ms >= 1000 ? `${(r.ms / 1000).toFixed(2)} s` : `${r.ms.toFixed(0)} ms`
const row = (...c) => console.log(c.map((x, k) => k ? String(x).padStart(10) : String(x).padEnd(38)).join(''))
row('', 'steps', 'PHP', 'JS', 'PHP MB', 'JS MB')
for (const n of names.sort((a, b) => (got[b].php.ms ?? 1e9) - (got[a].php.ms ?? 1e9))) {
  const { js, php } = got[n]
  row(n, js.steps ?? '-', ms(php), ms(js), php.mb?.toFixed(0) ?? '-', js.mb?.toFixed(0) ?? '-')
  const said = r => r.failed ?? (r.error === undefined ? '' : r === php ? Buffer.from(r.error, 'hex').toString() : r.error)
  for (const [by, r] of [['PHP', php], ['JS', js]]) if (said(r)) console.log(`    ${by}: ${said(r).slice(0, 200)}`)
  if (!php.failed && !js.failed && (js.accepted !== php.accepted || (js.steps ?? null) !== php.steps || said(js) !== said(php))) console.log('    ✗ the two judges differ')
}
