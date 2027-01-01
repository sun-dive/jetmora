// © 2027 sun-dive. Business Source License 1.1 - see LICENSE.
//
// jetForth 4's two judges, tools/interpreter-jf4.mjs and server/interpreter-jf4.php, held to what each word is to do and
// to each other: the same verdict, the same stack, the same steps and the same words on every case, byte for byte.
//   node tools/verify-jf4.mjs [random=6000] [seed=20270101] [why]     why lists what the random programs were refused for
//
//   the words       every word of tools/ops-jf4.mjs, its result written out here
//   the reading     what is refused before anything runs, and where each loop, CALL and definition goes
//   loops           every loop against its body written out that many times
//   signatures      each encoding, CODESEPARATOR, CHECKMULTISIG, Ed25519
//   the tick words  each field against the entry it was cut from
//   whole ticks     a thread only its owner can tick, by hand: each of its rules broken on purpose, and every tick judged
//                   as a page and the thread service judge one (tools/thread.mjs's judge, CovenantThread::judge)
//   the limits      at each limit, and one past it
//   at random       programs nobody wrote, with IFs, loops and definitions, and scripts of any bytes at all
//   the SV set      what can run on both gets the same verdict and leaves the same stack there
// Programs are in Forth: a word, a number, $ and hex for a push of bytes, # and hex for raw bytes, and name: for where a
// definition starts, which CALL name calls.
import { execFile, execFileSync } from 'node:child_process'
import { createHash, generateKeyPairSync, sign as nodeSign } from 'node:crypto'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { JF4, jf4Name } from './ops-jf4.mjs'
import { verifyTick, readCovenant, JF4_DECLARATION, Jf4HostError } from './interpreter-jf4.mjs'
import { preimage as preimageOf } from './preimage.mjs'
import { versionBuild } from './dispatch.mjs'
import { tick, judge as judgeTick, OTHER_VERSION } from './thread.mjs'
import { jfCrypto } from './jf-crypto.mjs'
import { verifyTick as svTick, SV1_DECLARATION } from './interpreter-sv.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const args = process.argv.slice(2)
const N_RANDOM = Number(args[0] ?? 6000), SEED = Number(args[1] ?? 20270101)
const hex = b => Buffer.from(b).toString('hex'), unhex = h => Uint8Array.from(Buffer.from(h, 'hex'))
const digest = (name, b) => Uint8Array.from(createHash(name).update(b).digest())
const sha256 = b => digest('sha256', b), hash256 = b => sha256(sha256(b)), hash160 = b => digest('ripemd160', sha256(b))
let pass = 0, fail = 0
const ok = (c, what) => { c ? pass++ : fail++; if (!c) console.log(`  ✗ ${what}`); return c }
const head = what => console.log(`\n── ${what} ──`)
/** One line for a group of cases: how many passed. */
function group(what, run) {
  const p = pass, f = fail
  const done = () => console.log(`  ${fail === f ? '✓' : '✗'} ${what}: ${pass - p} of ${pass - p + fail - f}`)
  const r = run()
  return r instanceof Promise ? r.then(done) : done()
}

// ── programs ─────────────────────────────────────────────────────────────────────────────────────────────────────────
/** A number's shortest bytes. */
function numberBytes(v) {
  v = BigInt(v)
  if (v === 0n) return []
  const b = [], neg = v < 0n
  for (let m = neg ? -v : v; m > 0n; m >>= 8n) b.push(Number(m & 0xffn))
  if (b.at(-1) & 0x80) b.push(neg ? 0x80 : 0)
  else if (neg) b[b.length - 1] |= 0x80
  return b
}
/** A push of these bytes, in the shortest form. */
function push(b) {
  const n = b.length
  return [...(n <= 75 ? [n] : n <= 0xff ? [0x4c, n] : n <= 0xffff ? [0x4d, n & 0xff, n >> 8]
    : [0x4e, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24]), ...b]
}
const number = v => v === 0n || v === 0 ? [0] : v >= 1 && v <= 16 ? [0x50 + Number(v)] : BigInt(v) === -1n ? [0x4f] : push(numberBytes(v))
/** Forth to bytes, as they stand in a script from byte `at`. */
function forth(text, at = JF4_DECLARATION.length) {
  const out = [], marks = {}, calls = []
  const words = text.trim().split(/\s+/).filter(Boolean)
  for (let i = 0; i < words.length; i++) {
    const w = words[i]
    if (w === 'CALL' && /^[a-z]\w*$/.test(words[i + 1] ?? '')) { calls.push([out.length, words[++i]]); out.push(JF4.CALL, 2, 0, 0) }
    else if (w in JF4) out.push(JF4[w])
    else if (/^-?\d+$/.test(w)) out.push(...number(BigInt(w)))
    else if (w[0] === '$') out.push(...push(unhex(w.slice(1))))
    else if (w[0] === '#') out.push(...unhex(w.slice(1)))
    else if (/^[a-z]\w*:$/.test(w)) marks[w.slice(0, -1)] = at + out.length
    else throw new Error(`not Forth: ${w}`)
  }
  for (const [p, name] of calls) { out[p + 2] = marks[name] & 0xff; out[p + 3] = marks[name] >> 8 }
  return out
}
/** A covenant: the declaration, then this Forth, or these bytes. */
const covenant = body => Uint8Array.from([...JF4_DECLARATION, ...(typeof body === 'string' ? forth(body) : body)])
/** What a stack should hold, written as its pushes: numbers, and $ and hex. */
const stackOf = text => text.trim().split(/\s+/).filter(Boolean).map(w => w[0] === '$' ? w.slice(1) : hex(numberBytes(BigInt(w))))

// ── both judges ──────────────────────────────────────────────────────────────────────────────────────────────────────
const plain = v => ({ accepted: v.accepted, ...(v.stack ? { stack: v.stack.map(hex), steps: v.steps } : {}), ...(v.error !== undefined ? { error: hex(v.errorBytes) } : {}) })
const askPhp = cases => new Promise((done, failed) => {
  const php = execFile('php', ['-d', 'memory_limit=256M', join(HERE, 'judge-run.php'), 'jf4-tick'], { maxBuffer: 1 << 30 }, (e, out) => e ? failed(e) : done(JSON.parse(out)))
  php.stdin.on('error', () => {})                                            // it ended early: its exit says why
  php.stdin.end(JSON.stringify(cases.map(c => ({ unlocking: hex(c.tick ?? []), lock: hex(c.lock), preimage: c.preimage ? hex(c.preimage) : null }))))
})
/** PHP's answers, asked for 2,000 cases at a time by at most four processes at once. */
async function phpJudge(cases) {
  const parts = []
  let at = 0
  await Promise.all(Array.from({ length: 4 }, async () => { for (let k; (k = at) < cases.length;) { at += 2000; parts[k / 2000] = await askPhp(cases.slice(k, k + 2000)) } }))
  return parts.flat()
}
/** Each case, { tick, lock, preimage }, judged by both: what they answer, or a failure where they do not answer alike. */
async function judge(cases, what) {
  const theirs = phpJudge(cases), ours = []
  for (const [k, c] of cases.entries()) {
    if (k % 20 === 0) await new Promise(setImmediate)                        // PHP is fed and heard meanwhile
    try { ours.push(plain(await verifyTick({ unlocking: c.tick ?? [], lock: c.lock, preimage: c.preimage ?? null, crypto: c.crypto ?? jfCrypto }))) }
    catch (e) { ours.push(e instanceof Jf4HostError ? { noVerdict: 'Jf4HostError', message: e.message } : { thrown: String(e?.stack ?? e) }) }
  }
  const php = await theirs
  for (const [k, c] of cases.entries()) {
    const js = ours[k]
    const sorted = o => JSON.stringify(Object.entries(o).sort(([a], [b]) => a < b ? -1 : 1))
    if (sorted(js) !== sorted(php[k]))
      ok(false, `${what ?? 'a case'} ${k}: the judges differ\n      tick ${hex(c.tick ?? []).slice(0, 200)}\n      covenant ${hex(c.lock).slice(0, 400)}\n      JavaScript ${show(js)}\n      PHP        ${show(php[k])}`)
  }
  return ours
}
const words = r => r.error === undefined ? undefined : Buffer.from(r.error, 'hex').toString()
const show = r => JSON.stringify(r.error === undefined ? r : { ...r, error: words(r) }).slice(0, 300)
/** Cases of Forth, [program, what it leaves, or { no: the words it is refused with }, the tick's pushes]. */
async function expect(what, cases, extra = {}) {
  await group(what, async () => {
    const got = await judge(cases.map(([body, , tick]) => ({ lock: covenant(body), tick: tick === undefined ? [] : typeof tick === 'string' ? forth(tick) : tick, ...extra })), what)
    got.forEach((r, k) => {
      const [body, want] = cases[k]
      const name = typeof body === 'string' ? body : hex(body)
      if (typeof want === 'string') ok(JSON.stringify(r.stack) === JSON.stringify(stackOf(want)), `${name.slice(0, 120)}: expected ${want || 'nothing'}, got ${show(r)}`)
      else if (want.none) ok(r.noVerdict && r.message === want.none, `${name.slice(0, 120)}: expected no verdict, got ${show(r)}`)
      else ok(!r.accepted && !r.stack && (want.at === undefined ? words(r)?.replace(/^byte \d+: /, '') : words(r)) === (want.at === undefined ? want.no : `byte ${want.at}: ${want.no}`),
        `${name.slice(0, 120)}: expected "${want.at === undefined ? '' : `byte ${want.at}: `}${want.no}", got ${show(r)}`)
    })
  })
}
const no = (why, at) => ({ no: why, at })

// ── the words ────────────────────────────────────────────────────────────────────────────────────────────────────────
head('the words')
const abc = '$616263', cbaNot = '$9e9d9c'
const TABLE = [
  ['pushes', [['0', '0'], ['-1', '-1'], ['1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16', '1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16'], ['$aabbcc', '$aabbcc'],
    ['#4c03aabbcc', '$aabbcc'], ['#4d0300aabbcc', '$aabbcc'], ['#4e03000000aabbcc', '$aabbcc'], ['#4c00 #4d0000 #4e00000000', '0 0 0'],
    [[0x4b, ...Array(75).fill(7)], '$' + '07'.repeat(75)]]],
  ['control', [['NOP', ''], ['1 IF 5 ELSE 6 ENDIF', '5'], ['0 IF 5 ELSE 6 ENDIF', '6'], ['0 IF 5 ENDIF 7', '7'], ['1 IF 5 ENDIF 7', '5 7'], ['0 NOTIF 5 ELSE 6 ENDIF', '5'],
    ['1 NOTIF 5 ELSE 6 ENDIF', '6'], ['$000080 IF 5 ELSE 6 ENDIF', '6'], ['$0100 IF 5 ELSE 6 ENDIF', '5'], ['$8000 IF 5 ELSE 6 ENDIF', '5'],
    ['1 IF 0 IF 1 ELSE 2 ENDIF ELSE 3 ENDIF 4', '2 4'], ['0 IF 0 IF 1 ELSE 2 ENDIF ELSE 3 ENDIF 4', '3 4'], ['1 IF ELSE ENDIF', ''], ['3 1 VERIFY', '3'], ['$00000001 VERIFY', ''],
    ['0 VERIFY', no('VERIFY failed')], ['$80 VERIFY', no('VERIFY failed')], ['7 RETURN 8', '7'], ['1 IF 7 RETURN ENDIF 8', '7'], ['0 IF 7 RETURN ENDIF 8', '8'],
    ['RESERVED', no('RESERVED is reserved')], ['1 VERIF', no('VERIF is reserved')], ['1 VERNOTIF', no('VERNOTIF is reserved')], ['RESERVED1', no('RESERVED1 is reserved')],
    ['RESERVED2', no('RESERVED2 is reserved')], ['VER', no('VER is valid only as the first word')], ['0 IF RESERVED VERIF VERNOTIF RESERVED1 RESERVED2 VER #d4 #ef #fdfeff ENDIF 5', '5'],
    ['IF ENDIF', no('IF takes 1 item, and the stack holds 0')]]],
  ['the stack', [['5 >R 6 R>', '6 5'], ['1 2 3 2DROP', '1'], ['1 2 2DUP', '1 2 1 2'], ['1 2 3 3DUP', '1 2 3 1 2 3'], ['1 2 3 4 2OVER', '1 2 3 4 1 2'],
    ['1 2 3 4 5 6 2ROT', '3 4 5 6 1 2'], ['0 1 2 3 4 2SWAP', '0 3 4 1 2'], ['5 ?DUP', '5 5'], ['0 ?DUP', '0'], ['$0080 ?DUP', '$0080'], ['DEPTH', '0'], ['7 8 DEPTH', '7 8 2'],
    ['1 2 DROP', '1'], ['7 DUP', '7 7'], ['1 2 3 NIP', '1 3'], ['1 2 OVER', '1 2 1'], ['10 20 30 2 PICK', '10 20 30 10'], ['10 20 30 0 PICK', '10 20 30 30'],
    ['10 20 30 40 2 ROLL', '10 30 40 20'], ['10 20 30 0 ROLL', '10 20 30'], ['10 20 1 ROLL', '20 10'], ['9 1 2 3 ROT', '9 2 3 1'], ['9 1 2 SWAP', '9 2 1'], ['9 1 2 TUCK', '9 2 1 2'],
    ['5 6 >R R@ R>', '5 6 6'], ['1 2 3 2>R R> R>', '1 3 2'], ['1 2 2>R 2R>', '1 2'], ['1 2 2>R 2R@ 2R>', '1 2 1 2'], ['1 2 SWAP >R >R 2R>', '1 2'],
    ['1 R>', no('R> takes 1 item, and the altstack holds 0')], ['1 >R 2R>', no('2R> takes 2 items, and the altstack holds 1')], ['R@', no('R@ takes 1 item, and the altstack holds 0')],
    ['1 >R 2R@', no('2R@ takes 2 items, and the altstack holds 1')], ['1 2 2 PICK', no('PICK: no item is that deep')], ['1 2 -1 ROLL', no('ROLL: no item is that deep')],
    ['1 2 $000000000000000000000001 PICK', no('PICK: no item is that deep')], ['1 PICK', no('PICK takes 2 items, and the stack holds 1')]]],
  ['each word with too little on the stack', Object.entries({ IF: 1, NOTIF: 1, VERIFY: 1, '>R': 1, '2DROP': 2, '2DUP': 2, '3DUP': 3, '2OVER': 4, '2ROT': 6, '2SWAP': 4, '?DUP': 1, DROP: 1, DUP: 1, NIP: 2, OVER: 2,
    PICK: 2, ROLL: 2, ROT: 3, SWAP: 2, TUCK: 2, CAT: 2, SUBSTR: 3, LEFT: 2, RIGHT: 2, SIZE: 1, INVERT: 1, AND: 2, OR: 2, XOR: 2, EQUAL: 2, EQUALVERIFY: 2, '1+': 1, '1-': 1, '2*': 1, '2/': 1, NEGATE: 1, ABS: 1,
    '0=': 1, '0<>': 1, '+': 2, '-': 2, '*': 2, '/': 2, MOD: 2, LSHIFT: 2, RSHIFT: 2, BOOLAND: 2, BOOLOR: 2, '=': 2, NUMEQUALVERIFY: 2, '<>': 2, '<': 2, '>': 2, '<=': 2, '>=': 2, MIN: 2, MAX: 2, WITHIN: 3,
    RIPEMD160: 1, SHA1: 1, SHA256: 1, HASH160: 1, HASH256: 1, CHECKSIG: 2, CHECKSIGVERIFY: 2, CHECKMULTISIG: 1, CHECKMULTISIGVERIFY: 1, SPLIT: 2, NUM2BIN: 2, BIN2NUM: 1, '2>R': 2, '0<': 1, '0>': 1, '/MOD': 2,
    LSHIFTBITS: 2, RSHIFTBITS: 2, 'ED25519-CHECKSIG': 3, 'ED25519-CHECKSIGVERIFY': 3 }).map(([w, k]) =>
      [`${'1 '.repeat(k - 1)}${w}${w === 'IF' || w === 'NOTIF' ? ' ENDIF' : ''}`, no(`${w} takes ${k} item${k === 1 ? '' : 's'}, and the stack holds ${k - 1}`)])],
  ['byte strings', [['$aabb $cc CAT', '$aabbcc'], ['0 0 CAT', '0'], ['$0102030405 1 3 SUBSTR', '$020304'], ['$0102030405 0 5 SUBSTR', '$0102030405'], ['$0102 1 0 SUBSTR', '0'],
    ['$0102 2 0 SUBSTR', no('SUBSTR: out of range')], ['$0102 1 2 SUBSTR', no('SUBSTR: out of range')], ['$0102 -1 1 SUBSTR', no('SUBSTR: out of range')], ['$0102 0 -1 SUBSTR', no('SUBSTR: out of range')],
    ['$0102030405 2 LEFT', '$0102'], ['$0102030405 2 RIGHT', '$0405'], ['$0102030405 0 RIGHT', '0'], ['$0102030405 5 RIGHT', '$0102030405'], ['$0102 3 LEFT', no('LEFT: out of range')],
    ['$0102 3 RIGHT', no('RIGHT: out of range')], ['$0102 $010000000000000000 LEFT', '$01'], ['$0102 $01000000000000000000 LEFT', no('LEFT: out of range')],
    ['$0102030405 2 SPLIT', '$0102 $030405'], ['$0102 0 SPLIT', '0 $0102'], ['$0102 2 SPLIT', '$0102 0'], ['$0102 3 SPLIT', no('SPLIT: out of range')], ['$0102 -1 SPLIT', no('SPLIT: out of range')],
    ['$0102030405 SIZE', '$0102030405 5'], ['0 SIZE', '0 0'], ['5 4 NUM2BIN', '$05000000'], ['-5 4 NUM2BIN', '$05000080'], ['0 3 NUM2BIN', '$000000'], ['$050080 1 NUM2BIN', '$85'], ['255 2 NUM2BIN', '$ff00'],
    ['-255 2 NUM2BIN', '$ff80'], ['-255 3 NUM2BIN', '$ff0080'], ['256 1 NUM2BIN', no('NUM2BIN: the number does not fit the size')], ['1 0 NUM2BIN', no('NUM2BIN: the number does not fit the size')], ['0 0 NUM2BIN', '0'],
    ['1 -1 NUM2BIN', no('NUM2BIN: the size is out of range')], ['1 2147483648 NUM2BIN', no('NUM2BIN: the size is out of range')],
    ['$05000080 BIN2NUM', '-5'], ['$050000 BIN2NUM', '5'], ['$000080 BIN2NUM', '0'], ['$ff00 BIN2NUM', '255'], ['$ff80 BIN2NUM', '-255'], ['$8000 BIN2NUM', '128']]],
  ['bits', [['$0ff0 INVERT', '$f00f'], [`${abc} INVERT`, cbaNot], ['0 INVERT', '0'], ['$0ff0 $00ff AND', '$00f0'], ['$0ff0 $00ff OR', '$0fff'], ['$0ff0 $00ff XOR', '$0f0f'],
    ['$0ff0 $ff AND', no('AND: 2 bytes and 1, which must be the same')], ['$ff $0ff0 OR', no('OR: 1 bytes and 2, which must be the same')], ['0 $ff XOR', no('XOR: 0 bytes and 1, which must be the same')],
    ['$9f11f567 1 LSHIFTBITS', '$3e23eace'], ['$9f11f567 1 RSHIFTBITS', '$4f88fab3'], ['$9f11f567 8 LSHIFTBITS', '$11f56700'], ['$9f11f567 12 RSHIFTBITS', '$0009f11f'], ['$9f11f567 0 LSHIFTBITS', '$9f11f567'],
    ['$9f11f567 31 LSHIFTBITS', '$80000000'], ['$9f11f567 32 LSHIFTBITS', '$00000000'], ['$9f11f567 31 RSHIFTBITS', '$00000001'], ['$9f11f567 999999999999999999999999 RSHIFTBITS', '$00000000'],
    ['0 5 LSHIFTBITS', '0'], ['$ff -1 LSHIFTBITS', no('LSHIFTBITS: a negative shift')], ['$ff -1 RSHIFTBITS', no('RSHIFTBITS: a negative shift')],
    ['$aabb $aabb EQUAL', '1'], ['1 $0100 EQUAL', '0'], ['$aabb $aabb EQUALVERIFY 9', '9'], ['$aabb $aabc EQUALVERIFY', no('EQUALVERIFY failed')]]],
  ['numbers', [['5 1+', '6'], ['-1 1+', '0'], ['5 1-', '4'], ['0 1-', '-1'], ['7 2*', '14'], ['-64 2*', '-128'], ['7 2/', '3'], ['-3 2/', '-1'], ['-1 2/', '0'], ['5 NEGATE', '-5'], ['0 NEGATE', '0'], ['-5 ABS', '5'], ['5 ABS', '5'],
    ['0 0=', '1'], ['7 0=', '0'], ['$0080 0=', '1'], ['0 0<>', '0'], ['-7 0<>', '1'], ['2 3 +', '5'], ['2 3 -', '-1'], ['6 -7 *', '-42'], ['7 2 /', '3'], ['-7 2 /', '-3'], ['7 -2 /', '-3'], ['-7 2 MOD', '-1'], ['7 -2 MOD', '1'],
    ['5 0 /', no('/: division by zero')], ['5 0 MOD', no('MOD: division by zero')], ['5 $0080 /MOD', no('/MOD: division by zero')], ['3 4 LSHIFT', '48'], ['-3 4 LSHIFT', '-48'], ['48 4 RSHIFT', '3'], ['-5 1 RSHIFT', '-2'], ['-1 1 RSHIFT', '0'],
    ['1 -1 LSHIFT', no('LSHIFT: a negative shift')], ['1 -1 RSHIFT', no('RSHIFT: a negative shift')], ['5 2147483647 RSHIFT', '0'], ['5 2147483648 RSHIFT', no('RSHIFT: a shift of 2^31 bits or more')],
    ['5 6 BOOLAND', '1'], ['1 0 BOOLAND', '0'], ['0 6 BOOLOR', '1'], ['0 0 BOOLOR', '0'], ['3 3 =', '1'], ['1 $0100 =', '1'], ['3 4 =', '0'], ['3 3 NUMEQUALVERIFY 9', '9'], ['3 4 NUMEQUALVERIFY', no('NUMEQUALVERIFY failed')],
    ['3 4 <>', '1'], ['3 3 <>', '0'], ['3 4 <', '1'], ['4 4 <', '0'], ['4 3 >', '1'], ['4 4 >', '0'], ['4 4 <=', '1'], ['5 4 <=', '0'], ['4 4 >=', '1'], ['3 4 >=', '0'], ['-3 -4 <', '0'], ['3 4 MIN', '3'], ['3 -4 MIN', '-4'], ['3 4 MAX', '4'], ['$0300 2 MAX', '3'],
    ['1 1 5 WITHIN', '1'], ['5 1 5 WITHIN', '0'], ['0 1 5 WITHIN', '0'], ['-1 0<', '1'], ['0 0<', '0'], ['1 0<', '0'], ['1 0>', '1'], ['0 0>', '0'], ['-1 0>', '0'], ['17 5 /MOD', '2 3'], ['-7 2 /MOD', '-1 -3'], ['7 -2 /MOD', '1 -3'],
    ['18446744073709551615 1+', '18446744073709551616'], ['18446744073709551616 DUP *', '340282366920938463463374607431768211456'], ['340282366920938463463374607431768211457 18446744073709551616 /MOD', '1 18446744073709551616'],
    ['-340282366920938463463374607431768211457 18446744073709551616 /MOD', '-1 -18446744073709551616'], ['72057594037927935 1+', '72057594037927936'], ['72057594037927936 1-', '72057594037927935'],
    ['-72057594037927936 72057594037927936 +', '0'], ['72057594037927936 72057594037927935 >', '1'], ['-72057594037927936 1 <', '1']]],
  ['hashes', [['RIPEMD160', 'ripemd160'], ['SHA1', 'sha1'], ['SHA256', 'sha256']].flatMap(([w, h]) => [0, 3, 55, 56, 64, 65, 200].map(n => [[...push(Array(n).fill(0x61)), JF4[w]], '$' + hex(digest(h, new Uint8Array(n).fill(0x61)))]))
    .concat([[`${abc} SHA256`, '$ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'], [`${abc} SHA1`, '$a9993e364706816aba3e25717850c26c9cd0d89d'], ['0 RIPEMD160', '$9c1185a5c5e9fc54612808977ee8f548b2258d31'],
      [`${abc} HASH160`, '$' + hex(hash160(Buffer.from('abc')))], [`${abc} HASH256`, '$' + hex(hash256(Buffer.from('abc')))]])],
  ['loops', [['DO 4 I LOOP', '0 1 2 3'], ['DO 0 I LOOP 9', '9'], ['DO 1 I LOOP', '0'], ['DO $1400 I LOOP DEPTH', [...Array(20).keys()].join(' ') + ' 20'], ['3 ?DO 10 I LOOP', '0 1 2'], ['0 ?DO 10 I LOOP 9', '9'], ['-4 ?DO 10 I LOOP 9', '9'],
    ['50 ?DO 3 I LOOP', '0 1 2'], ['99999999999999999999999 ?DO 3 I LOOP', '0 1 2'], ['-99999999999999999999999 ?DO 3 I LOOP 9', '9'], ['DO 10 I 3 +LOOP', '0 3 6 9'], ['DO 10 I 100 +LOOP', '0'], ['DO 10 I 5 +LOOP', '0 5'], ['DO 10 I 99999999999999999999999 +LOOP 7', '0 7'],
    ['DO 10 I 0 +LOOP', no('+LOOP: the step is less than 1')], ['DO 10 I -1 +LOOP', no('+LOOP: the step is less than 1')], ['DO 10 DROP LOOP', no('DROP takes 1 item, and the stack holds 0')],
    ['DO 2 DO 3 J I LOOP LOOP', '0 0 0 1 0 2 1 0 1 1 1 2'], ['DO 2 DO 2 DO 2 J I LOOP LOOP LOOP DEPTH', '0 0 0 1 1 0 1 1 0 0 0 1 1 0 1 1 16'], ['DO 10 I I 3 = IF LEAVE ENDIF LOOP 99', '0 1 2 3 99'], ['DO 3 I LEAVE LEAVE LOOP 7', '0 7'],
    ['DO 3 DO 3 I J = IF LEAVE ENDIF I LOOP LOOP', '0 0 1'], ['DO 3 I UNLOOP LOOP', '0 1 2'], ['UNLOOP 5', '5'], ['0 DO 100 I 1+ + LOOP', '5050'], ['DO 5 I 2 = IF RETURN ENDIF I LOOP', '0 1'], ['DO 2 I LOOP DO 2 I LOOP', '0 1 0 1'],
    ['1 DO 64 2* LOOP', '18446744073709551616'], ['DO 3 I IF I ELSE 9 ENDIF LOOP', '9 1 2'], ['DO 5 I >R LOOP R> R> R> R> R>', '4 3 2 1 0']]],
  ['definitions', [['3 CALL sq CALL sq RETURN sq: DUP * EXIT', '81'], ['CALL a CALL b RETURN a: 1 CALL b EXIT b: 2 EXIT', '1 2 2'], ['CALL b RETURN a: 1 EXIT b: CALL a 2 EXIT', '1 2'],
    ['CALL f 9 RETURN f: DO 5 I I 2 = IF EXIT ENDIF LOOP EXIT', '0 1 2 9'], ['DO 3 CALL f LOOP RETURN f: DO 2 I LOOP EXIT', '0 1 0 1 0 1'], ['DO 3 CALL f I LOOP RETURN f: DO 9 EXIT LOOP EXIT', '0 1 2'],
    ['CALL f 9 RETURN f: 7 RETURN EXIT', '7'], ['CALL f 9 RETURN f: 1 IF EXIT ENDIF 7 EXIT', '9'], ['5 >R CALL f R> RETURN f: R> 1+ >R EXIT', '6'], ['CALL f RETURN f: EXIT', ''], ['0 IF CALL f ENDIF 3 RETURN f: ABORT EXIT', '3'],
    ['CALL f RETURN f: 4 EXIT #ffffff6363bc', '4'], ['2 RETURN #63ff4cbbbc', '2'], ['CALL f RETURN #bc f: 4 EXIT', '4']]],
  ['refusing', [['ABORT', no('ABORT')], ['1 ABORT" $6e6f74206d696e65', no('ABORT: not mine')], ['0 ABORT" $6e6f 7', '7'], ['1 ABORT" 0', no('ABORT: ')], ['0 ABORT" #4c026e6f 7', '7'], ['1 ABORT" #4d02006e6f', no('ABORT: no')],
    ['ABORT" $6e6f', no('ABORT" takes 1 item, and the stack holds 0')], ['#d4', no('0xd4 is not a word of jetForth 4')], ['#ef', no('0xef is not a word of jetForth 4')], ['#fd', no('0xfd is not a word of jetForth 4')], ['#ff', no('0xff is not a word of jetForth 4')]]],
  ['stdForth, which neither host runs', [['1 INVOKE 0', { none: 'this host does not run stdForth, which the covenant uses at byte 6' }], ['0 IF #f001 ENDIF', { none: 'this host does not run stdForth, which the covenant uses at byte 7' }],
    ['#fc', { none: 'this host does not run stdForth, which the covenant uses at byte 5' }], ['1 RETURN #f001', '1'], ['ELSE #f001', no('ELSE has no IF', 5)]]],
]
for (const [what, cases] of TABLE) await expect(what, cases)
{
  // every word, by its byte: run in one of the cases above or below
  const used = new Set(TABLE.flatMap(([, cases]) => cases.flatMap(([body]) => typeof body === 'string' ? body.split(/\s+/) : body.map(jf4Name))))
  const later = ['CODESEPARATOR', 'LOCKTIME', 'NSEQUENCE', 'TXVALUE', 'OUTPOINT', 'OUTPUTS-HASH', 'PREVOUTS-HASH', 'SEQUENCES-HASH', 'SCRIPTCODE', 'PREIMAGE', 'PUSHDATA1', 'PUSHDATA2', 'PUSHDATA4']
  const unmet = Object.keys(JF4).filter(w => !used.has(w) && !later.includes(w))
  if (ok(unmet.length === 0, `words with no case: ${unmet.join(' ')}`)) console.log(`  ✓ every one of the ${Object.keys(JF4).length} words has a case`)
}

// ── the reading ──────────────────────────────────────────────────────────────────────────────────────────────────────
head('the reading, before anything runs')
const COUNT = 'needs its count written after it: 0 or more, in at most 4 bytes', ADDRESS = 'CALL needs its definition\'s address written after it: 0 or more, in at most 4 bytes'
await expect('blocks that do not match', [
  ['1 IF', no('IF has no ENDIF', 6)], ['1 IF 2 ELSE 3', no('IF has no ENDIF', 6)], ['ELSE', no('ELSE has no IF', 5)], ['ENDIF', no('ENDIF has no IF', 5)], ['1 IF ELSE ELSE ENDIF', no('a second ELSE for the IF at byte 6', 8)],
  ['1 NOTIF ELSE ELSE ENDIF', no('a second ELSE for the NOTIF at byte 6', 8)], ['LOOP', no('LOOP has no DO', 5)], ['1 +LOOP', no('+LOOP has no DO', 6)], ['DO 2', no('DO has no LOOP', 5)], ['1 ?DO 2', no('?DO has no LOOP', 6)],
  ['DO 2 1 IF LOOP ENDIF', no('LOOP is inside the IF at byte 8', 9)], ['1 IF DO 2 ENDIF LOOP', no('ENDIF is inside the DO at byte 7', 9)], ['1 IF DO 2 ELSE LOOP ENDIF', no('ELSE is inside the DO at byte 7', 9)],
  ['DO 2 1 IF', no('IF has no ENDIF', 8)], ['I', no('I is in no loop', 5)], ['DO 2 J LOOP', no('J is not in two loops', 7)], ['DO 2 LOOP I', no('I is in no loop', 8)], ['LEAVE', no('LEAVE is in no loop', 5)], ['1 IF LEAVE ENDIF', no('LEAVE is in no loop', 7)],
  ['EXIT', no('EXIT is in no definition', 5)], ['DO 2 CALL f LOOP RETURN f: I EXIT', no('I is in no loop', 13)], ['DO 2 DO 2 CALL f LOOP LOOP RETURN f: DO 2 J LOOP EXIT', no('J is not in two loops', 18)]])
await expect('counts, addresses and messages', [
  ['DO', no(`DO ${COUNT}`, 5)], ['DO LOOP', no(`DO ${COUNT}`, 5)], ['DO -1 LOOP', no(`DO ${COUNT}`, 5)], ['DO $83 LOOP', no(`DO ${COUNT}`, 5)], ['1 ?DO $0102030405 LOOP', no(`?DO ${COUNT}`, 6)], ['DO #0201', no(`DO ${COUNT}`, 5)], ['DO #02', no(`DO ${COUNT}`, 5)],
  ['DO #4c0102 LOOP', no(`DO ${COUNT}`, 5)], ['DO $00000080 LOOP', no(`DO ${COUNT}`, 5)], ['DO $00000000 LOOP 4', '4'], ['DO $02000000 I LOOP', '0 1'],
  ['CALL', no(ADDRESS, 5)], ['CALL DUP', no(ADDRESS, 5)], ['CALL -1', no(ADDRESS, 5)], ['ABORT"', no('ABORT" needs its message written after it, as a push', 5)], ['0 ABORT" DUP', no('ABORT" needs its message written after it, as a push', 6)],
  ['0 ABORT" #05aabb', no('ABORT"\'s message runs past the end of the script', 6)], ['#05aabb', no('a push runs past the end of the script', 5)], ['#4c', no('a push runs past the end of the script', 5)], ['#4d01', no('a push runs past the end of the script', 5)],
  ['#4effffffff', no('a push runs past the end of the script', 5)], ['0 IF #05aabb', no('a push runs past the end of the script', 7)]])
await expect('definitions', [
  ['CALL 0', no('CALL: no definition starts at byte 0', 5)], ['CALL 5 RETURN', no('CALL: no definition starts at byte 5', 5)], ['CALL 2147483647 RETURN', no('CALL: no definition starts at byte 2147483647', 5)],
  ['CALL 9 RETURN 4 EXIT', no('CALL: no definition starts at byte 9', 5)], ['CALL 8 RETURN 4 EXIT', '4'], ['CALL 10 RETURN 4 EXIT', no('CALL: no definition starts at byte 10', 5)], ['CALL f f: 4 EXIT', no('EXIT is in no definition', 10)],
  ['CALL f RETURN f: 4', no('the definition that starts here has no EXIT', 10)], ['CALL f RETURN f: 1 IF 4 EXIT', no('IF has no ENDIF', 11)], ['CALL f RETURN f: 1 IF 4 EXIT ENDIF', no('the definition that starts here has no EXIT', 10)],
  ['CALL f RETURN f: CALL f EXIT', no('CALL: the definition at byte 10 calls itself', 10)], ['CALL a RETURN a: 1 CALL b EXIT b: 2 CALL a EXIT', no('CALL: the definition at byte 10 calls itself', 17)],
  ['CALL b RETURN a: CALL a EXIT b: 2 EXIT', no('CALL: the definition at byte 10 calls itself', 10)], ['CALL c RETURN a: 1 EXIT b: CALL a CALL a EXIT c: CALL b CALL b EXIT', '1 1 1 1']])
{
  await group('the words counted before a run', () => {
    for (const [body, steps] of [['', 0], ['1 2 +', 3], ['DO 20 I DROP LOOP', 1 + 20 * 3], ['DO 0 I DROP LOOP', 1], ['1 ?DO 20 I DROP LOOP', 2 + 60], ['1 IF 2 ELSE 3 4 ENDIF', 7], ['DO 3 DO 4 NOP LOOP LOOP', 1 + 3 * (1 + 4 * 2 + 1)],
      ['CALL f CALL f RETURN f: NOP NOP EXIT', 3 + 2 * 3], ['DO 10 CALL f LOOP RETURN f: DO 5 NOP LOOP EXIT', 1 + 10 * (1 + 12 + 1) + 1], ['1 RETURN 2 3 4', 2], ['DO 1000 DO 499 LOOP LOOP', 1 + 1000 * 501 > 500000 ? null : 0],
      ['DO 1000 DO 498 LOOP LOOP', null], ['DO 1000 DO 497 LOOP LOOP', 499001]]) {
      let got
      try { got = readCovenant(covenant(body)).steps } catch (e) { got = e.message === 'the covenant can take more than 500,000 steps' ? null : e.message }
      ok(got === steps, `${body}: ${got}, expected ${steps}`)
    }
  })
  await expect('a covenant that can take too many', [['DO 1000 DO 498 LOOP LOOP', no('the covenant can take more than 500,000 steps')], ['0 IF DO 500000 LOOP ENDIF', no('the covenant can take more than 500,000 steps')],
    ['DO 2147483647 DO 2147483647 DO 2147483647 LOOP LOOP LOOP', no('the covenant can take more than 500,000 steps')], ['CALL a RETURN ' + 'abcdefghijklmnopqrstuvwxy'.split('').map((c, k, a) => `${c}: ${k < 24 ? `CALL ${a[k + 1]} CALL ${a[k + 1]}` : 'NOP'} EXIT`).join(' '),
      no('the covenant can take more than 500,000 steps')]])
}
await group('the declaration and the tick\'s own script', async () => {
  const cases = [[[], [], 'the covenant does not start with the declaration of jetForth 4, 62 04 00 4A 46'], [[], [0x62, 4, 0, 0x4a], 'the covenant does not start with the declaration of jetForth 4, 62 04 00 4A 46'],
    [[], [0x62, 3, 0, 0x4a, 0x46, 0x51], 'the covenant does not start with the declaration of jetForth 4, 62 04 00 4A 46'], [[], [0xd1, 4, 0, 0x4a, 0x46, 0x51], 'the covenant does not start with the declaration of jetForth 4, 62 04 00 4A 46'],
    [[0x51, 0x76], covenant(''), 'the tick\'s own script, byte 1: DUP is not a push'], [[0x50], covenant(''), 'the tick\'s own script, byte 0: RESERVED is not a push'], [[0x61], covenant('1'), 'the tick\'s own script, byte 0: NOP is not a push'],
    [[0xf0, 1], covenant(''), 'the tick\'s own script, byte 0: 0xf0 is not a push'], [[0x51, 5, 1], covenant(''), 'the tick\'s own script, byte 1: a push runs past the end of the script'], [[0x51, 0x4d, 1], covenant(''), 'the tick\'s own script, byte 1: a push runs past the end of the script'],
    [[], covenant(''), 'the covenant did not leave a true item on top'], [[0x51], covenant('0'), 'the covenant did not leave a true item on top'], [[0x51], covenant('DROP'), 'the covenant did not leave a true item on top'], [[0x51], covenant('$000080'), 'the covenant did not leave a true item on top'],
    [[0x51], covenant(''), null], [[0x00, 0x51], covenant(''), null], [[0x4f, 0x52, 0x60, 2, 9, 9, 0x4c, 1, 7, 0x4d, 1, 0, 7, 0x4e, 1, 0, 0, 0, 7], covenant('DEPTH 7 NUMEQUALVERIFY'), null], [[0x51], covenant('R>'), 'byte 5: R> takes 1 item, and the altstack holds 0']]
  const got = await judge(cases.map(([tick, lock]) => ({ tick, lock })))
  got.forEach((r, k) => ok(cases[k][2] === null ? r.accepted : !r.accepted && words(r) === cases[k][2], `${hex(cases[k][0])} · ${hex(cases[k][1])}: expected ${cases[k][2] ?? 'accepted'}, got ${show(r)}`))
})

// ── what a tick is, for the signatures and the tick words ────────────────────────────────────────────────────────────
const TIP = sha256(Buffer.from('the tip this tick spends'))
const VERSION = versionBuild('JF', 4)
/** The preimage of a tick that spends `lock`. */
const preimageFor = (lock, { value = 7n, sequence = 8, locktime = 0, outputs = [{ value: 8n, locking: lock }] } = {}) =>
  Uint8Array.from(preimageOf({ entry: { version: VERSION, inputs: [{ prevEntry: TIP, index: 3, unlocking: new Uint8Array(0), sequence }], outputs, locktime }, inputIndex: 0, scriptCode: lock, value }))
/** What a signature signs there when the script code starts at byte `from` of the covenant. */
const signedFrom = (pre, lock, from) => preimageSwap(pre, lock.subarray(from))
function preimageSwap(pre, code) {
  const n = code.length, size = n < 0xfd ? [n] : n <= 0xffff ? [0xfd, n & 0xff, n >> 8] : [0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, 0]
  return Uint8Array.from([...pre.subarray(0, 104), ...size, ...code, ...pre.subarray(pre.length - 52)])
}
const secp = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' }), p = publicKey.export({ format: 'der', type: 'spki' }).subarray(-65)
  return { privateKey, pub: Uint8Array.of(p[64] & 1 ? 3 : 2, ...p.subarray(1, 33)), full: Uint8Array.from(p) }
}
const ed = () => { const { privateKey, publicKey } = generateKeyPairSync('ed25519'); return { privateKey, pub: Uint8Array.from(publicKey.export({ format: 'der', type: 'spki' }).subarray(-32)) } }
const KEY = secp(), OTHER = secp(), THIRD = secp(), OWNER = ed(), STRANGER = ed()
/** Over HASH256 of m, strict DER, its type byte after it. */
const sign = (m, k = KEY, type = 1) => [...nodeSign('sha256', sha256(m), k.privateKey), type]
const edSign = (m, k = OWNER) => [...nodeSign(null, m, k.privateKey)]

head('signatures')
/** Cases [what, covenant, tick from the preimage, what it is refused with, or true, or false for a false item on top]. */
async function signed(what, cases) {
  await group(what, async () => {
    const ticks = cases.map(([, body, tick]) => { const lock = covenant(body), preimage = preimageFor(lock); return { lock, preimage, tick: tick(preimage, lock) } })
    const got = await judge(ticks, what)
    got.forEach((r, k) => {
      const want = cases[k][3]
      ok(want === true ? r.accepted : want === false ? !r.accepted && r.stack : !r.accepted && words(r)?.endsWith(`: ${want}`), `${cases[k][0]}: expected ${want}, got ${show(r)}`)
    })
  })
}
const K = '$' + hex(KEY.pub), SIG = `${K} CHECKSIG`
{
  const pad = (der, which) => {
    const r = [...der.slice(4, 4 + der[3])], s = [...der.slice(6 + der[3], -1)], R = which === 'R' ? [0, ...r] : r, S = which === 'S' ? [0, ...s] : s
    return [0x30, 4 + R.length + S.length, 2, R.length, ...R, 2, S.length, ...S, 1]
  }
  const short = pre => { for (;;) { const s = sign(pre); if (s.length <= 71) return s } }
  await signed('CHECKSIG', [
    ['the key\'s own', SIG, pre => push(sign(pre)), true], ['the key in full', `$${hex(KEY.full)} CHECKSIG`, pre => push(sign(pre)), true], ['another key\'s', SIG, pre => push(sign(pre, OTHER)), false],
    ['over other bytes', SIG, pre => push(sign(pre.subarray(1))), false], ['none', `${K} CHECKSIG 0=`, () => [0], true],
    ...[0x00, 0x02, 0x03, 0x41, 0x81, 0xc1].map(t => [`type byte ${t}`, SIG, pre => push(sign(pre, KEY, t)), 'the signature\'s type byte is not 0x01']),
    ['R padded', SIG, pre => push(pad(short(pre), 'R')), 'the signature is not strict DER'], ['S padded', SIG, pre => push(pad(short(pre), 'S')), 'the signature is not strict DER'], ['cut short', SIG, pre => push(sign(pre).slice(1)), 'the signature is not strict DER'],
    ['8 bytes', SIG, () => push([1, 2, 3, 4, 5, 6, 7, 8]), 'the signature is not strict DER'], ['74 bytes', SIG, () => push(Array(74).fill(0x30)), 'the signature is not strict DER'],
    ['a key of 32 bytes', `$${hex(KEY.pub.slice(1))} CHECKSIG`, pre => push(sign(pre)), 'the public key is not 33 bytes from 02 or 03, or 65 from 04'], ['a key from 05', `$05${hex(KEY.pub.slice(1))} CHECKSIG`, pre => push(sign(pre)), 'the public key is not 33 bytes from 02 or 03, or 65 from 04'],
    ['no key, and no signature', '0 CHECKSIG', () => [0], 'the public key is not 33 bytes from 02 or 03, or 65 from 04'], ['a key not on the curve', `$02${'ff'.repeat(32)} CHECKSIG`, pre => push(sign(pre)), false],
    ['CHECKSIGVERIFY', `${K} CHECKSIGVERIFY 1`, pre => push(sign(pre)), true], ['CHECKSIGVERIFY of another\'s', `${K} CHECKSIGVERIFY 1`, pre => push(sign(pre, OTHER)), 'CHECKSIGVERIFY failed'],
    ['from a CODESEPARATOR on', `CODESEPARATOR ${SIG}`, (pre, lock) => push(sign(signedFrom(pre, lock, 6))), true], ['...over the whole covenant instead', `CODESEPARATOR ${SIG}`, pre => push(sign(pre)), false],
    ['from the last CODESEPARATOR run', `CODESEPARATOR 0 IF CODESEPARATOR ENDIF NOP CODESEPARATOR ${SIG} CODESEPARATOR`, (pre, lock) => push(sign(signedFrom(pre, lock, 12))), true],
    ['from one inside a definition', `CALL f RETURN f: CODESEPARATOR ${SIG} EXIT`, (pre, lock) => push(sign(signedFrom(pre, lock, 11))), true],
    ['in a loop', `DO 3 DUP ${SIG} SWAP LOOP DROP BOOLAND BOOLAND`, pre => push(sign(pre)), true]])
}
{
  const keys = ks => ks.map(k => '$' + hex(k.pub)).join(' '), of = (m, ks, w = 'CHECKMULTISIG') => `${m} ${keys(ks)} ${ks.length} ${w}`, by = (...ks) => pre => [0, ...ks.flatMap(k => push(sign(pre, k)))]
  const ALL = [KEY, OTHER, THIRD]
  await signed('CHECKMULTISIG', [
    ['2 of 3', of(2, ALL), by(KEY, THIRD), true], ['the other 2 of 3', of(2, ALL), by(OTHER, THIRD), true], ['out of order', of(2, ALL), by(THIRD, KEY), false], ['the same one twice', of(2, ALL), by(KEY, KEY), false], ['3 of 3', of(3, ALL), by(...ALL), true],
    ['1 of 1', of(1, [KEY]), by(KEY), true], ['1 of 1, another\'s', of(1, [KEY]), by(OTHER), false], ['0 of 3', of(0, ALL), () => [0], true], ['0 of 0', '0 0 CHECKMULTISIG', () => [0], true], ['any extra item', of(1, ALL), pre => [...push([9, 9, 9]), ...push(sign(pre, OTHER))], true],
    ['no extra item', of(1, ALL), pre => push(sign(pre)), 'CHECKMULTISIG takes 7 items, and the stack holds 6'], ['4 of 3', of(4, ALL), by(...ALL), 'CHECKMULTISIG: the number of signatures is out of range'], ['-1 of 3', of(-1, ALL), by(), 'CHECKMULTISIG: the number of signatures is out of range'],
    ['-1 keys', '0 -1 CHECKMULTISIG', () => [0], 'CHECKMULTISIG: the number of keys is out of range'], ['a count in 5 bytes', '0 $0000000000 CHECKMULTISIG', () => [0], 'CHECKMULTISIG: the number of keys is out of range'], ['a count in 4 bytes', '0 $00000000 CHECKMULTISIG', () => [0], true],
    ['keys that are not there', '0 2147483647 CHECKMULTISIG', () => [0], 'CHECKMULTISIG takes 2147483649 items, and the stack holds 3'], ['an empty signature', of(1, ALL), () => [0, 0], false], ['a signature that is not one', of(1, ALL), () => [0, 0x51], 'the signature is not strict DER'],
    ['a key that is not one, never reached', `1 $aabb ${keys([KEY])} 2 CHECKMULTISIG`, by(KEY), true], ['...and reached', `1 $aabb ${keys([KEY])} 2 CHECKMULTISIG`, by(OTHER), 'the public key is not 33 bytes from 02 or 03, or 65 from 04'],
    ['CHECKMULTISIGVERIFY', of(2, ALL, 'CHECKMULTISIGVERIFY') + ' 1', by(KEY, OTHER), true], ['CHECKMULTISIGVERIFY out of order', of(2, ALL, 'CHECKMULTISIGVERIFY') + ' 1', by(OTHER, KEY), 'CHECKMULTISIGVERIFY failed']])
}
{
  const O = '$' + hex(OWNER.pub), signedBy = `${O} PREIMAGE HASH256 ED25519-CHECKSIG`
  await signed('ED25519-CHECKSIG', [
    ['the owner\'s, over HASH256 of the preimage', signedBy, pre => push(edSign(hash256(pre))), true], ['a stranger\'s', signedBy, pre => push(edSign(hash256(pre), STRANGER)), false], ['over the preimage itself', signedBy, pre => push(edSign(pre)), false],
    ['the message as given', `${O} ${abc} ED25519-CHECKSIG`, () => push(edSign(Buffer.from('abc'))), true], ['of no bytes', `${O} 0 ED25519-CHECKSIG`, () => push(edSign(Buffer.alloc(0))), true],
    ['63 bytes', signedBy, pre => push(edSign(hash256(pre)).slice(1)), false], ['65 bytes', signedBy, pre => push([...edSign(hash256(pre)), 0]), false], ['none', signedBy, () => [0], false], ['a key of 31 bytes', `${O.slice(0, -2)} PREIMAGE HASH256 ED25519-CHECKSIG`, pre => push(edSign(hash256(pre))), false],
    ['a small-order key', `$${'00'.repeat(32)} ${abc} ED25519-CHECKSIG`, () => push([...Array(64).fill(0)]), false], ['ED25519-CHECKSIGVERIFY', `${signedBy}VERIFY 1`, pre => push(edSign(hash256(pre))), true],
    ['ED25519-CHECKSIGVERIFY of a stranger\'s', `${signedBy}VERIFY 1`, pre => push(edSign(hash256(pre), STRANGER)), 'ED25519-CHECKSIGVERIFY failed'],
    ['from a CODESEPARATOR on', `CODESEPARATOR ${signedBy}`, (pre, lock) => push(edSign(hash256(signedFrom(pre, lock, 6)))), true], ['...over the whole covenant instead', `CODESEPARATOR ${signedBy}`, pre => push(edSign(hash256(pre))), false]])
}

head('the tick words')
await group('each field as the entry has it', async () => {
  const cases = []
  const u32 = n => [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, n >>> 24], u64 = v => Array.from({ length: 8 }, (_, k) => Number((v >> BigInt(8 * k)) & 0xffn))
  for (const { value, sequence, locktime } of [{ value: 7n, sequence: 8, locktime: 0 }, { value: 0n, sequence: 0, locktime: 1 }, { value: 128n, sequence: 255, locktime: 0xffffffff }, { value: (1n << 64n) - 1n, sequence: 0xffffffff, locktime: 0x80000000 }, { value: 1n << 63n, sequence: 0x80000000, locktime: 65535 }]) {
    for (const size of [0, 300, 70000]) {                    // a script code whose length takes 1, 3 and 5 bytes
      const lock = covenant([...forth('LOCKTIME NSEQUENCE TXVALUE OUTPOINT OUTPUTS-HASH PREVOUTS-HASH SEQUENCES-HASH SCRIPTCODE PREIMAGE RETURN'), ...Array(size).fill(0xff)])
      const outputs = [{ value: 8n, locking: lock }, { value: 1n, locking: Uint8Array.of(0x51) }]
      const pre = preimageFor(lock, { value, sequence, locktime, outputs })
      const n = lock.length, len = n < 0xfd ? [n] : n <= 0xffff ? [0xfd, n & 0xff, n >> 8] : [0xfe, ...u32(n)]
      cases.push({ lock, preimage: pre, want: [numberBytes(locktime), numberBytes(sequence), numberBytes(value), [...TIP, ...u32(3)], hash256(Uint8Array.from([...u64(8n), ...len, ...lock, ...u64(1n), 1, 0x51])), hash256(Uint8Array.from([...TIP, ...u32(3)])),
        hash256(Uint8Array.from(u32(sequence))), [...len, ...lock], pre].map(hex) })
    }
  }
  const got = await judge(cases)
  got.forEach((r, k) => ok(JSON.stringify(r.stack) === JSON.stringify(cases[k].want), `case ${k}: ${show(r)}`))
  // after a CODESEPARATOR, PREIMAGE and SCRIPTCODE are what a signature there signs
  const lock = covenant('NOP CODESEPARATOR SCRIPTCODE PREIMAGE'), pre = preimageFor(lock), [r] = await judge([{ lock, preimage: pre }])
  ok(JSON.stringify(r.stack) === JSON.stringify([hex([lock.length - 7, ...lock.subarray(7)]), hex(signedFrom(pre, lock, 7))]), `after a CODESEPARATOR: ${show(r)}`)
})
await expect('with no tick to read', ['LOCKTIME', 'NSEQUENCE', 'TXVALUE', 'OUTPOINT', 'OUTPUTS-HASH', 'PREVOUTS-HASH', 'SEQUENCES-HASH', 'SCRIPTCODE', 'PREIMAGE'].map(w => [w, no('there is no tick to read', 5)])
  .concat([[SIG, no('there is no tick to read'), push(sign(new Uint8Array(200)))], [`0 ${SIG}`, '0']]))

// ── whole ticks ──────────────────────────────────────────────────────────────────────────────────────────────────────
head('whole ticks')
{
  // Signed by the owner; the next value and the tick's nSequence are this value + 1; the next output is this covenant, and
  // the only one; and the tick brings its signature and nothing else.
  const SIGNED = `DEPTH 1 NUMEQUALVERIFY $${hex(OWNER.pub)} PREIMAGE HASH256 ED25519-CHECKSIGVERIFY`
  const NEXT = 'TXVALUE 1+ 8 NUM2BIN SCRIPTCODE CAT HASH256 OUTPUTS-HASH EQUALVERIFY NSEQUENCE TXVALUE 1+ ='
  const lock = covenant(`${SIGNED} ${NEXT}`), at = code => `byte ${covenant(code).length - 1}: `
  const COUNT = at('DEPTH 1 NUMEQUALVERIFY') + 'NUMEQUALVERIFY failed', SIGNATURE = at(SIGNED) + 'ED25519-CHECKSIGVERIFY failed'
  const OUTPUT = at(`${SIGNED} ${NEXT.replace(/ NSEQUENCE.*/, '')}`) + 'EQUALVERIFY failed', UNTRUE = 'the covenant did not leave a true item on top'
  const next = (value = 8n, locking = lock) => ({ value, locking })
  const made = ({ tip = TIP, value = 7n, outputs = [next(value + 1n)], sequence = Number(value) + 1, by = OWNER, over = hash256, brings = push, version = VERSION } = {}) =>
    tick(tip, 0, lock, value, outputs, sequence, pre => Uint8Array.from(brings(edSign(over(pre), by))), version).then(t => ({ ...t, value }))
  const elsewhere = (await made({ tip: sha256(TIP) })).preimage
  const cases = [
    ['as it should be', await made(), true],
    ['signed by another key', await made({ by: STRANGER }), SIGNATURE],
    ['its signature over the preimage, not HASH256 of it', await made({ over: pre => pre }), SIGNATURE],
    ['its signature made for another thread\'s tip', await made({ over: () => hash256(elsewhere) }), SIGNATURE],
    ['an empty signature', await made({ brings: () => [0] }), SIGNATURE],
    ['a signature a byte short', await made({ brings: sig => push(sig.slice(1)) }), SIGNATURE],
    ['a value skipped', await made({ outputs: [next(9n)] }), OUTPUT],
    ['the same value again', await made({ outputs: [next(7n)] }), OUTPUT],
    ['the next output another covenant', await made({ outputs: [next(8n, covenant('1'))] }), OUTPUT],
    ['the next output this covenant and a byte more', await made({ outputs: [next(8n, Uint8Array.from([...lock, 0x61]))] }), OUTPUT],
    ['a second output', await made({ outputs: [next(), next(1n, covenant('1'))] }), OUTPUT],
    ['an nSequence past the next value', await made({ sequence: 9 }), UNTRUE],
    ['an nSequence of this value', await made({ sequence: 7 }), UNTRUE],
    ['an item under its signature', await made({ brings: sig => [...push([1, 2, 3]), ...push(sig)] }), COUNT],
    ['an item over its signature', await made({ brings: sig => [...push(sig), 0x51] }), COUNT],
    ['a word in its own script', await made({ brings: sig => [...push(sig), 0x76] }), 'the tick\'s own script, byte 65: DUP is not a push'],
    ['naming JF 3', await made({ version: versionBuild('JF', 3) }), OTHER_VERSION],
  ]
  let tip = TIP, value = 0n
  for (let k = 0; k < 5; k++) { const t = await made({ tip, value }); cases.push([`tick ${k + 1} of a thread`, t, true]); tip = t.hash; value++ }
  const php = JSON.parse(execFileSync('php', [join(HERE, 'judge-run.php'), 'judge'], { stdio: ['pipe', 'pipe', 'inherit'],
    input: JSON.stringify(cases.map(([, t]) => { const v = Buffer.alloc(8); v.writeBigUInt64LE(t.value); return { entry: hex(t.bytes), input: 0, lock: hex(lock), value: hex(v) } })) }).toString())
  await group('a thread only its owner can tick, each rule broken on purpose', async () => {
    for (const [k, [what, t, want]] of cases.entries()) {
      const v = await judgeTick(t.entry, 0, lock, t.value), js = v.stack ? { accepted: v.accepted, stack: v.stack.map(hex) } : { accepted: false, error: hex(v.errorBytes) }
      const said = v.accepted ? true : v.error
      ok(JSON.stringify(js) === JSON.stringify(php[k]) && said === want, `${what}: expected ${want}, got ${said}${JSON.stringify(js) === JSON.stringify(php[k]) ? '' : `, and PHP ${show(php[k])}`}`)
    }
  })
}

// ── the limits ───────────────────────────────────────────────────────────────────────────────────────────────────────
head('the limits: at each, and one past it')
/** [what, covenant at the limit, covenant past it, the words, the tick of each] */
async function limits(cases) {
  for (const [what, at, past, why, tickAt = [0x51], tickPast = tickAt] of cases) {
    const lockAt = at instanceof Uint8Array ? at : covenant(at), lockPast = past instanceof Uint8Array ? past : covenant(past)
    const [a, b] = await judge([{ lock: lockAt, tick: tickAt, preimage: preimageFor(lockAt) }, { lock: lockPast, tick: tickPast, preimage: preimageFor(lockPast) }], what)
    const good = ok(a.accepted && !b.accepted && words(b)?.replace(/^(the tick's own script, )?byte \d+: /, '') === why, `${what}: at the limit ${show(a)}; past it ${show(b)}`)
    if (good) console.log(`  ✓ ${what}`)
  }
}
const STEPS = 'the tick takes more than 500,000 steps', HELD = 'more than 1,000 items are held at once'
/** Forth that takes n steps and leaves the stack as it was. */
const spend = n => { const inner = 1000, each = 1 + inner * 2 + 1, times = Math.floor((n - 1) / each), rest = n - 1 - times * each; return `DO ${times} DO ${inner} NOP LOOP LOOP ${'NOP '.repeat(rest)}` }
const ones = n => '$' + '01'.repeat(n), b64 = ones(64), b63 = ones(63)
/** A covenant whose own steps, with the tick's one push, come to 500,000, and one that takes one more. `steps` is what `body` takes. */
const filled = (body, steps, tick = 1) => [`${spend(500000 - steps - tick)} ${body}`, `${spend(500001 - steps - tick)} ${body}`, STEPS]
await limits([
  ['a covenant of 500,000 bytes', Uint8Array.from([...covenant('1 RETURN'), ...Array(499993).fill(0xff)]), Uint8Array.from([...covenant('1 RETURN'), ...Array(499994).fill(0xff)]), 'a script is longer than 500,000 bytes'],
  ['a tick\'s own script of 500,000 bytes', 'SIZE 499995 =', '1', 'a script is longer than 500,000 bytes', push(Array(499995).fill(1)), push(Array(499996).fill(1))],
  ['500,000 steps, both runs together: a push and the words of a loop', ...filled('', 0)],
  ['a push of 64 bytes is 2, of 63 is 1', ...filled(`${b64} ${b63} 2DROP`, 4)],
  ['a copy writes what it copies, a move and a drop read nothing: DUP 2, SWAP 1, 2DROP 1', ...filled(`${b64} DUP SWAP 2DROP`, 6)],
  ['to the altstack and back 1 each, R@ copies: 2', ...filled(`${b64} >R R@ R> 2DROP`, 7)],
  ['2R@ copies two: 3; 2>R and 2R> 1 each', ...filled(`${b64} ${b64} 2>R 2R@ 2R> 2DROP 2DROP`, 11)],
  ['TUCK, OVER, 2DUP, 3DUP, 2OVER, PICK copy', ...filled(`${b64} ${b64} TUCK OVER 2DUP 3DUP 2OVER 4 PICK ${'DROP '.repeat(12)}`, 4 + 2 + 2 + 3 + 4 + 3 + 1 + 2 + 12)],
  ['a hash reads: 2, and writes 32 bytes: 0', ...filled(`${b64} SHA256 DROP`, 5)],
  ['CAT reads both and writes their sum: 1 + 0 + 0 + 1', ...filled(`${b63} ${b63} CAT DROP`, 5)],
  // numbers of so many bytes, each byte 01: 32 by 32 is the first multiplication that counts for more than its reading
  ['* of 31 bytes by 33 is 1, and of 32 by 32 is 2', ...filled(`${ones(31)} ${ones(33)} * DROP ${ones(32)} ${ones(32)} * DROP`, 4 + 5)],
  ['...of 5,000 by 5,000, 24,414 more than its reading and writing', ...filled(`${ones(5000)} ${ones(5000)} * DROP`, 2 * 79 + 1 + 2 * 78 + 24414 + 156 + 1)],
  ['...of 9,000 by 8, 70 more', ...filled(`${ones(9000)} ${ones(8)} * DROP`, 141 + 1 + 1 + 140 + 70 + 140 + 1)],
  ['...and a number in a longer form is as long as its shortest', ...filled(`${ones(31)}${'00'.repeat(32)} ${ones(33)} * DROP`, 4)],
  ['a division is its answer by the divisor: of 96 bytes by 32, 2 more for /, MOD and /MOD', ...filled(['/ DROP', 'MOD DROP', '/MOD 2DROP'].map(w => `${ones(96)} ${ones(32)} ${w}`).join(' '), 3 * 3 + (1 + 1 + 2 + 1) + (1 + 1 + 2) + (1 + 1 + 2 + 1) + 3)],
  ['...and of 32 by 96, where the answer is 0, no more', ...filled(`${ones(32)} ${ones(96)} / DROP`, 3 + 2 + 1)],
  // the words counted before a run take in an arm not taken and every pass of a loop: 60 pushes of 64 bytes, 3 steps each
  // with their DROPs and 2 words, leave room for those
  ['IF reads what it tests; an arm not taken and its ENDIF cost nothing', ...filled(`${`${b64} DROP `.repeat(60)} ${b64} NOTIF ${'NOP '.repeat(50)} ELSE ${b64} IF ENDIF ENDIF`, 180 + 2 + 2 + 2 + 2 + 1 + 1)],
  ['?DO reads its number: 2; a loop of no passes costs nothing more', ...filled(`${`${b64} DROP `.repeat(60)} $${'00'.repeat(64)} ?DO 5 NOP LOOP`, 180 + 2 + 2)],
])
{
  // the same, signed: the tick carries the signature, so its covenant comes first
  const at = n => { const lock = covenant(`${spend(n)} ${K} CHECKSIG`); return { lock, preimage: preimageFor(lock) } }
  // the tick's push of 71 to 73 bytes 2; the key's push 1; CHECKSIG 1, the signature it reads 1; then the preimage's
  const steps = n => 2 + n + 1 + 2 + Math.floor((156 + 1 + at(n).lock.length) / 64)
  let n = 499950; while (steps(n + 1) <= 500000) n++
  const cases = [n, n + 1].map(k => { const c = at(k); return { ...c, tick: push(sign(c.preimage)) } })
  const [a, b] = await judge(cases)
  if (ok(a.accepted && a.steps === steps(n) && words(b)?.endsWith(STEPS), `a signature check's steps: ${show(a)}; ${show(b)}; expected ${steps(n)}`)) console.log(`  ✓ a signature check reads what it signs: ${a.steps} steps, then refused`)
}
{
  // by a number of 1,024 bytes, * is one more for each byte of the other, and a division one more for each byte it is longer:
  // so the steps give the length a judge takes a number to have
  const size = v => { let n = 0; for (let x = v < 0n ? -v : v; x; x >>= 1n) n++; return v ? (n >> 3) + 1 : 0 }, K1024 = [...Array(1023).fill(0), 1], cases = []
  for (let bits = 0; bits <= 200; bits++) for (const v of bits ? [(1n << BigInt(bits)) - 1n, 1n << BigInt(bits - 1)] : [0n]) for (const x of [v, -v]) for (const long of [0, 3]) {
    const b = [...numberBytes(x)], n = size(x), past = bits ? 1023 + n : 0
    if (long) { const neg = x < 0n; if (neg) b[b.length - 1] &= 0x7f; b.push(...Array(long).fill(0)); if (neg) b[b.length - 1] |= 0x80 }
    cases.push({ lock: covenant('* DROP 1'), tick: [...push(b), ...push(K1024)], steps: 1 + 17 + 1 + 16 + n + (past >> 6) + 2 })
    const dividend = [...Array(1023).fill(0), ...(b.length ? b : [0])]                   // that many bytes more than the divisor has, but for one
    if (bits) cases.push({ lock: covenant('/ DROP 1'), tick: [...push(dividend), ...push(K1024)], steps: 1 + (dividend.length >> 6) + 17 + 1 + (dividend.length >> 6) + 16 + (n - 1) + (n >> 6) + 2 })
  }
  const got = await judge(cases), wrong = got.findIndex((r, k) => !r.accepted || r.steps !== cases[k].steps)
  if (ok(wrong < 0, `a number's length: ${wrong < 0 ? '' : `${hex(cases[wrong].tick).slice(0, 80)} ${show(got[wrong])}, expected ${cases[wrong].steps} steps`}`)) console.log(`  ✓ a number is as long as its shortest form, from 0 to 200 bits, of either sign, by both judges' steps (${cases.length})`)
}
await limits([
  ['1,000 items on the stack', 'DO 999 0 LOOP 1 SWAP DROP', 'DO 999 0 LOOP 1', HELD, [], [0x51]],
  ['a tick\'s own script that pushes 1,000', '2DROP DEPTH 998 NUMEQUALVERIFY', '2DROP', HELD, Array(1000).fill(0x51), Array(1001).fill(0x51)],
  ['items on both stacks, a loop open and a call under way count together', 'DO 498 0 >R 0 LOOP CALL f 1 RETURN f: DO 1 1 1 LOOP EXIT', 'DO 498 0 >R 0 LOOP CALL f 1 RETURN f: DO 1 1 1 1 LOOP EXIT', HELD, []],
  ['calls inside calls', ...[996, 997].map(n => { let p = 10; const body = [JF4.CALL, 2, p, 0, JF4.RETURN]; for (let k = 0; k < n; k++) { p += 5; body.push(JF4.CALL, 2, p & 0xff, p >> 8, JF4.EXIT) } return [...body, 0x51, 0x51, 0x51, JF4.EXIT] }), HELD, [], []],
  ['100 signature checks', `DO 100 DUP ${K} CHECKSIG DROP LOOP DROP 1`, `DO 101 DUP ${K} CHECKSIG DROP LOOP DROP 1`, 'the tick makes more than 100 signature checks', [0]],
  ['...and 100 of Ed25519', 'DO 100 0 0 0 ED25519-CHECKSIG DROP LOOP', 'DO 101 0 0 0 ED25519-CHECKSIG DROP LOOP', 'the tick makes more than 100 signature checks'],
  ['...and CHECKMULTISIG counts each of its keys, tried or not', `0 0 DO 100 ${K} LOOP 100 CHECKMULTISIG`, `0 0 DO 101 ${K} LOOP 101 CHECKMULTISIG`, 'the tick makes more than 100 signature checks', []],
  ['a number of 10,000 bytes', `1+ DROP 1`, `1+ DROP 1`, 'a number is longer than 10,000 bytes', push([1, ...Array(9999).fill(0)]), push([1, ...Array(10000).fill(0)])],
  ['a result of 10,000 bytes: two of 5,000 multiplied', '* SIZE 10000 NUMEQUALVERIFY DROP 1', '* DROP 1', 'a result is longer than 10,000 bytes', [...push([...Array(4999).fill(0), 0x40]), ...push([...Array(4999).fill(0), 0x40])], [...push([...Array(4999).fill(0), 0x40]), ...push([...Array(5000).fill(0), 0x40])]],
  ['...1 shifted left by 79,998 bits', '1 79998 LSHIFT SIZE 10000 NUMEQUALVERIFY DROP 1', '1 79999 LSHIFT DROP 1', 'a result is longer than 10,000 bytes'],
  ['...0 shifted left by 80,007: what cannot fit is refused before it is made', '0 80007 LSHIFT DROP 1', '0 80008 LSHIFT DROP 1', 'a result is longer than 10,000 bytes'],
  ['...the largest number, and 1 added to it', '0 + DROP 1', '1+ DROP 1', 'a result is longer than 10,000 bytes', push([...Array(9999).fill(0xff), 0x7f])],
  ['BIN2NUM of 10,000 bytes', 'BIN2NUM DROP 1', 'BIN2NUM DROP 1', 'a number is longer than 10,000 bytes', push(Array(10000).fill(1)), push(Array(10001).fill(1))],
  ['NUM2BIN into 31,999,680 bytes, its steps paid first', '0 31999680 NUM2BIN DROP', '0 31999744 NUM2BIN DROP', STEPS],
])
{
  const cases = [['VERIFY of 10,001 bytes: it tests an item, and reads no number', 'VERIFY 1', push([1, ...Array(10000).fill(0)])], ['SUBSTR and EQUAL of 400,000 bytes', `DUP 399999 1 SUBSTR $07 EQUALVERIFY DUP EQUAL`, push(Array(400000).fill(7))]]
  const got = await judge(cases.map(([, body, tick]) => ({ lock: covenant(body), tick })))
  got.forEach((r, k) => { if (ok(r.accepted, `${cases[k][0]}: ${show(r)}`)) console.log(`  ✓ ${cases[k][0]}`) })
}

// ── at random ────────────────────────────────────────────────────────────────────────────────────────────────────────
head(`at random (seed ${SEED})`)
let st = SEED >>> 0 || 1
const rnd = () => { st ^= st << 13; st >>>= 0; st ^= st >>> 17; st ^= st << 5; st >>>= 0; return st / 2 ** 32 }
const int = (lo, hi) => lo + Math.floor(rnd() * (hi - lo + 1)), pick = a => a[Math.floor(rnd() * a.length)], chance = p => rnd() < p
const rbytes = n => Array.from({ length: n }, () => int(0, 255))
const EDGES = [0n, 1n, -1n, 127n, 128n, -128n, 255n, 256n, 1n << 31n, (1n << 31n) - 1n, -(1n << 31n), (1n << 55n) - 1n, 1n << 55n, (1n << 56n) - 1n, 1n << 56n, -(1n << 56n), (1n << 63n) - 1n, 1n << 63n, (1n << 64n) - 1n, 1n << 84n, (1n << 112n) - 1n, 79998n, 80007n, 10000n]
/** A number's bytes: mostly shortest, now and then longer, or zero with a sign. */
function someNumber() {
  const r = rnd(), v = r < 0.5 ? BigInt(int(-20, 20)) : r < 0.65 ? BigInt(int(-70000, 70000)) : r < 0.8 ? pick(EDGES) : BigInt('0x1' + hex(rbytes(r < 0.97 ? int(1, 60) : int(60, 1500)))) * (chance(0.5) ? -1n : 1n)
  const b = numberBytes(v)
  if (!chance(0.1)) return b
  const neg = v < 0n, m = [...b]
  if (m.length) m[m.length - 1] &= 0x7f
  const long = [...m, ...Array(int(1, 9)).fill(0)]
  if (neg || chance(0.05)) long[long.length - 1] |= 0x80
  return long
}
const someBytes = () => rbytes(chance(0.9) ? pick([0, 1, 2, 4, 8, 9, 20, 32, 33, 63, 64, 65, 128, 200]) : int(200, 3000))
const PLAIN = Object.values(JF4).filter(op => ![0x4c, 0x4d, 0x4e, 0x50, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x6a, 0x89, 0x8a].includes(op) && !(op >= 0xb3 && op <= 0xbd) && op !== 0xc7 && op !== 0xc8)
/** Words that run on whatever is there, as long as there is enough of it, and turns of phrase that make their own. */
const SAFE = ['DUP', 'DUP', 'OVER', 'SWAP', 'ROT', 'TUCK', '2DUP', '?DUP', 'DEPTH', 'SIZE', '1+', '1-', 'ABS', 'NEGATE', '0=', '0<>', '0<', '0>', '2/', '2*', '+', '-', 'MIN', 'MAX', '=', '<>', '<', '>', '<=', '>=', 'BOOLAND', 'BOOLOR', 'WITHIN',
  'CAT', 'EQUAL', 'INVERT', 'SHA256', 'HASH160', 'HASH256', 'RIPEMD160', 'SHA1', 'BIN2NUM', 'NIP', 'DROP', '>R R@ R>', '2>R 2R@ 2R>', 'DUP >R INVERT R>', 'SIZE 2/ SPLIT', 'SIZE 2/ LEFT', 'SIZE 3 / RIGHT', 'SIZE 3 / DUP 1+ SWAP SIZE 0> IF SUBSTR ENDIF',
  'DUP INVERT AND', 'DUP SHA256 SWAP HASH256 XOR', 'DUP SHA256 SWAP HASH256 OR', '7 LSHIFT', '9 RSHIFT', '3 LSHIFTBITS', '11 RSHIFTBITS', 'DUP *', '2DUP * ROT ROT', '37 /', '37 MOD', '-1000003 /MOD', '1 PICK', '2 PICK', '0 PICK', '2 ROLL', '3 ROLL',
  'DUP SIZE NIP 5 + NUM2BIN', 'TXVALUE', 'NSEQUENCE', 'LOCKTIME', 'OUTPOINT', 'OUTPUTS-HASH', 'PREVOUTS-HASH', 'SEQUENCES-HASH', 'SCRIPTCODE SIZE NIP', 'PREIMAGE HASH256', 'CODESEPARATOR', 'NOP', '0 0 CHECKMULTISIG', 'DEPTH 9 > IF 2DROP 2DROP ENDIF'].map(w => forth(w))
/**
 * Random code, as a list of what it does: { push: bytes } · { word: bytes } · { test: 0 or 1, not, then, or } an IF ·
 * { loop: body, n, asked, by } · { i: 0 or 1 } I or J · { leave } · { exit } · { call: k } · { abort: bytes }
 */
function code(len, o, depth = 0) {
  const out = []
  for (let k = 0; k < len; k++) {
    const r = rnd()
    if (r < 0.20) out.push({ push: someNumber() })
    else if (r < 0.26) out.push({ push: someBytes() })
    else if (r < 0.32) out.push({ push: [int(1, 16)] })
    else if (r < 0.39 && depth < 4)
      out.push({ test: chance(0.7) ? int(0, 1) : null, not: chance(0.3), then: code(int(0, 5), o, depth + 1), or: chance(0.5) ? code(int(0, 5), o, depth + 1) : null })
    else if (r < 0.47 && depth < 4)
      out.push({ n: int(0, chance(0.8) ? 6 : 12), asked: chance(0.35) ? int(-2, 9) : null, by: chance(0.3) ? int(chance(0.02) ? -1 : 1, 4) : null, loop: code(int(0, 5), { ...o, loops: o.loops + 1 }, depth + 1) })
    else if (r < 0.53 && o.loops) out.push(o.loops > 1 && chance(0.4) ? { i: 1 } : chance(0.15) ? { leave: true } : { i: 0 })
    else if (r < 0.58 && o.from < o.defs) out.push({ call: int(o.from, o.defs - 1) })
    else if (chance(0.01) && o.inside) out.push({ exit: true })
    else if (chance(0.002)) out.push({ word: [pick([0x6a, 0xba, 0xc7, 0x50, 0x62, 0x65, 0xd4, 0xff])] })
    else if (chance(0.008)) out.push({ push: chance(0.1) ? [1] : [] }, { abort: rbytes(int(0, 6)) })
    else if (chance(0.975)) out.push({ word: pick(SAFE) })
    else out.push({ word: [pick(PLAIN)] })
  }
  return out
}
/** A count after DO: as short as it goes, or a push of 1 or 2 bytes. */
const count = n => pick([number(BigInt(n)), [1, n], [2, n, 0]])
/** That code as jetForth 4 writes it. Where each CALL's address goes is left in `calls`. */
function asJf4(list, calls) {
  const s = []
  /** Code put in, its own calls moved along with it. */
  const put = inner => { const from = calls.length, b = asJf4(inner, calls); for (const c of calls.slice(from)) c.at += s.length; s.push(...b) }
  for (const c of list) {
    if (c.push) s.push(...(c.push.length === 1 && c.push[0] >= 1 && c.push[0] <= 16 ? [0x50 + c.push[0]] : push(c.push)))
    else if (c.word) s.push(...c.word)
    else if (c.then) { if (c.test !== null) s.push(...number(c.test)); s.push(c.not ? 0x64 : 0x63); put(c.then); if (c.or) { s.push(0x67); put(c.or) } s.push(0x68) }
    else if (c.loop) { if (c.asked !== null) s.push(...number(BigInt(c.asked))); s.push(c.asked !== null ? 0xb4 : 0xb3, ...count(c.n)); put(c.loop); s.push(...(c.by !== null ? [...number(BigInt(c.by)), 0xb6] : [0xb5])) }
    else if (c.i !== undefined) s.push(0xb7 + c.i)
    else if (c.leave) s.push(0xb9)
    else if (c.exit) s.push(0xbc)
    else if (c.call !== undefined) { calls.push({ at: s.length, to: c.call }); s.push(0xbb, 2, 0, 0) }
    else if (c.abort) s.push(0xc8, ...push(c.abort))
  }
  return s
}
/** A program: its main code and its definitions, each calling only later ones, or now and then any. */
function program() {
  const defs = chance(0.4) ? int(1, 4) : 0
  const main = code(int(2, 30), { loops: 0, defs, from: 0 })
  return { main, defs: Array.from({ length: defs }, (_, k) => code(int(0, 8), { loops: 0, defs, from: chance(0.01) ? 0 : k + 1, inside: true })), ends: chance(0.3) }
}
/** The covenant a program makes. */
function covenantOf(p) {
  const calls = [], body = asJf4(p.main, calls), starts = []
  if (p.ends) body.push(0x51)
  if (p.defs.length) body.push(0x6a)
  for (const d of p.defs) { const from = calls.length, b = asJf4(d, calls); starts.push(body.length + 5); for (const c of calls.slice(from)) c.at += body.length; body.push(...b, 0xbc) }
  for (const c of calls) { body[c.at + 2] = starts[c.to] & 0xff; body[c.at + 3] = starts[c.to] >> 8 }
  return covenant(body)
}
const someTick = () => { const t = []; for (let i = int(chance(0.1) ? 0 : 6, 20); i > 0; i--) t.push(...push(chance(0.7) ? someNumber() : someBytes())); return t }
function randomTick() {
  const made = covenantOf(program()), lock = chance(0.05) ? made.map((b, k) => k > 4 && chance(0.03) ? int(0, 255) : b) : chance(0.1) ? Uint8Array.from([...made, ...rbytes(int(1, 5))]) : made
  const preimage = preimageFor(lock, { value: BigInt(int(0, 1000)), sequence: int(0, 1000), locktime: int(0, 3) }), tick = someTick()
  if (chance(0.15)) tick.push(...push(sign(preimage)), ...push(KEY.pub))
  return { lock, preimage, tick }
}
/** Any bytes at all, those that open, close and jump more often than the rest. */
function randomBytes() {
  const marks = [0x63, 0x64, 0x67, 0x68, 0x6a, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xbb, 0xbc, 0xc8, 0x00, 0x01, 0x02, 0x51, 0x52]
  const lock = covenant(Array.from({ length: int(0, 40) }, () => chance(0.7) ? pick(marks) : chance(0.3) ? int(5, 30) : int(0, 255)))
  return { lock, tick: Array.from({ length: int(0, 6) }, () => int(0x51, 0x60)), preimage: null }
}
const kindOf = r => r.noVerdict ? 'no verdict' : r.accepted ? 'accepted' : r.stack ? 'false on top' : 'refused'
const tallied = (got, kind = kindOf) => { const t = {}; for (const r of got) t[kind(r)] = (t[kind(r)] ?? 0) + 1; return Object.entries(t).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${n} ${k}`).join(', ') }
for (const [what, make, n] of [['programs', randomTick, N_RANDOM], ['scripts of any bytes', randomBytes, N_RANDOM * 2]]) {
  const before = fail, got = await judge(Array.from({ length: n }, make), what)
  if (ok(fail === before, `${what}: ${fail - before} of ${n} judged differently`)) console.log(`  ✓ ${n} ${what} judged alike, steps and words too (${tallied(got)})`)
  if (args.includes('why')) {
    const why = {}
    for (const r of got) if (!r.stack && !r.noVerdict) { const w = words(r).replace(/\d+/g, 'n').replace(/byte n: (\S+) takes.*/, 'too little on the stack').replace(/ABORT: [^]*/, 'ABORT"'); why[w] = (why[w] ?? 0) + 1 }
    console.log(Object.entries(why).sort((a, b) => b[1] - a[1]).slice(0, 25).map(([w, k]) => `    ${k} ${w}`).join('\n'))
  }
}

// ── against the SV set ───────────────────────────────────────────────────────────────────────────────────────────────
// What can run on both gets the same verdict from both, and leaves the same stack. The SV set has no loops, no CALL and
// none of jetmora's own words, so there a loop is its body written out, a CALL its definition copied in, I a number, and
// each of those words the few opcodes that do its work. A word that reads the tick is what it read, pushed.
const MOVED = { [JF4.SUBSTR]: 0xb3, [JF4.LEFT]: 0xb4, [JF4.RIGHT]: 0xb5, [JF4.LSHIFT]: 0xb6, [JF4.RSHIFT]: 0xb7, [JF4.SPLIT]: 0x7f, [JF4.NUM2BIN]: 0x80, [JF4.BIN2NUM]: 0x81, [JF4.LSHIFTBITS]: 0x98, [JF4.RSHIFTBITS]: 0x99 }
const MADE = { 'R@': [0x6c, 0x76, 0x6b], '2>R': [0x7c, 0x6b, 0x6b], '2R>': [0x6c, 0x6c, 0x7c], '2R@': [0x6c, 0x6c, 0x7c, 0x6e, 0x7c, 0x6b, 0x6b], '0<': [0x00, 0x9f], '0>': [0x00, 0xa0], '/MOD': [0x6e, 0x97, 0x7b, 0x7b, 0x96], UNLOOP: [], ABORT: [0x00, 0x69] }
const OWN = Object.fromEntries(Object.entries(MADE).map(([w, b]) => [JF4[w], b]))
class OnlyHere extends Error {}
/** Refusals by rules the SV set has no like of: where a CALL goes, and how much is held. */
const OWN_RULES = /^byte \d+: (CALL: |more than 1,000 items)/
/** That code for the SV set; OnlyHere for what it cannot say: LEAVE, EXIT before a definition's end, Ed25519, a free byte. */
function asSv(list, defs, read, i = [], deep = 0) {
  if (deep > 12) throw new OnlyHere()
  const s = [], inner = (l, at = i) => asSv(l, defs, read, at, deep + 1)
  const put = b => { if (s.length + b.length > 60000) throw new OnlyHere(); s.push(...b) }     // that set's 5,000 steps end long before
  for (const c of list) {
    if (c.push) put(push(c.push))
    else if (c.word) {
      for (let p = 0; p < c.word.length; p++) {
        const op = c.word[p]
        if (op <= 0x4b) { put(c.word.slice(p, p + 1 + op)); p += op }
        else if (MOVED[op]) put([MOVED[op]])
        else if (OWN[op]) put(OWN[op])
        else if (op >= 0xc9 && op <= 0xd1) put(push(read(jf4Name(op))))
        else if (op > 0xaf || op === 0x62 || op === 0x65 || op === 0xab) throw new OnlyHere()
        else put([op])
      }
    } else if (c.then) {
      if (c.test !== null) put(number(c.test))
      put([c.not ? 0x64 : 0x63]); put(inner(c.then))
      if (c.or) { put([0x67]); put(inner(c.or)) }
      put([0x68])
    } else if (c.loop) {
      const passes = c.asked === null ? c.n : Math.max(0, Math.min(c.asked, c.n)), by = c.by ?? 1
      if (by < 1 && passes) throw new OnlyHere()
      for (let k = 0; k < passes; k += by) put(inner(c.loop, [k, ...i]))
    } else if (c.i !== undefined) put(push(numberBytes(i[c.i])))
    else if (c.call !== undefined) put(inner(defs[c.call], []))
    else if (c.abort) put([0x63, 0x00, 0x69, 0x68])
    else throw new OnlyHere()
  }
  return s
}
{
  const both = []
  while (both.length < N_RANDOM) {
    const p = program(), lock = covenantOf(p), preimage = preimageFor(lock, { value: BigInt(int(0, 1000)), sequence: int(0, 1000) }), tick = someTick()
    const fields = { LOCKTIME: numberBytes(0), NSEQUENCE: numberBytes(new DataView(preimage.buffer).getUint32(preimage.length - 44, true)), TXVALUE: numberBytes(new DataView(preimage.buffer).getBigUint64(preimage.length - 52, true)), OUTPOINT: preimage.subarray(68, 104),
      'OUTPUTS-HASH': preimage.subarray(-40, -8), 'PREVOUTS-HASH': preimage.subarray(4, 36), 'SEQUENCES-HASH': preimage.subarray(36, 68), SCRIPTCODE: preimage.subarray(104, -52), PREIMAGE: preimage }
    let sv
    try { sv = [...asSv(p.main, p.defs, w => fields[w]), ...(p.ends ? [0x51] : [])] } catch (e) { if (e instanceof OnlyHere) continue; throw e }
    both.push({ lock, preimage, tick, sv: Uint8Array.from([...SV1_DECLARATION, ...sv]) })
  }
  const here = await judge(both, 'a program for both'), differ = [], there = []
  let stepped = 0, own = 0
  for (const [k, c] of both.entries()) {
    const r = await svTick({ unlocking: Uint8Array.from(c.tick), lock: c.sv, preimage: null, crypto: jfCrypto })
    there.push(r)
    if (OWN_RULES.test(words(here[k]))) own++
    else if (!r.stack && /steps/.test(r.error ?? '')) stepped++
    else if (r.accepted !== here[k].accepted || JSON.stringify(r.stack?.map(hex)) !== JSON.stringify(here[k].stack)) differ.push(k)
  }
  for (const k of differ.slice(0, 5)) console.log(`    tick ${hex(both[k].tick).slice(0, 300)}\n    covenant ${hex(both[k].lock).slice(0, 500)}\n    here ${show(here[k])}\n    SV   ${there[k].accepted} ${there[k].error} ${there[k].stack?.map(hex).join(' ').slice(0, 300)}`)
  if (ok(differ.length === 0, `${differ.length} of ${both.length} programs judged differently by the SV set`)) console.log(`  ✓ ${both.length - stepped - own} programs written for both: the SV set gives the same verdict and the same stack (${tallied(here)}; not compared: ${stepped} past its 5,000 steps, ${own} refused by a rule it has no like of)`)
}
{
  // the most multiplying that set's 5,000 steps hold: each number made by the one before, so nothing is copied but x
  const svRun = (body, tick) => svTick({ unlocking: Uint8Array.from(tick), lock: Uint8Array.from([...SV1_DECLARATION, ...body]), preimage: null, crypto: jfCrypto })
  const got = []
  for (const n of [32, 64, 200, 1000, 3000, 5000]) {
    const x = [...Array(n - 1).fill(0xa5), 0x25], tick = [...push(x), ...push(x)], pass = [0x78, 0x95, 0x78, 0x96]          // OVER * OVER /
    let passes = 0
    while ((await svRun(Array(passes + 1).fill(pass).flat(), tick)).accepted) passes++
    const [r] = await judge([{ lock: Uint8Array.from([...JF4_DECLARATION, ...Array(passes).fill(pass).flat()]), tick }])
    if (ok(passes > 0 && r.accepted, `${passes} multiplications and divisions of ${n} bytes, which the SV set takes: ${show(r)}`)) got.push(r.steps)
  }
  if (got.length === 6) console.log(`  ✓ as many multiplications and divisions as the SV set's 5,000 steps hold pass here too: ${Math.max(...got).toLocaleString('en-US')} steps at most`)
}
{
  // signatures: the same script for each set, each tick signed for its own
  const keys = [KEY, OTHER, THIRD], cases = []
  for (let k = 0; k < Math.min(400, N_RANDOM); k++) {
    const n = int(1, 3), m = int(0, n), verify = chance(0.3) ? 1 : 0, one = chance(0.4), sep = chance(0.3)
    const who = Array.from({ length: n }, () => pick(keys)), body = [...(sep ? [0x61, 0xab] : []), ...(one ? [...push(who[0].pub), 0xac + verify] : [...number(m), ...who.flatMap(w => push(w.pub)), ...number(n), 0xae + verify]), ...(verify ? [0x51] : [])]
    const signers = Array.from({ length: one ? 1 : m }, (_, j) => pick([who[Math.min(j, n - 1)], who[Math.min(j, n - 1)], who[Math.min(j, n - 1)], pick(keys)])), how = signers.map(() => pick(['good', 'good', 'good', 'good', 'good', 'good', 'none', 'long', 'type', 'other']))
    const tickFor = (lock, pre) => [...(one ? [] : push(rbytes(int(0, 2)))), ...signers.flatMap((w, j) => {
      const g = sign(sep ? signedFrom(pre, lock, 7) : pre, w)
      return push({ good: g, none: [], long: [...g, 1], type: [...g.slice(0, -1), 2], other: sign(pre.subarray(3), w) }[how[j]]) })]
    const lock = covenant(body), sv = Uint8Array.from([...SV1_DECLARATION, ...body]), pre = preimageFor(lock), preSv = preimageFor(sv)
    cases.push({ lock, preimage: pre, tick: tickFor(lock, pre), sv, preSv, tickSv: Uint8Array.from(tickFor(sv, preSv)) })
  }
  const here = await judge(cases, 'a signature for both')
  let differ = 0
  for (const [k, c] of cases.entries()) {
    const r = await svTick({ unlocking: c.tickSv, lock: c.sv, preimage: c.preSv, crypto: jfCrypto })
    if (r.accepted !== here[k].accepted || JSON.stringify(r.stack?.map(hex)) !== JSON.stringify(here[k].stack)) { if (differ++ < 5) console.log(`    covenant ${hex(c.lock)}\n    here ${show(here[k])}\n    SV   ${r.accepted} ${r.error}`) }
  }
  if (ok(differ === 0, `${differ} of ${cases.length} signature scripts judged differently by the SV set`)) console.log(`  ✓ ${cases.length} signature scripts, right, wrong, missing and malformed: the same verdict from the SV set (${tallied(here)})`)
}

// ── a loop runs exactly as its body written out ──────────────────────────────────────────────────────────────────────
await group('loops against their bodies written out', async () => {
  const pairs = []
  /** Forth whose I is this number, or the loop's own. */
  const body = i => () => pick([`${i} +`, `${i} XX`, `DUP ${i} > IF ${i} + ELSE 1+ ENDIF`, `${i} SWAP >R DROP R>`, `${i} 1+ * 1000003 MOD`, `${i} 2 MOD IF NEGATE ENDIF`])
  for (let k = 0; k < Math.min(600, N_RANDOM); k++) {
    const keep = st, n = int(0, 12), lines = int(1, 4)
    const make = i => Array.from({ length: lines }, body(i)).join(' ').replaceAll('XX', 'OVER + -')
    const seed = st
    const loop = `7 DO ${n} ${make('I')} LOOP`
    const out = ['7']
    for (let i = 0; i < n; i++) { st = seed; out.push(make(String(i))) }
    st = (keep * 31 + k) >>> 0 || 1
    pairs.push({ lock: covenant(loop) }, { lock: covenant(out.join(' ')) })
  }
  const got = await judge(pairs)
  for (let k = 0; k < got.length; k += 2) ok(JSON.stringify([got[k].stack, got[k].accepted]) === JSON.stringify([got[k + 1].stack, got[k + 1].accepted]) && got[k].stack, `pair ${k / 2}: ${hex(pairs[k].lock)}: ${show(got[k])} and ${show(got[k + 1])}`)
})

console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [jetForth 4, both judges]`)
process.exit(fail === 0 ? 0 : 1)
