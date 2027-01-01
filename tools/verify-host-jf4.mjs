// © 2027 sun-dive. Business Source License 1.1 - see LICENSE.
//
// Whether a thread service judges jetForth 4 as this repo's two judges do, asked over HTTP: its own computer, its own PHP.
//   node tools/verify-host-jf4.mjs                          a copy of the service staged here, as .cpanel.yml deploys it
//   node tools/verify-host-jf4.mjs https://host/threads/    that host. ⚠ It keeps one thread for good: about 1,400 bytes
//
//   the files    jetForth 4's judge is on the host; where a file of it is not, nothing is written there
//   every word   a covenant that runs every word but INVOKE, which no host runs yet: on 250 pairs of numbers nobody chose,
//                each pass hashing all that its words left, which at the end must be the 32 bytes the judge here comes to
//   an owner     the output after it: a covenant of Bitcoin BASIC that only its owner can tick
//   Each is broken in its own ways first, every such tick refused (422) in the words of the judge here, byte for byte.
//   Then the tick it asks for lands (201).
//   read back    the host's thread: those two ticks and no other, linked, accepted by both judges here
// Every key is made here, in memory, and gone at the end, so nobody can tick the thread again.
import { execFileSync } from 'node:child_process'
import { generateKeyPairSync, sign as nodeSign } from 'node:crypto'
import { readFileSync, mkdirSync, openSync, closeSync } from 'node:fs'
import { createServer, connect } from 'node:net'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { JF4, jf4Name } from './ops-jf4.mjs'
import { covenant, number, push } from './forth-jf4.mjs'
import { verifyTick } from './interpreter-jf4.mjs'
import { compileCovenant, covenantUnlock } from '../basic/basic-jf4.mjs'
import { tick, judge, authorisedHashes } from './thread.mjs'
import { ThreadService } from './thread-service.mjs'
import { readThread } from './thread-reader.mjs'
import { ed25519Signer } from './thread-writer.mjs'
import { parseEntry, varint } from './entry.mjs'
import { versionBuild } from './dispatch.mjs'
import { sha256, sha256d } from './sha256.mjs'
import { jfCrypto } from './jf-crypto.mjs'
import { runFolder } from './run-folder.mjs'

const HERE = dirname(fileURLToPath(import.meta.url)), FILES = ['interpreter-jf4.php', 'number-jf4.php', 'ops-jf4.php']
const hex = b => Buffer.from(b).toString('hex'), utf8 = s => new TextEncoder().encode(s), JF_4 = versionBuild('JF', 4)
let pass = 0, fail = 0
const ok = (c, what) => { c ? pass++ : fail++; console.log(`  ${c ? '✓' : '✗'} ${what}`); return c }
const end = what => { console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [${what}]`); process.exit(fail === 0 ? 0 : 1) }

// ── the host ─────────────────────────────────────────────────────────────────────────────────────────────────────────
/** The thread service as .cpanel.yml deploys it, in a folder of this run, on php -S. */
async function staged() {
  const run = runFolder('host-jf4'), HOME = join(run.dir, 'home'), docroot = join(HOME, 'jetmora.org')
  mkdirSync(HOME)
  for (const line of readFileSync(join(HERE, '../.cpanel.yml'), 'utf8').split('\n')) {
    const cmd = line.match(/^\s*-\s+(\/bin\/(?:mkdir|cp)\s.*)$/)?.[1]
    if (cmd && (cmd.includes('$DEPLOYPATH/threads') || cmd.includes('$HOME/jetmora-data')))
      execFileSync('/bin/sh', ['-c', cmd], { cwd: join(HERE, '..'), env: { HOME, DEPLOYPATH: `${docroot}/`, PATH: '/usr/bin:/bin' } })
  }
  const port = await new Promise(res => { const s = createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)) }) })
  const fd = openSync(join(run.dir, 'server.log'), 'a')
  run.start('php', ['-S', `127.0.0.1:${port}`, '-t', docroot], { stdio: ['ignore', fd, fd] })
  closeSync(fd)
  const up = () => new Promise(res => { const c = connect(port, '127.0.0.1', () => { c.end(); res(true) }); c.on('error', () => res(false)) })
  for (let k = 0; k < 100 && !(await up()); k++) await new Promise(r => setTimeout(r, 50))
  return `http://127.0.0.1:${port}/threads/`
}
const BASE = process.argv[2] ?? await staged(), service = new ThreadService(BASE), HOST = new URL(BASE)
/** A host on another computer is asked one thing at a time, a second and a half apart. */
const pause = () => new Promise(r => setTimeout(r, HOST.hostname === '127.0.0.1' ? 0 : 1500))
console.log(`\n── ${BASE} ──`)
for (const f of FILES) {
  const r = await fetch(new URL(f, BASE)), size = (await r.arrayBuffer()).byteLength
  if (!ok(r.status === 200 && size === 0, `${f} is there (${r.status}, ${size} bytes)`)) end('a host without jetForth 4: nothing was written to it')
  await pause()
}

// ── the covenants ────────────────────────────────────────────────────────────────────────────────────────────────────
const edKey = async () => ed25519Signer(await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']))
const secpKey = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' }), p = publicKey.export({ format: 'der', type: 'spki' }).subarray(-65)
  return { privateKey, pub: Uint8Array.of(2 + (p[64] & 1), ...p.subarray(1, 33)) }
}
const OWNER = await edKey(), OTHER = await edKey(), A = secpKey(), B = secpKey()
/** An ECDSA signature over HASH256 of m, its type byte after it. */
const ecdsa = (m, key) => [...nodeSign('sha256', Uint8Array.from(sha256(m)), key.privateKey), 1]

const BASIC = 'VERSION JF 4\nDIM owner$32\nSIGNED BY owner\nOUTPUT 0 = THIS TICKED'
const ownedBy = key => compileCovenant(BASIC, { state: { owner: key.publicKey } }), OWNED = ownedBy(OWNER), NEXT = OWNED.script

// A pass: x, 1 to 20 bytes, and y, 1 to 11 and never zero, cut from the hash the pass before left, and kept on the
// altstack. Each word leaves what it makes of them, and the end hashes it all, item by item.
const PASS = `
  DUP I 20 MOD 1+ SPLIT I 11 MOD 1+ LEFT DUP NOTIF 1+ ENDIF 2>R
  2R@ + 2R@ - 2R@ * 2R@ / 2R@ MOD 2R@ /MOD 2R@ MIN 2R@ MAX 2R@ * DUP * 2R@ DUP * SWAP DUP * + /MOD
  2R@ < 2R@ > 2R@ <= 2R@ >= 2R@ = 2R@ <> 2R@ EQUAL R@ SIZE 5 = R@ SIZE NIP 5 <> I 7 MOD 3 EQUAL
  2R@ 0< SWAP 0< BOOLAND 2R@ 0> SWAP 0> BOOLOR 2R@ R@ NEGATE SWAP WITHIN I 5 MOD 0= I 3 MOD 0<>
  2R@ DROP 1+ R@ 1- 2R@ DROP 2* 2R@ DROP 2/ 2R@ DROP NEGATE R@ ABS
  R@ I LSHIFT 2R@ DROP I RSHIFT R@ HASH256 I LSHIFTBITS R@ SHA256 I RSHIFTBITS R@ 13 NUM2BIN DUP BIN2NUM R@ INVERT
  R@ SHA256 R@ HASH256 2DUP AND >R 2DUP OR >R XOR R> R>
  R@ HASH256 I 33 MOD RIGHT R@ HASH256 I 24 MOD 9 SUBSTR R@ RIPEMD160 R@ SHA1 R@ HASH160
  2ROT 2SWAP 2OVER 3DUP 2DUP TUCK ROT SWAP OVER NIP DUP ?DUP 7 PICK 9 ROLL DROP 2DROP
  2R@ < IF I ELSE -7 ENDIF R@ ABS 7 MOD ?DO 5 I J + LOOP DO 20 I 6 +LOOP CALL f
  R@ R@ EQUALVERIFY R@ R@ NUMEQUALVERIFY R@ VERIFY 0 ABORT" $6e6f NOP
  2R> 2DROP DEPTH 1- ?DO 127 CAT SHA256 LOOP`
const WORDS = `0 SHA256 DO 250 ${PASS} LOOP`, F = 'f: DO 9 I DUP 4 = IF LEAVE ENDIF LOOP DO 3 I 1 = IF UNLOOP EXIT ENDIF I LOOP EXIT'
const left = await verifyTick({ unlocking: Uint8Array.of(0x51), lock: covenant(`DROP ${WORDS} RETURN ${F}`), crypto: jfCrypto })
if (!left.stack) { ok(false, `the words do not run here: ${left.error}`); end('nothing was written to the host') }

/** What the tick brings a number for: 0 to go on, or one of these, each refused. */
const STOPS = [
  ['a division by zero', '5 0 /'], ['an ABORT" with its message', `1 ABORT" $${hex(utf8('this covenant was asked to refuse'))}`], ['a number of 10,001 bytes', '1 10001 NUM2BIN 1+'],
  ['more than 500,000 steps, in multiplications of 5,000 bytes by 5,000', '1 39992 LSHIFT DUP DO 30 2DUP * DROP LOOP'], ['a reserved word', 'RESERVED'], ['an ABORT', 'ABORT']]
// ( A's signature from CODESEPARATOR on, A's, B's, the number, the owner's )
const SIGNED = `
  $${hex(OWNER.publicKey)} PREIMAGE HASH256 3DUP ED25519-CHECKSIGVERIFY ED25519-CHECKSIG VERIFY
  ${STOPS.map(([, code], k) => `DUP ${k + 1} = IF ${code} ENDIF`).join(' ')} DROP
  $${hex(A.pub)} $${hex(B.pub)} 2>R
  DUP R@ CHECKSIGVERIFY OVER 2R@ DROP CHECKSIG VERIFY OVER R@ CHECKSIG 0= VERIFY
  2DUP 0 ROT ROT 2 2R@ 2 CHECKMULTISIG VERIFY 0 ROT ROT 2 2R@ 2 CHECKMULTISIGVERIFY CODESEPARATOR`
const TEXT = `${SIGNED} 2R> DROP CHECKSIG VERIFY
  0 IF RESERVED VERIF VERNOTIF RESERVED1 RESERVED2 VER ENDIF #4c03aabbcc #4d0300aabbcc EQUALVERIFY #4e03000000aabbcc $aabbcc EQUALVERIFY
  LOCKTIME 0= VERIFY PREIMAGE 68 36 SUBSTR OUTPOINT EQUALVERIFY OUTPOINT HASH256 PREVOUTS-HASH EQUALVERIFY
  NSEQUENCE 4 NUM2BIN HASH256 SEQUENCES-HASH EQUALVERIFY PREIMAGE 104 SPLIT NIP SIZE 52 - LEFT SCRIPTCODE EQUALVERIFY
  ${WORDS} $${hex(left.stack[0])} EQUALVERIFY
  NSEQUENCE 1 NUMEQUALVERIFY
  TXVALUE 1+ 8 NUM2BIN $${hex([...varint(NEXT.length), ...NEXT])} CAT HASH256 OUTPUTS-HASH EQUALVERIFY
  DEPTH 0= RETURN ${F}`
const LOCK = covenant(TEXT), SEPARATED = covenant(SIGNED).length
/** What a signature signs once the CODESEPARATOR has run. */
const fromThere = pre => Uint8Array.from([...pre.subarray(0, 104), ...varint(LOCK.length - SEPARATED), ...LOCK.subarray(SEPARATED), ...pre.subarray(-52)])
{
  const met = new Set(TEXT.trim().split(/\s+/).map(w => w[0] === '#' ? jf4Name(parseInt(w.slice(1, 3), 16)) : w)), none = Object.keys(JF4).filter(w => !met.has(w))
  ok(none.join() === 'INVOKE', `a covenant of ${LOCK.length} bytes, with every word but ${none.join(', ')}`)
}

// ── ticks ────────────────────────────────────────────────────────────────────────────────────────────────────────────
let id, tip, kept = 0
const sent = []
/** One tick, judged here by both judges, then sent. */
async function send(what, want, { outputs, sequence = tip.index + 1, unlock }) {
  const t = await tick(tip.hash, 0, tip.lock, tip.value, outputs, sequence, unlock, JF_4), value = Buffer.alloc(8)
  value.writeBigUInt64LE(tip.value)
  const js = await judge(parseEntry(t.bytes), 0, tip.lock, tip.value), words = js.error === undefined ? null : hex(js.errorBytes)
  const [php] = JSON.parse(execFileSync('php', ['-n', join(HERE, 'judge-run.php'), 'judge'], { input: JSON.stringify([{ entry: hex(t.bytes), input: 0, lock: hex(tip.lock), value: value.toString('hex') }]) }))
  const here = js.accepted === want && php.accepted === want && (want || php.error === words || (js.stack && !php.error))
  if (!here) { ok(false, `${what}: here JavaScript says ${js.accepted} ${js.error ?? ''}, PHP ${php.accepted} ${php.error ? Buffer.from(php.error, 'hex') : ''}`); return end('the judges here; that tick was not sent') }
  await pause()
  const from = performance.now(), a = await service.append(id, t.bytes, OWNER.publicKey, await OWNER.sign(t.bytes)), ms = Math.round(performance.now() - from)
  const good = want ? a.status === 201 : a.status === 422 && hex(a.reasonBytes) === words
  ok(good, `${a.status}  ${what}${want ? `: ${js.steps.toLocaleString('en-US')} steps, ${t.bytes.length} bytes` : ''}${a.status === 201 ? '' : `: "${a.reason ?? a.error ?? ''}"`}   ${ms} ms${good ? '' : `; here: ${js.error ?? 'accepted'}`}`)
  if (a.status === 201) { sent.push(t); kept += t.bytes.length; tip = { hash: t.hash, lock: outputs[0].locking, value: outputs[0].value, index: sequence } }
  if (!good) end('the host does not answer as the judges here do, so nothing more was sent')
}
const signed = (key, pre) => key.sign(Uint8Array.from(sha256d(pre)))

console.log('\n── every word ──')
{
  const source = utf8('jetForth 4, every word: tools/verify-host-jf4.mjs'), state = utf8('jetForth 4, every word'), authorised = authorisedHashes([OWNER.publicKey])
  await pause()
  id = await service.register({ sourceHash: Uint8Array.from(sha256(source)), script: LOCK, state, authorised })
  tip = { hash: id, lock: LOCK, value: 0n, index: 0 }
  kept = 32 + LOCK.length + state.length + authorised.length
  const next = { value: 1n, locking: NEXT }
  const unlock = ({ owner = OWNER, b = B, stop = 0, more = [] } = {}) => async pre => Uint8Array.from([...push(ecdsa(fromThere(pre), A)), ...push(ecdsa(pre, A)), ...push(ecdsa(pre, b)), ...number(stop), ...push(await signed(owner, pre)), ...more])
  await send('signed by another Ed25519 key', false, { outputs: [next], unlock: unlock({ owner: OTHER }) })
  await send('one of its secp256k1 signatures another key\'s', false, { outputs: [next], unlock: unlock({ b: A }) })
  for (const [k, [what]] of STOPS.entries()) await send(what, false, { outputs: [next], unlock: unlock({ stop: k + 1 }) })
  await send('a word in the tick\'s own script', false, { outputs: [next], unlock: unlock({ more: [JF4.DUP] }) })
  await send('the tick index skips one', false, { outputs: [next], sequence: 2, unlock: unlock() })
  await send('the next output\'s value skips one', false, { outputs: [{ ...next, value: 2n }], unlock: unlock() })
  await send('the tick it asks for', true, { outputs: [next], unlock: unlock() })
}

console.log('\n── an owner ──')
{
  const next = { value: 2n, locking: NEXT }, unlock = (key = OWNER) => async pre => Uint8Array.from(covenantUnlock(OWNED, { signature: [...await signed(key, pre)] }))
  await send('signed by another key', false, { outputs: [next], unlock: unlock(OTHER) })
  await send('the value kept', false, { outputs: [{ ...next, value: 1n }], unlock: unlock() })
  await send('another owner in the next output', false, { outputs: [{ ...next, locking: ownedBy(OTHER).script }], unlock: unlock() })
  await send('an output the covenant does not name', false, { outputs: [next, { value: 0n, locking: Uint8Array.of(0x51) }], unlock: unlock() })
  await send('its owner\'s tick', true, { outputs: [next], unlock: unlock() })
}

console.log('\n── read back ──')
{
  await pause()
  const r = await readThread(service, id)
  ok(r.count === 2 && r.complete && r.ticks.every((t, k) => t.link && t.verdict?.accepted && hex(t.bytes) === hex(sent[k].bytes)), `thread ${hex(id)}: its two ticks and no other, as they were sent, linked and accepted${r.problems.length ? `: ${JSON.stringify(r.problems)}` : ''}`)
  const info = (await service.request('op=info')).json
  console.log(`    the host keeps ${kept.toLocaleString('en-US')} bytes of it, and holds ${info?.size} entries, ${info?.bytes?.toLocaleString('en-US')} bytes of ${info?.capacity_bytes?.toLocaleString('en-US')}`)
}
end(`jetForth 4 on ${process.argv[2] ? HOST.host : 'a service staged here'}`)
