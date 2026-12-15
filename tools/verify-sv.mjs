// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// The SV set's JavaScript (tools/interpreter-sv.mjs, tools/spend-sv.mjs) held to what its PHP is held to.
//   node tools/verify-sv.mjs [script_tests.json [sighash.json]]
//
//   vectors   vectors/core.json's bsv vectors, as server/verify-sv.php runs them: a vector with tx is a spend, its
//             script the unlocking script and lock the locking script, judged with the transaction, the input and the
//             amount spent; one without is a script run alone. One with error must fail, for that reason: the message
//             contains it ("invalid spend" names none: the spend fails or ends false)
//   the node  given the BSV node's own script_tests.json, each test a spend built as the node's tests build it, counted
//             where its rules are this set's, by server/verify-sv-node.php's rules, so the two count the same tests.
//             Then the node's own signatures, each checked against this set's digest. Given sighash.json, every digest
//             in it, as the node makes it with FORKID and without
// The node's files are under its own licence and are not kept in this repository: give their paths.
import { readFileSync, existsSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createHash, generateKeyPairSync, sign as nodeSign } from 'node:crypto'
import { verifySpend, runScript, parseTx, serializeTx, bip143Digest, originalDigest, bip143Preimage, originalPreimage } from './spend-sv.mjs'
import { svBytes, svTrue, isStrictDer } from './interpreter-sv.mjs'
import { SV_OP } from './ops-sv.mjs'
import { jfCrypto } from './jf-crypto.mjs'
import { verifyDigest } from './secp256k1.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const hex = b => Buffer.from(b).toString('hex')
const unhex = h => Uint8Array.from(Buffer.from(h, 'hex'))
const sha256d = b => Uint8Array.from(createHash('sha256').update(createHash('sha256').update(b).digest()).digest())
let pass = 0, fail = 0
const ok = (c, what) => { c ? pass++ : fail++; console.log(`  ${c ? '✓' : '✗'} ${what}`) }

/** The §2b comparison hash: sha256 of each item's varint length and bytes (tools/hash.mjs). */
function stackHash(items) {
  const parts = []
  for (const d of items) {
    const n = d.length
    parts.push(n < 0xfd ? Buffer.of(n) : n <= 0xffff ? Buffer.of(0xfd, n & 0xff, n >> 8)
      : Buffer.of(0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24), Buffer.from(d))
  }
  return createHash('sha256').update(Buffer.concat(parts)).digest('hex')
}

// ── vectors/core.json's bsv vectors ──────────────────────────────────────────────────────────────────────────────────
console.log('── vectors/core.json: the bsv vectors ──')
{
  const doc = JSON.parse(readFileSync(join(ROOT, 'vectors/core.json'), 'utf8'))
  const failures = []
  let n = 0, right = 0
  for (const v of doc.vectors.filter(x => x.oracle === 'bsv')) {
    n++
    const r = v.tx
      ? await verifySpend({ unlocking: unhex(v.script), lock: unhex(v.lock), tx: parseTx(unhex(v.tx)), input: Number(v.input),
                            amount: BigInt(v.amount), crypto: jfCrypto })
      : await runScript(unhex(v.script), jfCrypto)
    const mustFail = v.stack === undefined, why = v.error ?? ''
    let good
    if (r.error !== undefined) good = mustFail && (why === '' || why === 'invalid spend' || r.error.includes(why))
    else if (mustFail) good = why === 'invalid spend' && !svTrue(r.stack.at(-1) ?? new Uint8Array(0))
    else good = stackHash(r.stack) === v.result_hash
    if (good) right++
    else failures.push(`${v.id}: ${mustFail ? `expected to fail: ${why}` : `expected ${v.stack.join(' ')}`}; ` +
                       (r.error !== undefined ? `failed: ${r.error}` : `gave ${r.stack.map(hex).join(' ')}`))
  }
  for (const f of failures) console.log(`    ${f}`)
  ok(failures.length === 0, `${right} of ${n} bsv vectors, ${doc.vectors.filter(x => x.oracle === 'bsv' && x.tx).length} of them spends judged on mainnet`)
}

// ── spends signed here: what a signature's type byte allows, and what each type signs ──────────────────────────────
console.log('\n── spends signed here: the type byte, and what each type signs ──')
{
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' })
  const spki = publicKey.export({ format: 'der', type: 'spki' }), p = spki.subarray(spki.length - 65)
  const pub = Uint8Array.of(p[64] & 1 ? 3 : 2, ...p.subarray(1, 33))
  /** A DER signature over HASH256 of m: node signs SHA-256 of what it is given */
  const sign = m => Uint8Array.from(nodeSign('sha256', createHash('sha256').update(m).digest(), privateKey))
  const lock = Uint8Array.from([33, ...pub, 0xac])                 // <key> OP_CHECKSIG
  const tx = { version: 2, locktime: 0, outputs: [{ value: 900n, script: Uint8Array.of(0x51) }],
               inputs: [{ txid: new Uint8Array(32).fill(7), vout: 1, script: new Uint8Array(0), sequence: 0xffffffff },
                        { txid: new Uint8Array(32).fill(8), vout: 0, script: new Uint8Array(0), sequence: 5 }] }
  const amount = 1000n
  const bip = t => bip143Preimage(tx, 0, lock, amount, t), orig = t => originalPreimage(tx, 0, lock, t)
  for (const [what, type, over, want] of [
    ['ALL|FORKID (0x41), over BIP143\'s preimage', 0x41, bip(0x41), 'valid'],
    ['ALL (0x01): no FORKID, which every signature on BSV carries', 0x01, orig(0x01), 'error'],
    ['ALL|FORKID|CHRONICLE (0x61), over the original preimage', 0x61, orig(0x61), 'valid'],
    ['...the same type over BIP143\'s', 0x61, bip(0x61), 'false'],
    ['ALL|FORKID|ANYONECANPAY (0xc1)', 0xc1, bip(0xc1), 'valid'],
    ['NONE|FORKID (0x42)', 0x42, bip(0x42), 'valid'],
    ['SINGLE|FORKID (0x43)', 0x43, bip(0x43), 'valid'],
    ['SINGLE|FORKID|CHRONICLE (0x63), over the original preimage', 0x63, orig(0x63), 'valid'],
    ['an undefined base type, 0x44', 0x44, bip(0x44), 'error'],
  ]) {
    const sig = [...sign(over), type]
    const r = await verifySpend({ unlocking: Uint8Array.from([sig.length, ...sig]), lock, tx, input: 0, amount, crypto: jfCrypto })
    const got = r.error !== undefined ? 'error' : r.valid ? 'valid' : 'false'
    ok(got === want, `${what}: ${got}${r.error ? ` (${r.error})` : ''}`)
  }
  // a spend has no steps to bound it, so the node's own limits do: OP_NUM2BIN of 2^31 bytes fails before it builds them
  const t0 = performance.now()
  const big = await runScript(Uint8Array.of(0x01, 0x05, 0x05, 0x00, 0x00, 0x00, 0x80, 0x00, 0x80), jfCrypto)
  ok(big.error?.includes('2^31') && performance.now() - t0 < 1000, `OP_NUM2BIN of 2^31 bytes fails, its limit 2^31 - 1, before it builds them: ${big.error}`)
  const one = originalDigest(tx, 1, lock, 0x63)
  ok(originalPreimage(tx, 1, lock, 0x63) === null && one[0] === 1 && one.subarray(1).every(b => b === 0),
     'SINGLE at input 1 of a transaction of one output: the original algorithm signs the number 1, as the node makes it')
}

// ── the node's own tests ─────────────────────────────────────────────────────────────────────────────────────────────
const testsPath = process.argv[2] ?? '', sighashPath = process.argv[3] ?? ''
if (!testsPath || !existsSync(testsPath)) {
  console.log("\n── the node's tests: SKIPPED, give the path of the node's script_tests.json ──")
} else {
  console.log("\n── the node's script tests (script_tests.json) ──")
  const OPS = {}
  for (const [name, code] of Object.entries(SV_OP)) { OPS[name] = code; OPS[name.slice(3)] = code }
  for (const [alias, code] of [['NOP2', 0xb1], ['NOP3', 0xb2], ['NOP4', 0xb3], ['NOP5', 0xb4], ['NOP6', 0xb5], ['NOP7', 0xb6], ['NOP8', 0xb7]])
    { OPS[alias] = code; OPS['OP_' + alias] = code }
  const push = d => {
    const n = d.length
    const head = n <= 75 ? [n] : n <= 0xff ? [0x4c, n] : n <= 0xffff ? [0x4d, n & 0xff, n >> 8] : [0x4e, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24]
    return [...head, ...d]
  }
  /** The node's test notation: opcode names, numbers, 0x raw bytes, 'quoted' pushes. */
  const script = text => {
    const out = []
    for (const w of String(text).trim().split(/\s+/).filter(Boolean)) {
      if (/^-?\d+$/.test(w)) {
        const v = BigInt(w)
        if (v === 0n) out.push(0x00)
        else if (v === -1n) out.push(0x4f)
        else if (v >= 1n && v <= 16n) out.push(0x50 + Number(v))
        else out.push(...push(svBytes(v)))
      } else if (w.startsWith('0x')) {
        const h = w.slice(2)
        if (!h || h.length % 2 || !/^[0-9a-f]+$/i.test(h)) throw new Error(`bad hex: ${w}`)
        out.push(...unhex(h))
      } else if (w.length >= 2 && w[0] === "'" && w.at(-1) === "'") {
        out.push(...push([...Buffer.from(w.slice(1, -1), 'latin1')]))
      } else if (OPS[w] !== undefined) out.push(OPS[w])
      else throw new Error(`unknown word: ${w}`)
    }
    return Uint8Array.from(out)
  }
  /** The opcodes a script runs, its pushes stepped over; a push running past the end ends the walk. */
  const opcodes = s => {
    const ops = []
    for (let i = 0; i < s.length;) {
      const op = s[i++]
      if (op >= 1 && op <= 0x4b) { i += op; continue }
      if (op >= 0x4c && op <= 0x4e) {
        const w = op === 0x4c ? 1 : op === 0x4d ? 2 : 4
        if (i + w > s.length) break
        let len = 0
        for (let k = 0; k < w; k++) len += s[i + k] * 256 ** k
        i += w + len
        continue
      }
      ops.push(op)
    }
    return ops
  }
  /** The longest push in a script, in bytes. */
  const longestPush = s => {
    let most = 0
    for (let i = 0; i < s.length;) {
      const op = s[i++]
      let len = 0
      if (op >= 1 && op <= 0x4b) len = op
      else if (op >= 0x4c && op <= 0x4e) {
        const w = op === 0x4c ? 1 : op === 0x4d ? 2 : 4
        if (i + w > s.length) break
        for (let k = 0; k < w; k++) len += s[i + k] * 256 ** k
        i += w
      }
      i += len
      most = Math.max(most, len)
    }
    return most
  }
  // which tests count, as server/verify-sv-node.php decides it: its comments say why each is left out
  const CHRONICLE_CHANGED = [0x62, 0x65, 0x66, 0x8d, 0x8e, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7]
  const SAME_IN_EVERY_ERA = [0x4f, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e,
    0x5f, 0x60, 0x61, 0x69, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79,
    0x7a, 0x7b, 0x7c, 0x7d, 0x7f, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x98, 0x99, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa]
  const V1_OR_POLICY = ['SIG_PUSHONLY', 'CLEANSTACK', 'MINIMALDATA', 'SCRIPTNUM_MINENCODE', 'MINIMALIF', 'SIG_HIGH_S',
    'SIG_NULLFAIL', 'NULLFAIL', 'SIG_NULLDUMMY']
  const UPGRADABLE_NOPS = [0xb0, 0xb1, 0xb2, 0xb8, 0xb9]
  const BEFORE_GENESIS_LIMITS = ['STACK_SIZE', 'SCRIPT_SIZE', 'PUSH_SIZE', 'OP_COUNT', 'SCRIPTNUM_OVERFLOW']
  const isP2sh = s => s.length === 23 && s[0] === 0xa9 && s[1] === 0x14 && s[22] === 0x87

  const tests = JSON.parse(readFileSync(testsPath, 'utf8'))
  const rows = []
  for (const raw of tests) {
    if (raw.length < 5) continue                                       // a comment
    const t = [...raw]
    let amount = 0n
    if (Array.isArray(t[0])) { amount = BigInt(Math.round(Number(t[0].at(-1)) * 1e8)); t.shift() }   // in coins
    const [version, sigText, pubText, flagText, expect] = t
    rows.push({ version: Number(version), sigText, pubText, flags: String(flagText).split(',').filter(Boolean), expect, amount })
  }
  /** A spend as the node's tests build one: a crediting transaction holding the lock, and one spending it. */
  const spendOf = (r, sig, pub) => {
    const credit = { version: 1, inputs: [{ txid: new Uint8Array(32), vout: 0xffffffff, script: Uint8Array.of(0, 0), sequence: 0xffffffff }],
                     outputs: [{ value: r.amount, script: pub }], locktime: 0 }
    return { version: r.version, inputs: [{ txid: sha256d(serializeTx(credit)), vout: 0, script: sig, sequence: 0xffffffff }],
             outputs: [{ value: r.amount, script: new Uint8Array(0) }], locktime: 0 }
  }

  const left = { 'a coin from before Genesis': 0, 'a coin from before Chronicle, with an opcode Chronicle changed': 0,
    "a result only version 1's rules or relay policy give": 0, 'consensus alone, with a NOP relay policy refuses': 0 }
  let agree = 0, sameRules = 0
  const differ = []
  for (const r of rows) {
    const label = `${String(r.sigText).trim()} | ${String(r.pubText).trim()} (${r.expect})`
    let sig, pub
    try { sig = script(r.sigText); pub = script(r.pubText) } catch (e) { differ.push(`${label}  → cannot read: ${e.message}`); continue }
    const ops = [...opcodes(sig), ...opcodes(pub)]
    if (!r.flags.includes('UTXO_AFTER_GENESIS')) {
      const p2sh = r.flags.includes('P2SH') && isP2sh(pub)
      // NOP1, NOP9 and NOP10 were always NOPs, so where the test asks relay policy's judgement of them, it is ours
      const same = r.flags.includes('DISCOURAGE_UPGRADABLE_NOPS') ? [0x00, 0xb0, 0xb8, 0xb9, ...SAME_IN_EVERY_ERA] : [0x00, ...SAME_IN_EVERY_ERA]
      if (p2sh || ops.some(o => !same.includes(o)) || longestPush(Uint8Array.from([...sig, ...pub])) > 520
          || BEFORE_GENESIS_LIMITS.includes(r.expect)) { left['a coin from before Genesis']++; continue }
      sameRules++
    }
    if (!r.flags.includes('UTXO_AFTER_CHRONICLE') && ops.some(o => CHRONICLE_CHANGED.includes(o))) {
      left['a coin from before Chronicle, with an opcode Chronicle changed']++; continue
    }
    if (V1_OR_POLICY.includes(r.expect)) { left["a result only version 1's rules or relay policy give"]++; continue }
    if (!r.flags.includes('DISCOURAGE_UPGRADABLE_NOPS') && ops.some(o => UPGRADABLE_NOPS.includes(o))) {
      left['consensus alone, with a NOP relay policy refuses']++; continue
    }
    const v = await verifySpend({ unlocking: sig, lock: pub, tx: spendOf(r, sig, pub), input: 0, amount: r.amount, crypto: jfCrypto })
    if (v.valid === (r.expect === 'OK')) agree++
    else differ.push(`${label}  → ${v.valid ? 'valid' : v.error ?? 'false on top'}`)
  }
  for (const [why, n] of Object.entries(left)) console.log(`    left out: ${n}, ${why}`)
  console.log(`    counted from before Genesis: ${sameRules}, which run only opcodes whose rules no era changed`)
  for (const d of differ.slice(0, 20)) console.log(`    ✗ ${d}`)
  ok(differ.length === 0, `${agree} of ${agree + differ.length} of the node's tests agree`)

  // the node's own signatures, each judged by this set's digest
  let sigAgree = 0, sigLeft = 0
  const sigDiffer = []
  for (const r of rows) {
    let sigB, keyB, not = false
    const s1 = /^0x[0-9a-f]{2} 0x([0-9a-f]+)$/i.exec(String(r.sigText))
    const k1 = /^0x[0-9a-f]{2} 0x([0-9a-f]+) CHECKSIG( NOT)?$/i.exec(String(r.pubText))
    const s2 = /^0x[0-9a-f]{2} 0x([0-9a-f]+) 0x[0-9a-f]{2} 0x([0-9a-f]+)$/i.exec(String(r.sigText))
    const k2 = /^DUP HASH160 0x14 0x([0-9a-f]{40}) EQUALVERIFY CHECKSIG$/i.exec(String(r.pubText))
    if (s1 && k1) { sigB = unhex(s1[1]); keyB = unhex(k1[1]); not = k1[2] !== undefined }
    else if (s2 && k2 && hex(createHash('ripemd160').update(createHash('sha256').update(unhex(s2[2])).digest()).digest()) === k2[1].toLowerCase())
      { sigB = unhex(s2[1]); keyB = unhex(s2[2]) }
    else continue
    if (!['OK', 'EVAL_FALSE'].includes(r.expect)) { sigLeft++; continue }
    const n = keyB.length
    const keyOk = (n === 33 && (keyB[0] === 2 || keyB[0] === 3)) || (n === 65 && keyB[0] === 4)
    if (!sigB.length || !isStrictDer(sigB) || !keyOk) { sigLeft++; continue }
    const pub = script(r.pubText), sig = script(r.sigText), tx = spendOf(r, sig, pub)
    const type = sigB.at(-1)
    const bip143 = r.flags.includes('SIGHASH_FORKID') && (type & 0x40) && !(type & 0x20)
    const digest = bip143 ? bip143Digest(tx, 0, pub, r.amount, type) : originalDigest(tx, 0, pub, type)
    const valid = verifyDigest(sigB.subarray(0, -1), keyB, digest)
    if (valid === ((r.expect === 'OK') !== not)) sigAgree++
    else sigDiffer.push(`${String(r.sigText).slice(0, 40)}… (${r.expect})  → the signature ${valid ? 'verifies' : 'does not verify'}`)
  }
  for (const d of sigDiffer) console.log(`    ✗ ${d}`)
  ok(sigDiffer.length === 0, `${sigAgree} of ${sigAgree + sigDiffer.length} of the node's signatures judged the same by this set's digest (${sigLeft} left out: loose encoding, or an encoding or policy verdict)`)

  if (sighashPath && existsSync(sighashPath)) {
    let right = 0
    const wrong = []
    for (const r of JSON.parse(readFileSync(sighashPath, 'utf8'))) {
      if (r.length < 6) continue                                       // the header
      const [raw, code, nIn, typeIn, withForkId, withoutForkId] = r
      const tx = parseTx(unhex(raw)), sc = unhex(code), type = Number(typeIn) >>> 0
      const original = hex(originalDigest(tx, nIn, sc, type).reverse())
      const bip143 = (type & 0x40) && !(type & 0x20)
      const made = bip143 ? hex(bip143Digest(tx, nIn, sc, 0n, type).reverse()) : original
      for (const [got, want, which] of [[original, withoutForkId, 'original'], [made, withForkId, bip143 ? 'BIP143' : 'original, CHRONICLE']]) {
        if (got === want) right++
        else wrong.push(`${raw.slice(0, 24)}… input ${nIn}, type ${type.toString(16).padStart(8, '0')}: ${which} ${got}, the node ${want}`)
      }
    }
    for (const w of wrong.slice(0, 12)) console.log(`    ✗ ${w}`)
    ok(wrong.length === 0, `${right} of ${right + wrong.length} digests as the node makes them (sighash.json)`)
  }
}

console.log(`\n${fail ? '❌' : '✅'}  ${pass} passed, ${fail} failed`)
process.exit(fail ? 1 : 0)
