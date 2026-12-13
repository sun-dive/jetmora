// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// TEST 7 — THE ANCHOR CHAIN, verified OFFLINE.
//
// ★★★ The claim under test is not "a node accepted it". It is that ANCHOR n SPENDS ANCHOR n−1 — that
// the sequence is enforced by proof of work rather than asserted in a payload. A broadcast confirms
// that a miner agreed; running the unlocking script AGAINST the locking script proves WHY they did,
// and does it without a key on the network or a satoshi at risk.
//
// The anchor is built and signed by jetmora's own BSV wallet (tools/anchor.mjs, tools/anchor-tx.php), and every spend
// is judged by the SV set (server/interpreter-sv.php), which the BSV node's own tests and mainnet grade.
// ⚠ Uses a throwaway key made in-process. It is never printed, and leaves this process only on stdin, to the wallet.
import crypto from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { anchorLock, decodeAnchor, buildAnchor, keyOf } from './anchor.mjs'
import { sha256d } from './sha256.mjs'

const hex = b => Buffer.from(b).toString('hex')
const rootOf = s => [...Buffer.from(s.padEnd(64, '0').slice(0, 64), 'hex')]
const SERVER = new URL('../server/', import.meta.url).pathname
let pass = 0, fail = 0
const check = (ok, label, detail = '') => {
  console.log(`  ${ok ? '✓' : '⚠⚠⚠'} ${label}${detail ? '   ' + detail : ''}`)
  ok ? pass++ : fail++
}

/** A throwaway key's WIF, made by the wallet's own encoder; the key goes to it on stdin. */
const throwaway = () => execFileSync('php', ['-r', 'require $argv[1]; echo Wif::encode(hex2bin(trim(stream_get_contents(STDIN))));',
  SERVER + 'wallet/bsv/bip32.php'], { input: crypto.randomBytes(32).toString('hex') }).toString()

const u32 = n => [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]
const u64 = n => { const b = []; let x = BigInt(n); for (let i = 0; i < 8; i++) { b.push(Number(x & 0xffn)); x >>= 8n } return b }
const varint = n => n < 0xfd ? [n] : [0xfd, n & 0xff, n >> 8]
const txBytes = ({ inputs, outputs }) => [...u32(1), ...varint(inputs.length),
  ...inputs.flatMap(i => [...i.txid, ...u32(i.vout), ...varint(i.script.length), ...i.script, ...u32(0xffffffff)]),
  ...varint(outputs.length), ...outputs.flatMap(o => [...u64(o.value), ...varint(o.script.length), ...o.script]), ...u32(0)]
const txidOf = b => hex([...sha256d(Uint8Array.from(b))].reverse())
/** A transaction's inputs and outputs, read from its hex. */
function parseTx(h) {
  const b = Buffer.from(h, 'hex'); let o = 4
  const vi = () => { const f = b[o++]; if (f < 0xfd) return f; const v = b.readUInt16LE(o); o += 2; return v }
  const take = n => { const s = b.subarray(o, o + n); o += n; return s }
  const inputs = Array.from({ length: vi() }, () => {
    const txid = hex(Buffer.from(take(32)).reverse()), vout = b.readUInt32LE(o); o += 4
    const script = hex(take(vi())); o += 4
    return { txid, vout, script }
  })
  const outputs = Array.from({ length: vi() }, () => { const value = Number(b.readBigUInt64LE(o)); o += 8; return { value, script: hex(take(vi())) } })
  return { version: b.readUInt32LE(0), inputs, outputs }
}
/** One input of a transaction, judged by the SV set: its unlocking script against the lock it spends. */
const judge = (txHex, input, lockHex, amount, unlockHex) => JSON.parse(execFileSync('php', ['-r', `require $argv[1];
  try { $st = (new InterpreterSV())->runSpend(hex2bin($argv[2]), hex2bin($argv[3]), BsvTx::parse($argv[4]), (int)$argv[5], (int)$argv[6]);
    echo json_encode(['ok' => (bool)$st && InterpreterSV::toBool(end($st)), 'why' => null]); }
  catch (Throwable $e) { echo json_encode(['ok' => false, 'why' => $e->getMessage()]); }`,
  SERVER + 'interpreter-sv.php', unlockHex, lockHex, txHex, String(input), String(amount)]).toString())

const wif = throwaway()                          // ⚠ throwaway, in-process, never printed
const { pub, p2pkh } = keyOf(wif)

// ── anchor 1 as it exists on chain: a PushDrop output, plus a P2PKH to fund the next one ───────
const ROOT1 = rootOf('9406cb5e' + 'ab'.repeat(28)), SIZE1 = 264
const a1lock = anchorLock(pub, ROOT1, SIZE1)
const prev = txBytes({ inputs: [{ txid: Array(32).fill(0x11), vout: 0, script: [] }],
  outputs: [{ value: 1, script: [...a1lock] }, { value: 5000, script: [...Buffer.from(p2pkh, 'hex')] }] })
const prevHex = hex(prev), prevTxid = txidOf(prev)

check(a1lock.length === 88, 'anchor lock is 88 bytes', `(${a1lock.length})`)
const d1 = decodeAnchor(hex(a1lock))
check(d1?.root === hex(ROOT1) && d1.treeSize === SIZE1, 'anchor 1 decodes from the script alone', `size ${d1?.treeSize}`)

// ── ★★★ anchor 2 SPENDS anchor 1 ───────────────────────────────────────────────────────────────
const ROOT2 = rootOf('77bb31f0' + 'cd'.repeat(28)), SIZE2 = 1864
let a2 = null, buildErr = ''
try {
  a2 = buildAnchor({ key: wif, root: ROOT2, treeSize: SIZE2, prev: { tx: prevHex, vout: 0 }, funding: { tx: prevHex, vout: 1 } })
} catch (e) { buildErr = e.message }
check(a2 !== null && !buildErr, '★★★ anchor 2 BUILDS AND SIGNS over the previous anchor', buildErr)
if (!a2) { console.log(`\n  ⚠ ${pass} passed, ${fail} failed`); process.exit(1) }

const t2 = parseTx(a2.hex)
check(t2.inputs.length === 2, 'anchor 2 has two inputs: the previous anchor, and funding')
check(t2.inputs[0].txid === prevTxid && t2.inputs[0].vout === 0, '★ INPUT 0 IS ANCHOR 1\'S OUTPUT — the chain link', prevTxid.slice(0, 16) + '…')
check(t2.inputs[1].txid === prevTxid && t2.inputs[1].vout === 1, 'input 1 is the funding coin')
const d2 = decodeAnchor(t2.outputs[0].script)
check(d2?.root === hex(ROOT2) && d2.treeSize === SIZE2, 'anchor 2 commits the NEW root', `size ${d2?.treeSize}`)
check(d1 && d2 && d2.treeSize > d1.treeSize, 'tree size advances', `${d1?.treeSize} → ${d2?.treeSize}`)
check(t2.outputs[1].script === p2pkh, 'the change goes back to the key')

// ── ★★★ THE ACTUAL VERIFICATION: does the unlock satisfy the lock? ────────────────────────────
const unlock = t2.inputs[0].script
const pushLen = parseInt(unlock.slice(0, 2), 16)
check(pushLen === unlock.length / 2 - 1, 'unlocking script is JUST the signature', `${unlock.length / 2} bytes, 1 push`)
const j0 = judge(a2.hex, 0, hex(a1lock), 1, unlock)
check(j0.ok, '★★★ anchor 2\'s unlock SATISFIES anchor 1\'s lock — the SV set judges it', j0.why ?? '')
const j1 = judge(a2.hex, 1, p2pkh, 5000, t2.inputs[1].script)
check(j1.ok, '★ the funding input satisfies its P2PKH', j1.why ?? '')

// ── and it must FAIL for the wrong key ────────────────────────────────────────────────────────
const wrong = keyOf(throwaway())
const jw = judge(a2.hex, 0, hex(anchorLock(wrong.pub, ROOT1, SIZE1)), 1, unlock)
check(!jw.ok, '⚠ a DIFFERENT key\'s anchor refuses the same unlock — not a rubber stamp', jw.why ?? '')

// ── the fee is the policy, not a broadcaster's suggestion ──────────────────────────────────────
const fee = a2.inSats - a2.outSats, rate = fee / a2.bytes * 1000
check(a2.bytes === a2.hex.length / 2 && a2.inSats === 5001 && a2.outSats === t2.outputs.reduce((s, o) => s + o.value, 0),
  'the size and the sums are the transaction\'s own')
check(rate >= 99 && rate <= 105, 'fee rate is 100 sat/KB', `${a2.bytes} B, ${fee} sat, ${rate.toFixed(1)} sat/KB`)

console.log(`\n  ${fail === 0 ? '✓' : '⚠'} ${pass} passed, ${fail} failed`)
process.exit(fail === 0 ? 0 : 1)
