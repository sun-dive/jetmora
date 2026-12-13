// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// ⚠⚠ THE CLAIM UNDER TEST: "an entry IS a transaction" (spec §3). If that is true, the preimage
// computed over an entry must be BYTE-IDENTICAL to the preimage a transaction implementation produces
// from the same field values. If it is not, OP_PUSH_TX will not port, and the covenants do not move.
//
// The transaction's preimage is the BSV wallet's own, `BsvSighash` (server/wallet/bsv/transaction.php): an
// implementation apart from tools/preimage.mjs, graded by BIP143's own worked examples (server/verify-bsv-tx.php)
// and by the BSV node's own sighash.json (server/verify-sv-node.php).
import { execFileSync } from 'node:child_process'
import { preimage } from './preimage.mjs'

const hex = b => Buffer.from(b).toString('hex')
const u32 = n => [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]
const u64 = n => { const b = []; let x = BigInt(n); for (let i = 0; i < 8; i++) { b.push(Number(x & 0xffn)); x >>= 8n } return b }
const varint = n => n < 0xfd ? [n] : n <= 0xffff ? [0xfd, n & 0xff, n >> 8] : [0xfe, ...u32(n)]

// ⚠ ENDIANNESS TRAP, tested deliberately: a txid is DISPLAYED big-endian and SERIALIZED little-endian.
//   A uniform byte array would hide a mistake here, so this one is deliberately not uniform.
const prevEntry = Array.from({ length: 32 }, (_, i) => (i * 7 + 3) & 0xff)
const scriptCode = [0x76, 0xa9, 0x14, ...new Array(20).fill(0xab), 0x88, 0xac]

const CASES = [
  ['one output',      [{ value: 500n, locking: [0x51] }]],
  ['two outputs',     [{ value: 500n, locking: [0x51] }, { value: 0n, locking: [0x52, 0x53] }]],
  ['zero-value only', [{ value: 0n, locking: [0x6a] }]],
  ['long script',     [{ value: 1n, locking: new Array(300).fill(0x51) }]],
]

/** The same fields as a transaction's bytes: the spent txid as it is serialized, the entry's prevEntry as it is. */
const txBytes = (outputs) => [...u32(2), 1, ...prevEntry, ...u32(3), 0, ...u32(0xfffffffe),
  ...varint(outputs.length), ...outputs.flatMap(o => [...u64(o.value), ...varint(o.locking.length), ...o.locking]), ...u32(0)]

// ⚠⚠ 0x41, NOT 0x01, AND THE REASON IS THE FINDING: on BSV the BIP143 algorithm is SELECTED BY FORKID. Ask for 0x01
//    there and you get the LEGACY pre-BIP143 sighash: the whole transaction serialized with the scriptCode
//    substituted, no hashPrevouts, no hashOutputs, O(n²). ⇒ BSV's 0x01 and jetmora's 0x01 are DIFFERENT ALGORITHMS
//    behind the same byte. So BSV is not an oracle for our type byte; it IS an oracle for the LAYOUT, which is what
//    this compares.
const WALLET = new URL('../server/wallet/bsv/transaction.php', import.meta.url).pathname
const theirs = JSON.parse(execFileSync('php', ['-r', `require $argv[1]; $out = [];
  foreach (json_decode(stream_get_contents(STDIN), true) as $c)
    $out[] = bin2hex(BsvSighash::preimage(BsvTx::parse(hex2bin($c['tx'])), 0, hex2bin($c['code']), $c['amount'], BsvSighash::ALL_FORKID));
  echo json_encode($out);`, WALLET], { input: JSON.stringify(CASES.map(([, outputs]) => ({ tx: hex(txBytes(outputs)), code: hex(scriptCode), amount: 1234 }))) }).toString())

let pass = 0, fail = 0
console.log('\nPREIMAGE — entry vs transaction, same fields, byte for byte\n')
for (const [k, [name, outputs]] of CASES.entries()) {
  const entry = {
    version: 2,
    inputs: [{ prevEntry, index: 3, unlocking: [], sequence: 0xfffffffe }],
    outputs, locktime: 0,
  }
  const mine = hex(preimage({ entry, inputIndex: 0, scriptCode, value: 1234n })), bsv = theirs[k]
  // identical everywhere except the trailing 4-byte sighash type, which differs BY DESIGN (0x01 vs 0x41)
  const same = mine.slice(0, -8) === bsv.slice(0, -8) && mine.slice(-8) === '01000000' && bsv.slice(-8) === '41000000'
  console.log(`  ${same ? 'PASS' : 'FAIL'}  ${name.padEnd(16)} ${String(mine.length / 2).padStart(4)} B  ` +
    (same ? 'layout identical; type byte 01 vs 41 by design' : ''))
  if (!same) {
    console.log(`        ours  ${mine}`)
    console.log(`        bsv   ${bsv}`)
    for (let i = 0; i < Math.max(mine.length, bsv.length); i += 2)
      if (mine.slice(i, i + 2) !== bsv.slice(i, i + 2)) { console.log(`        first difference at byte ${i / 2}`); break }
  }
  same ? pass++ : fail++
}
console.log(`\n  ${pass} pass, ${fail} fail\n`)
if (fail) process.exitCode = 1
