// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// THE ANCHOR CHAIN — spec §6, §6.1a.
//
// ★★★ ANCHOR n SPENDS ANCHOR n−1. It does not cite it. A commitment held in data can be forged or
// omitted, and two anchors could both CLAIM the same predecessor; an output can be spent exactly once,
// so the sequence is ENFORCED by proof of work rather than asserted in a payload. ⇒ A log cannot
// equivocate about its own anchors at all: conflicting anchored heads would require a double spend.
//
// ⚠ The output is a PushDrop: the commitment is readable by anyone, and the output stays SPENDABLE so
//   the next anchor can consume it. An OP_RETURN would be readable and unspendable, which is exactly
//   the property that makes the chain impossible.
//
// The transaction is built and signed by jetmora's own BSV wallet (server/wallet/bsv/), through tools/anchor-tx.php.
// The key goes to it on stdin, never as an argument: arguments appear in `ps`.
import { execFileSync } from 'node:child_process'

/** ⚠ 100 sat/KB. Never inflated, never taken from a broadcaster's suggestion. */
export const FEE_PER_KB = 100
export const MARKER = [...Buffer.from('JETMORA1')]        // 8 bytes: format marker + version

const hex = b => Buffer.from(b).toString('hex')
const u64be = n => { const o = new Array(8).fill(0); let v = BigInt(n)
  for (let i = 7; i >= 0; i--) { o[i] = Number(v & 0xffn); v >>= 8n } return o }
const HELPER = new URL('./anchor-tx.php', import.meta.url).pathname

/** One request to the wallet, the key on stdin; its answer, or it throws with the wallet's reason. */
function wallet(request) {
  let out
  try { out = execFileSync('php', [HELPER], { input: JSON.stringify(request) }).toString() }
  catch (e) { out = e.stdout?.toString() ?? '' }
  let r
  try { r = JSON.parse(out) } catch { throw new Error('the wallet gave no answer (tools/anchor-tx.php)') }
  if (r.error) throw new Error(`the wallet: ${r.error}`)
  return r
}

/** Minimal push for a data field, matching Bitcoin's own encoder. */
function push(data) {
  const n = data.length
  if (n <= 0x4b) return [n, ...data]
  if (n < 0x100) return [0x4c, n, ...data]
  if (n < 0x10000) return [0x4d, n & 0xff, n >> 8, ...data]
  return [0x4e, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24, ...data]
}

/** The key's public key and the P2PKH locking script that pays it, both in hex, from its WIF. */
export const keyOf = (wif) => { const { pub, p2pkh } = wallet({ op: 'key', wif }); return { pub, p2pkh } }

/**
 * The anchor output, as bytes: `<pubkey> OP_CHECKSIG <marker> <root> <size> OP_2DROP OP_DROP`
 * ⚠ Spendable by the log's key, and the commitment is in plain sight for anyone.
 */
export function anchorLock(pubkeyHex, root, treeSize) {
  const pub = [...Buffer.from(pubkeyHex, 'hex')]
  if (root.length !== 32) throw new Error('root must be 32 bytes')
  // three fields ⇒ OP_2DROP + OP_DROP
  return Uint8Array.from([...push(pub), 0xac, ...push(MARKER), ...push(root), ...push(u64be(treeSize)), 0x6d, 0x75])
}

/** Read a commitment back out of an anchor output. ⇒ Anyone can do this from the chain alone. */
export function decodeAnchor(scriptHex) {
  const b = [...Buffer.from(scriptHex, 'hex')], fields = []
  for (let i = 0; i < b.length;) {
    const op = b[i++]
    let n = -1
    if (op >= 0x01 && op <= 0x4b) n = op
    else if (op === 0x4c) { n = b[i]; i += 1 }
    else if (op === 0x4d) { n = b[i] | (b[i + 1] << 8); i += 2 }
    else if (op === 0x4e) { n = (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16)) + b[i + 3] * 2 ** 24; i += 4 }
    if (n < 0) continue
    if (i + n > b.length) return null                  // a push past the end is no anchor
    fields.push(b.slice(i, i + n)); i += n
  }
  const marker = fields.find(f => f.length === 8 && hex(f) === hex(MARKER))
  if (!marker) return null
  const root = fields.find(f => f.length === 32)
  const size = fields.find(f => f.length === 8 && hex(f) !== hex(MARKER))
  if (!root || !size) return null
  return { root: hex(root), treeSize: Number(BigInt('0x' + hex(size))) }
}

/**
 * Build AND SIGN the next anchor. ⚠ Does NOT broadcast — returns the transaction for inspection.
 *
 * ★★ The previous anchor's lock already holds the public key, so its unlocking script is JUST THE SIGNATURE:
 * strictly smaller than a P2PKH unlock. ⚠ Every signature's scope is ALL|FORKID (0x41): this transaction lives on a
 * proof-of-work chain and uses that chain's rules; jetmora's own entries use 0x01 with the BIP143 layout (spec
 * §3.0a), and the byte means different things in each.
 *
 * ⚠⚠ `prev` and `funding` each give the WHOLE source transaction, in hex: the wallet reads the spent output's lock and
 *    value from it, which the signature covers.
 *
 * @param key      the key's WIF
 * @param prev     null for the first anchor, else { tx, vout }: INPUT 0, the previous anchor. Consuming it is what
 *                 makes the sequence unforgeable — this is the whole of §6.1a.
 * @param funding  { tx, vout } — the key's P2PKH coin: pays the fee, and the change goes back to the key
 * @returns {{ hex, txid, bytes, fee, inSats, outSats, pubHex, lock }}
 */
export function buildAnchor({ key, root, treeSize, prev, funding, anchorSats = 1 }) {
  const { pub } = keyOf(key)
  const lock = anchorLock(pub, root, treeSize)
  const r = wallet({ op: 'build', wif: key, lock: hex(lock), anchorSats, prev: prev ?? null, funding })
  return { ...r, pubHex: pub, lock }
}
