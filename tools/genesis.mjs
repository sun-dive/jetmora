// © 2026 sun-dive. Business Source License 1.1 - see LICENSE.
//
// ══ A THREAD'S GENESIS, IN JAVASCRIPT: its commitment, its id, and the keys it authorises ════════════════════════════
//
// A PORT of CovenantThread's create and authorisedHashes (server/wallet/jetmora/thread.php). A thread's id takes SHA-256
// and runs no script, so this file loads nothing else: a page that finds threads and reads their tips loads no
// interpreter. tools/thread.mjs gives the same functions to whoever ticks a thread and judges it.
//
//   create(sourceHash, script, state, authorised) → { commitment, id }
//       the genesis (spec §2): commitment = LP(source_hash) ‖ LP(script) ‖ LP(state) ‖ LP(authorised), id = HASH256 of it,
//       LP a 4-byte big-endian length. The id is derived, never asserted.
//   authorisedHashes(publicKeys, k = 1) → bytes
//       a key set packed as 0x02 ‖ k ‖ n ‖ (32 ‖ SHA-256(key)) × n, ascending: the keys hashed, never in the clear
//   AUTH_OPEN, AUTH_V1_KEYS, AUTH_V2_HASHES
//       what a packed authorised set starts with
// Bytes are Uint8Array or arrays of numbers on the way in, Uint8Array on the way out. A genesis that cannot be built is a
// ThreadError: CovenantThread's checks, in the same order.
import { sha256, sha256d } from './sha256.mjs'

/** A genesis or a tick that cannot be built: CovenantThread's ThreadError. */
export class ThreadError extends Error {}

/** spec §4.2a: `open` is the single byte 0x00; a key set is 0x01 (keys, read only) or 0x02 (hashes, what is written). */
export const AUTH_OPEN = Uint8Array.of(0x00)
export const AUTH_V1_KEYS = 0x01
export const AUTH_V2_HASHES = 0x02

const bytes = b => b instanceof Uint8Array ? b : Uint8Array.from(b)
const lp = b => [(b.length >>> 24) & 0xff, (b.length >>> 16) & 0xff, (b.length >>> 8) & 0xff, b.length & 0xff, ...b]

/**
 * The genesis: its commitment, and its id, HASH256 of the commitment. The id is computed from the commitment by anyone,
 * and is never stored inside the thing it identifies.
 * @param {Uint8Array|number[]} sourceHash  hash of the covenant's source
 * @param {Uint8Array|number[]} script      the compiled locking script
 * @param {Uint8Array|number[]} state       the initial state
 * @param {Uint8Array|number[]} authorised  packed per spec §4.2a: AUTH_OPEN, or authorisedHashes()
 * @returns {{commitment: Uint8Array, id: Uint8Array}}
 */
export function create(sourceHash, script, state, authorised) {
  if (!script.length) throw new ThreadError('a covenant with no script is not a covenant')
  const commitment = Uint8Array.from([...lp(sourceHash), ...lp(script), ...lp(state), ...lp(authorised)])
  return { commitment, id: Uint8Array.from(sha256d(commitment)) }
}

/**
 * A key set, packed with the keys HASHED (version 0x02): a public key in the clear is a search key, and the hash breaks
 * the link. SHA-256, not HASH160: a k-of-n set is several parties, where 80 bits of collision resistance is attackable.
 * The hashes ascending by their bytes, none twice, so one set has one encoding.
 * @param {Array<Uint8Array|number[]>} publicKeys raw public keys; only their hashes are packed
 * @param {number} [k] how many of them must sign
 * @returns {Uint8Array}
 */
export function authorisedHashes(publicKeys, k = 1) {
  const n = publicKeys.length
  if (n === 0 || n > 255) throw new ThreadError('n must be 1..255')
  if (!Number.isInteger(k) || k < 1 || k > n) throw new ThreadError('k must be 1..n')
  const hashes = publicKeys.map(pk => sha256(bytes(pk))).sort(compareBytes)
  for (let i = 1; i < n; i++) if (compareBytes(hashes[i - 1], hashes[i]) === 0) throw new ThreadError('duplicate key')
  return Uint8Array.from([AUTH_V2_HASHES, k, n, ...hashes.flatMap(h => [h.length, ...h])])
}

/** Bytes compared as PHP's sort(SORT_STRING) compares them: byte by byte, a prefix first. */
function compareBytes(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i]
  return a.length - b.length
}
