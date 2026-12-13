// © 2026 sun-dive. Business Source License 1.1 — see LICENSE. Emit vectors/core.json with the O(1) comparison hash of §2b.
//   H(result) = sha256( for each stack item: varint(len) ‖ bytes )
// ⚠ CANONICAL BY CONSTRUCTION: one byte string per stack, no optional fields (doc §4c.3).
// The hand-derived vectors (tools/vectors.mjs) go in as the file's next version (tools/vectors-file.mjs): each replaces
// the vector of its id where it stands, a new one goes at the end, and every vector made elsewhere is kept.
//   node tools/emit.mjs "what the new version changes"
import { VECTORS } from './vectors.mjs'
import { stackHash } from './hash.mjs'
import { readCore, withVectors, writeNextVersion } from './vectors-file.mjs'

const made = VECTORS.map(v => ({
  id: v.id, oracle: v.oracle,
  script: Buffer.from(v.script).toString('hex'),
  ...(v.stack ? { stack: v.stack, result_hash: stackHash(v.stack) } : {}),
  ...(v.error ? { error: v.error } : {}),
  ...(v.note ? { note: v.note } : {}),
}))
const doc = readCore()
const next = withVectors(doc.vectors, made)
if (JSON.stringify(next) === JSON.stringify(doc.vectors)) {
  console.log(`no change: vectors/core.json stays version ${doc.version}, ${doc.vectors.length} vectors`)
} else if (!process.argv[2]) {
  console.log(`tools/vectors.mjs changes vectors/core.json: say what the new version changes, node tools/emit.mjs "…"`)
  process.exitCode = 1
} else {
  const version = writeNextVersion(next, process.argv.slice(2).join(' '))
  const withHash = next.filter(v => v.result_hash).length
  console.log(`wrote vectors/core.json version ${version}: ${next.length} vectors, ${withHash} with result hashes`)
}
