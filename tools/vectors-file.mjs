// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
// vectors/core.json, written only forward. A new version keeps every vector the last one had (a vector may be
// updated, never removed), its number is the last one's plus one, and its entry in the file's own `history` says what
// it changed. Nothing is ever reset: every earlier version is in that history, and in git.
import { readFileSync, writeFileSync } from 'node:fs'

export const CORE = new URL('../vectors/core.json', import.meta.url)

export const readCore = (file = CORE) => JSON.parse(readFileSync(file, 'utf8'))

/** The file's vectors with `more` put in: one whose id the file has replaces that vector where it stands, a new one
 *  goes at the end, and every other is kept. */
export function withVectors(current, more) {
  const byId = new Map(more.map((v) => [v.id, v]))
  const have = new Set(current.map((v) => v.id))
  return [...current.map((v) => byId.get(v.id) ?? v), ...more.filter((v) => !have.has(v.id))]
}

/**
 * Writes `vectors` as the file's next version, `changes` saying what that version changes. Refuses a version that
 * drops a vector the last one had, gives two vectors one id, or changes nothing.
 * @returns {number} the new version's number
 */
export function writeNextVersion(vectors, changes, { file = CORE, date = new Date().toISOString().slice(0, 10) } = {}) {
  const doc = readCore(file)
  if (!String(changes ?? '').trim()) throw new Error('vectors/core.json: a new version says what it changes')
  const ids = new Set(vectors.map((v) => v.id))
  if (ids.size !== vectors.length) throw new Error('vectors/core.json: two vectors share an id')
  const dropped = doc.vectors.filter((v) => !ids.has(v.id)).map((v) => v.id)
  if (dropped.length) throw new Error(`vectors/core.json: a new version keeps every vector, and this one drops ${dropped.slice(0, 5).join(', ')}${dropped.length > 5 ? ', …' : ''}`)
  if (JSON.stringify(vectors) === JSON.stringify(doc.vectors)) throw new Error(`vectors/core.json: nothing changes, so it stays version ${doc.version}`)
  const { spec, version: last, history = [], vectors: _, ...rest } = doc
  const version = last + 1
  writeFileSync(file, JSON.stringify({ spec, version, ...rest, history: [...history, { version, date, changes }], vectors }, null, 2) + '\n')
  return version
}
