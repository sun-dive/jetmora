// © 2027 sun-dive. Business Source License 1.1 - see LICENSE.
//
// jetForth 4's scripts from Forth, for the tests.
//   forth(text, at = 5)   its bytes, as they stand in a script from byte `at`. In the text, apart by spaces: a word of
//                         tools/ops-jf4.mjs; a number; $ and hex for a push of bytes; # and hex for raw bytes; and name:
//                         for where a definition starts, which CALL name calls
//   covenant(body)        the declaration, then this Forth, or these bytes
//   number(v), push(b)    the push of a number, of bytes, in the shortest form;  numberBytes(v)  a number's shortest bytes
import { JF4 } from './ops-jf4.mjs'
import { JF4_DECLARATION } from './interpreter-jf4.mjs'

/** A number's shortest bytes. */
export function numberBytes(v) {
  v = BigInt(v)
  if (v === 0n) return []
  const b = [], neg = v < 0n
  for (let m = neg ? -v : v; m > 0n; m >>= 8n) b.push(Number(m & 0xffn))
  if (b.at(-1) & 0x80) b.push(neg ? 0x80 : 0)
  else if (neg) b[b.length - 1] |= 0x80
  return b
}
/** A push of these bytes, in the shortest form. */
export function push(b) {
  const n = b.length
  return [...(n <= 75 ? [n] : n <= 0xff ? [0x4c, n] : n <= 0xffff ? [0x4d, n & 0xff, n >> 8]
    : [0x4e, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24]), ...b]
}
export const number = v => v === 0n || v === 0 ? [0] : v >= 1 && v <= 16 ? [0x50 + Number(v)] : BigInt(v) === -1n ? [0x4f] : push(numberBytes(v))

/** Forth to bytes, as they stand in a script from byte `at`. */
export function forth(text, at = JF4_DECLARATION.length) {
  const out = [], marks = {}, calls = [], unhex = h => Buffer.from(h, 'hex')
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
export const covenant = body => Uint8Array.from([...JF4_DECLARATION, ...(typeof body === 'string' ? forth(body) : body)])
