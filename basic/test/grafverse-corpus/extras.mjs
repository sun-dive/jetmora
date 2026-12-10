// © 2026 sun-dive — Apache License 2.0.
// Programs grafverse's own tests never compile, so the corpus reaches every word and the long push: compiled here by
// grafverse's BASIC 1.0 through record.mjs, so what is recorded is still the old compiler's own answer.
//   CORPUS_OUT=<file.jsonl> node --experimental-strip-types --no-warnings --import ./record.mjs ./extras.mjs
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const { compileBasic } = await import(pathToFileURL(path.join(process.env.HOME,
  'Documents/GitHub/grafverse/mint/src/basic.ts')).href)

const S = ['a', 'b', 'c']
const PROGRAMS = [
  ['x = &H' + 'ab'.repeat(76), []],                           // 76 bytes: OP_PUSHDATA1
  ['x = &H' + '01'.repeat(75), []],                           // 75 bytes: the last direct push
  ['x = SAMEBYTES(a, &H' + 'cd'.repeat(200) + ')', S],
  ['x = CHECKSIG(a, b)', S],
  ['VERIFY CHECKSIG(a, b)', S],
  ['x = SHA1(a)', S], ['x = RIPEMD160(a)', S], ['x = HASH160(a)', S], ['x = SHA256(a)', S], ['x = HASH256(a)', S],
  ['x = NEGATE(a)', S], ['x = ISTRUE(a)', S], ['x = INVERT(a)', S], ['x = ABS(a)', S], ['x = NOT a', S],
  ['x = BIN2NUM(a)', S], ['x = NUM2BIN(a, 4)', S], ['x = CAT(a, b)', S],
  ['x = MOD(a, b)', S], ['x = MIN(a, b)', S], ['x = MAX(a, b)', S], ['x = WITHIN(a, b, c)', S],
  ['x = FMUL(a, b)', S], ['x = FDIV(a, b)', S], ['x = LSHIFT(a, 3)', S], ['x = RSHIFT(a, 3)', S],
  ['x = BITAND(a, b)', S], ['x = BITOR(a, b)', S], ['x = BITXOR(a, b)', S], ['x = SIZE(a)', S],
  ['l, r = SPLIT(a, 2)', S], ['x = -a', S], ['x = 2 ^ 10', S], ['x = 2 ^ 3 ^ 2', S],
  ['x = a <> b AND b <= c OR a >= c', S],
  ['IF a > b THEN c = a ELSE c = b', S],
  ['FOR i = 3 TO 0 STEP -1 : c = c + i : NEXT i', S],
  ['x = 9007199254740991 + a', S],
  // refusals
  ['x = FOO(a)', S], ['x = SPLIT(a, 1)', S], ['x = CHECKSIG(a)', S], ['x = a ^ 2', S], ['x = &H123', S],
  ['x = 2 ^ 5000', S], ['x = a / 0 + 1 / 0', S], ['NEXT', S], ['x = y', S], ['FOR i = 0 TO a : NEXT', S],
]
let n = 0
for (const [src, stack] of PROGRAMS) {
  try { compileBasic(src, { stack }) } catch {}
  n++
}
console.log(`${n} extra programs compiled by grafverse's BASIC 1.0`)
