// © 2026 sun-dive — Apache License 2.0.
// basic-sv-1.2-beta.mjs (1.2 beta) against basic-sv-beta.mjs (1.1 beta): every program in the corpus (grafverse-corpus,
// grafverse's BASIC 1.0 at work) compiles no larger, with the same stack model, and runs the same in the SV interpreter
// on the same inputs; unbasic-sv-1.2-beta reads it as it reads 1.1 beta's; the covenant's spends are judged as 1.1
// beta's are, and a covenant reads back with its words and compiles again to its own bytes; the new words do what they
// say; and no compiled script holds a NOP.
//   node basic/test/basic-sv-1.2-beta.mjs
import fs from 'node:fs'
import zlib from 'node:zlib'
import crypto from 'node:crypto'
import { execFileSync } from 'node:child_process'
import * as v12 from '../basic-sv-1.2-beta.mjs'
import * as v11 from '../basic-sv-beta.mjs'
import * as reader from '../unbasic-sv-1.2-beta.mjs'
const { compileCovenant, covenantUnlock, toBytes } = v12

const here = new URL('.', import.meta.url).pathname
const INTERPRETER = new URL('../../server/interpreter-sv.php', import.meta.url).pathname
let pass = 0, fail = 0
const bad = []
const check = (ok, what) => { if (ok) pass++; else { fail++; bad.push(what) } }
const same = (x, y) => JSON.stringify(x) === JSON.stringify(y)
const hex = (b) => Buffer.from(b).toString('hex')

/** Scripts (hex) run in the SV interpreter: each one's final stack, or that it failed. */
const runAll = (scripts) => JSON.parse(execFileSync('php', ['-r', `require $argv[1]; $out = [];
  foreach (json_decode(stream_get_contents(STDIN), true) as $h) {
    try { $out[] = ['stack' => array_map('bin2hex', (new InterpreterSV())->run(hex2bin($h)))]; }
    catch (Throwable $e) { $out[] = ['error' => $e->getMessage()]; } }
  echo json_encode($out);`, INTERPRETER], { input: JSON.stringify(scripts), maxBuffer: 1 << 28 }).toString())
const outcome = (r) => (r.error !== undefined ? 'fails' : r.stack)
/** The opcodes a script runs, its pushes stepped over. */
const opcodes = (b) => {
  const out = []
  for (let i = 0; i < b.length;) {
    const c = b[i++]
    if (c >= 1 && c <= 75) { i += c; continue }
    if (c >= 0x4c && c <= 0x4e) { const w = c === 0x4c ? 1 : c === 0x4d ? 2 : 4; let n = 0; for (let k = w - 1; k >= 0; k--) n = n * 256 + b[i + k]; i += w + n; continue }
    out.push(c)
  }
  return out
}
const NOPS = [0xb0, 0xb1, 0xb2, 0xb8, 0xb9]
let nopsWritten = 0
const noNop = (b) => { if (opcodes([...b]).some((c) => NOPS.includes(c))) nopsWritten++ }

// the opcode table: every one BSV runs, as the SV interpreter numbers them, and 1.1 beta's each where it was
check(v12.BASIC_SV_VERSION === '1.2 beta', 'the version is 1.2 beta')
const opsSv = fs.readFileSync(new URL('../../server/ops-sv.php', import.meta.url), 'utf8')
const sv = Object.fromEntries([...opsSv.matchAll(/'(OP_[A-Z0-9_]+)'\s*=>\s*(0x[0-9a-fA-F]+|\d+)/g)].map(m => [m[1], Number(m[2])]))
check(Object.keys(v12.OP).length === 111, `${Object.keys(v12.OP).length} opcodes in the table, not 111`)
for (const [name, code] of Object.entries(v12.OP)) check(sv[name] === code, `opcode ${name}: 1.2 beta ${code}, ops-sv.php ${sv[name]}`)
for (const [name, code] of Object.entries(v11.OP)) check(v12.OP[name] === code, `opcode ${name}: 1.1 beta ${code}, 1.2 beta ${v12.OP[name]}`)

// each of the smaller forms leaves the stack as the longer one does
const P = (n) => v12.PN(n), O = v12.op
const FORMS = [
  [[P(5), P(6), P(7)], [P(0), O(v12.OP.OP_PICK)], [O(v12.OP.OP_DUP)]],
  [[P(5), P(6), P(7)], [P(1), O(v12.OP.OP_PICK)], [O(v12.OP.OP_OVER)]],
  [[P(5), P(6), P(7)], [P(1), O(v12.OP.OP_ROLL)], [O(v12.OP.OP_SWAP)]],
  [[P(5), P(6), P(7)], [P(2), O(v12.OP.OP_ROLL)], [O(v12.OP.OP_ROT)]],
  [[P(5), P(6), P(7)], [P(0), O(v12.OP.OP_ROLL)], []],
  [[P(-7)], [P(1), O(v12.OP.OP_ADD)], [O(v12.OP.OP_1ADD)]],
  [[P(-7)], [P(1), O(v12.OP.OP_SUB)], [O(v12.OP.OP_1SUB)]],
  [[P(-7)], [P(2), O(v12.OP.OP_MUL)], [O(v12.OP.OP_2MUL)]],
  [[P(-7)], [P(2), O(v12.OP.OP_DIV)], [O(v12.OP.OP_2DIV)]],
  [[P(5), P(5)], [O(v12.OP.OP_EQUAL), O(v12.OP.OP_VERIFY), P(17)], [O(v12.OP.OP_EQUALVERIFY), P(17)]],
  [[P(5), P(6)], [O(v12.OP.OP_EQUAL), O(v12.OP.OP_VERIFY), P(17)], [O(v12.OP.OP_EQUALVERIFY), P(17)]],
  [[P(5), P(-5)], [O(v12.OP.OP_NUMEQUAL), O(v12.OP.OP_VERIFY), P(17)], [O(v12.OP.OP_NUMEQUALVERIFY), P(17)]],
  [[P(5), P(6)], [O(v12.OP.OP_NUMEQUAL), O(v12.OP.OP_NOT), O(v12.OP.OP_IF), P(17), O(v12.OP.OP_ELSE), P(18), O(v12.OP.OP_ENDIF)],
    [O(v12.OP.OP_NUMEQUAL), O(v12.OP.OP_NOTIF), P(17), O(v12.OP.OP_ELSE), P(18), O(v12.OP.OP_ENDIF)]],
  [[P(5), P(5)], [O(v12.OP.OP_NUMEQUAL), O(v12.OP.OP_NOT), O(v12.OP.OP_IF), P(17), O(v12.OP.OP_ELSE), P(18), O(v12.OP.OP_ENDIF)],
    [O(v12.OP.OP_NUMEQUAL), O(v12.OP.OP_NOTIF), P(17), O(v12.OP.OP_ELSE), P(18), O(v12.OP.OP_ENDIF)]],
  [[P(-1), P(16)], [P(1), O(v12.OP.OP_ADD)], [O(v12.OP.OP_1ADD)]],
  // a MUL or DIV by a larger power of 2 is a shift; negatives round toward zero, as DIV
  [[P(-7)], [P(4), O(v12.OP.OP_MUL)], [O(v12.OP.OP_2), O(v12.OP.OP_LSHIFTNUM)]],
  [[P(-7)], [P(16), O(v12.OP.OP_DIV)], [O(v12.OP.OP_4), O(v12.OP.OP_RSHIFTNUM)]],
  [[P(-1)], [P(4), O(v12.OP.OP_DIV)], [O(v12.OP.OP_2), O(v12.OP.OP_RSHIFTNUM)]],
  [[P(-1099511627777)], [P(4294967296), O(v12.OP.OP_DIV)], [P(32), O(v12.OP.OP_RSHIFTNUM)]],
  [[P(-3)], [P(4294967296), O(v12.OP.OP_MUL)], [P(32), O(v12.OP.OP_LSHIFTNUM)]],
  [[P(-32769)], [P(32768), O(v12.OP.OP_DIV)], [O(v12.OP.OP_15), O(v12.OP.OP_RSHIFTNUM)]],
  [[{ op: 1, data: [0x80] }], [P(256), O(v12.OP.OP_DIV)], [O(v12.OP.OP_8), O(v12.OP.OP_RSHIFTNUM)]],
  // not a power of 2 as Script writes that number: left as it is
  [[P(5)], [P(24), O(v12.OP.OP_MUL)], [P(24), O(v12.OP.OP_MUL)]],
  [[P(5)], [P(-4), O(v12.OP.OP_MUL)], [P(-4), O(v12.OP.OP_MUL)]],
  [[P(5)], [{ op: 2, data: [4, 0] }, O(v12.OP.OP_MUL)], [{ op: 2, data: [4, 0] }, O(v12.OP.OP_MUL)]],
  [[P(5)], [{ op: 2, data: [0, 0x80] }, O(v12.OP.OP_MUL)], [{ op: 2, data: [0, 0x80] }, O(v12.OP.OP_MUL)]],
  // TOALTSTACK then FROMALTSTACK does nothing
  [[P(5), P(6)], [O(v12.OP.OP_TOALTSTACK), O(v12.OP.OP_FROMALTSTACK), O(v12.OP.OP_ADD)], [O(v12.OP.OP_ADD)]],
]
const shape = (cs) => cs.map(c => (c.data ? `${c.op}:${hex(c.data)}` : c.op)).join(' ')
for (const [pre, long, short] of FORMS) check(shape(v12.smaller([...pre, ...long]).slice(pre.length)) === shape(short), `smaller(${shape(long)}) is ${shape(v12.smaller([...pre, ...long]).slice(pre.length))}, not ${shape(short)}`)
{
  // what smaller() writes, run against what it was given
  const r = runAll(FORMS.flatMap(([pre, long]) => [hex(toBytes([...pre, ...long])), hex(toBytes(v12.smaller([...pre, ...long])))]))
  FORMS.forEach((f, i) => check(same(outcome(r[2 * i]), outcome(r[2 * i + 1])), `form ${i}: the smaller one leaves another stack`))
  check(r.filter((x, i) => i % 2 === 0 && x.error === undefined).length === FORMS.length - 2, 'of the forms, all but the two failed VERIFYs should run to the end')
  // NOT IF stays as it is after what is not a comparison: NOT reads a number, NOTIF any bytes
  check(same(v12.smaller([O(v12.OP.OP_SHA256), O(v12.OP.OP_NOT), O(v12.OP.OP_IF)]).map(c => c.op), [v12.OP.OP_SHA256, v12.OP.OP_NOT, v12.OP.OP_IF]), 'NOT IF after a hash became NOTIF')
}

// the corpus, through 1.2 beta: no larger, the same stack model, the same run, the same reading
const doc = JSON.parse(zlib.gunzipSync(fs.readFileSync(here + 'grafverse-corpus/corpus.json.gz')))
// read as 1.1 beta's script reads, line for line, but where a shift stands for a MUL or DIV by its power of 2: such a
// line, each shift written back as that MUL or DIV, is 1.1 beta's but for brackets
let shiftLines = 0
const unshift = (line) => {
  for (;;) {
    const m = /([LR])SHIFTNUM\(/.exec(line)
    if (!m) return line
    let depth = 0, comma = -1, end = -1
    for (let i = m.index + m[0].length; i < line.length && end < 0; i++) {
      if (line[i] === '(') depth++
      else if (line[i] === ')') { if (depth === 0) end = i; else depth-- }
      else if (line[i] === ',' && depth === 0) comma = i
    }
    if (end < 0 || comma < 0) return line
    const a = line.slice(m.index + m[0].length, comma), k = BigInt(line.slice(comma + 1, end).trim())
    line = line.slice(0, m.index) + `(${a}) ${m[1] === 'L' ? '*' : '/'} ${2n ** k}` + line.slice(end + 1)
  }
}
const bare = (l) => l.replace(/[()\s]/g, '')
const readsAsBefore = (r12, r11) => same(r12.stack, r11.stack) && r12.lines.length === r11.lines.length &&
  r12.lines.every((l, k) => l === r11.lines[k] || (/SHIFTNUM\(/.test(l) && bare(unshift(l)) === bare(r11.lines[k]) && ++shiftLines > 0))
const push = (v) => toBytes([typeof v === 'number' ? v12.PN(v) : v12.pushData(v)])
let compiled = 0, before = 0, after = 0, refusedSame = 0
const runs = []
for (const [i, c] of doc.calls.entries()) {
  const id = `#${i} ${c.fn} ${JSON.stringify(c.src.slice(0, 50))}`
  let r11, r12, err11, err12
  try { r11 = c.fn === 'compileBasic' ? v11.compileBasic(c.src, c.env) : v11.compileState(c.src, c.env) } catch (e) { err11 = e.message }
  try { r12 = c.fn === 'compileBasic' ? v12.compileBasic(c.src, c.env) : v12.compileState(c.src, c.env) } catch (e) { err12 = e.message }
  if (err11 !== undefined) { check(err12 !== undefined, `${id}: 1.1 beta refuses it, 1.2 beta compiles it`); refusedSame++; continue }
  if (err12 !== undefined) { check(false, `${id}: 1.2 beta refuses it: ${err12.slice(0, 100)}`); continue }
  compiled++
  const b11 = toBytes(r11.ops), b12 = toBytes(r12.ops)
  before += b11.length; after += b12.length
  noNop(b12)
  check(b12.length <= b11.length, `${id}: ${b12.length} bytes, 1.1 beta ${b11.length}`)
  check(same(r12.stack, r11.stack) && same(r12.assigned, r11.assigned) && r12.unrolled === r11.unrolled, `${id}: the stack model differs`)
  if (c.fn === 'compileState') check(hex(b12).startsWith(hex(toBytes(r11.peel))) && hex(b12).endsWith(hex(toBytes(r11.rebuild))), `${id}: the script does not start with 1.1 beta's peel and end with its rebuild`)
  if (c.fn === 'compileBasic') {
    const stack = c.env.stack ?? []
    const read11 = reader.unbasic(r11.ops, { stack }), read12 = reader.unbasic(r12.ops, { stack })
    check(readsAsBefore(read12, read11), `${id}: read otherwise than 1.1 beta's script`)
    // two sets of inputs: numbers, and bytes
    for (const value of [(k) => k + 2, (k) => [k + 1, 1, 2, 3, 4, 5, 6, 7, 8]]) {
      const head = stack.flatMap((_, k) => [...push(value(k))])
      runs.push({ id, a: hex([...head, ...b11]), b: hex([...head, ...b12]) })
    }
  } else {
    // a DIM program runs on a script code that holds its fields: PRE to the first field's data, each field, SUF
    const off = c.env.fieldOffset, lay = r12.layout
    const field = (f) => (f.bytes ? Array(f.width).fill(7) : [...v12.fixedField(5, f.width)])
    const code = [...Array(Math.max(0, off - 1)).fill(0x61), lay[0].width, ...field(lay[0]), ...lay.slice(1).flatMap((f) => [f.width, ...field(f)]), 0xac, 0x51]
    const head = [...(c.env.stack ?? []).flatMap((_, k) => [...push(k + 2)]), ...push(code)]
    runs.push({ id, dim: true, a: hex([...head, ...b11]), b: hex([...head, ...b12]) })
    const stack = [...(c.env.stack ?? []), 'scriptCode']
    const read11 = reader.unbasic(r11.ops, { stack }), read12 = reader.unbasic(r12.ops, { stack })
    check(readsAsBefore(read12, read11), `${id}: read otherwise than 1.1 beta's script`)
  }
}
const ranToEnd = { plain: 0, dim: 0 }, runsOf = { plain: 0, dim: 0 }
{
  const r = runAll(runs.flatMap((x) => [x.a, x.b]))
  runs.forEach((x, k) => {
    check(same(outcome(r[2 * k]), outcome(r[2 * k + 1])), `${x.id}: runs otherwise (1.1 beta ${JSON.stringify(outcome(r[2 * k])).slice(0, 60)}, 1.2 beta ${JSON.stringify(outcome(r[2 * k + 1])).slice(0, 60)})`)
    runsOf[x.dim ? 'dim' : 'plain']++
    if (r[2 * k].error === undefined) ranToEnd[x.dim ? 'dim' : 'plain']++
  })
  for (const kind of ['plain', 'dim']) check(ranToEnd[kind] > runsOf[kind] / 2, `only ${ranToEnd[kind]} of ${runsOf[kind]} ${kind} runs got to the end: the inputs reach too little`)
}

// ── the covenant, judged by the SV interpreter as 1.1 beta's test judges it ───────────────────────────────────
const SRC = `DIM phase%1, holder$33, owner$33, fee%4, reward%4, born$32, ready%5
INPUT spend%1, newHolder$33
birth = born
IF SAMEBYTES(born, NUM2BIN(0, 32)) THEN birth = TXID
IF spend = 1 THEN
  OUTPUT 0 = THIS WITH born = birth
  OUTPUT 1 = THIS WITH holder = newHolder, born = NUM2BIN(0, 32)
  OUTPUT 2 = PAY fee TO owner
  OUTPUT 3 = PAY reward TO holder
ELSE
  SIGNED BY holder
  IF spend = 2 THEN
    OUTPUT 0 = THIS WITH holder = newHolder, born = birth
  ELSE
    NOT BEFORE ready
    OUTPUT 0 = THIS WITH phase = 2, born = birth
  END IF
END IF
`
const php = (mode, cases) => JSON.parse(execFileSync('php', [here + 'spend-sv.php', mode], { input: JSON.stringify(cases) }).toString())
const priv = (n) => Buffer.alloc(32, n)
const pubOf = (k) => { const e = crypto.createECDH('secp256k1'); e.setPrivateKey(k); return [...e.getPublicKey(null, 'compressed')] }
const u32 = (n) => [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]
const u64 = (n) => { const b = []; let x = BigInt(n); for (let i = 0; i < 8; i++) { b.push(Number(x & 0xffn)); x >>= 8n } return b }
const varint = (n) => n < 253 ? [n] : n < 0x10000 ? [0xfd, n & 0xff, n >> 8] : [0xfe, ...u32(n)]
const outBytes = (o) => [...u64(o.value), ...varint(o.script.length), ...o.script]
const txBytes = (t) => [...u32(2), ...varint(t.inputs.length),
  ...t.inputs.flatMap(i => [...i.txid, ...u32(i.vout), 0, ...u32(i.sequence)]),
  ...varint(t.outputs.length), ...t.outputs.flatMap(outBytes), ...u32(t.locktime)]
const p2pkh = (pub) => [0x76, 0xa9, 0x14, ...crypto.createHash('ripemd160').update(crypto.createHash('sha256').update(Buffer.from(pub)).digest()).digest(), 0x88, 0xac]
const HOLDER = priv(1), STRANGER = priv(9)
const holderPub = pubOf(HOLDER), ownerPub = pubOf(priv(2)), newPub = pubOf(priv(3))
const T0 = 1_800_000_000
const base = { phase: 1, holder: holderPub, owner: ownerPub, fee: 500, reward: 200, born: new Array(32).fill(0), ready: T0 }
const script = (state, src = SRC) => [...compileCovenant(src, { state }).script]
const PREV = [...crypto.createHash('sha256').update('the spent output').digest()]
const change = { value: 1000, script: p2pkh(holderPub) }
function spend(name, want, { src = SRC, amount = 1, state = base, outs, inputs, signer, locktime = 0, sequence = 0xfffffffe, tamper, spender = [change] }) {
  return { name, want, src, amount, state, outs, inputs, signer, locktime, sequence, tamper, spender, spenderBytes: spender.flatMap(outBytes) }
}
const repOuts = (s, o = {}) => [
  { value: o.value ?? 1, script: script({ ...s, born: o.born ?? PREV }) },
  { value: o.value ?? 1, script: script({ ...s, holder: o.holder ?? newPub, born: new Array(32).fill(0) }) },
  { value: o.fee ?? s.fee, script: p2pkh(ownerPub) },
  { value: o.reward ?? s.reward, script: p2pkh(o.rewardTo ?? s.holder) },
]
const xferOuts = (s, o = {}) => [{ value: 1, script: script({ ...s, holder: o.holder ?? newPub, born: o.born ?? PREV }) }]
const readyOuts = (s) => [{ value: 1, script: script({ ...s, phase: 2, born: PREV }) }]
const SPENDS = [
  spend('replicate', true, { outs: repOuts(base), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: the fee one sat short', false, { outs: repOuts(base, { fee: 499 }), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: the reward one sat short', false, { outs: repOuts(base, { reward: 199 }), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: the copy for someone else', false, { outs: repOuts(base, { holder: ownerPub }), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: born as the txid is displayed', false, { outs: repOuts(base, { born: PREV.slice().reverse() }), inputs: { spend: 1, newHolder: newPub } }),
  spend('replicate: no change output', true, { outs: repOuts(base), inputs: { spend: 1, newHolder: newPub }, spender: [] }),
  spend('replicate: newHolder 32 bytes', false, { outs: repOuts(base), inputs: { spend: 1, newHolder: newPub.slice(1) } }),
  spend('transfer', true, { outs: xferOuts(base), inputs: { spend: 2, newHolder: newPub }, signer: HOLDER }),
  spend('transfer: the preimage\'s lock time altered', false, { outs: xferOuts(base), inputs: { spend: 2, newHolder: newPub }, signer: HOLDER, tamper: true }),
  spend('transfer: signed by a stranger', false, { outs: xferOuts(base), inputs: { spend: 2, newHolder: newPub }, signer: STRANGER }),
  spend('transfer: not signed', false, { outs: xferOuts(base), inputs: { spend: 2, newHolder: newPub } }),
  spend('ready: at its time', true, { outs: readyOuts(base), inputs: { spend: 3 }, signer: HOLDER, locktime: T0 }),
  spend('ready: one second early', false, { outs: readyOuts(base), inputs: { spend: 3 }, signer: HOLDER, locktime: T0 - 1 }),
  spend('ready: a final sequence', false, { outs: readyOuts(base), inputs: { spend: 3 }, signer: HOLDER, locktime: T0, sequence: 0xffffffff }),
]
const built = SPENDS.map(s => ({ s, lock: script(s.state, s.src), tx: {
  inputs: [{ txid: PREV, vout: 0, sequence: s.sequence }, { txid: new Array(32).fill(0x55), vout: 1, sequence: 0xffffffff }],
  outputs: [...s.outs, ...s.spender], locktime: s.locktime } }))
const prepared = php('prepare', built.map(b => ({ tx: hex(txBytes(b.tx)), input: 0, lock: hex(b.lock), amount: b.s.amount, sigs: b.s.signer ? [{ key: hex(b.s.signer) }] : [] })))
const judged = php('judge', built.map((b, i) => {
  const cov = compileCovenant(b.s.src, { state: b.s.state })
  const pre = [...Buffer.from(prepared[i].preimage, 'hex')]
  if (b.s.tamper) pre[pre.length - 6] ^= 1
  const unlock = toBytes(covenantUnlock(cov, { sig: prepared[i].sigs[0] ? [...Buffer.from(prepared[i].sigs[0], 'hex')] : [], inputs: b.s.inputs, spenderOutputs: b.s.spenderBytes, preimage: pre }))
  return { tx: hex(txBytes(b.tx)), input: 0, lock: hex(b.lock), amount: b.s.amount, unlock: hex(unlock) }
}))
let accepted = 0, refused = 0
built.forEach((b, i) => {
  const j = judged[i]
  check(j.ok === b.s.want, `${b.s.name}: ${j.ok ? 'accepted' : `refused (${j.error})`}, wanted ${b.s.want ? 'accepted' : 'refused'}`)
  if (b.s.want) accepted++; else refused++
})
const size11 = v11.compileCovenant(SRC, { state: base }).script.length, size12 = compileCovenant(SRC, { state: base }).script.length
noNop(compileCovenant(SRC, { state: base }).script)

// CHECKMULTISIG and CODESEPARATOR with real signatures, judged by the SV interpreter: signatures in their keys'
// order, and a signature over what follows the CODESEPARATOR only
let sigSpends = 0
{
  const K = [priv(11), priv(12), priv(13)], keys = K.map((k) => '&H' + hex(pubOf(k))).join(', ')
  const multi = `INPUT s1$, s2$\nok = CHECKMULTISIG(s1, s2 BY ${keys})`
  const multiVerify = `INPUT s1$, s2$\nVERIFY CHECKMULTISIG(s1, s2 BY ${keys})\nVERIFY DEPTH = 2\nok = 1`
  const sep = `INPUT s1$\nCODESEPARATOR\nok = CHECKSIG(s1, &H${hex(pubOf(K[0]))})`
  const sepOps = v12.compileBasic(sep).ops
  const afterSep = toBytes(sepOps.slice(sepOps.findIndex((c) => c.op === v12.OP.OP_CODESEPARATOR && !c.data) + 1))
  const CASES = [
    [multi, [K[0], K[1]], true, 'two of three'], [multi, [K[0], K[2]], true, 'the first and the third'],
    [multi, [K[1], K[0]], false, 'out of the keys\' order'], [multi, [K[0], STRANGER], false, 'one by a stranger'],
    [multi, [K[0], K[0]], false, 'one key twice'],
    [multiVerify, [K[1], K[2]], true, 'VERIFY, the inputs left'], [multiVerify, [K[2], K[1]], false, 'VERIFY, out of order'],
    [sep, [K[0]], true, 'signed over what follows the CODESEPARATOR', afterSep], [sep, [K[0]], false, 'signed over the whole script', null],
  ]
  const tx = hex(txBytes({ inputs: [{ txid: PREV, vout: 0, sequence: 0xffffffff }], outputs: [change], locktime: 0 }))
  const locks = CASES.map(([src]) => hex(toBytes(v12.compileBasic(src).ops)))
  const signed = php('prepare', CASES.map(([, signers, , , over], i) => ({ tx, input: 0, lock: over ? hex(over) : locks[i], amount: 1, sigs: signers.map((k) => ({ key: hex(k) })) })))
  const verdicts = php('judge', CASES.map((c, i) => ({ tx, input: 0, lock: locks[i], amount: 1, unlock: hex(signed[i].sigs.flatMap((s) => [...push([...Buffer.from(s, 'hex')])])) })))
  CASES.forEach(([src, , want, name], i) => { check(verdicts[i].ok === want, `${name}: ${verdicts[i].ok ? 'accepted' : `refused (${verdicts[i].error})`}, wanted ${want ? 'accepted' : 'refused'}`); sigSpends++ })
  check(opcodes([...Buffer.from(locks[5], 'hex')]).includes(v12.OP.OP_CHECKMULTISIGVERIFY), 'VERIFY CHECKMULTISIG is not written CHECKMULTISIGVERIFY')
}

// a covenant 1.2 beta compiles reads back with its words, as one 1.1 beta compiles does, and compiles again to its bytes
const ROUND = [
  [SRC, base, { fields: ['phase', 'holder', 'owner', 'fee', 'reward', 'born', 'ready'], inputs: ['spend', 'newHolder'] }],
  ['DIM k$33\nINPUT x$\nOUTPUT 0 = THIS WITH k = x\n', { k: Array(33).fill(2) }, { fields: ['k'], inputs: ['x'] }],
  ['DIM k$33, n%4\nINPUT x$33\nSIGNED BY k\nOUTPUT 0 = PAY n TO x\nOUTPUT 1 = THIS WITH k = x\n', { k: Array(33).fill(2), n: 9 }, { fields: ['k', 'n'], inputs: ['x'] }],
  ['DIM at%5\nNOT BEFORE at + 600\nOUTPUT 0 = THIS WITH at = at + 600\n', { at: 1_800_000_000 }, { fields: ['at'] }],
  ['DIM n%2\nINPUT a%1\nIF a = 1 THEN\n  OUTPUT 0 = THIS WITH n = 1\nELSE IF a = 2 THEN\n  OUTPUT 0 = THIS WITH n = 2\nELSE\n  OUTPUT 0 = THIS WITH n = 3\nEND IF\n', { n: 0 }, { fields: ['n'], inputs: ['a'] }],
  ['DIM b$32\nOUTPUT 0 = THIS WITH b = TXID\nOUTPUT 1 = THIS\n', { b: Array(32).fill(0) }, { fields: ['b'] }],
]
for (const [src, state, names] of ROUND) {
  const id = JSON.stringify(src.slice(0, 50))
  const bytes = compileCovenant(src, { state }).script
  const r = reader.readCovenant(bytes, names)
  check(r.text !== null && r.text === reader.readCovenant(v11.compileCovenant(src, { state }).script, names).text, `${id}: read back otherwise than 1.1 beta's: ${r.text ?? r.why}`)
  if (!r.text) continue
  let again
  try { again = compileCovenant(r.text, { state }).script } catch (e) { check(false, `${id}: its reading does not compile: ${e.message}`); continue }
  check(same([...again], [...bytes]), `${id}: its reading compiles to other bytes`)
}

// the words 1.2 beta adds do what they say, run in the SV interpreter: each leaves 1 on top
const WORDS = [
  ['VERIFY SAMEBYTES(SUBSTR(x, 1, 3), &H626364)\nok = 1', [[...Buffer.from('abcdef')]]],
  ['VERIFY SAMEBYTES(LEFT(x, 2), &H6162)\nVERIFY SAMEBYTES(RIGHT(x, 2), &H6566)\nok = 1', [[...Buffer.from('abcdef')]]],
  ['VERIFY LSHIFTNUM(x, 2) = 12\nVERIFY RSHIFTNUM(0 - 5, 1) = 0 - 2\nok = 1', [3]],
  ['t = PICK(1)\nVERIFY t = 5\nok = 1', [5, 6]],
  ['t = DEPTH\nVERIFY t = 2\nok = 1', [5, 6]],
  ['VERIFY x * 2 = 14\nVERIFY x / 2 = 3\nVERIFY x + 1 = 8\nVERIFY x - 1 = 6\nok = 1', [7]],
  ['ok = 0\nIF NOT(x = 1) THEN\n  ok = 1\nEND IF', [7]],
]
{
  const r = runAll(WORDS.map(([src, inputs]) => hex([...inputs.flatMap((v) => [...push(v)]), ...toBytes(v12.compileBasic(src, { stack: inputs.map((_, k) => ['x', 'y', 'z'][k]) }).ops)])))
  WORDS.forEach(([src], k) => check(r[k].stack?.at(-1) === '01', `${JSON.stringify(src.slice(0, 40))}: ${r[k].error ?? 'leaves ' + JSON.stringify(r[k].stack)}`))
}
// the words read back as they are written, and compile again to the same bytes
for (const src of ['t = CHECKMULTISIG(s1, s2 BY k1, k2, k3)', 'v = SAMEBYTES(VER, x)', 'CODESEPARATOR\nt = CHECKSIG(s1, k1)', 'v = SAMEBYTES(SUBSTR(x, 1, 2), LEFT(x, 2))']) {
  const stack = ['x', 's1', 's2', 'k1', 'k2', 'k3']
  const ops = v12.compileBasic(src, { stack }).ops
  const read = reader.unbasic(ops, { stack })
  const again = v12.compileBasic(read.lines.join('\n'), { stack }).ops
  check(same(hex(toBytes(again)), hex(toBytes(ops))), `${JSON.stringify(src)}: read back as ${JSON.stringify(read.lines)}, compiles otherwise`)
}
// the reader's pay-to-key-hash compiles to the script itself, with the two inputs kept
check(hex(toBytes(v12.compileBasic(reader.unbasic(reader.fromBytes(Buffer.from('76a914' + '11'.repeat(20) + '88ac', 'hex'))).lines.join('\n')).ops)).startsWith('76a914' + '11'.repeat(20) + '88'), 'pay-to-key-hash read back does not compile to DUP HASH160 … EQUALVERIFY')
// each word compiles to its own opcode
for (const [src, code] of [['v = SUBSTR(x, 1, 2)', 0xb3], ['v = LEFT(x, 2)', 0xb4], ['v = RIGHT(x, 2)', 0xb5], ['v = LSHIFTNUM(x, 2)', 0xb6],
  ['v = RSHIFTNUM(x, 2)', 0xb7], ['v = SAMEBYTES(VER, x)', 0x62], ['v = DEPTH', 0x74], ['v = PICK(2)', 0x79],
  ['v = CHECKMULTISIG(s1 BY k1, k2)', 0xae], ['CODESEPARATOR\nv = 1', 0xab]]) {
  const b = toBytes(v12.compileBasic(src, { stack: ['x', 's1', 'k1', 'k2'] }).ops)
  check(opcodes([...b]).includes(code), `${JSON.stringify(src)}: no opcode 0x${code.toString(16)} in ${hex(b)}`)
}
// OP and PUSH lines are written as they say; INPUT in a program checks a number's width, and keeps the order given
check(hex(toBytes(v12.compileBasic('OP DUP\nPUSH 5\nPUSH -1\nPUSH 17\nPUSH &H0102\nOP 2DUP', { stack: ['x'] }).ops)) === '76554f01110201026e', 'OP and PUSH lines are not written as they say')
{
  const INPUTS = [['INPUT a%2, b%2\nOP SUB', [3, 2], '01'], ['INPUT a%2, b%2\nOP SUB', [2, 3], '81'],
    ['INPUT a%1\nok = 1', [5], '01'], ['INPUT a%1\nok = 1', [300], 'fails']]
  const r = runAll(INPUTS.map(([src, inputs]) => hex([...inputs.flatMap((v) => [...push(v)]), ...toBytes(v12.compileBasic(src).ops)])))
  INPUTS.forEach(([src, inputs, want], k) => check((r[k].error !== undefined ? 'fails' : r[k].stack.at(-1)) === want, `${JSON.stringify(src)} on ${inputs}: ${r[k].error ?? JSON.stringify(r[k].stack)}, wanted ${want}`))
}
// what 1.2 beta refuses: a NOP, a push by OP, BASIC after an OP line, an opcode BSV does not have, an INPUT named twice
for (const [src, why] of [['OP NOP1', 'relay policy refuses'], ['OP CHECKSEQUENCEVERIFY', 'relay policy refuses'], ['OP PUSHDATA1', 'PUSH and its value'],
  ['OP ROLL\nx = 1', 'only OP and PUSH lines may follow'], ['OP REVERSEBYTES', 'no opcode BSV runs'], ['INPUT a%2, a%2\nok = 1', 'an INPUT named twice']]) {
  let err
  try { v12.compileBasic(src, { stack: [] }) } catch (e) { err = e.message }
  check(err?.includes(why), `${JSON.stringify(src)}: ${err ?? 'compiled'}`)
}
check(nopsWritten === 0, `${nopsWritten} compiled scripts hold a NOP`)

for (const b of bad.slice(0, 20)) console.log('  ✗ ' + b)
if (bad.length > 20) console.log(`  … ${bad.length - 20} more`)
console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [basic-sv 1.2 beta against 1.1 beta: ${compiled} programs, ` +
  `${before} bytes in 1.1 beta and ${after} in 1.2 beta (${Math.round(100 * (before - after) / before)}% fewer), each run the same on ` +
  `${runs.length} sets of inputs (to the end: ${ranToEnd.plain} of ${runsOf.plain} plain, ${ranToEnd.dim} of ${runsOf.dim} DIM), ` +
  `${refusedSame} refused by both, read as 1.1 beta's are (${shiftLines} lines with a shift for a MUL or DIV); ` +
  `the covenant: ${accepted} spends accepted and ` +
  `${refused} refused, as they should be, ${size11} bytes in 1.1 beta, ${size12} in 1.2 beta; ${sigSpends} CHECKMULTISIG and ` +
  `CODESEPARATOR spends judged as they should be]`)
process.exitCode = fail === 0 ? 0 : 1
