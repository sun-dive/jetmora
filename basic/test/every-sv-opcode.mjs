// © 2026 sun-dive — Apache License 2.0.
// Every opcode BSV runs, in all three: the SV interpreter runs it (server/interpreter-sv.php), the 1.2 beta decompiler
// reads it by its name (basic/unbasic-sv-1.2-beta.mjs), and the 1.2 beta compiler has it for a program to use
// (basic/basic-sv-1.2-beta.mjs), as an OP line at least. One missing from any of them fails this test, and so does a
// byte that is no opcode taken for one. The list is the node's own, src/script/opcodes.h; given that file, and the
// node's src/script/interpreter.cpp, the test checks its list and what the node does with each against them.
//   node basic/test/every-sv-opcode.mjs [opcodes.h [interpreter.cpp]]
import fs from 'node:fs'
import { execFileSync } from 'node:child_process'
import * as reader from '../unbasic-sv-1.2-beta.mjs'
import * as compiler from '../basic-sv-1.2-beta.mjs'

const INTERPRETER = new URL('../../server/interpreter-sv.php', import.meta.url).pathname
let pass = 0, fail = 0
const bad = []
const check = (ok, what) => { if (ok) pass++; else { fail++; bad.push(what) } }
const hex = (b) => Buffer.from(b).toString('hex')
const x2 = (c) => c.toString(16).padStart(2, '0')

// The node's src/script/opcodes.h (bitcoin-sv 6504a3a): every opcode, OP_0 then 0x4c to 0xb9, in its numbering
const LIST = [
  '0', 'PUSHDATA1', 'PUSHDATA2', 'PUSHDATA4', '1NEGATE', 'RESERVED', '1', '2', '3', '4', '5', '6', '7', '8', '9',
  '10', '11', '12', '13', '14', '15', '16', 'NOP', 'VER', 'IF', 'NOTIF', 'VERIF', 'VERNOTIF', 'ELSE', 'ENDIF',
  'VERIFY', 'RETURN', 'TOALTSTACK', 'FROMALTSTACK', '2DROP', '2DUP', '3DUP', '2OVER', '2ROT', '2SWAP', 'IFDUP',
  'DEPTH', 'DROP', 'DUP', 'NIP', 'OVER', 'PICK', 'ROLL', 'ROT', 'SWAP', 'TUCK', 'CAT', 'SPLIT', 'NUM2BIN',
  'BIN2NUM', 'SIZE', 'INVERT', 'AND', 'OR', 'XOR', 'EQUAL', 'EQUALVERIFY', 'RESERVED1', 'RESERVED2', '1ADD', '1SUB',
  '2MUL', '2DIV', 'NEGATE', 'ABS', 'NOT', '0NOTEQUAL', 'ADD', 'SUB', 'MUL', 'DIV', 'MOD', 'LSHIFT', 'RSHIFT',
  'BOOLAND', 'BOOLOR', 'NUMEQUAL', 'NUMEQUALVERIFY', 'NUMNOTEQUAL', 'LESSTHAN', 'GREATERTHAN', 'LESSTHANOREQUAL',
  'GREATERTHANOREQUAL', 'MIN', 'MAX', 'WITHIN', 'RIPEMD160', 'SHA1', 'SHA256', 'HASH160', 'HASH256',
  'CODESEPARATOR', 'CHECKSIG', 'CHECKSIGVERIFY', 'CHECKMULTISIG', 'CHECKMULTISIGVERIFY', 'NOP1',
  'CHECKLOCKTIMEVERIFY', 'CHECKSEQUENCEVERIFY', 'SUBSTR', 'LEFT', 'RIGHT', 'LSHIFTNUM', 'RSHIFTNUM', 'NOP9',
  'NOP10',
]
const NODE = new Map([[0x00, LIST[0]], ...LIST.slice(1).map((n, i) => [0x4c + i, n])])
// what the node does with each in a script it runs: a push; no case for it in interpreter.cpp, so the script fails
// there; valid by consensus, but relay policy refuses the script (DISCOURAGE_UPGRADABLE_NOPS); or it runs it
const PUSHES = new Set(['0', 'PUSHDATA1', 'PUSHDATA2', 'PUSHDATA4', '1NEGATE', ...Array.from({ length: 16 }, (_, k) => String(k + 1))])
const FAILS = new Set(['RESERVED', 'RESERVED1', 'RESERVED2'])
const POLICY = new Set(['NOP1', 'CHECKLOCKTIMEVERIFY', 'CHECKSEQUENCEVERIFY', 'NOP9', 'NOP10'])
const kind = (code) => {
  const n = NODE.get(code)
  if (n === undefined) return code >= 0x01 && code <= 0x4b ? 'push' : 'none'
  return PUSHES.has(n) ? 'push' : FAILS.has(n) ? 'fails' : POLICY.has(n) ? 'policy' : 'runs'
}

check(LIST.length === 111 && NODE.size === 111 && NODE.has(0x00) && NODE.has(0x4c) && NODE.has(0xb9), 'the list is not the node\'s 111')
const [opcodesH, interpreterCpp] = process.argv.slice(2)
if (opcodesH) {
  const h = fs.readFileSync(opcodesH, 'utf8')
  const theirs = [...h.slice(0, h.indexOf('FIRST_UNDEFINED_OP_VALUE')).matchAll(/OP_([A-Z0-9_]+) = 0x([0-9a-f]+),/g)]
    .map((m) => `${parseInt(m[2], 16)}:${m[1]}`)
  check(theirs.join(' ') === [...NODE].map(([c, n]) => `${c}:${n}`).join(' '), `${opcodesH}: its list is not this test's`)
}
if (interpreterCpp) {
  const cpp = fs.readFileSync(interpreterCpp, 'utf8').replace(/\/\/.*$/gm, '')
  const cased = new Set([...cpp.matchAll(/case\s+OP_([A-Z0-9_]+)\s*:/g)].map((m) => m[1]))
  for (const n of LIST) {
    // OP_0 and the PUSHDATAs are pushes the node reads before its switch; every other has a case, but the three it fails
    const want = !(FAILS.has(n) || n === '0' || n.startsWith('PUSHDATA'))
    check(cased.has(n) === want, `${interpreterCpp}: OP_${n} ${want ? 'has no case' : 'has a case'}`)
  }
  check([...cased].every((n) => NODE.has([...NODE].find(([, m]) => m === n)?.[0])), `${interpreterCpp}: a case for an opcode not in the list`)
}

// a script for each byte: a push with its data; anything else after five pushes of 1, for what it takes
const FILL = Array(5).fill(0x51)
const scriptOf = (code) => {
  if (code >= 0x01 && code <= 0x4b) return [code, ...Array(code).fill(0xaa)]
  if (code === 0x4c) return [0x4c, 1, 0xaa]
  if (code === 0x4d) return [0x4d, 1, 0, 0xaa]
  if (code === 0x4e) return [0x4e, 1, 0, 0, 0, 0xaa]
  return kind(code) === 'push' ? [code] : [...FILL, code]
}
const pushed = (code) => (code === 0x00 ? '' : code === 0x4f ? '81' : code >= 0x51 && code <= 0x60 ? x2(code - 0x50)
  : code >= 0x01 && code <= 0x4b ? 'aa'.repeat(code) : 'aa')
const CODES = Array.from({ length: 256 }, (_, c) => c)

// ── the interpreter: its names, and what it does with each ─────────────────────────────────────────────────────
const ran = JSON.parse(execFileSync('php', ['-r', `require $argv[1]; $out = [];
  foreach (json_decode(stream_get_contents(STDIN), true) as $c) {
    $r = ['name' => sv_op_name($c[0])];
    try { $r['stack'] = array_map('bin2hex', (new InterpreterSV())->run(hex2bin($c[1]))); }
    catch (Throwable $e) { $r['error'] = $e->getMessage(); }
    $out[] = $r; }
  echo json_encode($out);`, INTERPRETER], { input: JSON.stringify(CODES.map((c) => [c, hex(scriptOf(c))])) }).toString())
const tally = { runs: 0, fails: 0, policy: 0, push: 0, none: 0 }
for (const c of CODES) {
  const r = ran[c], k = kind(c), id = `0x${x2(c)}${NODE.has(c) ? ` ${NODE.get(c)}` : ''}`
  check(NODE.has(c) ? r.name === `OP_${NODE.get(c)}` : r.name.startsWith('OP_UNKNOWN'), `the interpreter: ${id} is named ${r.name}`)
  const badOpcode = /bad opcode/.test(r.error ?? ''), refused = /NOPx reserved for soft-fork upgrades/.test(r.error ?? '')
  const ok = k === 'push' ? r.error === undefined && r.stack.at(-1) === pushed(c)
    : k === 'runs' ? !badOpcode && !refused
    : k === 'policy' ? refused
    : badOpcode                                                                           // 'fails', and 'none'
  check(ok, `the interpreter: ${id} should ${k === 'push' ? 'push' : k === 'runs' ? 'run' : k === 'policy' ? 'be refused by relay policy' : 'fail'}: ${r.error ?? JSON.stringify(r.stack)}`)
  if (ok) tally[k]++
}

// ── the decompiler: its names, and each read by its name, never as a byte ─────────────────────────────────────
check(JSON.stringify(Object.entries(reader.NAMES).map(([c, n]) => [Number(c), n]).sort((a, b) => a[0] - b[0])) ===
  JSON.stringify([...NODE].map(([c, n]) => [c, `OP_${n}`])), 'the decompiler: its names are not the node\'s 111')
let readByName = 0
for (const c of CODES) {
  const id = `0x${x2(c)}${NODE.has(c) ? ` ${NODE.get(c)}` : ''}`
  let r
  try { r = reader.unbasic(reader.fromBytes(scriptOf(c)), { stack: ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'] }) }
  catch (e) { check(false, `the decompiler: ${id} stops it: ${e.message}`); continue }
  const text = [...r.lines, ...(r.warnings ?? [])].join('\n'), asByte = new RegExp(`0x${x2(c)}\\b`, 'i').test(text)
  const k = kind(c)
  if (k === 'none') {
    check(r.lines.includes(`OP 0x${x2(c)}`) && /is no opcode BSV runs/.test(text), `the decompiler: 0x${x2(c)}, no opcode, reads ${JSON.stringify(r.lines)}`)
    continue
  }
  const named = k === 'policy' ? r.lines.includes(`OP ${NODE.get(c)}`) && /relay policy refuses/.test(text)
    : k === 'fails' ? r.lines.includes(`OP ${NODE.get(c)}`) && /fails there/.test(text)
    : true
  check(!asByte && named, `the decompiler: ${id} reads ${JSON.stringify(r.lines).slice(0, 80)} ${JSON.stringify(r.warnings ?? []).slice(0, 80)}`)
  if (!asByte && named && NODE.has(c)) readByName++
}

// ── the compiler: its table, and each written by an OP line ───────────────────────────────────────────────────
check(JSON.stringify(Object.entries(compiler.OP).sort((a, b) => a[1] - b[1])) === JSON.stringify([...NODE].map(([c, n]) => [`OP_${n}`, c])),
  'the compiler: its table is not the node\'s 111')
const written = { line: 0, policy: 0, push: 0 }
for (const [c, n] of NODE) {
  let b, err
  try { b = hex(compiler.toBytes(compiler.compileBasic(`OP ${n}`).ops)) } catch (e) { err = e.message }
  const ok = POLICY.has(n) ? /relay policy refuses/.test(err ?? '')
    : n.startsWith('PUSHDATA') ? /PUSH and its value/.test(err ?? '')
    : b === x2(c)
  check(ok, `the compiler: OP ${n} ${err ? `is refused: ${err}` : `writes ${b}`}`)
  if (ok) written[POLICY.has(n) ? 'policy' : n.startsWith('PUSHDATA') ? 'push' : 'line']++
}
for (const n of ['REVERSEBYTES', 'NOP2', 'NOP4', 'TRUE', 'FALSE', 'INVALIDOPCODE']) {
  let err
  try { compiler.compileBasic(`OP ${n}`) } catch (e) { err = e.message }
  check(/no opcode BSV runs has that name/.test(err ?? ''), `the compiler: OP ${n}, no name in the node's list, ${err ? `is refused: ${err}` : 'compiles'}`)
}

for (const b of bad.slice(0, 20)) console.log('  ✗ ' + b)
if (bad.length > 20) console.log(`  … ${bad.length - 20} more`)
console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [every BSV opcode: the node's ${NODE.size}` +
  `${opcodesH ? ', checked against its opcodes.h' : ''}${interpreterCpp ? ' and interpreter.cpp' : ''}; the interpreter runs ` +
  `${tally.runs}, pushes ${tally.push} (with the 75 direct pushes), fails ${tally.fails} as the node does, refuses the ${tally.policy} ` +
  `NOPs as relay policy does, and runs none of the ${tally.none} bytes past them; the decompiler reads ${readByName} by name; ` +
  `the compiler writes ${written.line} as OP lines, refuses the ${written.policy} NOPs, and has the ${written.push} PUSHDATAs written as PUSH]`)
process.exitCode = fail === 0 ? 0 : 1
