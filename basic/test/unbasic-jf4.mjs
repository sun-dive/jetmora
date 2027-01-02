// © 2027 sun-dive. Apache License 2.0 - see LICENSE.
// The decompiler unbasic-jf4.mjs, held to the scripts it reads: what it says of one compiles to that script, every byte.
//   node basic/test/unbasic-jf4.mjs [covenants=4000] [seed=20270101]
//
//   as written           programs that come back line for line as they went in, given the names they had
//   the hard ones        programs and covenants whose silent lines took the most finding, by seed and number
//   at random            covenants nobody wrote (random-jf4.mjs), each read as a covenant, and a quarter as many programs
//   by another hand      scripts no compiler wrote: words at random, and bytes at random. Whatever is said of them holds
//   refusals             what the decompiler will not read, and how it says so
// Each part is a process of its own. What is read is compiled again here, and never taken on the decompiler's word.
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { compileBasic, compileCovenant, DECLARATION } from '../basic-jf4.mjs'
import { unbasic, listing, UNBASIC_JF4_VERSION } from '../unbasic-jf4.mjs'
import { JF4 } from '../../tools/ops-jf4.mjs'
import { makePrograms, hex } from './random-jf4.mjs'

const N = Number(process.argv[2] ?? 4000), SEED = Number(process.argv[3] ?? 20270101), PART = process.argv[4]
let pass = 0, fail = 0
const shown = new Map()
/** A check: a group of them shows its first five failures. */
const check = (ok, what, group = what) => {
  if (ok) { pass++; return true }
  fail++
  shown.set(group, (shown.get(group) ?? 0) + 1)
  if (shown.get(group) <= 5) console.log(`  ✗ ${what}`)
  return false
}
const line = (what) => console.log(`  ${what}`)
const tally = (list) => Object.entries(list.reduce((t, k) => ({ ...t, [k]: (t[k] ?? 0) + 1 }), {})).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${n} ${k}`).join(', ')

/** What a reading's text compiles to, in hex; or why it does not. */
function compiled(r) {
  try { return hex((r.kind === 'covenant' ? compileCovenant(r.text, { state: r.state }) : compileBasic(r.text, r.leave ? { leave: r.leave } : {})).script) } catch (e) { return e.message }
}
/** A script read, and what the text says compiled again: the reading, or null where there is none. */
function reading(script, what, group, names) {
  let r
  try { r = unbasic(script, names) } catch (e) { check(false, `${what}: ${e.message}`, group); return null }
  check((compiled(r) === hex(script)) === r.same, `${what}: same is ${r.same}, and the text ${compiled(r).slice(0, 120)}`, group)
  return r
}
/** One that a compiler wrote: read as what it is, with nothing left to say of it. */
function readAs(kind, script, what, group, names) {
  const r = reading(script, what, group, names)
  if (r) check(r.same && r.kind === kind && !r.notes.length, `${what}: read as a ${r.kind}, ${r.same ? 'the same' : 'not the same'}${r.notes.map((n) => `, ${n}`).join('')}`, group)
  return r
}

const PARTS = {
  // ── AS WRITTEN ─────────────────────────────────────────────────────────────────────────────────────────────────────
  written() {
    const { bytes } = makePrograms(SEED), key = bytes(32), other = bytes(32), KEY = `&H02${hex(bytes(32))}`
    const list = [
      ['DIM owner$32\nSIGNED BY owner\nOUTPUT 0 = THIS TICKED\n', { owner: key }],
      ['DIM owner$32, details$32\nINPUT packed$\nSIGNED BY owner\nVERIFY SIZE(packed) <= 1687\nOUTPUT 0 = THIS TICKED WITH details = SHA256(packed)\n', { owner: key, details: other }],
      ['DIM root$32, owner$32\nINPUT leaf$32, path$640, at%3\nSIGNED BY owner\nFOR i = 0 TO 19\n  t1 = SUBSTR(path, 32 * i, 32)\n  IF MOD(at / 2 ^ i, 2) THEN leaf = HASH256(CAT(t1, leaf)) ELSE leaf = HASH256(CAT(leaf, t1))\nNEXT\nVERIFY SAMEBYTES(leaf, root)\nOUTPUT 0 = THIS TICKED\n', { root: key, owner: other }],
      ['DIM price%8, seller$32, sold%1\nINPUT buyer$32\nVERIFY sold = 0\nSIGNED BY seller\nIF price > 1000 THEN\n  OUTPUT 0 = THIS TICKED WITH seller = buyer, sold = 1\nELSE\n  OUTPUT 0 = THIS TICKED WITH price = price * 2\nEND IF\n', { price: 5000n, seller: key, sold: 0n }],
      ['DIM owner$32, count%4\nSIGNED BY owner\nNOT BEFORE 100\nOUTPUT 0 = THIS WITH count = count + 1\nOUTPUT 1 = THIS HOLDING 546\n', { owner: key, count: 3n }],
      ['DIM a%4, b%4\nINPUT x%4\nIF x < 10 THEN\n  OUTPUT 0 = THIS TICKED WITH a = a + x\nELSE IF x < 20 THEN\n  OUTPUT 0 = THIS TICKED WITH b = b - x\nELSE\n  OUTPUT 0 = THIS TICKED\nEND IF\n', { a: 1n, b: -2n }],
      ['DIM key$32, other$32\nINPUT which%1\nIF which THEN SIGNED BY key ELSE SIGNED BY other\nOUTPUT 0 = THIS TICKED\n', { key, other }],
      ['DIM owner$32, sum%8\nINPUT n%2\nSIGNED BY owner\nFOR i = 1 TO 5\n  sum = sum + i * n\nNEXT\nOUTPUT 0 = THIS TICKED WITH sum = sum\n', { owner: key, sum: 0n }],
      ['DIM owner$32\nINPUT who$32, sig$\nVERIFY ED25519SIG(sig, who, HASH256(CAT(TXID, owner)))\nOUTPUT 0 = THIS TICKED WITH owner = who\n', { owner: key }],
      ['INPUT x%4, y%4\nVERIFY x + y * 3 - 4 = 10 AND x <> y\n'],
      ['INPUT p$\nt1, t2 = SPLIT(p, 4)\nVERIFY SAMEBYTES(SHA256(t1), t2)\n'],
      ['INPUT n%1\nt1 = 1\nFOR i = 1 TO 10\n  IF i <= n THEN t1 = t1 * i\nNEXT\nVERIFY t1 > 100\n'],
      ['INPUT x%4\nVERIFY FMUL(x, 2 ^ 31) = FDIV(x, 3)\n'],
      [`INPUT p$, k$33\nVERIFY CHECKMULTISIG(p BY k, ${KEY})\n`],
      ['INPUT a%2, b%2\nt1 = MAX(a, b)\nVERIFY WITHIN(t1, MIN(a, b), 100)\nVERIFY t1 * t1 = 81\n'],
      ['FOR i = 10 TO 1 STEP -3\n  VERIFY i > 0\nNEXT\n'],
      ['INPUT d$\nFOR i = 0 TO 3\n  FOR j = 0 TO 3\n    VERIFY SUBSTR(d, 4 * i + j, 1) <> 0\n  NEXT\nNEXT\n'],
      [`INPUT x%1\nIF x = 1 OR x = 2 THEN\n  t1 = &H${hex(bytes(20))}\nELSE\n  t1 = &H${hex(bytes(20))}\nEND IF\nVERIFY SAMEBYTES(HASH160(PREIMAGE), t1)\n`],
      ['CODESEPARATOR\nVERIFY TXVALUE >= 546\nVERIFY NSEQUENCE <= 7\nVERIFY SAMEBYTES(OUTPUTS_HASH, PREVOUTS_HASH)\n'],
      ['INPUT a$, b$\nVERIFY SAMEBYTES(BITAND(a, b), BITOR(INVERT(a), BITXOR(a, b)))\n'],
      ['INPUT a%2, b%2\nt1 = a / 3\nt2 = b * b\n', null, ['t2', 't1']],
      ['DIM owner$32\nINPUT who$32, sig$\nVERIFY ED25519SIG(sig, who, CAT(\"a new owner for\", TXID))\nOUTPUT 0 = THIS TICKED WITH owner = who\n', { owner: key }],
      // four characters are text; three, a quote or what does not print are bytes; and a number is a number, whatever its bytes
      ['INPUT d$\nt1 = \"it\'s plain: 100%\"\nVERIFY SAMEBYTES(LEFT(d, SIZE(t1)), t1)\nVERIFY SAMEBYTES(d, \"foen\")\n'],
      ['INPUT d$\nVERIFY SAMEBYTES(d, &H666f65)\nVERIFY SAMEBYTES(d, &H666f656e22)\nVERIFY SAMEBYTES(d, &H666f656e0a)\nVERIFY SAMEBYTES(d, &H666f656e7f)\n'],
      ['INPUT x%4\nVERIFY x = 1852141414\n'],
      ['INPUT x%4\nVERIFY x > 3\nOP ?DUP\nPUSH 5\nPUSH &H0011223344\nOP CALL 9\nOP RETURN\nOP EXIT\n'],
    ]
    const namesIn = (src, word) => [...src.matchAll(new RegExp(`^${word} (.*)`, 'gm'))].flatMap((m) => m[1].split(', ').map((x) => x.replace(/[$%].*/, '')))
    for (const [body, state, leave] of list) {
      const src = `VERSION JF 4\n${body}`, { script } = state ? compileCovenant(src, { state }) : compileBasic(src, leave ? { leave } : {})
      const r = reading(script, src, 'as written', { fields: namesIn(src, 'DIM'), inputs: namesIn(src, 'INPUT') })
      check(r?.text === src && r.same && r.kind === (state ? 'covenant' : 'program'), `came back another:\n${src}→\n${r?.text}`, 'as written')
      if (state) check(Object.entries(state).every(([name, v]) => typeof v === 'bigint' ? r.state[name] === v : hex(r.state[name]) === hex(v)), `its fields are ${Object.keys(r.state)}`, 'state')
      if (leave) check(`${r.leave}` === `${leave}`, `leaves ${leave}: ${r.leave}`)
    }
    const { script } = compileCovenant(`VERSION JF 4\n${list[1][0]}`, { state: list[1][1] })
    check(unbasic(script).text === `VERSION JF 4\n${list[1][0]}`.replaceAll('owner', 'f1').replaceAll('details', 'f2').replaceAll('packed', 'in1'), 'the names it makes up')
    check(unbasic(script, { fields: ['key'] }).text.startsWith('VERSION JF 4\nDIM key$32, f2$32\nINPUT in1$\n'), 'names given for some')
    line(`as written: ${list.length} programs, line for line`)

    // ── REFUSALS ─────────────────────────────────────────────────────────────────────────────────────────────────────
    const cases = [
      ['another version', 'does not start with VER JF 4', () => unbasic([0x62, 4, 0, 0x4a, 0x47])], ['nothing', 'does not start with VER JF 4', () => unbasic([])],
      ['a name twice', 'a is named twice', () => unbasic(script, { fields: ['a', 'a'] })], ['a word for a name', 'TXVALUE is a word', () => unbasic(script, { fields: ['TXVALUE'] })],
      ['no name at all', 'BASIC: ', () => unbasic(script, { inputs: ['a b'] })],
    ]
    for (const [what, want, run] of cases) { let said = null; try { run() } catch (e) { said = e.message } check(said?.includes(want), `${what}: expected "${want}", got ${said}`) }
    check(listing([0x62, 4, 0, 0x4a, 0x46, 0x00, 0x53, 0xb3, 0x52, 0x76, 0xb5, 0x02, 1]) === 'VERSION JF 4\nPUSH 0\nPUSH 3\nOP DO 2\nOP DUP\nOP LOOP\nREM from byte 11 on, no word is whole\n', 'a listing')
    line(`refusals: ${cases.length}`)
  },

  // ── THE HARD ONES ──────────────────────────────────────────────────────────────────────────────────────────────────
  // [seed, number, the bytes of the script]: the same programs as long as random-jf4.mjs makes the same ones
  hard() {
    const HARD = {
      covenant: [
        [1, 132, 399], [4, 605, 742], [4, 606, 734], [5, 407, 164], [8, 299, 671], [9, 417, 626], [14, 223, 148], [15, 602, 271], [15, 735, 424], [16, 861, 389], [17, 72, 585],
        [17, 339, 139], [17, 688, 194], [18, 91, 160], [19, 84, 123], [19, 889, 415], [20, 26, 196], [20, 693, 414], [21, 640, 367], [24, 462, 280], [26, 62, 335], [28, 593, 294],
        [31, 999, 170], [32, 59, 304], [33, 539, 304], [33, 862, 357], [38, 516, 574], [40, 885, 774], [41, 198, 160], [41, 764, 288], [42, 132, 417], [42, 736, 489],
        [44, 424, 210], [44, 495, 322], [45, 482, 382], [46, 320, 579], [51, 193, 123], [53, 318, 565], [54, 308, 494], [59, 228, 177], [60, 382, 369], [65, 438, 440],
        [71, 802, 386], [94, 708, 176], [109, 396, 109], [147, 336, 405], [150, 659, 122], [160, 781, 257], [164, 999, 512], [166, 865, 370], [177, 183, 175], [181, 557, 479],
        [184, 290, 391], [186, 89, 257], [191, 114, 285], [240, 742, 262], [241, 972, 518], [266, 858, 679], [282, 261, 424], [295, 932, 752],
      ],
      program: [
        [1, 241, 767], [1, 260, 514], [1, 287, 398], [1, 709, 496], [1, 801, 278], [2, 196, 317], [2, 243, 819], [2, 441, 281], [2, 492, 570], [2, 500, 837], [2, 713, 1232],
        [2, 720, 483], [2, 795, 431], [4, 93, 1082], [4, 174, 482], [4, 278, 578], [4, 382, 486], [4, 384, 553], [4, 437, 619], [4, 717, 599], [8, 227, 528], [9, 12, 82],
        [9, 494, 294], [12, 375, 529], [15, 25, 1050], [16, 667, 302], [19, 468, 613], [22, 141, 354], [31, 635, 506], [42, 971, 328], [54, 403, 98], [60, 488, 265],
        [63, 294, 318], [74, 997, 739], [78, 237, 312], [86, 482, 219], [104, 721, 263], [125, 109, 197], [136, 362, 166], [140, 981, 553], [141, 317, 228], [157, 8, 329],
      ],
    }, UNREAD = [[125, 109]]
    for (const kind of ['covenant', 'program']) for (const [seed, k, size] of HARD[kind]) {
      const g = makePrograms(seed), what = `${kind} ${seed} ${k}`
      let p
      for (let j = 0; j <= k; j++) p = g[kind]()
      const { script } = kind === 'covenant' ? compileCovenant(p.src, p.env) : compileBasic(p.src, p.env)
      if (!check(script.length === size, `${what}: ${script.length} bytes, and was ${size}: it is another program now`, 'size')) continue
      const unread = UNREAD.some(([s, n]) => kind === 'program' && s === seed && n === k)
      if (!unread) { readAs(kind, script, what, 'hard'); continue }
      const r = reading(script, what, 'hard')
      check(r?.same && r.text === listing(script) && r.notes.join() === 'no BASIC was found that makes these bytes', `${what}: its words, and why`)
    }
    line(`the hard ones: ${HARD.covenant.length} covenants and ${HARD.program.length} programs, ${UNREAD.length} of them given as their words`)
  },

  // ── AT RANDOM ──────────────────────────────────────────────────────────────────────────────────────────────────────
  covenants() {
    const g = makePrograms(SEED)
    let size = 0
    for (let k = 0; k < N; k++) {
      const p = g.covenant(), c = compileCovenant(p.src, p.env), r = readAs('covenant', c.script, `covenant ${k}`, 'covenants')
      size += c.script.length
      if (r?.state) check(c.layout.every((f) => r.text.includes(`f${c.layout.indexOf(f) + 1}$${f.width}`) || r.text.includes(`f${c.layout.indexOf(f) + 1}%${f.width}`)), `covenant ${k}: its fields`, 'fields')
    }
    line(`at random: ${N} covenants, ${size} bytes`)
  },
  programs() {
    const g = makePrograms(SEED + 1), notes = []
    let size = 0
    for (let k = 0; k < N / 4; k++) {
      const p = g.program(), c = compileBasic(p.src, p.env), r = reading(c.script, `program ${k}`, 'programs')
      size += c.script.length
      check(r?.same && r.kind === 'program', `program ${k}: not the same`, 'programs')
      notes.push(...r?.notes ?? [])
    }
    // one in some thousands is given as its words: lines that do nothing, in a place nothing shows
    check(notes.length <= 1 + N / 4000, `programs given as their words: ${tally(notes)}`)
    line(`at random: ${N / 4} programs, ${size} bytes, ${notes.length} given as their words`)
  },

  // ── BY ANOTHER HAND ────────────────────────────────────────────────────────────────────────────────────────────────
  others() {
    const { int, pick, chance, bytes } = makePrograms(SEED + 2), ALL = Object.values(JF4), said = []
    const num = () => int(0, 9) ? [0x50 + int(1, 16)] : [[0x00], [0x4f], [1, int(17, 127)], [2, int(0, 255), int(1, 127)]][int(0, 3)]
    const BASIC = ['DUP', 'OVER', 'SWAP', 'ROT', 'TUCK', '2DUP', '2SWAP', '2OVER', '3DUP', 'DROP', 'NIP', '1+', '1-', 'ABS', '0=', '+', '-', '*', 'MIN', 'MAX', '=', '<', 'CAT', 'EQUAL', 'SHA256', 'SIZE', 'VERIFY', 'TXVALUE', 'PREIMAGE', 'BIN2NUM', '2DROP'].map((w) => [JF4[w]])
    const PHRASES = [[0x51, JF4.PICK], [0x52, JF4.PICK], [0x52, JF4.ROLL], [0x53, JF4.ROLL], [JF4.SIZE, JF4.NIP], [0x53, JF4.LEFT], [0x52, JF4.SPLIT], [0x58, JF4.NUM2BIN]]
    const OTHER = [[JF4['?DUP']], [JF4['>R']], [JF4['R>']], [JF4.DEPTH, JF4.PICK], [JF4.NOP], [JF4.RETURN], [JF4['/MOD']], [JF4['?DO'], 0x53], [JF4.CALL, 0x59], [JF4.LEAVE], [0xd4], [0x01, 0x05], [JF4['ABORT"'], 0x02, 0x68, 0x69]]
    /** Words, IFs and loops, each closed; `odd`: how often one that BASIC has no word for. */
    const words = (n, odd, deep = 0) => {
      const s = []
      for (let k = 0; k < n; k++) {
        if (chance(0.25)) s.push(...num())
        else if (deep < 2 && chance(0.1)) s.push(pick([JF4.IF, JF4.NOTIF]), ...words(int(0, 6), odd, deep + 1), ...(chance(0.5) ? [JF4.ELSE, ...words(int(0, 6), odd, deep + 1)] : []), JF4.ENDIF)
        else if (deep < 2 && chance(0.06)) s.push(JF4.DO, 0x50 + int(1, 9), ...words(int(1, 6), odd, deep + 1), JF4.LOOP)
        else s.push(...pick(chance(odd) ? OTHER : chance(0.2) ? PHRASES : BASIC))
      }
      return s
    }
    const scripts = [
      ...Array.from({ length: N / 4 }, () => words(int(1, 24), 0)), ...Array.from({ length: N / 4 }, () => words(int(1, 30), 0.03)),
      ...Array.from({ length: N / 2 }, () => Array.from({ length: int(0, 30) }, () => chance(0.5) ? pick(ALL) : chance(0.5) ? int(0x51, 0x60) : int(0, 255))), ...Array.from({ length: 50 }, () => bytes(int(0, 300))),
    ]
    let basic = 0
    for (const [k, s] of scripts.entries()) {
      const r = reading([...DECLARATION, ...s], `script ${k}: ${hex(s).slice(0, 80)}`, 'others')
      if (!r) continue
      check(r.notes.length || (r.same && !/\n(OP|PUSH|REM) /.test(r.text)), `script ${k}: words as they are, or not the same, and not why`, 'others')
      if (/\n(?!OP |PUSH |INPUT |REM )./.test(r.text)) basic++
      said.push(r.same ? 'the same' : 'its words, which BASIC cannot write')
    }
    line(`by another hand: ${scripts.length} scripts, ${basic} with BASIC in them; ${tally(said)}`)
  },
}

if (PART) {
  PARTS[PART]()
  console.log(`\u0000${pass} ${fail}`)
} else {
  check(UNBASIC_JF4_VERSION === '0.2', 'the version')
  await Promise.all(Object.keys(PARTS).map((part) => new Promise((done) => {
    const child = spawn(process.execPath, [fileURLToPath(import.meta.url), N, SEED, part], { stdio: ['ignore', 'pipe', 'inherit'] })
    let out = ''
    child.stdout.on('data', (d) => { out += d })
    child.on('close', () => {
      const [text, counts] = out.split('\u0000')
      process.stdout.write(text)
      if (!check(!!counts, `${part}: it stopped before its end`)) return done()
      const [p, f] = counts.split(' ').map(Number)
      pass += p; fail += f
      done()
    })
  })))
  console.log(`\n${fail === 0 ? '✅' : '⚠'}  ${pass} passed, ${fail} failed   [jetForth 4 read back as BASIC]`)
  process.exit(fail === 0 ? 0 : 1)
}
