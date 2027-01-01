<?php
// © 2027 sun-dive. Business Source License 1.1 - see LICENSE.
//
// ── jetForth 4: THE WORDS AND THEIR BYTES ────────────────────────────────────────────────────────────────────────────
// 0x01 to 0x4b push that many bytes. 0x4c to 0xaf are Bitcoin 0.1.3's own numbers, under the names a jetForth script is
// written with; 0xb0 to 0xd3 are jetmora's. The numbers are settled: a new word takes a free byte, and none is moved.
// 0xd4 to 0xef are free. 0xf0 to 0xfc each open a bank of stdForth's words, a second byte naming the word.
// This table is jetForth 4's alone: no other instruction set requires it. tools/ops-jf4.mjs is the same table in
// JavaScript.
declare(strict_types=1);

const JF4_WORD = [
  'PUSHDATA1'=>0x4c, 'PUSHDATA2'=>0x4d, 'PUSHDATA4'=>0x4e, 'RESERVED'=>0x50,
  'NOP'=>0x61, 'VER'=>0x62, 'IF'=>0x63, 'NOTIF'=>0x64, 'VERIF'=>0x65, 'VERNOTIF'=>0x66, 'ELSE'=>0x67, 'ENDIF'=>0x68,
  'VERIFY'=>0x69, 'RETURN'=>0x6a,
  '>R'=>0x6b, 'R>'=>0x6c, '2DROP'=>0x6d, '2DUP'=>0x6e, '3DUP'=>0x6f, '2OVER'=>0x70, '2ROT'=>0x71, '2SWAP'=>0x72,
  '?DUP'=>0x73, 'DEPTH'=>0x74, 'DROP'=>0x75, 'DUP'=>0x76, 'NIP'=>0x77, 'OVER'=>0x78, 'PICK'=>0x79, 'ROLL'=>0x7a,
  'ROT'=>0x7b, 'SWAP'=>0x7c, 'TUCK'=>0x7d,
  'CAT'=>0x7e, 'SUBSTR'=>0x7f, 'LEFT'=>0x80, 'RIGHT'=>0x81, 'SIZE'=>0x82,
  'INVERT'=>0x83, 'AND'=>0x84, 'OR'=>0x85, 'XOR'=>0x86, 'EQUAL'=>0x87, 'EQUALVERIFY'=>0x88, 'RESERVED1'=>0x89,
  'RESERVED2'=>0x8a,
  '1+'=>0x8b, '1-'=>0x8c, '2*'=>0x8d, '2/'=>0x8e, 'NEGATE'=>0x8f, 'ABS'=>0x90, '0='=>0x91, '0<>'=>0x92,
  '+'=>0x93, '-'=>0x94, '*'=>0x95, '/'=>0x96, 'MOD'=>0x97, 'LSHIFT'=>0x98, 'RSHIFT'=>0x99, 'BOOLAND'=>0x9a,
  'BOOLOR'=>0x9b, '='=>0x9c, 'NUMEQUALVERIFY'=>0x9d, '<>'=>0x9e, '<'=>0x9f, '>'=>0xa0, '<='=>0xa1, '>='=>0xa2,
  'MIN'=>0xa3, 'MAX'=>0xa4, 'WITHIN'=>0xa5,
  'RIPEMD160'=>0xa6, 'SHA1'=>0xa7, 'SHA256'=>0xa8, 'HASH160'=>0xa9, 'HASH256'=>0xaa,
  'CODESEPARATOR'=>0xab, 'CHECKSIG'=>0xac, 'CHECKSIGVERIFY'=>0xad, 'CHECKMULTISIG'=>0xae, 'CHECKMULTISIGVERIFY'=>0xaf,
  'SPLIT'=>0xb0, 'NUM2BIN'=>0xb1, 'BIN2NUM'=>0xb2,
  'DO'=>0xb3, '?DO'=>0xb4, 'LOOP'=>0xb5, '+LOOP'=>0xb6, 'I'=>0xb7, 'J'=>0xb8, 'LEAVE'=>0xb9, 'UNLOOP'=>0xba,
  'CALL'=>0xbb, 'EXIT'=>0xbc, 'INVOKE'=>0xbd,
  'R@'=>0xbe, '2>R'=>0xbf, '2R>'=>0xc0, '2R@'=>0xc1, '0<'=>0xc2, '0>'=>0xc3, '/MOD'=>0xc4, 'LSHIFTBITS'=>0xc5,
  'RSHIFTBITS'=>0xc6, 'ABORT'=>0xc7, 'ABORT"'=>0xc8,
  'LOCKTIME'=>0xc9, 'NSEQUENCE'=>0xca, 'TXVALUE'=>0xcb, 'OUTPOINT'=>0xcc, 'OUTPUTS-HASH'=>0xcd, 'PREVOUTS-HASH'=>0xce,
  'SEQUENCES-HASH'=>0xcf, 'SCRIPTCODE'=>0xd0, 'PREIMAGE'=>0xd1,
  'ED25519-CHECKSIG'=>0xd2, 'ED25519-CHECKSIGVERIFY'=>0xd3,
];

/** What a script calls a byte: its word, the number it pushes, or the byte itself where jetForth 4 has no word for it. */
function jf4_name(int $op): string
{
  static $name = null;
  $name ??= array_flip(JF4_WORD);
  if (isset($name[$op])) return $name[$op];
  if ($op === 0x00) return '0';
  if ($op === 0x4f) return '-1';
  if ($op >= 0x51 && $op <= 0x60) return (string)($op - 0x50);
  if ($op <= 0x4b) return "a push of $op byte" . ($op === 1 ? '' : 's');
  return sprintf('0x%02x', $op);
}
