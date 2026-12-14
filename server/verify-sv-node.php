<?php
// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// Run the `SV` interpreter against the BSV node's own script tests (bitcoin-sv, src/test/data/script_tests.json).
// The file is the node's, under its own licence, and is not kept in this repository: give its path.
//
//   php server/verify-sv-node.php <script_tests.json> [sighash.json]
//
// Each test is a spend, judged as the node's tests build it: a crediting transaction whose one output holds the
// scriptPubKey, and a spending transaction whose one input runs the scriptSig. A test counts only when its rules are
// this interpreter's: a coin created after Chronicle, spent by a version 2 transaction, as relayed. So these are left
// out, and counted: a coin from before Genesis; a coin from before Chronicle where the scripts use an opcode Chronicle
// changed; a result only version 1's rules or relay policy give; a test of consensus alone that runs a NOP, which
// relay policy refuses. Every test that counts must agree: OK, or a failure.
declare(strict_types=1);
require_once __DIR__ . '/interpreter-sv.php';

$path = $argv[1] ?? '';
if ($path === '' || !is_file($path)) {
  echo "SKIPPED: give the path of the node's script_tests.json\n";
  exit(0);
}

/** The node's test notation: opcode names, numbers, 0x raw bytes, 'quoted' pushes. */
function node_script(string $text): string
{
  static $ops = null;
  if ($ops === null) {
    $ops = [];
    foreach (SV_OP as $name => $code) { $ops[$name] = $code; $ops[substr($name, 3)] = $code; }
    foreach (['NOP2' => 0xb1, 'NOP3' => 0xb2, 'NOP4' => 0xb3, 'NOP5' => 0xb4, 'NOP6' => 0xb5, 'NOP7' => 0xb6,
              'NOP8' => 0xb7] as $alias => $code) { $ops[$alias] = $code; $ops['OP_' . $alias] = $code; }
  }
  $out = '';
  foreach (preg_split('/\s+/', trim($text), -1, PREG_SPLIT_NO_EMPTY) as $w) {
    if (preg_match('/^-?\d+$/', $w)) {
      $n = SvNumber::fromDecimal($w);
      if (SvNumber::sign($n) === 0) $out .= "\x00";
      elseif (SvNumber::cmp($n, SvNumber::fromInt(-1)) === 0) $out .= "\x4f";
      elseif (SvNumber::cmp($n, SvNumber::fromInt(1)) >= 0 && SvNumber::cmp($n, SvNumber::fromInt(16)) <= 0) $out .= chr(0x50 + SvNumber::toInt($n));
      else $out .= node_push(SvNumber::toBytes($n));
    } elseif (str_starts_with($w, '0x')) {
      $h = substr($w, 2);
      if ($h === '' || strlen($h) % 2 || !ctype_xdigit($h)) throw new RuntimeException("bad hex: $w");
      $out .= hex2bin($h);
    } elseif (strlen($w) >= 2 && $w[0] === "'" && $w[strlen($w) - 1] === "'") {
      $out .= node_push(substr($w, 1, -1));
    } elseif (isset($ops[$w])) {
      $out .= chr($ops[$w]);
    } else {
      throw new RuntimeException("unknown word: $w");
    }
  }
  return $out;
}

function node_push(string $d): string
{
  $n = strlen($d);
  if ($n <= 75) return chr($n) . $d;
  if ($n <= 0xff) return "\x4c" . chr($n) . $d;
  if ($n <= 0xffff) return "\x4d" . pack('v', $n) . $d;
  return "\x4e" . pack('V', $n) . $d;
}

/** The opcodes a script runs, its pushes stepped over; a push running past the end ends the walk. */
function node_opcodes(string $s): array
{
  $ops = [];
  for ($i = 0, $n = strlen($s); $i < $n;) {
    $op = ord($s[$i++]);
    if ($op >= 1 && $op <= 0x4b) { $i += $op; continue; }
    if ($op >= 0x4c && $op <= 0x4e) {
      $w = $op === 0x4c ? 1 : ($op === 0x4d ? 2 : 4);
      if ($i + $w > $n) break;
      $len = 0;
      for ($k = 0; $k < $w; $k++) $len |= ord($s[$i + $k]) << (8 * $k);
      $i += $w + $len;
      continue;
    }
    $ops[] = $op;
  }
  return $ops;
}

/** The longest push in a script, in bytes. */
function node_longest_push(string $s): int
{
  $most = 0;
  for ($i = 0, $n = strlen($s); $i < $n;) {
    $op = ord($s[$i++]);
    $len = 0;
    if ($op >= 1 && $op <= 0x4b) $len = $op;
    elseif ($op >= 0x4c && $op <= 0x4e) {
      $w = $op === 0x4c ? 1 : ($op === 0x4d ? 2 : 4);
      if ($i + $w > $n) break;
      for ($k = 0; $k < $w; $k++) $len |= ord($s[$i + $k]) << (8 * $k);
      $i += $w;
    }
    $i += $len;
    $most = max($most, $len);
  }
  return $most;
}

// the opcodes whose meaning Chronicle changed: on an older coin they do something else
const CHRONICLE_CHANGED = [0x62, 0x65, 0x66, 0x8d, 0x8e, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7];
// opcodes whose rules no era changed: a test of a coin from before Genesis that runs only these (and pushes of at
// most 520 bytes) is judged as this interpreter judges. Not here: IF and ELSE (Genesis allows one ELSE), arithmetic
// (numbers were 4 bytes), CAT (520 bytes), OP_RETURN, the NOPs that were time locks.
const SAME_IN_EVERY_ERA = [0x4f, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e,
  0x5f, 0x60, 0x61, 0x69, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79,
  0x7a, 0x7b, 0x7c, 0x7d, 0x7f, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x98, 0x99, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa];
// results only version 1's rules or relay policy give: a version 2 spend after Chronicle is not held to them
const V1_OR_POLICY = ['SIG_PUSHONLY', 'CLEANSTACK', 'MINIMALDATA', 'SCRIPTNUM_MINENCODE', 'MINIMALIF', 'SIG_HIGH_S',
  'SIG_NULLFAIL', 'NULLFAIL', 'SIG_NULLDUMMY'];
// the upgradable NOPs, which relay policy refuses (DISCOURAGE_UPGRADABLE_NOPS) and this interpreter with it
const UPGRADABLE_NOPS = [0xb0, 0xb1, 0xb2, 0xb8, 0xb9];
// the limits before Genesis: a stack of 1,000 items, a script of 10,000 bytes, a push of 520, 201 opcodes, 4-byte numbers
const BEFORE_GENESIS_LIMITS = ['STACK_SIZE', 'SCRIPT_SIZE', 'PUSH_SIZE', 'OP_COUNT', 'SCRIPTNUM_OVERFLOW'];

$tests = json_decode(file_get_contents($path), true);
$pass = 0;
$sameRules = 0;
$fail = [];
$left = ['a coin from before Genesis' => 0, 'a coin from before Chronicle, with an opcode Chronicle changed' => 0,
  "a result only version 1's rules or relay policy give" => 0, 'consensus alone, with a NOP relay policy refuses' => 0];

foreach ($tests as $t) {
  if (count($t) < 5) continue;                                    // a comment
  $amount = 0;
  if (is_array($t[0])) { $amount = (int)round((float)end($t[0]) * 100_000_000); array_shift($t); }   // in coins
  [$version, $sigText, $pubText, $flagText, $expect] = $t;
  $flags = array_filter(explode(',', (string)$flagText));
  $label = trim("$sigText | $pubText") . " ($expect)";

  try {
    $sig = node_script((string)$sigText);
    $pub = node_script((string)$pubText);
  } catch (Throwable $e) {
    $fail[] = "$label  → cannot read: {$e->getMessage()}";
    continue;
  }
  if (!in_array('UTXO_AFTER_GENESIS', $flags, true)) {
    $ops = [...node_opcodes($sig), ...node_opcodes($pub)];
    // and not P2SH, which before Genesis runs the script the unlocking script pushes
    $p2sh = in_array('P2SH', $flags, true) && preg_match('/^\xa9\x14.{20}\x87$/s', $pub);
    // NOP1, NOP9 and NOP10 were always NOPs, so where the test asks relay policy's judgement of them, it is ours
    $same = in_array('DISCOURAGE_UPGRADABLE_NOPS', $flags, true) ? [0x00, 0xb0, 0xb8, 0xb9, ...SAME_IN_EVERY_ERA] : [0x00, ...SAME_IN_EVERY_ERA];
    if ($p2sh || array_diff($ops, $same) || node_longest_push($sig . $pub) > 520
        || in_array($expect, BEFORE_GENESIS_LIMITS, true)) {
      $left['a coin from before Genesis']++;
      continue;
    }
    $sameRules++;
  }
  if (!in_array('UTXO_AFTER_CHRONICLE', $flags, true)
      && array_intersect(CHRONICLE_CHANGED, [...node_opcodes($sig), ...node_opcodes($pub)])) {
    $left['a coin from before Chronicle, with an opcode Chronicle changed']++;
    continue;
  }
  if (in_array($expect, V1_OR_POLICY, true)) { $left["a result only version 1's rules or relay policy give"]++; continue; }
  if (!in_array('DISCOURAGE_UPGRADABLE_NOPS', $flags, true)
      && array_intersect(UPGRADABLE_NOPS, [...node_opcodes($sig), ...node_opcodes($pub)])) {
    $left['consensus alone, with a NOP relay policy refuses']++;
    continue;
  }

  $credit = new BsvTx(1, [['txid' => str_repeat("\x00", 32), 'vout' => 0xffffffff, 'script' => "\x00\x00",
    'sequence' => 0xffffffff]], [['value' => $amount, 'script' => $pub]], 0);
  $spend = new BsvTx((int)$version, [['txid' => BsvBytes::dsha256($credit->serialize()), 'vout' => 0, 'script' => $sig,
    'sequence' => 0xffffffff]], [['value' => $amount, 'script' => '']], 0);
  try {
    $st = (new InterpreterSV())->runSpend($sig, $pub, $spend, 0, $amount);
    $ok = count($st) > 0 && InterpreterSV::toBool($st[count($st) - 1]);
    $why = $ok ? 'OK' : 'false on top';
  } catch (Throwable $e) {
    $ok = false;
    $why = $e->getMessage();
  }
  if ($ok === ($expect === 'OK')) $pass++;
  else $fail[] = "$label  → $why";
}

// ── the signature digests, on the node's own signatures ─────────────────────────────────────────────────────
// A test whose locking script is <key> CHECKSIG [NOT], or DUP HASH160 <h> EQUALVERIFY CHECKSIG, holds a real
// signature over its spending transaction, whatever era it is from. Its verdict says whether that signature
// verifies, so each is checked against this interpreter's digest: the original one, or BIP143's with FORKID. Left out:
// a signature or key not strictly encoded (the node parses those more loosely), and verdicts an encoding or policy
// rule gave rather than the signature.
$sigPass = 0;
$sigFail = [];
$sigLeft = 0;
foreach ($tests as $t) {
  if (count($t) < 5) continue;
  $amount = 0;
  if (is_array($t[0])) { $amount = (int)round((float)end($t[0]) * 100_000_000); array_shift($t); }   // in coins
  [$version, $sigText, $pubText, $flagText, $expect] = $t;
  $not = false;
  if (preg_match('/^0x[0-9a-f]{2} 0x([0-9a-f]+)$/i', $sigText, $s)
      && preg_match('/^0x[0-9a-f]{2} 0x([0-9a-f]+) CHECKSIG( NOT)?$/i', $pubText, $k)) {
    [$sigB, $keyB, $not] = [hex2bin($s[1]), hex2bin($k[1]), isset($k[2])];
  } elseif (preg_match('/^0x[0-9a-f]{2} 0x([0-9a-f]+) 0x[0-9a-f]{2} 0x([0-9a-f]+)$/i', $sigText, $s)
      && preg_match('/^DUP HASH160 0x14 0x([0-9a-f]{40}) EQUALVERIFY CHECKSIG$/i', $pubText, $k)
      && bin2hex(hash('ripemd160', hash('sha256', hex2bin($s[2]), true), true)) === strtolower($k[1])) {
    [$sigB, $keyB] = [hex2bin($s[1]), hex2bin($s[2])];
  } else continue;
  if (!in_array($expect, ['OK', 'EVAL_FALSE'], true)) { $sigLeft++; continue; }
  $n = strlen($keyB);
  $keyOk = ($n === 33 && ($keyB[0] === "\x02" || $keyB[0] === "\x03")) || ($n === 65 && $keyB[0] === "\x04");
  if ($sigB === '' || !InterpreterSV::strictDer($sigB) || !$keyOk) { $sigLeft++; continue; }
  $pub = node_script((string)$pubText);
  $credit = new BsvTx(1, [['txid' => str_repeat("\x00", 32), 'vout' => 0xffffffff, 'script' => "\x00\x00",
    'sequence' => 0xffffffff]], [['value' => $amount, 'script' => $pub]], 0);
  $spend = new BsvTx((int)$version, [['txid' => BsvBytes::dsha256($credit->serialize()), 'vout' => 0,
    'script' => node_script((string)$sigText), 'sequence' => 0xffffffff]], [['value' => $amount, 'script' => '']], 0);
  $type = ord($sigB[strlen($sigB) - 1]);
  $bip143 = str_contains((string)$flagText, 'SIGHASH_FORKID') && ($type & 0x40) && !($type & 0x20);
  $digest = $bip143 ? BsvSighash::hash($spend, 0, $pub, $amount, $type) : InterpreterSV::originalDigest($spend, 0, $pub, $type);
  $valid = Secp256k1::verifyDigest(substr($sigB, 0, -1), $keyB, $digest);
  $want = ($expect === 'OK') !== $not;
  if ($valid === $want) $sigPass++;
  else $sigFail[] = trim("$sigText | $pubText") . " ($expect, $flagText)  → the signature " . ($valid ? 'verifies' : 'does not verify');
}

// ── the digests on the node's sighash tests (src/test/data/sighash.json), when given ──────────────────────────
// Each row: a transaction, a script code, an input, a hash type, the digest the node makes with FORKID on (BIP143,
// unless CHRONICLE asks for the original), and the one it makes with FORKID off (always the original), byte-reversed.
$digestPass = 0;
$digestFail = [];
$sighashPath = $argv[2] ?? '';
if ($sighashPath !== '' && is_file($sighashPath)) {
  foreach (json_decode(file_get_contents($sighashPath), true) as $r) {
    if (count($r) < 6) continue;                                      // the header
    [$raw, $code, $nIn, $type, $withForkId, $withoutForkId] = $r;
    $tx = BsvTx::parse(hex2bin($raw));
    $code = hex2bin($code);
    $type = (int)$type & 0xffffffff;
    $original = bin2hex(strrev(InterpreterSV::originalDigest($tx, (int)$nIn, $code, $type)));
    $bip143 = ($type & 0x40) && !($type & 0x20);
    $made = $bip143 ? bin2hex(strrev(BsvSighash::hash($tx, (int)$nIn, $code, 0, $type))) : $original;
    foreach ([[$original, $withoutForkId, 'original'], [$made, $withForkId, $bip143 ? 'BIP143' : 'original, CHRONICLE']] as [$got, $want, $which]) {
      if ($got === $want) $digestPass++;
      else $digestFail[] = substr($raw, 0, 24) . "… input $nIn, type " . sprintf('%08x', $type) . ": $which $got, the node $want";
    }
  }
}

foreach ($left as $why => $n) echo "  left out: $n, $why\n";
echo "  counted from before Genesis: $sameRules, which run only opcodes whose rules no era changed\n";
foreach ($fail as $f) echo "  ✗ $f\n";
$n = $pass + count($fail);
echo (count($fail) ? '❌' : '✅') . "  $pass of $n of the node's tests agree\n";
foreach ($sigFail as $f) echo "  ✗ $f\n";
$m = $sigPass + count($sigFail);
echo (count($sigFail) ? '❌' : '✅') . "  $sigPass of $m of the node's signatures judged the same by this digest"
  . " ($sigLeft left out: loose encoding, or an encoding or policy verdict)\n";
if ($sighashPath !== '') {
  foreach (array_slice($digestFail, 0, 12) as $f) echo "  ✗ $f\n";
  $d = $digestPass + count($digestFail);
  echo (count($digestFail) ? '❌' : '✅') . "  $digestPass of $d digests as the node makes them (sighash.json)\n";
}
exit(count($fail) || count($sigFail) || count($digestFail) ? 1 : 0);
