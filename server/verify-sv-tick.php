<?php
// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// SV revision 1's ticks (spec §3.3), judged as the thread service judges every tick: CovenantThread::judge reads the
// lock's declaration, dispatches to InterpreterSV::verifyTick and builds the preimage from the entry.
//   php server/verify-sv-tick.php
// Each rule has cases on both sides of it, and every step count is pinned at the limit: 5,000 accepted, 5,001 refused.
declare(strict_types=1);
require_once __DIR__ . '/wallet/jetmora/thread.php';
require_once __DIR__ . '/interpreter-sv.php';
require_once __DIR__ . '/secp256k1.php';

$pass = 0; $fail = 0;
function ok(bool $c, string $what): void {
  global $pass, $fail;
  if ($c) { $pass++; echo "  ✓ $what\n"; } else { $fail++; echo "  ✗ $what\n"; }
}

const D = InterpreterSV::DECLARATION;
const LIMIT = InterpreterSV::TICK_MAX_STEPS;
const REFUSED_STEPS = 'the tick takes more than 5,000 steps';
const NOP = "\x61";

/** A push of these bytes, in the shortest form. */
function push(string $b): string {
  $n = strlen($b);
  if ($n <= 75) return chr($n) . $b;
  if ($n <= 0xff) return "\x4c" . chr($n) . $b;
  if ($n <= 0xffff) return "\x4d" . pack('v', $n) . $b;
  return "\x4e" . pack('V', $n) . $b;
}
/** A script number pushed. */
function num(int $n): string { return push(SvNumber::toBytes(SvNumber::fromInt($n))); }
/** The tick's preimage over another script code: 104 bytes before it and 52 after (spec §3). */
function over(string $pre, string $scriptCode): string {
  return substr($pre, 0, 104) . BsvBytes::varint(strlen($scriptCode)) . $scriptCode . substr($pre, -52);
}

$key = str_repeat("\x07", 32);
$pub = Secp256k1::publicKey($key);
$other = str_repeat("\x09", 32);
$tip = hash('sha256', 'the tip this tick spends', true);
$value = pack('P', 1);
$SV1 = version_build('SV', 1);
$P2PKH = "\x76\xa9\x14" . hash('ripemd160', hash('sha256', $pub, true), true) . "\x88\xac";

/** A tick spending $lock, its unlocking script made by $unlock from the preimage, judged as the service judges it. */
function judged(string $lock, callable $unlock, ?int $version = null): array {
  global $tip, $value, $SV1;
  $t = CovenantThread::tick($tip, 0, $lock, $value, [['value' => 1, 'locking' => D . "\x51"]], 1, $unlock, $version ?? $SV1);
  return CovenantThread::judge($t['entry'], 0, $lock, $value);
}
/** An unlocking script: a signature by $k over the digest of what $signs makes of the preimage, its sighash byte, the key. */
function signed(string $k, int $type = 0x01, ?callable $signs = null, string $after = ''): callable {
  global $pub;
  return fn(string $pre) => push(Secp256k1::sign($k, BsvBytes::dsha256($signs ? $signs($pre) : $pre)) . chr($type)) . push($pub) . $after;
}
/** An unlocking script of these bytes, whatever the preimage. */
function bytes(string $b): callable { return fn(string $pre) => $b; }
$accepted = fn(array $v): bool => $v['accepted'] === true;
$refused = fn(array $v, string $why): bool => $v['accepted'] === false && str_contains($v['error'] ?? '', $why);
/** The verdict at the limit and a step past it: the first accepted, the second refused for its steps. */
function atLimit(callable $at): bool {
  global $accepted, $refused;
  return $accepted($at(0)) && $refused($at(1), REFUSED_STEPS);
}

echo "── rule 1: the lock declares SV revision 1, and the interpreter steps over the declaration ──\n";
ok($accepted(judged(D . $P2PKH, signed($key))), 'a pay-to-key-hash tick, signed with sighash type 0x01: accepted');
ok($refused(judged(D . $P2PKH, signed($key), version_build('JF', 3)), CovenantThread::OTHER_VERSION),
   'the same tick naming JF 3: refused, as it names another version than its lock declares');
ok($refused(InterpreterSV::verifyTick("\x51", "\x51", null), 'declaration'), 'a lock without the declaration: refused');
$v = InterpreterSV::verifyTick('', D . "\x62" . push("\x01\x00\x53\x56") . "\x87", over(str_repeat("\x00", 157), ''));
ok(!$accepted($v), '...and OP_VER reads the version from the preimage it is given: one naming no version is refused');
ok($accepted(judged(D . "\x62" . push("\x01\x00\x53\x56") . "\x87", bytes("\x51"))),
   'OP_VER pushes the version the entry names, SV 1: 01 00 53 56');

echo "\n── rule 2: a signature signs the tick's preimage, type 0x01, over the script code Chronicle gives it ──\n";
foreach ([0x41 => 'ALL|FORKID', 0x21 => 'ALL|CHRONICLE', 0x81 => 'ALL|ANYONECANPAY', 0x02 => 'NONE', 0x03 => 'SINGLE'] as $t => $name)
  ok($refused(judged(D . $P2PKH, signed($key, $t)), 'sighash type 0x01'), sprintf('sighash type 0x%02x (%s): refused', $t, $name));
ok($refused(judged(D . $P2PKH, signed($other)), 'true item'), 'a signature by another key: refused');
ok($refused(judged(D . $P2PKH, signed($key, 0x01, fn($pre) => substr_replace($pre, "\x02", -52, 1))), 'true item'),
   'a signature over another preimage (its value changed): refused');
$sep = D . "\xab" . $P2PKH;                                       // OP_CODESEPARATOR, then pay-to-key-hash
ok($accepted(judged($sep, signed($key, 0x01, fn($pre) => over($pre, substr($sep, 6))))),
   'after an OP_CODESEPARATOR the script code is what follows it: signed over that, accepted');
ok($refused(judged($sep, signed($key)), 'true item'), '...signed over the whole lock instead: refused');
$lockOnly = D;                                                    // the lock adds nothing; the unlocking script checks
ok($accepted(judged($lockOnly, signed($key, 0x01, fn($pre) => over($pre, "\xac" . $lockOnly), "\xab\xac"))),
   'a signature checked in the unlocking script covers the lock too (Chronicle): accepted');
ok(!$accepted(judged($lockOnly, signed($key, 0x01, fn($pre) => over($pre, "\xac"), "\xab\xac"))),
   '...signed without the lock: refused');

echo "\n── rule 3: the unlocking script may be any script ──\n";
ok($accepted(judged(D . "\x52\x87", bytes("\x51\x51\x93"))), 'OP_1 OP_1 OP_ADD in the unlocking script, then OP_2 OP_EQUAL: accepted');
ok($accepted(judged(D . "\x51", bytes("\x00\x63\x51\x67\x51\x68"))), 'an IF in the unlocking script, closed there: accepted');

echo "\n── rule 4: the lock runs as a second, separate run ──\n";
ok($refused(judged(D . "\x68\x51", bytes("\x51\x63")), 'IF'), 'an IF opened in the unlocking script cannot be closed by the lock');
ok($refused(judged(D . "\x6c", bytes("\x51\x6b")), 'altstack'), 'the altstack does not carry over');
ok($accepted(judged(D . "\x93\x53\x87", bytes("\x51\x52"))), 'the main stack does: 1 2, then OP_ADD OP_3 OP_EQUAL');

echo "\n── rule 5: accepted when the lock leaves a true item on top ──\n";
ok($accepted(judged(D . "\x51", bytes("\x51\x51"))), 'three items, the top one true: accepted (no clean-stack rule)');
ok($refused(judged(D . "\x00", bytes("\x51")), 'true item'), 'the top item zero: refused');
ok($refused(judged(D . push("\x80"), bytes("\x51")), 'true item'), 'the top item negative zero: refused');
ok($refused(judged(D . "\x75", bytes("\x51")), 'true item'), 'nothing left: refused');
ok($accepted(judged(D . "\x51\x6a" . "\xff\xff", bytes("\x51"))), 'OP_RETURN ends the lock and the stack stands, whatever follows');
ok($refused(judged(D . "\x51\x69\xff", bytes("\x51")), 'bad opcode'), 'an opcode BSV does not run: refused');

echo "\n── rule 7: 500,000-byte scripts and 10,000-byte numbers ──\n";
$skip = fn(int $total) => D . "\x00\x63" . str_repeat(NOP, $total - strlen(D) - 4) . "\x68\x51";
ok(strlen($skip(500000)) === 500000 && $accepted(judged($skip(500000), bytes("\x51"))),
   'a lock of 500,000 bytes, nearly all in a branch not taken: accepted, as that branch costs no steps');
ok($refused(judged($skip(500001), bytes("\x51")), '500,000'), 'a lock of 500,001 bytes: refused');
ok($refused(InterpreterSV::verifyTick(str_repeat(NOP, 500001), D . "\x51", null), '500,000'),
   'an unlocking script of 500,001 bytes: refused');
ok($accepted(judged(D . "\x8b\x75\x51", bytes(push("\x01" . str_repeat("\x00", 9999))))), 'OP_1ADD on a 10,000-byte number: accepted');
ok($refused(judged(D . "\x8b\x75\x51", bytes(push("\x01" . str_repeat("\x00", 10000)))), '10,000'), '...on a 10,001-byte number: refused');

echo "\n── the node's numbers: read into 64 bits, the shifts' limits, and what reads a number ──\n";
$data = push('abcdef');
ok($accepted(judged(D . "\xb3" . push('b') . "\x87", bytes($data . num(1) . push("\x01" . str_repeat("\x00", 8))))),
   'OP_SUBSTR reads 1 written in 9 bytes: accepted');
ok($refused(judged(D . "\xb3\x75\x51", bytes($data . num(1) . push("\x01" . str_repeat("\x00", 9)))), '64 bits'),
   '...but not in 10, which do not fit in 64 bits: refused, as the node reads it (int_serialization.h)');
ok($refused(judged(D . "\xb4\x75\x51", bytes($data . push("\x01" . str_repeat("\x00", 7) . "\x81"))), '64 bits'),
   'OP_LEFT of 9 bytes whose ninth is not only a sign: refused');
ok($refused(judged(D . "\xb5\x75\x51", bytes($data . push(str_repeat("\x00", 8) . "\x01"))), '64 bits'),
   'OP_RIGHT of 9 bytes worth 2^64: refused');
ok($accepted(judged(D . "\xb4\x82\x00\x87", bytes($data . push(str_repeat("\x00", 8) . "\x80")))),
   'OP_LEFT of 9 bytes of negative zero: 0, accepted');
ok($refused(judged(D . "\xb5\x75\x51", bytes($data . num(1 << 40))), 'out of range'), 'OP_RIGHT of 2^40: past 32 bits, out of range');
ok($refused(judged(D . "\xb7\x75\x51", bytes(num(5) . num(0x80000000))), '2^31'), 'OP_RSHIFTNUM by 2^31 bits: refused, as the node refuses it (big_int.cpp)');
ok($refused(judged(D . "\xb7\x75\x51", bytes(num(0) . num(0x80000000))), '2^31'), '...of 0 as well');
ok($accepted(judged(D . "\xb7\x00\x87", bytes(num(5) . num(0x7fffffff)))), '...by 2^31 - 1: 0, accepted');
$long = push("\x01" . str_repeat("\x00", 10000));
foreach ([0x91 => 'OP_NOT', 0x92 => 'OP_0NOTEQUAL', 0x9a => 'OP_BOOLAND', 0x9b => 'OP_BOOLOR'] as $op => $name)
  ok($refused(judged(D . chr($op) . "\x75\x51", bytes(($op >= 0x9a ? "\x51" : '') . $long)), '10,000'),
     "$name reads a number: of 10,001 bytes, refused");
ok($accepted(judged(D . "\x9b", bytes("\x51" . push("\x01" . str_repeat("\x00", 9999))))), 'OP_BOOLOR of a 10,000-byte number: accepted');
ok($accepted(judged(D . "\x69\x51", bytes($long))), 'OP_VERIFY tests an item and reads no number: 10,001 bytes are true');
$t = hrtime(true);
try { (new InterpreterSV())->run("\x01\x05\x05\x00\x00\x00\x80\x00\x80"); $why = 'no error'; }
catch (SvScriptError $e) { $why = $e->getMessage(); }
ok(str_contains($why, 'size limit') && hrtime(true) - $t < 1_000_000_000,
   "OP_NUM2BIN of 2^31 bytes in a spend, which has no steps: refused before it builds them, the node's limit 2^31 - 1 ($why)");

echo "\n── rule 7: at most 5,000 steps, both runs together ──\n";
// each case's count is written out: the unlocking script's push of one byte is 1 step, OP_1 is 1, and so on
ok(atLimit(fn($x) => judged(D . "\x51" . str_repeat(NOP, 4998 + $x), bytes("\x01\x01"))),
   'one step an opcode: 1 + 1 + 4,998 NOPs = 5,000 accepted, 5,001 refused');
ok(atLimit(fn($x) => judged(D . push(str_repeat("\x01", 63)) . "\x75\x51" . str_repeat(NOP, 4996 + $x), bytes("\x01\x01"))),
   'a push of 63 bytes is 1 step (63 is not a whole 64), and a drop takes none for its bytes: 1 + 1 + 1 + 1 + 4,996');
ok(atLimit(fn($x) => judged(D . push(str_repeat("\x01", 64)) . "\x75\x51" . str_repeat(NOP, 4995 + $x), bytes("\x01\x01"))),
   'a push of 64 bytes is 2 steps: 1 + 2 + 1 + 1 + 4,995');
ok(atLimit(fn($x) => judged(D . push(str_repeat("\x01", 64)) . "\x76\x7c\x6d\x51" . str_repeat(NOP, 4992 + $x), bytes("\x01\x01"))),
   'a copy writes its bytes, a move and a drop do not: DUP 2, SWAP 1, 2DROP 1 (1 + 2 + 2 + 1 + 1 + 1 + 4,992)');
ok(atLimit(fn($x) => judged(D . push(str_repeat("\x01", 64)) . push(str_repeat("\x02", 64)) . "\x7d\x6d\x75\x51"
                            . str_repeat(NOP, 4990 + $x), bytes("\x01\x01"))),
   'OP_TUCK copies: 2 steps (1 + 2 + 2 + 2 + 1 + 1 + 1 + 4,990)');
ok(atLimit(fn($x) => judged(D . push(str_repeat("\x01", 64)) . "\x6b\x6c\x75\x51" . str_repeat(NOP, 4993 + $x), bytes("\x01\x01"))),
   'to the altstack and back is a move: 1 step each (1 + 2 + 1 + 1 + 1 + 1 + 4,993)');
ok(atLimit(fn($x) => judged(D . push(str_repeat("\x01", 64)) . "\xa8\x75\x51" . str_repeat(NOP, 4993 + $x), bytes("\x01\x01"))),
   'a hash reads its bytes: OP_SHA256 of 64 is 2 steps (1 + 2 + 2 + 1 + 1 + 4,993)');
ok(atLimit(fn($x) => judged(D . num(3) . num(4) . push(str_repeat("\x00", 64)) . "\x79\x6d\x75\x51" . str_repeat(NOP, 4991 + $x), bytes("\x01\x01"))),
   'OP_PICK writes what it copies, and its depth, 64 bytes here, takes no step for them: 1 (1 + 1 + 1 + 2 + 1 + 1 + 1 + 1 + 4,991)');
ok(atLimit(fn($x) => judged(D . num(3) . num(4) . push(str_repeat("\x00", 64)) . "\x7a\x6d\x51" . str_repeat(NOP, 4992 + $x), bytes("\x01\x01"))),
   'OP_ROLL is a move, its depth too: 1 (1 + 1 + 1 + 2 + 1 + 1 + 1 + 4,992)');
ok(atLimit(fn($x) => judged(D . str_repeat(NOP, 2499) . "\x51", bytes("\x51" . str_repeat(NOP, 2499 + $x)))),
   'the two runs count together: 2,500 in the unlocking script and 2,500 in the lock, each under the limit alone');
ok($accepted(judged(D . "\x00\x63" . str_repeat(NOP, 6000) . "\x68\x51", bytes("\x01\x01"))),
   'a branch not taken costs nothing: 6,000 NOPs in it, accepted');
ok($refused(judged(D . "\x51\x63" . str_repeat(NOP, 6000) . "\x68\x51", bytes("\x01\x01")), REFUSED_STEPS),
   '...and the same branch taken: refused');

// a signature check reads its preimage: 104 bytes, the script code and its length, then 52 (spec §3)
$steps = function (int $n): int {                                // NOPs ahead of pay-to-key-hash, its steps worked out
  $lock = 5 + $n + 25;
  $pre = 104 + strlen(BsvBytes::varint($lock)) + $lock + 52;
  return 3 + $n + 4 + 2 + intdiv($pre, 64);   // sig push 2, key push 1; DUP, HASH160, push, EQUALVERIFY; CHECKSIG 1 + sig 1
};
for ($n = 4000; $steps($n + 1) <= LIMIT; $n++);
$s = $steps($n);
ok($s <= LIMIT && $steps($n + 1) > LIMIT && atLimit(fn($x) => judged(D . str_repeat(NOP, $n + $x) . $P2PKH, signed($key))),
   "a signature check reads its preimage: $n NOPs ahead of pay-to-key-hash take $s steps with the preimage's, and one more is refused");

echo "\n── what the steps bound ──\n";
$before = memory_get_peak_usage(true); $t = hrtime(true);
$v = judged(D . "\x51" . num(100_000_000) . "\x80", bytes("\x01\x01"));
ok($refused($v, REFUSED_STEPS) && memory_get_peak_usage(true) - $before < 16 << 20,
   sprintf('OP_NUM2BIN of 100,000,000 bytes is refused before it builds them (%.1f ms, %d MB more memory)',
           (hrtime(true) - $t) / 1e6, (memory_get_peak_usage(true) - $before) >> 20));
$t = hrtime(true);
ok($refused(judged(D . push(str_repeat("\x01", 64)) . str_repeat("\x76\xa8\x75", 2000) . "\x51", bytes("\x01\x01")), REFUSED_STEPS),
   sprintf('a lock hashing one item again and again is refused at the limit (%.1f ms)', (hrtime(true) - $t) / 1e6));

echo "\n── a host without GMP judges as every other ──\n";
// `php -n` reads no php.ini, so a GMP built as a shared extension is not loaded. The child judges, through the
// service's own judge, a signed pay-to-key-hash tick, and a lock that squares a 30-digit number and compares it with
// the square worked out beforehand.
$child = <<<'PHP'
require $argv[1] . '/wallet/jetmora/thread.php';
require_once $argv[1] . '/interpreter-sv.php';
$D = InterpreterSV::DECLARATION; $p = fn($b) => chr(strlen($b)) . $b;
$key = str_repeat("\x07", 32); $pub = Secp256k1::publicKey($key); $tip = hash('sha256', 'a tip', true); $value = pack('P', 1);
$lock = $D . "\x76\xa9\x14" . hash('ripemd160', hash('sha256', $pub, true), true) . "\x88\xac";
$what = function (string $lock, callable $unlock) use ($tip, $value) {
  try {
    $t = CovenantThread::tick($tip, 0, $lock, $value, [['value' => 1, 'locking' => "\x51"]], 1, $unlock, version_build('SV', 1));
    $v = CovenantThread::judge($t['entry'], 0, $lock, $value);
    return $v['accepted'] ? 'accepted' : 'refused';
  } catch (Throwable $e) { return get_class($e); }
};
$signed = $what($lock, fn($pre) => $p(Secp256k1::sign($key, BsvBytes::dsha256($pre)) . "\x01") . $p($pub));
$n = SvNumber::toBytes(SvNumber::fromDecimal('123456789012345678901234567890'));
$square = SvNumber::toBytes(SvNumber::fromDecimal('15241578753238836750495351562536198787501905199875019052100'));
$squared = $what($D . $p($n) . "\x76\x95" . $p($square) . "\x87", fn($pre) => "\x51");
echo $signed, ' ', $squared, ' ', extension_loaded('gmp') ? 'gmp' : 'no-gmp';
PHP;
$proc = proc_open([PHP_BINARY, '-n', '-r', $child, '--', __DIR__], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
$out = trim(stream_get_contents($pipes[1]) . ' ' . stream_get_contents($pipes[2]));
fclose($pipes[1]); fclose($pipes[2]); proc_close($proc);
if (str_ends_with($out, ' gmp')) echo "  - skipped: this PHP has ext/gmp built in, so php -n cannot take it away\n";
else ok($out === 'accepted accepted no-gmp', "without ext/gmp: a signed tick, and 123456789012345678901234567890 squared, both judged → $out");

printf("\n%s  %d passed, %d failed\n", $fail ? '❌' : '✅', $pass, $fail);
exit($fail ? 1 : 0);
