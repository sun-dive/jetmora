<?php
// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// SvNumber (number-sv.php), the SV set's own arithmetic: worked cases, and, where this PHP has GMP, every operation the
// interpreter uses against GMP as an independent oracle, over random numbers of every size up to the 10,000-byte limit.
// The bytewise OP_LSHIFT and OP_RSHIFT are held to the GMP formula they replaced.
//   php server/verify-sv-number.php [pairs]
declare(strict_types=1);
require_once __DIR__ . '/number-sv.php';
require_once __DIR__ . '/interpreter-sv.php';

$pass = 0; $fail = 0;
function ok(bool $c, string $what): void {
  global $pass, $fail;
  if ($c) { $pass++; echo "  ✓ $what\n"; } else { $fail++; echo "  ✗ $what\n"; }
}
$hex = fn(string $b) => bin2hex($b) === '' ? "''" : bin2hex($b);
$n = fn(int $i) => SvNumber::fromInt($i);
$b = fn(array $x) => SvNumber::toBytes($x);

echo "── bytes ──\n";
foreach ([['', ''], ['80', ''], ['00', ''], ['0080', ''], ['01', '01'], ['81', '81'], ['010000', '01'], ['ff00', 'ff00'],
          ['ff80', 'ff80'], ['7f', '7f'], ['8000', '8000'], ['000080', ''], ['0100000080', '81']] as [$in, $want])
  ok($b(SvNumber::fromBytes(hex2bin($in))) === hex2bin($want), "the bytes " . ($in ?: "''") . " read and written again: " . ($want ?: "''"));
foreach ([['', ''], ['00', ''], ['80', ''], ['0100', '01'], ['0180', '81'], ['8000', '8000'], ['ff00', 'ff00'], ['000080', ''],
          ['05000080', '85'], ['850080', '8580'], ['7f00', '7f'], ['ff0080', 'ff80']] as [$in, $want])
  ok(SvNumber::minimal(hex2bin($in)) === hex2bin($want), "minimal(" . ($in ?: "''") . ") is " . ($want ?: "''") . ", as the node's MinimallyEncode");
ok($b($n(PHP_INT_MAX)) === hex2bin('ffffffffffffff7f') && $b($n(PHP_INT_MIN)) === hex2bin('000000000000008080'),
   'PHP_INT_MAX and PHP_INT_MIN, the second needing a sign byte');
ok(SvNumber::toInt(SvNumber::fromBytes(hex2bin('ffffffff00'))) === 4294967295 && SvNumber::toInt($n(-5)) === -5, 'toInt of 2^32 − 1 and of −5');
ok($b(SvNumber::fromDecimal('-0')) === '' && $b(SvNumber::fromDecimal('1000000000')) === hex2bin('00ca9a3b'), 'decimals: −0 is 0; 10^9');
$negZero = [SvNumber::fromBytes("\x80"), SvNumber::fromBytes("\x00\x00\x80")];
ok(array_reduce($negZero, fn($all, $z) => $all && SvNumber::sign($z) === 0 && SvNumber::cmp($z, $n(0)) === 0 && SvNumber::cmp($n(0), $z) === 0
     && SvNumber::cmp($z, $n(-1)) > 0 && SvNumber::cmp($z, $n(1)) < 0 && $b(SvNumber::add($z, $n(1))) === "\x01", true),
   'negative zero, 80 and 000080, is zero: equal to 0 both ways, above −1, below 1, and plus 1 is 1');

echo "\n── division truncates toward zero, the remainder takes the dividend's sign ──\n";
foreach ([[-7, 2, -3, -1], [7, -2, -3, 1], [-7, -2, 3, -1], [7, 2, 3, 1], [0, 5, 0, 0], [5, 7, 0, 5], [-5, 7, 0, -5]] as [$x, $y, $q, $r])
  ok(SvNumber::cmp(SvNumber::divTrunc($n($x), $n($y)), $n($q)) === 0 && SvNumber::cmp(SvNumber::modTrunc($n($x), $n($y)), $n($r)) === 0,
     "$x / $y = $q, $x % $y = $r");
ok($b(SvNumber::divTrunc($n(-5), $n(7))) === '', '−5 / 7 is 0, never negative zero');
ok($b(SvNumber::shiftRight($n(-5), 1)) === $b($n(-2)) && $b(SvNumber::shiftRight($n(-1), 1)) === '',
   'a right shift truncates toward zero too: −5 >> 1 = −2, −1 >> 1 = 0');
ok(SvNumber::bitLength($n(0)) === 0 && SvNumber::bitLength($n(1)) === 1 && SvNumber::bitLength($n(1 << 30)) === 31
   && SvNumber::bitLength($n(-255)) === 8, 'bit lengths: 0, 1, 2^30 and −255');

// Knuth's algorithm D adds the divisor back when its estimate of a quotient digit, right for the divisor's top two limbs,
// is one too many for the whole divisor. Random divisors almost never reach it (about 2 in 2^30 a digit), so these are
// built to: with v = v2·B² + v1·B + v0, B = 2^30, and u = q·(v2·B + v1)·B, the estimate is q, but v0 > 0 makes u / v
// a little under q, so the digit is q − 1 and the remainder u − (q − 1)·v. A counting copy of number-sv.php ran the
// add-back in all 200 of these, and in none of 3,000 random divisions.
echo "\n── division where the quotient digit's estimate is one too many ──\n";
$BASE = 1 << 30; $wrong = 0;
mt_srand(30);
for ($k = 0; $k < 200; $k++) {
  $v2 = (1 << 29) + mt_rand(0, 1000); $v1 = mt_rand(0, $BASE - 1); $v0 = mt_rand($BASE >> 1, $BASE - 1); $q = mt_rand(2, $BASE - 1);
  $V = SvNumber::add(SvNumber::shiftLeft(SvNumber::add(SvNumber::shiftLeft($n($v2), 30), $n($v1)), 30), $n($v0));
  $U = SvNumber::shiftLeft(SvNumber::mul($n($q), SvNumber::add(SvNumber::shiftLeft($n($v2), 30), $n($v1))), 30);
  $Q = SvNumber::divTrunc($U, $V); $R = SvNumber::modTrunc($U, $V);
  // the answer, from multiplication and subtraction alone: the digit q − 1, and u − (q − 1)·v, which lies in 0 .. v − 1
  $want = SvNumber::sub($U, SvNumber::mul($n($q - 1), $V));
  if (SvNumber::cmp($Q, $n($q - 1)) !== 0 || SvNumber::cmp($R, $want) !== 0 || SvNumber::sign($want) < 0 || SvNumber::cmp($want, $V) >= 0) $wrong++;
}
ok($wrong === 0, "200 divisions whose first estimate is one too many: each digit q − 1, each remainder u − (q − 1)·v, within 0 .. v − 1");

if (!extension_loaded('gmp')) {
  echo "\n  - the oracle is skipped: this PHP has no GMP to check against (SvNumber itself needs none)\n";
} else {
  echo "\n── against GMP, random numbers of every size to 10,000 bytes ──\n";
  // the oracle: script-number bytes to and from GMP, as interpreter-sv.php did before SvNumber
  $gDec = function (string $s): GMP {
    $k = strlen($s);
    if ($k === 0) return gmp_init(0);
    $le = strrev($s); $neg = (ord($s[$k - 1]) & 0x80) !== 0;
    if ($neg) $le[0] = chr(ord($le[0]) & 0x7f);
    $v = gmp_import($le, 1, GMP_MSW_FIRST | GMP_BIG_ENDIAN);
    return $neg ? gmp_neg($v) : $v;
  };
  $gEnc = function (GMP $v): string {
    if (gmp_sign($v) === 0) return '';
    $neg = gmp_sign($v) < 0;
    $le = strrev(gmp_export(gmp_abs($v), 1, GMP_MSW_FIRST | GMP_BIG_ENDIAN));
    if (ord($le[strlen($le) - 1]) & 0x80) $le .= $neg ? "\x80" : "\x00";
    elseif ($neg) $le[strlen($le) - 1] = chr(ord($le[strlen($le) - 1]) | 0x80);
    return $le;
  };
  mt_srand(20261214);
  $sizes = [0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 100, 255, 256, 1000, 2500, 5000, 9999, 10000];
  $rand = function (int $len): string {                       // bytes, now and then all-ones or one high bit
    $r = mt_rand(0, 9);
    if ($len === 0) return '';
    if ($r === 0) return str_repeat("\xff", $len - 1) . chr(mt_rand(0, 1) ? 0x7f : 0xff);
    if ($r === 1) return str_repeat("\x00", $len - 1) . chr(mt_rand(0, 1) ? 0x40 : 0xc0);
    $s = ''; for ($k = 0; $k < $len; $k++) $s .= chr(mt_rand(0, 255));
    return $s;
  };
  $pairs = (int)($argv[1] ?? 1500);
  $wrong = []; $t = hrtime(true);
  for ($k = 0; $k < $pairs; $k++) {
    $la = $sizes[mt_rand(0, count($sizes) - 1)]; $lb = mt_rand(0, 3) ? $sizes[mt_rand(0, 14)] : $sizes[mt_rand(0, count($sizes) - 1)];
    $sa = $rand($la); $sb = $rand($lb);
    $A = SvNumber::fromBytes($sa); $B = SvNumber::fromBytes($sb); $gA = $gDec($sa); $gB = $gDec($sb);
    $check = function (string $what, string $mine, string $theirs) use (&$wrong, $sa, $sb) {
      if ($mine !== $theirs) $wrong[] = "$what of " . bin2hex(substr($sa, 0, 8)) . "… (" . strlen($sa) . " bytes) and " . bin2hex(substr($sb, 0, 8)) . "… (" . strlen($sb) . ")";
    };
    $check('reading', $b($A), $gEnc($gA));
    $check('minimal', SvNumber::minimal($sa), $gEnc($gA));
    $check('add', $b(SvNumber::add($A, $B)), $gEnc(gmp_add($gA, $gB)));
    $check('sub', $b(SvNumber::sub($A, $B)), $gEnc(gmp_sub($gA, $gB)));
    if ($la <= 5000 && $lb <= 5000) $check('mul', $b(SvNumber::mul($A, $B)), $gEnc(gmp_mul($gA, $gB)));
    if (gmp_sign($gB) !== 0) {
      $check('div', $b(SvNumber::divTrunc($A, $B)), $gEnc(gmp_div_q($gA, $gB)));
      $check('mod', $b(SvNumber::modTrunc($A, $B)), $gEnc(gmp_div_r($gA, $gB)));
    }
    $check('cmp', (string)SvNumber::cmp($A, $B), (string)gmp_cmp($gA, $gB));
    $check('neg, abs', $b(SvNumber::neg($A)) . '|' . $b(SvNumber::abs($A)), $gEnc(gmp_neg($gA)) . '|' . $gEnc(gmp_abs($gA)));
    $bits = gmp_sign($gA) === 0 ? 0 : strlen(gmp_strval(gmp_abs($gA), 2));
    $check('bit length', (string)SvNumber::bitLength($A), (string)$bits);
    $s = mt_rand(0, 100);
    $check('shift left', $b(SvNumber::shiftLeft($A, $s)), $gEnc(gmp_mul($gA, gmp_pow(2, $s))));
    $s = mt_rand(0, $bits + 40);
    $check('shift right', $b(SvNumber::shiftRight($A, $s)), $gEnc(gmp_div_q($gA, gmp_pow(2, $s))));
    if (mt_rand(0, 9) === 0) $check('decimal', $b(SvNumber::fromDecimal(gmp_strval($gA))), $gEnc($gA));
  }
  ok($wrong === [], sprintf('%d pairs, every operation as GMP answers (%.1f s)%s', $pairs, (hrtime(true) - $t) / 1e9,
                            $wrong ? ': ' . count($wrong) . ' wrong, e.g. ' . implode('; ', array_slice($wrong, 0, 3)) : ''));

  // the same construction at every size: the estimate one too many, with limbs below it, and both signs, against GMP
  $wrong = [];
  gmp_random_seed(20261214);
  for ($k = 0; $k < 1000; $k++) {
    $low = mt_rand(0, 40);                                     // limbs under the three that make the estimate wrong
    $gv = gmp_add(gmp_mul(gmp_add(gmp_mul(gmp_init((1 << 29) + mt_rand(0, 1000)), $BASE), gmp_init(mt_rand(0, $BASE - 1))), $BASE),
                  gmp_init(mt_rand($BASE >> 1, $BASE - 1)));
    $gq = gmp_init(mt_rand(2, $BASE - 1));
    $gu = gmp_mul(gmp_mul($gq, gmp_div_q($gv, $BASE)), $BASE);
    $under = fn() => $low === 0 ? gmp_init(0) : gmp_random_range(0, gmp_sub(gmp_pow(2, 30 * $low), 1));
    $gv = gmp_add(gmp_mul($gv, gmp_pow(2, 30 * $low)), $under());
    $gu = gmp_add(gmp_mul($gu, gmp_pow(2, 30 * $low)), $under());
    if (mt_rand(0, 1)) $gu = gmp_neg($gu);
    if (mt_rand(0, 1)) $gv = gmp_neg($gv);
    $X = SvNumber::fromBytes($gEnc($gu)); $Y = SvNumber::fromBytes($gEnc($gv));
    if ($b(SvNumber::divTrunc($X, $Y)) !== $gEnc(gmp_div_q($gu, $gv)) || $b(SvNumber::modTrunc($X, $Y)) !== $gEnc(gmp_div_r($gu, $gv)))
      $wrong[] = gmp_strval($gu, 16) . ' / ' . gmp_strval($gv, 16);
  }
  ok($wrong === [], '1,000 more, with up to 40 limbs under them and either sign, as GMP answers' . ($wrong ? ': wrong ' . implode('; ', array_slice($wrong, 0, 2)) : ''));

  // quotient digits at the base: u = v·(B^k − 1) + r, every digit B − 1, the divisor's top limb of every bit length,
  // where a divisor not shifted fully into place makes the estimate of a digit reach past the base
  $wrong = [];
  $range = fn(GMP $lo, GMP $hi): GMP => gmp_cmp($lo, $hi) === 0 ? $lo : gmp_random_range($lo, $hi);
  for ($k = 0; $k < 3000; $k++) {
    $limbs = mt_rand(2, 6); $topBits = mt_rand(1, 30);
    $gv = gmp_add(gmp_mul($range(gmp_pow(2, $topBits - 1), gmp_sub(gmp_pow(2, $topBits), 1)), gmp_pow(2, 30 * ($limbs - 1))),
                  $range(gmp_init(0), gmp_sub(gmp_pow(2, 30 * ($limbs - 1)), 1)));
    $gu = gmp_add(gmp_mul($gv, gmp_sub(gmp_pow(2, 30 * mt_rand(1, 4)), 1)), $range(gmp_init(0), gmp_sub($gv, 1)));
    $X = SvNumber::fromBytes($gEnc($gu)); $Y = SvNumber::fromBytes($gEnc($gv));
    if ($b(SvNumber::divTrunc($X, $Y)) !== $gEnc(gmp_div_q($gu, $gv)) || $b(SvNumber::modTrunc($X, $Y)) !== $gEnc(gmp_div_r($gu, $gv)))
      $wrong[] = gmp_strval($gu, 16) . ' / ' . gmp_strval($gv, 16);
  }
  ok($wrong === [], '3,000 divisions with every quotient digit B − 1, the divisor\'s top limb of 1 to 30 bits, as GMP answers'
                    . ($wrong ? ': ' . count($wrong) . ' wrong, e.g. ' . implode('; ', array_slice($wrong, 0, 2)) : ''));

  echo "\n── the bytewise shifts, against the GMP formula they replaced ──\n";
  $wrong = [];
  for ($k = 0; $k < 600; $k++) {
    $x = $rand([0, 1, 2, 3, 7, 8, 9, 31, 32, 33, 100][mt_rand(0, 10)]);
    $s = mt_rand(0, 8 * strlen($x) + 9);
    foreach ([0x98 => true, 0x99 => false] as $op => $left) {
      $size = strlen($x);
      if ($size === 0 || $s >= 8 * $size) $want = str_repeat("\x00", $size);
      else {
        $v = gmp_import($x, 1, GMP_MSW_FIRST | GMP_BIG_ENDIAN); $p = gmp_pow(2, $s);
        $v = $left ? gmp_mod(gmp_mul($v, $p), gmp_pow(2, 8 * $size)) : gmp_div_q($v, $p);
        $want = str_pad(gmp_sign($v) === 0 ? '' : gmp_export($v, 1, GMP_MSW_FIRST | GMP_BIG_ENDIAN), $size, "\x00", STR_PAD_LEFT);
      }
      $script = (strlen($x) <= 75 ? chr(strlen($x)) : "\x4c" . chr(strlen($x))) . $x . (SvNumber::toBytes($n($s)) === '' ? "\x00" : chr(strlen(SvNumber::toBytes($n($s)))) . SvNumber::toBytes($n($s))) . chr($op);
      $got = (new InterpreterSV())->run($script);
      if (($got[0] ?? null) !== $want) $wrong[] = ($left ? 'LSHIFT ' : 'RSHIFT ') . bin2hex($x) . " by $s";
    }
  }
  ok($wrong === [], '1,200 shifts of random strings, every bit count to past the end: as before' . ($wrong ? ': wrong ' . implode('; ', array_slice($wrong, 0, 3)) : ''));
}

echo "\n── PICK and ROLL read the whole depth, as the node does ──\n";
// GMP's intval wrapped a depth of 2^64 + 1 round to 1, and OP_PICK picked the item there; the node compares the whole
// number with the stack's depth first, and refuses
$run = function (string $script): string {
  try { return implode(' ', array_map('bin2hex', (new InterpreterSV())->run($script))); } catch (SvScriptError $e) { return 'refused'; }
};
$huge = "\x09\x01\x00\x00\x00\x00\x00\x00\x00\x01";                // a push of 2^64 + 1
ok($run("\x51\x52\x53" . $huge . "\x79") === 'refused' && $run("\x51\x52\x53" . $huge . "\x7a") === 'refused',
   'a depth of 2^64 + 1: OP_PICK and OP_ROLL refused');
ok($run("\x51\x52\x53\x51\x79") === '01 02 03 02' && $run("\x51\x52\x53\x52\x7a") === '02 03 01', 'depths 1 and 2: PICK and ROLL as ever');

echo "\n── what it costs: the largest multiplication and division a number allows ──\n";
$big = str_repeat("\xa5", 4999) . "\x25"; $half = str_repeat("\x5a", 4999) . "\x1a";
$t = hrtime(true); $p = SvNumber::mul(SvNumber::fromBytes($big), SvNumber::fromBytes($half)); $mul = (hrtime(true) - $t) / 1e6;
$t = hrtime(true); SvNumber::divTrunc($p, SvNumber::fromBytes($half)); $div = (hrtime(true) - $t) / 1e6;
ok(strlen($b($p)) <= 10000, sprintf('5,000 bytes times 5,000: %.0f ms; its 10,000-byte product divided by 5,000 bytes: %.0f ms', $mul, $div));

printf("\n%s  %d passed, %d failed\n", $fail ? '❌' : '✅', $pass, $fail);
exit($fail ? 1 : 0);
