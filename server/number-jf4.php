<?php
// © 2027 sun-dive. Business Source License 1.1 - see LICENSE.
//
// ── jetForth 4: ITS NUMBERS, IN OUR OWN ARITHMETIC ───────────────────────────────────────────────────────────────────
// A number is its bytes, the lowest first, the top bit of the last its sign, as many as the interpreter allows. Here it
// is a PHP int while its size is under 2^56, and past that [negative, limbs]: limbs of 28 bits, the lowest first, three
// at least and the last not zero. Each number has one form, so an int is always the smaller of the two. A limb times a
// limb is under 2^56, and 127 such products add up inside PHP's 64-bit int, so no host needs an extension and every host
// gives the same answer.
// Division truncates toward zero, and a remainder has the sign of the number divided. Long division is Knuth's algorithm
// D (TAOCP vol. 2, 4.3.1).
// This file is jetForth 4's alone: server/interpreter-jf4.php uses it and no other instruction set does.
declare(strict_types=1);

final class Jf4Number
{
  private const BITS = 28;
  private const BASE = 1 << 28;
  private const MASK = (1 << 28) - 1;
  /** An int is under this, either side of zero. */
  private const INT = 1 << 56;

  // ── bytes ──────────────────────────────────────────────────────────────────────────────────────────────────────────
  /** A number from its bytes, in any form. Zero with a sign is zero. */
  public static function read(string $b): int|array
  {
    $n = strlen($b);
    if ($n < 8) {
      if ($n === 0) return 0;
      if ($n === 1) { $v = ord($b); return $v < 0x80 ? $v : 0x80 - $v; }
      $v = unpack('P', str_pad($b, 8, "\x00"))[1];
      $sign = 1 << (8 * $n - 1);
      return $v & $sign ? -($v ^ $sign) : $v;
    }
    $top = ord($b[$n - 1]);
    $b[$n - 1] = chr($top & 0x7f);
    // seven bytes are two limbs: a zero byte after every seven makes each a 64-bit word
    $limbs = [];
    foreach (unpack('P*', chunk_split(str_pad($b, $n + (7 - $n % 7) % 7, "\x00"), 7, "\x00")) as $v) {
      $limbs[] = $v & self::MASK;
      $limbs[] = $v >> self::BITS;
    }
    return self::number($top >= 0x80, $limbs);
  }

  /** A number's shortest bytes: a byte more for the sign only where the top byte's high bit is taken. */
  public static function bytes(int|array $v): string
  {
    if (is_int($v)) {
      if ($v === 0) return '';
      $neg = $v < 0;
      $m = $neg ? -$v : $v;
      if ($m < 0x80) return chr($neg ? $m | 0x80 : $m);
      $out = rtrim(pack('P', $m), "\x00");
    } else {
      [$neg, $limbs] = $v;
      $n = count($limbs);
      if ($n & 1) $limbs[] = 0;
      $out = '';
      for ($k = 0; $k < $n; $k += 2) $out .= substr(pack('P', $limbs[$k] | $limbs[$k + 1] << self::BITS), 0, 7);
      $out = rtrim($out, "\x00");
    }
    $last = strlen($out) - 1;
    if (ord($out[$last]) & 0x80) return $out . ($neg ? "\x80" : "\x00");
    if ($neg) $out[$last] = chr(ord($out[$last]) | 0x80);
    return $out;
  }

  /** The same number in its shortest form, by its bytes alone: a byte string of any length. */
  public static function shortest(string $b): string
  {
    $n = strlen($b);
    if ($n === 0) return '';
    $sign = ord($b[$n - 1]);
    if ($sign & 0x7f) return $b;
    $b = rtrim(substr($b, 0, $n - 1), "\x00");
    $n = strlen($b);
    if ($n === 0) return '';
    $top = ord($b[$n - 1]);
    if ($top & 0x80) return $b . chr($sign);
    $b[$n - 1] = chr($top | $sign);
    return $b;
  }

  // ── comparing ──────────────────────────────────────────────────────────────────────────────────────────────────────
  public static function sign(int|array $v): int { return is_int($v) ? $v <=> 0 : ($v[0] ? -1 : 1); }

  public static function compare(int|array $a, int|array $b): int
  {
    if (is_int($a)) return is_int($b) ? $a <=> $b : ($b[0] ? 1 : -1);
    if (is_int($b) || $a[0] !== $b[0]) return $a[0] ? -1 : 1;
    $c = self::compareLimbs($a[1], $b[1]);
    return $a[0] ? -$c : $c;
  }

  /** The bits in a number's size: 0 for zero. */
  public static function bits(int|array $v): int
  {
    if (is_int($v)) return $v === 0 ? 0 : strlen(decbin(abs($v)));
    $n = count($v[1]);
    return ($n - 1) * self::BITS + strlen(decbin($v[1][$n - 1]));
  }

  /** The bytes a number takes in its shortest form. */
  public static function size(int|array $v): int { return $v === 0 ? 0 : (self::bits($v) >> 3) + 1; }

  // ── arithmetic ─────────────────────────────────────────────────────────────────────────────────────────────────────
  public static function negate(int|array $v): int|array { return is_int($v) ? -$v : [!$v[0], $v[1]]; }

  public static function add(int|array $a, int|array $b): int|array
  {
    if (is_int($a) && is_int($b)) return self::ofInt($a + $b);
    [$na, $la] = self::limbs($a);
    [$nb, $lb] = self::limbs($b);
    if ($na === $nb) return self::number($na, self::addLimbs($la, $lb));
    return self::compareLimbs($la, $lb) >= 0 ? self::number($na, self::subLimbs($la, $lb)) : self::number($nb, self::subLimbs($lb, $la));
  }

  public static function subtract(int|array $a, int|array $b): int|array { return self::add($a, self::negate($b)); }

  public static function multiply(int|array $a, int|array $b): int|array
  {
    if (is_int($a) && is_int($b) && abs($a) < 1 << 31 && abs($b) < 1 << 31) return self::ofInt($a * $b);
    [$na, $la] = self::limbs($a);
    [$nb, $lb] = self::limbs($b);
    return self::number($na !== $nb, self::mulLimbs($la, $lb));
  }

  /** [$a / $b, the remainder]. $b is not zero. */
  public static function divide(int|array $a, int|array $b): array
  {
    if (is_int($a) && is_int($b)) return [intdiv($a, $b), $a % $b];
    [$na, $la] = self::limbs($a);
    [$nb, $lb] = self::limbs($b);
    [$q, $r] = self::divLimbs($la, $lb);
    return [self::number($na !== $nb, $q), self::number($na, $r)];
  }

  /** $v times 2 to the $n. */
  public static function shiftLeft(int|array $v, int $n): int|array
  {
    [$neg, $limbs] = self::limbs($v);
    return self::number($neg, self::shlLimbs($limbs, $n));
  }

  /** $v divided by 2 to the $n, truncating toward zero. */
  public static function shiftRight(int|array $v, int $n): int|array
  {
    [$neg, $limbs] = self::limbs($v);
    return self::number($neg, self::shrLimbs($limbs, $n));
  }

  // ── limbs ──────────────────────────────────────────────────────────────────────────────────────────────────────────
  /** An int as a number: itself, or its limbs when it is too big for one. */
  private static function ofInt(int $v): int|array
  {
    if ($v > -self::INT && $v < self::INT) return $v;
    return [$v < 0, self::limbs($v)[1]];
  }

  /** A number's sign and its limbs, none for zero. */
  private static function limbs(int|array $v): array
  {
    if (!is_int($v)) return $v;
    $out = [];
    for ($m = abs($v); $m > 0; $m >>= self::BITS) $out[] = $m & self::MASK;
    return [$v < 0, $out];
  }

  /** The number of this sign and these limbs, the zeros on top dropped. */
  private static function number(bool $neg, array $limbs): int|array
  {
    for ($n = count($limbs); $n > 0 && $limbs[$n - 1] === 0; $n--) array_pop($limbs);
    if ($n > 2) return [$neg, $limbs];
    $v = ($limbs[0] ?? 0) | ($limbs[1] ?? 0) << self::BITS;
    return $neg ? -$v : $v;
  }

  private static function compareLimbs(array $a, array $b): int
  {
    $n = count($a);
    if ($n !== count($b)) return $n <=> count($b);
    for ($k = $n - 1; $k >= 0; $k--) if ($a[$k] !== $b[$k]) return $a[$k] <=> $b[$k];
    return 0;
  }

  private static function addLimbs(array $a, array $b): array
  {
    if (count($a) < count($b)) [$a, $b] = [$b, $a];
    $carry = 0;
    foreach ($b as $k => $v) { $t = $a[$k] + $v + $carry; $a[$k] = $t & self::MASK; $carry = $t >> self::BITS; }
    for ($k = count($b), $n = count($a); $carry && $k < $n; $k++) { $t = $a[$k] + 1; $a[$k] = $t & self::MASK; $carry = $t >> self::BITS; }
    if ($carry) $a[] = 1;
    return $a;
  }

  /** $a less $b, where $a is not the smaller. */
  private static function subLimbs(array $a, array $b): array
  {
    $borrow = 0;
    foreach ($b as $k => $v) { $t = $a[$k] - $v - $borrow; $a[$k] = $t & self::MASK; $borrow = $t < 0 ? 1 : 0; }
    for ($k = count($b); $borrow; $k++) { $t = $a[$k] - 1; $a[$k] = $t & self::MASK; $borrow = $t < 0 ? 1 : 0; }
    return $a;
  }

  /** Column by column, as on paper: the products that share a place added up, a hundred between one carry and the next. */
  private static function mulLimbs(array $a, array $b): array
  {
    $na = count($a); $nb = count($b);
    if ($na === 0 || $nb === 0) return [];
    $out = []; $carry = 0;
    for ($k = 0, $top = $na + $nb - 1; $k < $top; $k++) {
      $sum = $carry; $carry = 0;
      $i = $k < $nb ? 0 : $k - $nb + 1;
      for ($last = $k < $na ? $k : $na - 1; $i <= $last;) {
        for ($stop = min($i + 100, $last + 1); $i < $stop; $i++) $sum += $a[$i] * $b[$k - $i];
        $carry += $sum >> self::BITS;
        $sum &= self::MASK;
      }
      $out[] = $sum;
    }
    for (; $carry > 0; $carry >>= self::BITS) $out[] = $carry & self::MASK;
    return $out;
  }

  /** [$a / $b, the remainder], $b not zero: one quotient limb at a time, each guessed from the top limbs and put right. */
  private static function divLimbs(array $a, array $b): array
  {
    if (self::compareLimbs($a, $b) < 0) return [[], $a];
    $n = count($b);
    if ($n === 1) {
      $d = $b[0]; $rest = 0; $q = $a;
      for ($k = count($a) - 1; $k >= 0; $k--) { $t = $rest << self::BITS | $a[$k]; $q[$k] = intdiv($t, $d); $rest = $t % $d; }
      return [$q, [$rest]];
    }
    // both moved left until the divisor's top bit is set, so a guess is at most two too big
    $shift = self::BITS - strlen(decbin($b[$n - 1]));
    $v = self::shlLimbs($b, $shift);
    $u = self::shlLimbs($a, $shift);
    $m = count($a) - $n;
    while (count($u) <= $m + $n) $u[] = 0;
    $q = array_fill(0, $m + 1, 0);
    $v1 = $v[$n - 1]; $v2 = $v[$n - 2];
    for ($j = $m; $j >= 0; $j--) {
      $top = $u[$j + $n] << self::BITS | $u[$j + $n - 1];
      $guess = intdiv($top, $v1); $rest = $top % $v1;
      while ($guess >= self::BASE || $guess * $v2 > ($rest << self::BITS | $u[$j + $n - 2])) {
        $guess--; $rest += $v1;
        if ($rest >= self::BASE) break;
      }
      if ($guess === 0) continue;
      $borrow = 0;
      foreach ($v as $i => $limb) {
        $t = $u[$i + $j] - $guess * $limb + $borrow;         // the borrow is negative, and >> rounds down
        $u[$i + $j] = $t & self::MASK;
        $borrow = $t >> self::BITS;
      }
      $t = $u[$j + $n] + $borrow;
      if ($t < 0) {                                          // one too big: the divisor added back
        $guess--;
        $carry = 0;
        foreach ($v as $i => $limb) { $s = $u[$i + $j] + $limb + $carry; $u[$i + $j] = $s & self::MASK; $carry = $s >> self::BITS; }
        $t += $carry;
      }
      $u[$j + $n] = $t;
      $q[$j] = $guess;
    }
    return [$q, self::shrLimbs(array_slice($u, 0, $n), $shift)];
  }

  private static function shlLimbs(array $a, int $n): array
  {
    if ($a === []) return [];
    $by = $n % self::BITS;
    $out = array_fill(0, intdiv($n, self::BITS), 0);
    $carry = 0;
    foreach ($a as $v) { $t = $v << $by | $carry; $out[] = $t & self::MASK; $carry = $t >> self::BITS; }
    if ($carry) $out[] = $carry;
    return $out;
  }

  private static function shrLimbs(array $a, int $n): array
  {
    $by = $n % self::BITS;
    $a = array_slice($a, intdiv($n, self::BITS));
    $carry = 0;
    for ($k = count($a) - 1; $k >= 0; $k--) { $v = $a[$k]; $a[$k] = $v >> $by | $carry; $carry = $v << (self::BITS - $by) & self::MASK; }
    return $a;
  }
}
