<?php
// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// ── THE `SV` SET'S NUMBERS: Bitcoin script numbers, in our own arithmetic ────────────────────────────
// A script number is little-endian sign-magnitude bytes, the sign in the high bit of the last byte, as long as the
// interpreter allows (10,000 bytes, the node's relay default). Here a number is [negative, magnitude]: the magnitude
// little-endian limbs of 30 bits, no zero limb on top, and zero is [false, []]. PHP's own 64-bit ints are all it
// needs (a limb times a limb is under 2^60), so no host needs an extension to run it, and every host gives the same
// answer.
//
// ⚠ Division truncates toward zero and a remainder takes the dividend's sign, as Bitcoin's do: -7 / 2 = -3,
//   -7 % 2 = -1. Dividing is Knuth's algorithm D (TAOCP vol. 2, §4.3.1), as Hacker's Delight writes it (divmnu).
// ⚠ Isolation (gaps §10.9): this file is the SV set's, used by interpreter-sv.php alone.
declare(strict_types=1);

final class SvNumber
{
  private const BITS = 30;
  private const BASE = 1 << 30;
  private const MASK = (1 << 30) - 1;

  // ── bytes ──────────────────────────────────────────────────────────────────────────────────────────
  /** Script-number bytes as a number: any length, minimal or not; negative zero is zero. */
  public static function fromBytes(string $b): array
  {
    $n = strlen($b);
    if ($n === 0) return [false, []];
    $neg = (ord($b[$n - 1]) & 0x80) !== 0;
    if ($neg) $b[$n - 1] = chr(ord($b[$n - 1]) & 0x7f);
    $mag = []; $acc = 0; $bits = 0;
    for ($i = 0; $i < $n; $i++) {
      $acc |= ord($b[$i]) << $bits; $bits += 8;
      if ($bits >= self::BITS) { $mag[] = $acc & self::MASK; $acc >>= self::BITS; $bits -= self::BITS; }
    }
    if ($bits > 0) $mag[] = $acc;
    $mag = self::trim($mag);
    return [$neg && $mag !== [], $mag];
  }

  /** A number as its minimal script-number bytes. */
  public static function toBytes(array $x): string
  {
    [$neg, $mag] = $x;
    if ($mag === []) return '';
    $out = ''; $acc = 0; $bits = 0;
    foreach ($mag as $limb) {
      $acc |= $limb << $bits; $bits += self::BITS;
      while ($bits >= 8) { $out .= chr($acc & 0xff); $acc >>= 8; $bits -= 8; }
    }
    if ($bits > 0) $out .= chr($acc & 0xff);
    $out = rtrim($out, "\x00");
    $last = ord($out[strlen($out) - 1]);
    // the sign needs a byte of its own when the top bit of the top byte is taken
    if ($last & 0x80) return $out . ($neg ? "\x80" : "\x00");
    if ($neg) $out[strlen($out) - 1] = chr($last | 0x80);
    return $out;
  }

  /** Bytes in their minimal script-number form, by the bytes alone, as the node's MinimallyEncode does. */
  public static function minimal(string $b): string
  {
    $n = strlen($b);
    if ($n === 0) return '';
    $last = ord($b[$n - 1]);
    if ($last & 0x7f) return $b;                             // the last byte holds more than the sign
    if ($n === 1) return '';                                 // 0x00 or 0x80 alone: zero
    if (ord($b[$n - 2]) & 0x80) return $b;                   // the byte before needs the last as its sign
    $i = $n - 1;
    while ($i > 0 && $b[$i - 1] === "\x00") $i--;
    if ($i === 0) return '';                                 // nothing but zeros: zero
    $top = ord($b[$i - 1]);
    return ($top & 0x80) ? substr($b, 0, $i) . chr($last) : substr($b, 0, $i - 1) . chr($top | $last);
  }

  public static function fromInt(int $i): array
  {
    if ($i >= 0) return [false, self::limbs($i)];
    return [true, self::addMag(self::limbs(-($i + 1)), [1])];   // PHP_INT_MIN has no positive int
  }

  /** A number checked first to be small (a depth, a size, a position, a count): as a PHP int. */
  public static function toInt(array $x): int
  {
    [$neg, $mag] = $x;
    if (count($mag) > 2) throw new LogicException('SvNumber::toInt: a number of more than 60 bits');
    $v = 0;
    for ($k = count($mag) - 1; $k >= 0; $k--) $v = ($v << self::BITS) | $mag[$k];
    return $neg ? -$v : $v;
  }

  /** A decimal string, an optional minus sign then digits, as the node's script tests write numbers. */
  public static function fromDecimal(string $s): array
  {
    $neg = str_starts_with($s, '-');
    $digits = $neg ? substr($s, 1) : $s;
    if ($digits === '' || strspn($digits, '0123456789') !== strlen($digits))
      throw new InvalidArgumentException("SvNumber::fromDecimal: not a decimal number: $s");
    $mag = [];
    foreach (str_split($digits, 9) as $chunk) {             // 10^9 is under 2^30, one limb
      $mag = self::mulSmall($mag, 10 ** strlen($chunk));
      $mag = self::addMag($mag, self::limbs((int)$chunk));
    }
    $mag = self::trim($mag);
    return [$neg && $mag !== [], $mag];
  }

  // ── comparing ──────────────────────────────────────────────────────────────────────────────────────
  public static function sign(array $x): int { return $x[1] === [] ? 0 : ($x[0] ? -1 : 1); }

  public static function cmp(array $a, array $b): int
  {
    if ($a[0] !== $b[0]) return $a[0] ? -1 : 1;              // zero is never negative, so the signs decide
    $c = self::cmpMag($a[1], $b[1]);
    return $a[0] ? -$c : $c;
  }

  /** The bits in the magnitude: 0 for zero. */
  public static function bitLength(array $x): int
  {
    $mag = $x[1];
    if ($mag === []) return 0;
    return (count($mag) - 1) * self::BITS + strlen(decbin($mag[count($mag) - 1]));
  }

  // ── arithmetic ─────────────────────────────────────────────────────────────────────────────────────
  public static function neg(array $x): array { return $x[1] === [] ? $x : [!$x[0], $x[1]]; }
  public static function abs(array $x): array { return [false, $x[1]]; }

  public static function add(array $a, array $b): array
  {
    if ($a[0] === $b[0]) return [$a[0], self::addMag($a[1], $b[1])];
    $c = self::cmpMag($a[1], $b[1]);
    if ($c === 0) return [false, []];
    return $c > 0 ? [$a[0], self::subMag($a[1], $b[1])] : [$b[0], self::subMag($b[1], $a[1])];
  }

  public static function sub(array $a, array $b): array { return self::add($a, self::neg($b)); }

  public static function mul(array $a, array $b): array
  {
    $m = self::mulMag($a[1], $b[1]);
    return [$m !== [] && $a[0] !== $b[0], $m];
  }

  /** $a / $b, truncating toward zero. $b is not zero. */
  public static function divTrunc(array $a, array $b): array
  {
    [$q] = self::divModMag($a[1], $b[1]);
    return [$q !== [] && $a[0] !== $b[0], $q];
  }

  /** $a % $b, the sign of $a. $b is not zero. */
  public static function modTrunc(array $a, array $b): array
  {
    [, $r] = self::divModMag($a[1], $b[1]);
    return [$r !== [] && $a[0], $r];
  }

  /** $x × 2^$n. */
  public static function shiftLeft(array $x, int $n): array { return [$x[0], self::shlMag($x[1], $n)]; }

  /** $x / 2^$n, truncating toward zero. */
  public static function shiftRight(array $x, int $n): array
  {
    $m = self::shrMag($x[1], $n);
    return [$m !== [] && $x[0], $m];
  }

  // ── magnitudes: little-endian limbs of 30 bits ─────────────────────────────────────────────────────
  private static function limbs(int $v): array
  {
    $out = [];
    while ($v > 0) { $out[] = $v & self::MASK; $v >>= self::BITS; }
    return $out;
  }

  private static function trim(array $a): array
  {
    while ($a && end($a) === 0) array_pop($a);
    return $a;
  }

  private static function cmpMag(array $a, array $b): int
  {
    $na = count($a); $nb = count($b);
    if ($na !== $nb) return $na < $nb ? -1 : 1;
    for ($k = $na - 1; $k >= 0; $k--) if ($a[$k] !== $b[$k]) return $a[$k] < $b[$k] ? -1 : 1;
    return 0;
  }

  private static function addMag(array $a, array $b): array
  {
    if (count($a) < count($b)) [$a, $b] = [$b, $a];
    $nb = count($b); $out = []; $c = 0;
    foreach ($a as $k => $v) {
      $t = $v + ($k < $nb ? $b[$k] : 0) + $c;
      $out[] = $t & self::MASK; $c = $t >> self::BITS;
    }
    if ($c) $out[] = $c;
    return $out;
  }

  /** $a − $b, where $a is at least $b. */
  private static function subMag(array $a, array $b): array
  {
    $nb = count($b); $out = []; $borrow = 0;
    foreach ($a as $k => $v) {
      $t = $v - ($k < $nb ? $b[$k] : 0) - $borrow;
      if ($t < 0) { $t += self::BASE; $borrow = 1; } else $borrow = 0;
      $out[] = $t;
    }
    return self::trim($out);
  }

  /** A magnitude times a number under 2^30. */
  private static function mulSmall(array $a, int $m): array
  {
    $out = []; $c = 0;
    foreach ($a as $v) { $t = $v * $m + $c; $out[] = $t & self::MASK; $c = $t >> self::BITS; }
    if ($c) $out[] = $c;
    return self::trim($out);
  }

  /** Schoolbook: a sum of the old limb, a product (under 2^60) and a carry stays under 2^61. */
  private static function mulMag(array $a, array $b): array
  {
    $na = count($a); $nb = count($b);
    if ($na === 0 || $nb === 0) return [];
    $r = array_fill(0, $na + $nb, 0);
    for ($i = 0; $i < $na; $i++) {
      $ai = $a[$i];
      if ($ai === 0) continue;
      $c = 0;
      for ($j = 0; $j < $nb; $j++) {
        $t = $r[$i + $j] + $ai * $b[$j] + $c;
        $r[$i + $j] = $t & self::MASK; $c = $t >> self::BITS;
      }
      $r[$i + $nb] = $c;
    }
    return self::trim($r);
  }

  /** [$a / $b, $a % $b] for magnitudes, $b not zero. */
  private static function divModMag(array $a, array $b): array
  {
    if (self::cmpMag($a, $b) < 0) return [[], $a];
    $n = count($b);
    if ($n === 1) {                                          // one limb: short division
      $d = $b[0]; $q = array_fill(0, count($a), 0); $rem = 0;
      for ($k = count($a) - 1; $k >= 0; $k--) {
        $cur = ($rem << self::BITS) | $a[$k];
        $q[$k] = intdiv($cur, $d); $rem = $cur % $d;
      }
      return [self::trim($q), $rem ? [$rem] : []];
    }
    // normalise: shift both so the divisor's top limb has its top bit set
    $s = self::BITS - strlen(decbin($b[$n - 1]));
    $v = self::shlMag($b, $s);
    $u = self::shlMag($a, $s);
    $m = count($a) - $n;
    while (count($u) < $m + $n + 1) $u[] = 0;
    $q = array_fill(0, $m + 1, 0);
    $vTop = $v[$n - 1]; $vNext = $v[$n - 2];
    for ($j = $m; $j >= 0; $j--) {
      $num = ($u[$j + $n] << self::BITS) | $u[$j + $n - 1];
      $qhat = intdiv($num, $vTop); $rhat = $num - $qhat * $vTop;
      while ($qhat >= self::BASE || $qhat * $vNext > (($rhat << self::BITS) | $u[$j + $n - 2])) {
        $qhat--; $rhat += $vTop;
        if ($rhat >= self::BASE) break;
      }
      // multiply and subtract: u[j .. j+n] −= qhat × v
      $k = 0;
      for ($i = 0; $i < $n; $i++) {
        $p = $qhat * $v[$i];
        $t = $u[$i + $j] - $k - ($p & self::MASK);
        $u[$i + $j] = $t & self::MASK;
        $k = ($p >> self::BITS) - ($t >> self::BITS);
      }
      $t = $u[$j + $n] - $k;
      $u[$j + $n] = $t;
      $q[$j] = $qhat;
      if ($t < 0) {                                          // qhat was one too many: add v back
        $q[$j]--;
        $k = 0;
        for ($i = 0; $i < $n; $i++) {
          $t = $u[$i + $j] + $v[$i] + $k;
          $u[$i + $j] = $t & self::MASK; $k = $t >> self::BITS;
        }
        $u[$j + $n] += $k;
      }
    }
    return [self::trim($q), self::shrMag(self::trim(array_slice($u, 0, $n)), $s)];
  }

  private static function shlMag(array $a, int $n): array
  {
    if ($a === []) return [];
    $out = array_fill(0, intdiv($n, self::BITS), 0);
    $s = $n % self::BITS;
    if ($s === 0) return array_merge($out, $a);
    $c = 0;
    foreach ($a as $v) { $out[] = (($v << $s) | $c) & self::MASK; $c = $v >> (self::BITS - $s); }
    if ($c) $out[] = $c;
    return $out;
  }

  private static function shrMag(array $a, int $n): array
  {
    $na = count($a); $l = intdiv($n, self::BITS); $s = $n % self::BITS;
    if ($l >= $na) return [];
    $out = [];
    for ($k = $l; $k < $na; $k++) {
      $v = $a[$k] >> $s;
      if ($s && $k + 1 < $na) $v |= ($a[$k + 1] << (self::BITS - $s)) & self::MASK;
      $out[] = $v;
    }
    return self::trim($out);
  }
}
