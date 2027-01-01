<?php
// © 2027 sun-dive. Business Source License 1.1 - see LICENSE.
//
// ══ jetForth 4: THE JUDGE ════════════════════════════════════════════════════════════════════════════════════════════
//
// A covenant is the script in the output at a thread's tip. This runs it, from the thread, on the tick that spends that
// output. tools/interpreter-jf4.mjs is the same judge in JavaScript, for pages: the same verdict, stack, steps and words
// on every tick, which tools/verify-jf4.mjs holds the two to.
//
//   InterpreterJF4::verifyTick(the tick's own script, the covenant, the preimage)
//       → ['accepted' => true, 'stack' => its items in hex, 'steps' => how many both runs took]
//       | ['accepted' => false, 'error' => why, and the stack and steps when both runs came to their end]
//   1  the covenant starts with its declaration, VER JF 4: 62 04 00 4A 46
//   2  neither script is longer than 500,000 bytes
//   3  the tick's own script only pushes, bytes and numbers
//   4  the covenant is read before anything runs: its blocks matched, its steps counted (below)
//   5  the tick's script runs, then the covenant, as a second run, on the stack it left
//   6  the tick is accepted when the covenant leaves a true item on top. Any error refuses it, and says at which byte
// The preimage is spec §3's, which the caller builds from the tick and never takes from it (CovenantThread::judge).
// ⚠ Jf4HostError, thrown, is no verdict, and never a refusal: the covenant holds a word of stdForth, which this host
//   does not run.
//
// ── A COVENANT IS READ BEFORE IT RUNS ────────────────────────────────────────────────────────────────────────────────
// The main code runs to its first RETURN outside every IF and loop, or to the end of the script. Definitions come after
// that RETURN, one straight after another, each ending at its first EXIT outside its own IFs and loops. CALL names one
// by the byte it starts at, counted from the script's first byte. They are read as far as the last one a CALL names, and
// nothing past that is read: with no CALL, nothing after the RETURN.
// A loop's count is a number written after DO or ?DO, and a definition's address one written after CALL: 0 to 16 in one
// byte, or a push of 1 to 4 bytes, never negative. ABORT"'s message is a push written after it.
// No definition calls itself, directly or through another. So the most words a covenant can run is known before it runs:
// each word once for every pass of every loop around it, both arms of an IF, a CALL as itself and its definition. Past
// 500,000, the tick is refused with nothing run.
//
// ── STEPS ────────────────────────────────────────────────────────────────────────────────────────────────────────────
// A tick takes at most 500,000 steps, both runs together. A word that runs is one, and one more for every whole 64 bytes
// in each item it reads or writes: a push writes its bytes, a copy writes what it copies, a move or a drop reads and
// writes nothing, and a signature check also reads what the signature signs. Long multiplication goes by both lengths, so
// * is one more for every whole 1,024 of the one times the other, 32 bytes by 32. A division is its answer times the
// divisor, so /, MOD and /MOD are one more for every whole 1,024 of the divisor's length times how much longer the number
// divided is. These lengths are the numbers' in their shortest form. An ELSE or ENDIF that ends an arm not taken does not
// run. Steps are counted before the work they pay for.
//
// ── NUMBERS ──────────────────────────────────────────────────────────────────────────────────────────────────────────
// A number is its bytes, the lowest first, the top bit of the last its sign: at most 10,000 of them, read in any form
// and written in the shortest. 0 is no bytes. Division truncates toward zero, and a remainder has the sign of the number
// divided. True is 1 and false is 0; any item with a byte that is not zero is true, but for a sign alone.
declare(strict_types=1);
require_once __DIR__ . '/ops-jf4.php';
require_once __DIR__ . '/number-jf4.php';
require_once __DIR__ . '/secp256k1.php';
require_once __DIR__ . '/ed25519.php';

/** The script refuses the tick. */
final class Jf4ScriptError extends RuntimeException {}
/** This host cannot judge the tick: no verdict. */
final class Jf4HostError extends RuntimeException {}

final class InterpreterJF4
{
  /** VER, then the version it names, as a tick names it: JF, revision 4. */
  public const DECLARATION = "\x62\x04\x00\x4a\x46";
  public const MAX_SCRIPT = 500000;
  public const MAX_STEPS = 500000;
  /** CHECKSIG and ED25519-CHECKSIG count one each, CHECKMULTISIG one for each of its keys. */
  public const MAX_SIGNATURES = 100;
  /** The items on the stack and the altstack, the loops open and the calls under way, together. */
  public const MAX_ITEMS = 1000;
  public const MAX_NUMBER = 10000;
  /** One past the most steps: a count that gets there stays there. */
  private const PAST = self::MAX_STEPS + 1;

  /** @var string[] */
  private array $stack = [];
  private int $steps = 0;
  private int $signatures = 0;
  /** What a signature signs, kept, and the byte its script code starts at. */
  private ?string $signed = null;
  private int $signedFrom = -1;

  /**
   * One judging, which verifyTick makes for itself; dispatch.php makes one of nothing, to call verifyTick on.
   * @param ?string $tick the preimage, 104 bytes before the script code and its length, 52 after, or null where there is none
   */
  public function __construct(private string $lock = '', private ?string $tick = null) {}

  // ── TICKS ──────────────────────────────────────────────────────────────────────────────────────────────────────────
  /**
   * Judge a tick whose covenant declares jetForth 4.
   * @return array{accepted: bool, stack?: string[], steps?: int, error?: string} the stack's items in hex
   * @throws Jf4HostError no verdict
   */
  public static function verifyTick(string $unlocking, string $lock, ?string $preimage): array
  {
    if (PHP_INT_SIZE < 8) throw new Jf4HostError('jetForth 4 needs 64-bit integers, which this host does not have');
    try {
      if (!str_starts_with($lock, self::DECLARATION))
        throw new Jf4ScriptError('the covenant does not start with the declaration of jetForth 4, 62 04 00 4A 46');
      if (strlen($lock) > self::MAX_SCRIPT || strlen($unlocking) > self::MAX_SCRIPT)
        throw new Jf4ScriptError('a script is longer than 500,000 bytes');
      self::readTick($unlocking);
      $code = self::readCovenant($lock);
      $vm = new self($lock, $preimage !== null && strlen($preimage) >= 157 ? $preimage : null);
      $vm->run($unlocking, 0, null);
      $vm->run($lock, strlen(self::DECLARATION), $code);
    } catch (Jf4ScriptError $e) {
      return ['accepted' => false, 'error' => $e->getMessage()];
    } catch (Jf4HostError $e) {
      throw $e;
    } catch (Throwable $e) {
      throw new Jf4HostError('the judge itself failed: ' . get_class($e), 0, $e);   // its message could name a host's paths
    }
    $ran = ['stack' => array_map('bin2hex', $vm->stack), 'steps' => $vm->steps];
    if ($vm->stack && self::isTrue($vm->stack[count($vm->stack) - 1])) return ['accepted' => true] + $ran;
    return ['accepted' => false, 'error' => 'the covenant did not leave a true item on top'] + $ran;
  }

  /** The tick's own script only pushes: bytes and numbers, each whole. */
  private static function readTick(string $s): void
  {
    for ($p = 0, $end = strlen($s); $p < $end; $p = $next) {
      $op = ord($s[$p]);
      $next = $op <= 0x4e ? self::pastPush($s, $p) : ($op === 0x4f || ($op >= 0x51 && $op <= 0x60) ? $p + 1 : 0);
      if ($next === 0) throw new Jf4ScriptError("the tick's own script, byte $p: " . jf4_name($op) . ' is not a push');
      if ($next < 0) throw new Jf4ScriptError("the tick's own script, byte $p: a push runs past the end of the script");
    }
  }

  // ── READING A SCRIPT ───────────────────────────────────────────────────────────────────────────────────────────────
  /** The byte after the push at $p, or -1 where it runs past the end of the script. */
  private static function pastPush(string $s, int $p): int
  {
    $n = ord($s[$p++]);
    $end = strlen($s);
    if ($n > 0x4b) {
      $w = $n === 0x4c ? 1 : ($n === 0x4d ? 2 : 4);
      if ($p + $w > $end) return -1;
      for ($n = 0, $k = $w - 1; $k >= 0; $k--) $n = $n << 8 | ord($s[$p + $k]);
      $p += $w;
    }
    return $p + $n > $end ? -1 : $p + $n;
  }

  /** The bytes the push at $p pushes: the push whole, $past the byte after it. */
  private static function pushed(string $s, int $p, int $past): string
  {
    $op = ord($s[$p]);
    $p += $op < 0x4c ? 1 : ($op === 0x4c ? 2 : ($op === 0x4d ? 3 : 5));
    return substr($s, $p, $past - $p);
  }

  /** The number written at $p, after DO, ?DO or CALL, or -1 where there is none: not one, longer than 4 bytes, negative. */
  private static function written(string $s, int $p): int
  {
    $end = strlen($s);
    if ($p >= $end) return -1;
    $n = ord($s[$p]);
    if ($n >= 0x51 && $n <= 0x60) return $n - 0x50;
    if ($n > 4 || $p + $n >= $end || ($n > 0 && ord($s[$p + $n]) & 0x80)) return -1;
    for ($v = 0, $k = $n; $k > 0; $k--) $v = $v << 8 | ord($s[$p + $k]);
    return $v;
  }

  /** The byte after a number written at $p. */
  private static function pastWritten(string $s, int $p): int
  {
    $n = ord($s[$p]);
    return $p + 1 + ($n <= 4 ? $n : 0);
  }

  private static function at(int $p, string $why): never { throw new Jf4ScriptError("byte $p: $why"); }

  /**
   * Read a covenant as the header says, before it runs.
   * @param int $from where its code starts: after its declaration
   * @return array{jump: array<int,int>, number: array<int,int>, steps: int} by the byte a word is at: jump, where IF, NOTIF,
   *   ELSE, DO, ?DO, LOOP, +LOOP and LEAVE go when they do not go on to the next word; number, the count or the address
   *   written after DO, ?DO and CALL. steps, the most words it can run, MAX_STEPS at most
   * @throws Jf4ScriptError it is refused
   * @throws Jf4HostError it holds a word of stdForth
   */
  public static function readCovenant(string $s, int $from = 5): array
  {
    $end = strlen($s); $jump = []; $number = [];
    // the bodies, the main code and then each definition: its words, and where its CALLs start in the three lists of them
    $words = []; $firstCall = [];
    $callAt = []; $callTo = []; $callTimes = [];
    $starts = [];                                            // a definition's first byte → its body
    $furthest = -1;                                          // the furthest byte a CALL names

    $p = $from;
    for ($body = 0; $body === 0 || ($p < $end && $p <= $furthest); $body++) {
      $start = $p;
      $starts[$p] = $body;
      $firstCall[$body] = count($callAt);
      // the blocks open here, the innermost last: where each is, its word, its ELSE or the last of its LEAVEs, and the
      // most times a word around it runs; and the loops among them, each by its place in those
      $open = 0; $openAt = []; $openOp = []; $openOther = []; $openTimes = [];
      $loop = 0; $loops = [];
      $times = 1;                                            // the most times a word here runs
      $count = 0;                                            // the body's words
      $ended = false;
      while ($p < $end) {
        $here = $p;
        $op = ord($s[$p++]);
        $count += $times;
        if ($count > self::PAST) $count = self::PAST;
        if ($op <= 0x4e) {
          $p = self::pastPush($s, $here);
          if ($p < 0) self::at($here, 'a push runs past the end of the script');
          continue;
        }
        switch ($op) {
          case 0x63: case 0x64:                              // IF, NOTIF
            $openAt[$open] = $here; $openOp[$open] = $op; $openOther[$open] = -1; $openTimes[$open++] = $times;
            break;
          case 0x67: case 0x68: {                            // ELSE, ENDIF: each belongs to the innermost block, an IF
            if ($open === 0) self::at($here, jf4_name($op) . ' has no IF');
            $b = $open - 1;
            if ($openOp[$b] > 0x64) self::at($here, jf4_name($op) . ' is inside the ' . jf4_name($openOp[$b]) . " at byte $openAt[$b]");
            if ($op === 0x68) {                              // an arm taken, or an IF with no ELSE, goes past the ENDIF
              $jump[$openOther[$b] >= 0 ? $openOther[$b] : $openAt[$b]] = $p;
              $open = $b;
              break;
            }
            if ($openOther[$b] >= 0) self::at($here, 'a second ELSE for the ' . jf4_name($openOp[$b]) . " at byte $openAt[$b]");
            $jump[$openAt[$b]] = $p;                         // an arm not taken goes past the ELSE
            $openOther[$b] = $here;
            break;
          }
          case 0xb3: case 0xb4: {                            // DO, ?DO
            $n = self::written($s, $p);
            if ($n < 0) self::at($here, jf4_name($op) . ' needs its count written after it: 0 or more, in at most 4 bytes');
            $number[$here] = $n;
            $p = self::pastWritten($s, $p);
            $loops[$loop++] = $open;
            $openAt[$open] = $here; $openOp[$open] = $op; $openOther[$open] = -1; $openTimes[$open++] = $times;
            $times = min(self::PAST, $times * $n);
            break;
          }
          case 0xb5: case 0xb6: {                            // LOOP, +LOOP: back to the first word after the count
            if ($open === 0) self::at($here, jf4_name($op) . ' has no DO');
            $b = $open - 1;
            if ($openOp[$b] <= 0x64) self::at($here, jf4_name($op) . ' is inside the ' . jf4_name($openOp[$b]) . " at byte $openAt[$b]");
            $jump[$here] = self::pastWritten($s, $openAt[$b] + 1);
            $jump[$openAt[$b]] = $p;
            for ($l = $openOther[$b]; $l >= 0; $l = $before) { $before = $jump[$l]; $jump[$l] = $p; }
            $times = $openTimes[$b];
            $open = $b;
            $loop--;
            break;
          }
          case 0xb9:                                         // LEAVE: each keeps the one before it until LOOP is met
            if ($loop === 0) self::at($here, 'LEAVE is in no loop');
            $b = $loops[$loop - 1];
            $jump[$here] = $openOther[$b];
            $openOther[$b] = $here;
            break;
          case 0xb7: if ($loop === 0) self::at($here, 'I is in no loop'); break;
          case 0xb8: if ($loop < 2) self::at($here, 'J is not in two loops'); break;
          case 0xbb: {                                       // CALL
            $n = self::written($s, $p);
            if ($n < 0) self::at($here, 'CALL needs its definition\'s address written after it: 0 or more, in at most 4 bytes');
            $number[$here] = $n;
            $p = self::pastWritten($s, $p);
            $callAt[] = $here; $callTo[] = $n; $callTimes[] = $times;
            if ($n > $furthest) $furthest = $n;
            break;
          }
          case 0xbc:                                         // EXIT
            if ($body === 0) self::at($here, 'EXIT is in no definition');
            if ($open === 0) { $ended = true; break 2; }
            break;
          case 0x6a:                                         // RETURN
            if ($open === 0 && $body === 0) { $ended = true; break 2; }
            break;
          case 0xc8:                                         // ABORT"
            if ($p >= $end || ord($s[$p]) > 0x4e) self::at($here, 'ABORT" needs its message written after it, as a push');
            $p = self::pastPush($s, $p);
            if ($p < 0) self::at($here, 'ABORT"\'s message runs past the end of the script');
            break;
          case 0xbd: case 0xf0: case 0xf1: case 0xf2: case 0xf3: case 0xf4: case 0xf5: case 0xf6: case 0xf7: case 0xf8:
          case 0xf9: case 0xfa: case 0xfb: case 0xfc:        // INVOKE, and stdForth's banks
            throw new Jf4HostError("this host does not run stdForth, which the covenant uses at byte $here");
        }
      }
      if (!$ended) {
        if ($open > 0) self::at($openAt[$open - 1], jf4_name($openOp[$open - 1]) . ' has no ' . ($openOp[$open - 1] > 0x64 ? 'LOOP' : 'ENDIF'));
        if ($body > 0) self::at($start, 'the definition that starts here has no EXIT');
      }
      $words[$body] = $count;
    }
    foreach ($callTo as $k => $to)
      if (($starts[$to] ?? 0) === 0) self::at($callAt[$k], "CALL: no definition starts at byte $to");

    // Each body's steps: its own words, and for each CALL its definition's as many times as the CALL runs. A definition
    // is counted before the body that calls it; one met again on the way down to itself calls itself.
    $firstCall[$body] = count($callAt);
    $next = $firstCall; $steps = []; $under = [];
    for ($first = 0; $first < $body; $first++) {
      if (isset($steps[$first])) continue;
      $way = [$first]; $deep = 1;
      while ($deep > 0) {
        $b = $way[$deep - 1];
        $under[$b] = true;
        $c = $next[$b];
        if ($c === $firstCall[$b + 1]) { $steps[$b] = $words[$b]; $under[$b] = false; $deep--; continue; }
        $d = $starts[$callTo[$c]];
        if ($under[$d] ?? false) self::at($callAt[$c], "CALL: the definition at byte $callTo[$c] calls itself");
        if (!isset($steps[$d])) { $way[$deep++] = $d; continue; }
        $words[$b] = min(self::PAST, $words[$b] + $callTimes[$c] * $steps[$d]);
        $next[$b]++;
      }
    }
    if ($steps[0] > self::MAX_STEPS) throw new Jf4ScriptError('the covenant can take more than 500,000 steps');
    return ['jump' => $jump, 'number' => $number, 'steps' => $steps[0]];
  }

  // ── ITEMS ──────────────────────────────────────────────────────────────────────────────────────────────────────────
  /** True when a byte is not zero, a sign alone in the last byte aside. */
  private static function isTrue(string $b): bool
  {
    $n = strlen($b);
    $zeros = strspn($b, "\x00");
    return $zeros < $n - 1 || ($zeros === $n - 1 && $b[$zeros] !== "\x80");
  }

  private static function number(string $b): int|array
  {
    if (isset($b[self::MAX_NUMBER])) throw new Jf4ScriptError('a number is longer than 10,000 bytes');
    return Jf4Number::read($b);
  }

  private static function bytes(int|array $v): string
  {
    $b = Jf4Number::bytes($v);
    if (isset($b[self::MAX_NUMBER])) throw new Jf4ScriptError('a result is longer than 10,000 bytes');
    return $b;
  }

  /** SUBSTR's, LEFT's and RIGHT's numbers, which Bitcoin reads in at most 9 bytes, the ninth only a sign: a place in a
   *  byte string or a length, or -1 for a number that is neither. */
  private static function place(string $b): int
  {
    $n = strlen($b);
    if ($n > 9 || ($n === 9 && ord($b[8]) & 0x7f)) return -1;
    $v = Jf4Number::read($b);
    return is_int($v) && $v >= 0 && $v <= 0x7fffffff ? $v : -1;
  }

  /** A byte string as one row of bits, the first byte's high bit first, moved $n places: its length kept, zeros coming in. */
  private static function shiftBits(string $x, int|array $n, bool $left): string
  {
    $len = strlen($x);
    if (!is_int($n) || $n >= 8 * $len) return str_repeat("\x00", $len);
    $by = intdiv($n, 8); $bits = $n % 8;
    $x = $left ? substr($x, $by) . str_repeat("\x00", $by) : str_repeat("\x00", $by) . substr($x, 0, $len - $by);
    if ($bits === 0) return $x;
    // every byte's two parts, each by a table of the 256 bytes: the one that stays and the one its neighbour takes
    static $tables = [], $all = null;
    $all ??= implode('', array_map('chr', range(0, 255)));
    $tables[$left ? $bits : -$bits] ??= [
      implode('', array_map(fn(int $b) => chr(($left ? $b << $bits : $b >> $bits) & 0xff), range(0, 255))),
      implode('', array_map(fn(int $b) => chr(($left ? $b >> (8 - $bits) : $b << (8 - $bits)) & 0xff), range(0, 255)))];
    [$stays, $goes] = $tables[$left ? $bits : -$bits];
    $moved = strtr($x, $all, $goes);
    return strtr($x, $all, $stays) | ($left ? substr($moved, 1) . "\x00" : "\x00" . substr($moved, 0, $len - 1));
  }

  // ── SIGNATURES ─────────────────────────────────────────────────────────────────────────────────────────────────────
  /** BIP66: 30 L 02 lenR R 02 lenS S, then the type byte; L the length up to it, R and S not empty, negative or padded. */
  private static function isStrictDer(string $sig): bool
  {
    $n = strlen($sig);
    if ($n < 9 || $n > 73) return false;
    $b = array_values(unpack('C*', $sig));
    if ($b[0] !== 0x30 || $b[1] !== $n - 3) return false;
    $r = $b[3];
    if (5 + $r >= $n) return false;
    $t = $b[5 + $r];
    if ($r + $t + 7 !== $n) return false;
    if ($b[2] !== 0x02 || $r === 0 || $b[4] & 0x80 || ($r > 1 && $b[4] === 0 && !($b[5] & 0x80))) return false;
    return $b[4 + $r] === 0x02 && $t > 0 && !($b[6 + $r] & 0x80) && !($t > 1 && $b[6 + $r] === 0 && !($b[7 + $r] & 0x80));
  }

  /** CHECKSIG: whether the signature, its type byte off, is the key's over HASH256 of the preimage. Its encodings come
   *  first: a signature that is not empty is strict DER with the type byte 0x01; a key is 33 bytes from 02 or 03, or 65
   *  from 04. */
  private function checkSignature(string $sig, string $key, int $from): bool
  {
    if ($sig !== '') {
      if (!self::isStrictDer($sig)) throw new Jf4ScriptError('the signature is not strict DER');
      if ($sig[strlen($sig) - 1] !== "\x01") throw new Jf4ScriptError('the signature\'s type byte is not 0x01');
    }
    $n = strlen($key);
    if (!(($n === 33 && ($key[0] === "\x02" || $key[0] === "\x03")) || ($n === 65 && $key[0] === "\x04")))
      throw new Jf4ScriptError('the public key is not 33 bytes from 02 or 03, or 65 from 04');
    if ($sig === '') return false;
    $pre = $this->preimage($from);
    $this->step(strlen($pre) >> 6);
    return Secp256k1::verifyDigest(substr($sig, 0, -1), $key, hash('sha256', hash('sha256', $pre, true), true));
  }

  /** The preimage a signature signs here: the tick's, its script code the covenant from the last CODESEPARATOR run on. */
  private function preimage(int $from): string
  {
    if ($this->tick === null) throw new Jf4ScriptError('there is no tick to read');
    if ($this->signedFrom !== $from) {
      $n = strlen($this->lock) - $from;
      $size = $n < 0xfd ? chr($n) : ($n <= 0xffff ? "\xfd" . pack('v', $n) : "\xfe" . pack('V', $n));
      $this->signed = substr($this->tick, 0, 104) . $size . substr($this->lock, $from) . substr($this->tick, -52);
      $this->signedFrom = $from;
    }
    return $this->signed;
  }

  /** A field of the tick: $n bytes from $from, counted from the end where negative. */
  private function field(int $from, int $n): string
  {
    if ($this->tick === null) throw new Jf4ScriptError('there is no tick to read');
    return substr($this->tick, $from, $n);
  }

  // ── THE RUNS ───────────────────────────────────────────────────────────────────────────────────────────────────────
  private function step(int $n): void
  {
    $this->steps += $n;
    if ($this->steps > self::MAX_STEPS) throw new Jf4ScriptError('the tick takes more than 500,000 steps');
  }
  private function sign(int $n): void
  {
    $this->signatures += $n;
    if ($this->signatures > self::MAX_SIGNATURES) throw new Jf4ScriptError('the tick makes more than 100 signature checks');
  }
  /** A word that takes $k items, where the stack or the altstack holds fewer. */
  private static function few(int $k, int $op, int $held, string $stack = 'stack'): never
  {
    throw new Jf4ScriptError(jf4_name($op) . " takes $k item" . ($k === 1 ? '' : 's') . ", and the $stack holds $held");
  }

  /**
   * Run a script on the stack, with an altstack, loops and calls of its own.
   * @param int $pc           where it starts
   * @param ?array $code      what readCovenant gives of it; the tick's own script, which only pushes, has none
   */
  private function run(string $s, int $pc, ?array $code): void
  {
    // Each stack is an array and how many items it holds: what lies past that is left over, and never read.
    $st = $this->stack; $n = count($st);
    $alt = []; $an = 0;
    $loopAt = []; $loopTo = []; $ln = 0;                     // the loops open: each one's counter, and what it goes up to
    $back = []; $kept = []; $cn = 0;                         // the calls under way: where each goes back to, and the loops open before it
    $jump = $code['jump'] ?? []; $number = $code['number'] ?? [];
    $end = strlen($s);
    $here = $pc;                                             // the word running
    $codeFrom = 0;                                           // where the script code starts: after the last CODESEPARATOR run
    try {
      while ($pc < $end) {
        $here = $pc;
        $op = ord($s[$pc++]);
        if (++$this->steps > self::MAX_STEPS) $this->step(0);
        if ($op <= 0x4b) {
          $x = substr($s, $pc, $op);
          $pc += $op;
          if ($op > 63) $this->step(1);
          $st[$n++] = $x;
        } else switch ($op) {
          case 0x4c: case 0x4d: case 0x4e: {
            $pc = self::pastPush($s, $here);
            $x = self::pushed($s, $here, $pc);
            $this->step(strlen($x) >> 6);
            $st[$n++] = $x;
            break;
          }
          case 0x4f: $st[$n++] = "\x81"; break;              // -1
          case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57: case 0x58: case 0x59: case 0x5a:
          case 0x5b: case 0x5c: case 0x5d: case 0x5e: case 0x5f: case 0x60:
            $st[$n++] = chr($op - 0x50); break;              // 1 to 16

          // ── control ──
          case 0x61: break;                                  // NOP
          case 0x62: throw new Jf4ScriptError('VER is valid only as the first word');
          case 0x63: case 0x64:                              // IF, NOTIF
            if ($n < 1) self::few(1, $op, $n);
            $x = $st[--$n];
            if (isset($x[63])) $this->step(strlen($x) >> 6);
            if (self::isTrue($x) !== ($op === 0x63)) $pc = $jump[$here];
            break;
          case 0x67: $pc = $jump[$here]; break;              // ELSE: the arm taken ends
          case 0x68: break;                                  // ENDIF
          case 0x69:                                         // VERIFY
            if ($n < 1) self::few(1, $op, $n);
            $x = $st[--$n];
            if (isset($x[63])) $this->step(strlen($x) >> 6);
            if (!self::isTrue($x)) throw new Jf4ScriptError('VERIFY failed');
            break;
          case 0x6a: break 2;                                // RETURN

          // ── loops ──
          case 0xb3: case 0xb4: {                            // DO, ?DO
            $to = $number[$here];
            if ($op === 0xb4) {                              // as many passes as asked, the count at most
              if ($n < 1) self::few(1, $op, $n);
              $x = $st[--$n];
              if (isset($x[63])) $this->step(strlen($x) >> 6);
              $v = self::number($x);
              if (Jf4Number::compare($v, $to) < 0) $to = is_int($v) && $v > 0 ? $v : 0;
            }
            if ($to === 0) { $pc = $jump[$here]; break; }
            $pc = self::pastWritten($s, $pc);
            $loopAt[$ln] = 0; $loopTo[$ln++] = $to;
            break;
          }
          case 0xb5:                                         // LOOP
            if (++$loopAt[$ln - 1] < $loopTo[$ln - 1]) $pc = $jump[$here]; else $ln--;
            break;
          case 0xb6: {                                       // +LOOP
            if ($n < 1) self::few(1, $op, $n);
            $x = $st[--$n];
            if (isset($x[63])) $this->step(strlen($x) >> 6);
            $v = self::number($x);
            if (Jf4Number::sign($v) < 1) throw new Jf4ScriptError('+LOOP: the step is less than 1');
            if (is_int($v) && $v < $loopTo[$ln - 1] - $loopAt[$ln - 1]) { $loopAt[$ln - 1] += $v; $pc = $jump[$here]; }
            else $ln--;
            break;
          }
          case 0xb7: $st[$n++] = Jf4Number::bytes($loopAt[$ln - 1]); break;          // I
          case 0xb8: $st[$n++] = Jf4Number::bytes($loopAt[$ln - 2]); break;          // J
          case 0xb9: $ln--; $pc = $jump[$here]; break;       // LEAVE
          case 0xba: break;                                  // UNLOOP: nothing to drop

          // ── definitions ──
          case 0xbb: $back[$cn] = self::pastWritten($s, $pc); $kept[$cn++] = $ln; $pc = $number[$here]; break;       // CALL
          case 0xbc: $pc = $back[--$cn]; $ln = $kept[$cn]; break;                    // EXIT: the loops it leaves go with it

          // ── moves and drops: nothing read or written ──
          case 0x6b: if ($n < 1) self::few(1, $op, $n); $alt[$an++] = $st[--$n]; break;                              // >R
          case 0x6c: if ($an < 1) self::few(1, $op, $an, 'altstack'); $st[$n++] = $alt[--$an]; break;                // R>
          case 0xbf:                                         // 2>R
            if ($n < 2) self::few(2, $op, $n);
            $alt[$an++] = $st[$n - 2]; $alt[$an++] = $st[$n - 1]; $n -= 2;
            break;
          case 0xc0:                                         // 2R>
            if ($an < 2) self::few(2, $op, $an, 'altstack');
            $st[$n++] = $alt[$an - 2]; $st[$n++] = $alt[$an - 1]; $an -= 2;
            break;
          case 0x6d: if ($n < 2) self::few(2, $op, $n); $n -= 2; break;              // 2DROP
          case 0x71:                                         // 2ROT
            if ($n < 6) self::few(6, $op, $n);
            $x = $st[$n - 6]; $y = $st[$n - 5];
            $st[$n - 6] = $st[$n - 4]; $st[$n - 5] = $st[$n - 3]; $st[$n - 4] = $st[$n - 2]; $st[$n - 3] = $st[$n - 1];
            $st[$n - 2] = $x; $st[$n - 1] = $y;
            break;
          case 0x72:                                         // 2SWAP
            if ($n < 4) self::few(4, $op, $n);
            $x = $st[$n - 4]; $y = $st[$n - 3];
            $st[$n - 4] = $st[$n - 2]; $st[$n - 3] = $st[$n - 1];
            $st[$n - 2] = $x; $st[$n - 1] = $y;
            break;
          case 0x75: if ($n < 1) self::few(1, $op, $n); $n--; break;                 // DROP
          case 0x77: if ($n < 2) self::few(2, $op, $n); $st[$n - 2] = $st[$n - 1]; $n--; break;                      // NIP
          case 0x7b:                                         // ROT
            if ($n < 3) self::few(3, $op, $n);
            $x = $st[$n - 3]; $st[$n - 3] = $st[$n - 2]; $st[$n - 2] = $st[$n - 1]; $st[$n - 1] = $x;
            break;
          case 0x7c:                                         // SWAP
            if ($n < 2) self::few(2, $op, $n);
            $x = $st[$n - 2]; $st[$n - 2] = $st[$n - 1]; $st[$n - 1] = $x;
            break;

          // ── copies: what they copy is written ──
          case 0x6e: case 0x6f: case 0x70: {                 // 2DUP, 3DUP, 2OVER
            $from = $op === 0x6e ? 2 : ($op === 0x6f ? 3 : 4);
            if ($n < $from) self::few($from, $op, $n);
            for ($k = $op === 0x6f ? 3 : 2; $k > 0; $k--) {
              $x = $st[$n - $from];
              if (isset($x[63])) $this->step(strlen($x) >> 6);
              $st[$n++] = $x;
            }
            break;
          }
          case 0x73: case 0x76: case 0x78: case 0x7d: {      // ?DUP, DUP, OVER, TUCK
            $k = $op === 0x73 || $op === 0x76 ? 1 : 2;
            if ($n < $k) self::few($k, $op, $n);
            $x = $st[$op === 0x78 ? $n - 2 : $n - 1];
            if ($op === 0x73 && !self::isTrue($x)) break;
            if (isset($x[63])) $this->step(strlen($x) >> 6);
            if ($op === 0x7d) { $st[$n - 1] = $st[$n - 2]; $st[$n - 2] = $x; }
            $st[$n++] = $x;
            break;
          }
          case 0xbe: case 0xc1:                              // R@, 2R@
            $k = $op === 0xbe ? 1 : 2;
            if ($an < $k) self::few($k, $op, $an, 'altstack');
            for (; $k > 0; $k--) {
              $x = $alt[$an - $k];
              if (isset($x[63])) $this->step(strlen($x) >> 6);
              $st[$n++] = $x;
            }
            break;
          case 0x79: case 0x7a: {                            // PICK copies, ROLL moves; n itself is free
            if ($n < 2) self::few(2, $op, $n);
            $v = self::number($st[--$n]);
            if (!is_int($v) || $v < 0 || $v >= $n) throw new Jf4ScriptError(jf4_name($op) . ': no item is that deep');
            $k = $n - 1 - $v;
            $x = $st[$k];
            if ($op === 0x79) {
              if (isset($x[63])) $this->step(strlen($x) >> 6);
              $st[$n++] = $x;
            } elseif ($v < 200) {
              for ($last = $n - 1; $k < $last; $k++) $st[$k] = $st[$k + 1];
              $st[$k] = $x;
            } else {                                         // deep down, one call that moves them all takes less time
              array_splice($st, $k, 1);
              $st[$n - 1] = $x;
            }
            break;
          }
          case 0x74: $st[$n] = Jf4Number::bytes($n); $n++; break;                    // DEPTH
          case 0x82: if ($n < 1) self::few(1, $op, $n); $st[$n] = Jf4Number::bytes(strlen($st[$n - 1])); $n++; break;   // SIZE

          // ── byte strings ──
          case 0x7e: {                                       // CAT
            if ($n < 2) self::few(2, $op, $n);
            $y = $st[--$n]; $x = $st[--$n];
            $a = strlen($x); $b = strlen($y);
            $this->step(($a >> 6) + ($b >> 6));
            $this->step(($a + $b) >> 6);
            $st[$n++] = $x . $y;
            break;
          }
          case 0x7f: {                                       // SUBSTR ( data begin count )
            if ($n < 3) self::few(3, $op, $n);
            $z = $st[--$n]; $y = $st[--$n]; $x = $st[--$n];
            $this->step((strlen($x) >> 6) + (strlen($y) >> 6) + (strlen($z) >> 6));
            $a = self::place($y); $b = self::place($z); $size = strlen($x);
            if ($a < 0 || $a >= $size || $b < 0 || $b > $size - $a) throw new Jf4ScriptError('SUBSTR: out of range');
            $this->step($b >> 6);
            $st[$n++] = substr($x, $a, $b);
            break;
          }
          case 0x80: case 0x81: {                            // LEFT, RIGHT ( data n ): the first n, the last n
            if ($n < 2) self::few(2, $op, $n);
            $y = $st[--$n]; $x = $st[--$n];
            $this->step((strlen($x) >> 6) + (strlen($y) >> 6));
            $a = self::place($y); $size = strlen($x);
            if ($a < 0 || $a > $size) throw new Jf4ScriptError(jf4_name($op) . ': out of range');
            $this->step($a >> 6);
            $st[$n++] = $op === 0x80 ? substr($x, 0, $a) : substr($x, $size - $a);
            break;
          }
          case 0xb0: {                                       // SPLIT ( data n )
            if ($n < 2) self::few(2, $op, $n);
            $y = $st[--$n]; $x = $st[--$n];
            $this->step((strlen($x) >> 6) + (strlen($y) >> 6));
            $a = self::number($y); $size = strlen($x);
            if (!is_int($a) || $a < 0 || $a > $size) throw new Jf4ScriptError('SPLIT: out of range');
            $this->step($a >> 6);
            $this->step(($size - $a) >> 6);
            $st[$n++] = substr($x, 0, $a); $st[$n++] = substr($x, $a);
            break;
          }
          case 0xb1: {                                       // NUM2BIN ( n size )
            if ($n < 2) self::few(2, $op, $n);
            $y = $st[--$n]; $x = $st[--$n];
            $this->step((strlen($x) >> 6) + (strlen($y) >> 6));
            $size = self::number($y); $x = Jf4Number::shortest($x); $a = strlen($x);
            if (!is_int($size) || $size < 0 || $size > 0x7fffffff) throw new Jf4ScriptError('NUM2BIN: the size is out of range');
            if ($a > $size) throw new Jf4ScriptError('NUM2BIN: the number does not fit the size');
            $this->step($size >> 6);
            if ($a > 0 && $a < $size) {                      // its sign goes last
              $top = ord($x[$a - 1]);
              $x[$a - 1] = chr($top & 0x7f);
              $x = str_pad($x, $size - 1, "\x00") . chr($top & 0x80);
            }
            $st[$n++] = str_pad($x, $size, "\x00");
            break;
          }
          case 0xb2: {                                       // BIN2NUM
            if ($n < 1) self::few(1, $op, $n);
            $x = $st[--$n];
            $this->step(strlen($x) >> 6);
            $x = Jf4Number::shortest($x);
            if (isset($x[self::MAX_NUMBER])) throw new Jf4ScriptError('a number is longer than 10,000 bytes');
            $this->step(strlen($x) >> 6);
            $st[$n++] = $x;
            break;
          }

          // ── bits ──
          case 0x83:                                         // INVERT
            if ($n < 1) self::few(1, $op, $n);
            $x = $st[$n - 1];
            $this->step(strlen($x) >> 6);
            $this->step(strlen($x) >> 6);
            $st[$n - 1] = ~$x;
            break;
          case 0x84: case 0x85: case 0x86: {                 // AND, OR, XOR
            if ($n < 2) self::few(2, $op, $n);
            $y = $st[--$n]; $x = $st[--$n];
            $a = strlen($x); $b = strlen($y);
            $this->step(($a >> 6) + ($b >> 6));
            if ($a !== $b) throw new Jf4ScriptError(jf4_name($op) . ": $a bytes and $b, which must be the same");
            $this->step($a >> 6);
            $st[$n++] = $op === 0x84 ? $x & $y : ($op === 0x85 ? $x | $y : $x ^ $y);
            break;
          }
          case 0xc5: case 0xc6: {                            // LSHIFTBITS, RSHIFTBITS
            if ($n < 2) self::few(2, $op, $n);
            $y = $st[--$n]; $x = $st[--$n];
            $this->step((strlen($x) >> 6) + (strlen($y) >> 6));
            $v = self::number($y);
            if (Jf4Number::sign($v) < 0) throw new Jf4ScriptError(jf4_name($op) . ': a negative shift');
            $this->step(strlen($x) >> 6);
            $st[$n++] = self::shiftBits($x, $v, $op === 0xc5);
            break;
          }
          case 0x87: case 0x88: {                            // EQUAL, EQUALVERIFY
            if ($n < 2) self::few(2, $op, $n);
            $y = $st[--$n]; $x = $st[--$n];
            if (isset($x[63]) || isset($y[63])) $this->step((strlen($x) >> 6) + (strlen($y) >> 6));
            if ($op === 0x87) $st[$n++] = $x === $y ? "\x01" : '';
            elseif ($x !== $y) throw new Jf4ScriptError('EQUALVERIFY failed');
            break;
          }

          // ── numbers ──
          case 0x8b: case 0x8c: case 0x8d: case 0x8e: case 0x8f: case 0x90: case 0x91: case 0x92: case 0xc2: case 0xc3: {
            if ($n < 1) self::few(1, $op, $n);
            $x = $st[--$n];
            if (isset($x[63])) $this->step(strlen($x) >> 6);
            $a = self::number($x);
            switch ($op) {
              case 0x8b: $x = self::bytes(Jf4Number::add($a, 1)); break;             // 1+
              case 0x8c: $x = self::bytes(Jf4Number::add($a, -1)); break;            // 1-
              case 0x8d: $x = self::bytes(Jf4Number::add($a, $a)); break;            // 2*
              case 0x8e: $x = self::bytes(is_int($a) ? intdiv($a, 2) : Jf4Number::shiftRight($a, 1)); break;         // 2/
              case 0x8f: $x = self::bytes(Jf4Number::negate($a)); break;             // NEGATE
              case 0x90: $x = self::bytes(Jf4Number::sign($a) < 0 ? Jf4Number::negate($a) : $a); break;              // ABS
              case 0x91: $x = $a === 0 ? "\x01" : ''; break;                         // 0=
              case 0x92: $x = $a !== 0 ? "\x01" : ''; break;                         // 0<>
              case 0xc2: $x = Jf4Number::sign($a) < 0 ? "\x01" : ''; break;          // 0<
              case 0xc3: $x = Jf4Number::sign($a) > 0 ? "\x01" : ''; break;          // 0>
            }
            if (isset($x[63])) $this->step(strlen($x) >> 6);
            $st[$n++] = $x;
            break;
          }
          case 0x93: case 0x94: case 0x95: case 0x96: case 0x97: case 0xc4: case 0xa3: case 0xa4: {
            if ($n < 2) self::few(2, $op, $n);
            $y = $st[--$n]; $x = $st[--$n];
            if (isset($x[63]) || isset($y[63])) $this->step((strlen($x) >> 6) + (strlen($y) >> 6));
            $a = self::number($x); $b = self::number($y);
            switch ($op) {
              case 0x93: $v = Jf4Number::add($a, $b); break;                         // +
              case 0x94: $v = Jf4Number::subtract($a, $b); break;                    // -
              case 0x95:                                                             // *
                if (!is_int($a) || !is_int($b)) $this->step(Jf4Number::size($a) * Jf4Number::size($b) >> 10);
                $v = Jf4Number::multiply($a, $b);
                break;
              case 0x96: case 0x97: case 0xc4:                                       // /, MOD, /MOD: the remainder, then the quotient
                if ($b === 0) throw new Jf4ScriptError(jf4_name($op) . ': division by zero');
                if (!is_int($a)) $this->step(max(0, Jf4Number::size($a) - Jf4Number::size($b)) * Jf4Number::size($b) >> 10);
                [$v, $rest] = Jf4Number::divide($a, $b);
                if ($op === 0x96) break;
                $x = self::bytes($rest);
                if (isset($x[63])) $this->step(strlen($x) >> 6);
                $st[$n++] = $x;
                if ($op === 0x97) break 2;
                break;
              case 0xa3: $v = Jf4Number::compare($a, $b) < 0 ? $a : $b; break;       // MIN
              case 0xa4: $v = Jf4Number::compare($a, $b) > 0 ? $a : $b; break;       // MAX
            }
            $x = self::bytes($v);
            if (isset($x[63])) $this->step(strlen($x) >> 6);
            $st[$n++] = $x;
            break;
          }
          case 0x9a: case 0x9b: case 0x9c: case 0x9d: case 0x9e: case 0x9f: case 0xa0: case 0xa1: case 0xa2: {
            if ($n < 2) self::few(2, $op, $n);
            $y = $st[--$n]; $x = $st[--$n];
            if (isset($x[63]) || isset($y[63])) $this->step((strlen($x) >> 6) + (strlen($y) >> 6));
            $a = self::number($x); $b = self::number($y);
            if ($op <= 0x9b) $f = $op === 0x9a ? $a !== 0 && $b !== 0 : $a !== 0 || $b !== 0;                        // BOOLAND, BOOLOR
            else {
              $c = Jf4Number::compare($a, $b);
              $f = match ($op) { 0x9c, 0x9d => $c === 0, 0x9e => $c !== 0,           // =, NUMEQUALVERIFY, <>
                0x9f => $c < 0, 0xa0 => $c > 0, 0xa1 => $c <= 0, 0xa2 => $c >= 0 };  // <, >, <=, >=
            }
            if ($op !== 0x9d) $st[$n++] = $f ? "\x01" : '';
            elseif (!$f) throw new Jf4ScriptError('NUMEQUALVERIFY failed');
            break;
          }
          case 0xa5: {                                       // WITHIN ( x min max )
            if ($n < 3) self::few(3, $op, $n);
            $z = $st[--$n]; $y = $st[--$n]; $x = $st[--$n];
            $this->step((strlen($x) >> 6) + (strlen($y) >> 6) + (strlen($z) >> 6));
            $v = self::number($x); $a = self::number($y); $b = self::number($z);
            $st[$n++] = Jf4Number::compare($a, $v) <= 0 && Jf4Number::compare($v, $b) < 0 ? "\x01" : '';
            break;
          }
          case 0x98: case 0x99: {                            // LSHIFT, RSHIFT ( x n ): x times, or divided by, 2 to the n
            if ($n < 2) self::few(2, $op, $n);
            $y = $st[--$n]; $x = $st[--$n];
            $this->step((strlen($x) >> 6) + (strlen($y) >> 6));
            $a = self::number($x); $b = self::number($y);
            if (Jf4Number::sign($b) < 0) throw new Jf4ScriptError(jf4_name($op) . ': a negative shift');
            if ($op === 0x98) {
              // refused before it is made: the number's own bytes and the shift's whole ones, as Bitcoin adds them up
              if (!is_int($b) || strlen(Jf4Number::shortest($x)) + ($b >> 3) > self::MAX_NUMBER)
                throw new Jf4ScriptError('a result is longer than 10,000 bytes');
              $x = self::bytes(Jf4Number::shiftLeft($a, $b));
            } else {
              if (!is_int($b) || $b > 0x7fffffff) throw new Jf4ScriptError('RSHIFT: a shift of 2^31 bits or more');
              $x = self::bytes(Jf4Number::shiftRight($a, $b));
            }
            $this->step(strlen($x) >> 6);
            $st[$n++] = $x;
            break;
          }

          // ── hashes ──
          case 0xa6: case 0xa7: case 0xa8: case 0xa9: case 0xaa: {
            if ($n < 1) self::few(1, $op, $n);
            $x = $st[$n - 1];
            if (isset($x[63])) $this->step(strlen($x) >> 6);
            $st[$n - 1] = match ($op) {
              0xa6 => hash('ripemd160', $x, true),
              0xa7 => hash('sha1', $x, true),
              0xa8 => hash('sha256', $x, true),
              0xa9 => hash('ripemd160', hash('sha256', $x, true), true),             // HASH160
              0xaa => hash('sha256', hash('sha256', $x, true), true),                // HASH256
            };
            break;
          }

          // ── signatures ──
          case 0xab: $codeFrom = $pc; break;                 // CODESEPARATOR
          case 0xac: case 0xad: {                            // CHECKSIG ( sig key )
            if ($n < 2) self::few(2, $op, $n);
            $y = $st[--$n]; $x = $st[--$n];
            $this->step((strlen($x) >> 6) + (strlen($y) >> 6));
            $this->sign(1);
            $f = $this->checkSignature($x, $y, $codeFrom);
            if ($op === 0xac) $st[$n++] = $f ? "\x01" : '';
            elseif (!$f) throw new Jf4ScriptError('CHECKSIGVERIFY failed');
            break;
          }
          case 0xd2: case 0xd3: {                            // ED25519-CHECKSIG ( sig key message )
            if ($n < 3) self::few(3, $op, $n);
            $z = $st[--$n]; $y = $st[--$n]; $x = $st[--$n];
            $this->step((strlen($x) >> 6) + (strlen($y) >> 6) + (strlen($z) >> 6));
            $this->sign(1);
            $f = strlen($x) === 64 && strlen($y) === 32 && Ed25519::verify($x, $z, $y);
            if ($op === 0xd2) $st[$n++] = $f ? "\x01" : '';
            elseif (!$f) throw new Jf4ScriptError('ED25519-CHECKSIGVERIFY failed');
            break;
          }
          case 0xae: case 0xaf: {                            // CHECKMULTISIG ( extra sigs m keys n ): each count in at most 4 bytes
            if ($n < 1) self::few(1, $op, $n);
            $x = $st[$n - 1];
            $keys = strlen($x) > 4 ? -1 : Jf4Number::read($x);
            if ($keys < 0) throw new Jf4ScriptError(jf4_name($op) . ': the number of keys is out of range');
            if ($n < $keys + 2) self::few($keys + 2, $op, $n);
            $x = $st[$n - $keys - 2];
            $sigs = strlen($x) > 4 ? -1 : Jf4Number::read($x);
            if ($sigs < 0 || $sigs > $keys) throw new Jf4ScriptError(jf4_name($op) . ': the number of signatures is out of range');
            if ($n < $keys + $sigs + 3) self::few($keys + $sigs + 3, $op, $n);
            $n -= $keys + $sigs + 3;
            for ($a = 0, $k = $keys + $sigs + 2; $k >= 0; $k--) $a += strlen($st[$n + $k]) >> 6;
            $this->step($a);
            $this->sign($keys);
            // the last of each first; a signature's key comes after the key of the one before it
            for ($sig = $sigs, $key = $keys; $sig > 0 && $sig <= $key; $key--)
              if ($this->checkSignature($st[$n + $sig], $st[$n + $sigs + 1 + $key], $codeFrom)) $sig--;
            if ($op === 0xae) $st[$n++] = $sig === 0 ? "\x01" : '';
            elseif ($sig > 0) throw new Jf4ScriptError('CHECKMULTISIGVERIFY failed');
            break;
          }

          // ── the tick ──
          case 0xc9: $st[$n++] = Jf4Number::bytes(Jf4Number::read($this->field(-8, 4) . "\x00")); break;             // LOCKTIME
          case 0xca: $st[$n++] = Jf4Number::bytes(Jf4Number::read($this->field(-44, 4) . "\x00")); break;            // NSEQUENCE
          case 0xcb: $st[$n++] = Jf4Number::bytes(Jf4Number::read($this->field(-52, 8) . "\x00")); break;            // TXVALUE
          case 0xcc: $st[$n++] = $this->field(68, 36); break;                        // OUTPOINT
          case 0xcd: $st[$n++] = $this->field(-40, 32); break;                       // OUTPUTS-HASH
          case 0xce: $st[$n++] = $this->field(4, 32); break;                         // PREVOUTS-HASH
          case 0xcf: $st[$n++] = $this->field(36, 32); break;                        // SEQUENCES-HASH
          case 0xd0: case 0xd1: {                            // SCRIPTCODE, its length in front, and PREIMAGE
            $x = $this->preimage($codeFrom);
            if ($op === 0xd0) $x = substr($x, 104, -52);
            $this->step(strlen($x) >> 6);
            $st[$n++] = $x;
            break;
          }

          // ── refusing ──
          case 0xc7: throw new Jf4ScriptError('ABORT');
          case 0xc8: {                                       // ABORT": its message follows it
            if ($n < 1) self::few(1, $op, $n);
            $x = $st[--$n];
            if (isset($x[63])) $this->step(strlen($x) >> 6);
            $past = self::pastPush($s, $pc);
            if (self::isTrue($x)) throw new Jf4ScriptError('ABORT: ' . self::pushed($s, $pc, $past));
            $pc = $past;
            break;
          }
          case 0x50: case 0x65: case 0x66: case 0x89: case 0x8a: throw new Jf4ScriptError(jf4_name($op) . ' is reserved');
          default: throw new Jf4ScriptError(jf4_name($op) . ' is not a word of jetForth 4');
        }
        if ($n + $an + $ln + $cn > self::MAX_ITEMS) throw new Jf4ScriptError('more than 1,000 items are held at once');
      }
    } catch (Jf4ScriptError $e) {
      throw new Jf4ScriptError(($code === null ? 'the tick\'s own script, ' : '') . "byte $here: " . $e->getMessage());
    }
    $this->stack = array_slice($st, 0, $n);
  }
}
