<?php
// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// ── THE `SV` SET: the interpreter ────────────────────────────────────────────────────────────────────
// BSV + Chronicle semantics. Written from the specification and the conformance vectors, NOT ported
// from `tools/interpreter.mjs` — ⚠ a port is a second copy, not an independent implementation, and the
// point of writing it is to become a FOURTH implementation the acid test can disagree with.
//
// ⚠⚠ ISOLATION (gaps §10.9). This file is the `SV` set and nothing else. A bug fix here MUST NOT be
// able to reach `BT` or `JF`. The only thing shared across sets is the conformance vector file.
//
// ── THE ARITHMETIC RULE, AND IT IS NOT NEGOTIABLE ────────────────────────────────────────────────────
// ⚠⚠⚠ NEVER touch PHP's native int for a stack value. `PHP_INT_MAX + 1` silently becomes a float:
// precision gone, NO error raised. Fatal for a machine whose product is the same answer every time.
// Every number goes through SvNumber (number-sv.php), our own arithmetic in plain PHP ints: no extension, so a host
// without GMP judges as every other.
//
// ── CHRONICLE ONLY, AS RELAYED ───────────────────────────────────────────────────────────────────────
// A version 2 transaction's rules, as covenants are sent: no low-S rule, no minimal-number or minimal-push rule, no
// clean stack, no null dummy. Version 1's extra relay rules are not modelled, so nothing here can drift back to them.
// Relay policy is: a script that runs an upgradable NOP is refused, a number is at most 10,000 bytes and a script at
// most 500,000 (src/policy/policy.h), so a spend judged here is one the network relays.
//
// ── SIGNATURES ───────────────────────────────────────────────────────────────────────────────────────
// `OP_CHECKSIG` needs what a signature signs, so it runs only under `runSpend()` or `verifyTick()`; `run()` has
// neither and refuses it. A spend's digest is BIP143 with FORKID (`BsvSighash`, graded by the BIP's own vectors), over
// the locking script from the last executed `OP_CODESEPARATOR`; the curve is `secp256k1.php`, shared on purpose (its
// header says why).
//
// ── TICKS: SV REVISION 1 (spec §3.3) ─────────────────────────────────────────────────────────────────
// `verifyTick()` judges a jetmora tick whose lock declares SV revision 1 as a node judges a spend, with two
// differences. A signature signs the tick's preimage (spec §3: the BIP143 layout, sighash type 0x01 and no FORKID),
// over the script code a spend's would cover, the lock's declaration included. And a tick, which carries no fee, takes
// at most 5,000 steps: each opcode run is one, and one more for every whole 64 bytes it reads or writes. A push or a
// copy writes (OP_PICK's depth takes no step for its bytes); a move or a drop (MOVES) reads and writes nothing; a
// signature check reads its preimage; an opcode in a branch not taken does not run.
declare(strict_types=1);
require_once __DIR__ . '/ops-sv.php';
require_once __DIR__ . '/number-sv.php';
require_once __DIR__ . '/secp256k1.php';
require_once __DIR__ . '/wallet/bsv/transaction.php';

final class SvScriptError extends RuntimeException {}

final class InterpreterSV
{
  /** @var string[] main stack — raw binary strings, bottom first */
  private array $stack = [];
  /** @var string[] alt stack */
  private array $alt = [];
  /** @var array<int,array{0:bool,1:bool}> one entry per open IF: whether its branch runs, whether its ELSE was seen */
  private array $cond = [];
  /** while the unlocking script runs, the locking script after it: a signature there signs both (Chronicle) */
  private ?string $checksigData = null;
  private int $opCount = 0;
  /** the spend a signature is checked against: [BsvTx $tx, int $input, int $amount], or null in `run()` */
  private ?array $spend = null;
  /** the script running, and where its script code starts: just after the last executed OP_CODESEPARATOR */
  private string $script = '';
  private int $codeFrom = 0;
  /** while a tick is judged: the preimage its signatures sign, and its steps so far; both null in a spend or run() */
  private ?string $preimage = null;
  private ?int $steps = null;
  /** the opcode running: a move or a drop takes no step for the bytes it moves */
  private int $current = -1;

  /** the largest size `OP_NUM2BIN` takes: the node's INT32_MAX (interpreter.cpp) */
  private const MAX_ELEMENT = 0x7fffffff;
  /** the longest number an opcode takes, by relay policy (the node's DEFAULT_SCRIPT_NUM_LENGTH_POLICY); a block
   *  may hold 32,000,000 bytes (MAX_SCRIPT_NUM_LENGTH_AFTER_CHRONICLE) */
  private const MAX_NUM_BYTES = 10_000;
  /** the longest script, by relay policy (DEFAULT_MAX_SCRIPT_SIZE_POLICY_AFTER_GENESIS) */
  private const MAX_SCRIPT_BYTES = 500_000;
  /** a tick's lock starts with this: VER, then SV revision 1's nVersion, 0x56530001, little-endian (spec §3.3) */
  public const DECLARATION = "\xd1\x01\x00\x53\x56";
  /** the most steps a tick takes, both runs together (spec §3.3) */
  public const TICK_MAX_STEPS = 5000;
  /** the opcodes that only move or drop what they take: DROP 2DROP NIP TOALTSTACK FROMALTSTACK SWAP 2SWAP ROT 2ROT ROLL */
  private const MOVES = [0x75 => true, 0x6d => true, 0x77 => true, 0x6b => true, 0x6c => true,
                         0x7c => true, 0x72 => true, 0x7b => true, 0x71 => true, 0x7a => true];

  /** Operator policy, never a protocol constant (§4.5). Past the budget there is simply no proof. */
  public function __construct(private int $maxOps = 200000) {}

  // ── script numbers ─────────────────────────────────────────────────────────────────────────────────
  // Little-endian sign-magnitude, sign in the HIGH BIT OF THE LAST BYTE, held as SvNumber's [negative, magnitude].
  // ⚠ BSV applies no minimal-encoding rule on decode, so non-minimal forms are accepted, exactly as
  //   0.1.3 accepted them. Encoding is always minimal.

  /** ⚠ Negative zero (0x80) is DATA and survives on the stack; only truth-casting treats it as false. */
  public static function toBool(string $b): bool {
    $n = strlen($b);
    for ($i = 0; $i < $n; $i++) {
      if ($b[$i] !== "\x00") {
        // a lone sign bit in the final byte is negative zero
        return !($i === $n - 1 && ord($b[$i]) === 0x80);
      }
    }
    return false;
  }

  // ── stack helpers ──────────────────────────────────────────────────────────────────────────────────
  private function need(int $n): void {
    if (count($this->stack) < $n) throw new SvScriptError("stack underflow: need $n");
  }
  private function pop(): string {
    if (!$this->stack) throw new SvScriptError('stack underflow');
    $b = array_pop($this->stack);
    if ($this->steps !== null) $this->touched($b);
    return $b;
  }
  private function push(string $b): void {
    if ($this->steps !== null) $this->touched($b);
    $this->stack[] = $b;
  }
  /** A number taken from the stack: at most 10,000 bytes. */
  private function popInt(): array
  {
    $b = $this->pop();
    if (strlen($b) > self::MAX_NUM_BYTES) throw new SvScriptError('a number longer than 10,000 bytes (relay policy)');
    return SvNumber::fromBytes($b);
  }
  /**
   * A number the node reads into 64 bits, as it reads OP_SUBSTR's, OP_LEFT's and OP_RIGHT's (int_serialization.h): at
   * most 9 bytes, the ninth only a sign, within 64 bits. Then taken to 32 bits as the node takes it, a value past them
   * standing at their limit, out of range of any item.
   */
  private function popInt32(string $op): int
  {
    $b = $this->pop();
    $n = strlen($b);
    if ($n > self::MAX_NUM_BYTES) throw new SvScriptError('a number longer than 10,000 bytes (relay policy)');
    $wide = "$op: a number that does not fit in 64 bits";
    if ($n > 9 || ($n === 9 && (ord($b[8]) & 0x7f))) throw new SvScriptError($wide);
    // nine bytes: a magnitude of 2^63 or more fits only as -2^63
    if ($n === 9 && (ord($b[7]) & 0x80) && !(ord($b[8]) === 0x80 && ord($b[7]) === 0x80 && strspn($b, "\x00", 0, 7) === 7))
      throw new SvScriptError($wide);
    $v = SvNumber::fromBytes($b);
    if (SvNumber::cmp($v, SvNumber::fromInt(0x7fffffff)) > 0) return 0x7fffffff;
    if (SvNumber::cmp($v, SvNumber::fromInt(-0x80000000)) < 0) return -0x80000000;
    return SvNumber::toInt($v);
  }
  private function pushInt(array $v): void { $this->push(SvNumber::toBytes($v)); }
  /** The result of ADD, SUB, MUL, 1ADD, 1SUB or 2MUL: as the node, no longer than the longest number. */
  private function pushResult(array $v): void
  {
    $b = SvNumber::toBytes($v);
    if (strlen($b) > self::MAX_NUM_BYTES) throw new SvScriptError('script number overflow: a result longer than 10,000 bytes (relay policy)');
    $this->push($b);
  }
  private function executing(): bool {
    foreach ($this->cond as $c) if (!$c[0]) return false;
    return true;
  }

  // ── a tick's steps ─────────────────────────────────────────────────────────────────────────────────
  /** Bytes an opcode reads or writes: a step for every whole 64, unless the opcode only moves or drops them. */
  private function touched(string $b): void {
    if (!isset(self::MOVES[$this->current])) $this->charge(intdiv(strlen($b), 64));
  }
  private function charge(int $n): void {
    $this->steps += $n;
    if ($this->steps > self::TICK_MAX_STEPS) throw new SvScriptError('the tick takes more than 5,000 steps');
  }

  /**
   * Run a script. Returns the final main stack as an array of raw binary strings.
   * @throws SvScriptError on any failure — a failed script has no stack, not a partial one.
   */
  public function run(string $script): array
  {
    $this->stack = [];
    $this->spend = null;
    $this->exec($script);
    return $this->stack;
  }

  /**
   * Run a spend as a node does: the unlocking script, then the locking script on the stack it left. Each has its
   * own alt stack and IF depth. Returns the final main stack; a spend is valid when its top is true.
   * @throws SvScriptError on any failure
   */
  public function runSpend(string $unlock, string $lock, BsvTx $tx, int $input, int $amount): array
  {
    $this->stack = [];
    $this->spend = [$tx, $input, $amount];
    $this->exec($unlock, $lock);
    $this->exec($lock);
    return $this->stack;
  }

  /**
   * Judge a tick whose lock declares SV revision 1 (spec §3.3), as a node judges a spend: the unlocking script, which
   * may be any script, then the lock, its declaration stepped over, on the stack the first left. Accepted when the lock
   * leaves a true item on top; any error refuses it. The preimage is the tick's (spec §3), built by the judge. No
   * operator's op budget applies: a tick's limits are the version's, the same on every host.
   * @return array{accepted: bool, stack?: string[], error?: string} the stack's items in hex
   */
  public static function verifyTick(string $unlocking, string $lock, ?string $preimage): array
  {
    if (!str_starts_with($lock, self::DECLARATION))
      return ['accepted' => false, 'error' => 'the lock does not start with the declaration of SV revision 1'];
    $vm = new self(PHP_INT_MAX);
    $vm->preimage = $preimage;
    $vm->steps = 0;
    try {
      $vm->exec($unlocking, $lock);                       // a signature in the unlocking script covers the lock too
      $vm->exec($lock, null, strlen(self::DECLARATION));
    } catch (SvScriptError $e) {
      return ['accepted' => false, 'error' => $e->getMessage()];
    } catch (Throwable $e) {
      return ['accepted' => false, 'error' => 'the interpreter faulted: ' . get_class($e)];   // no host paths
    }
    $stack = array_map('bin2hex', $vm->stack);
    if ($vm->stack && self::toBool($vm->stack[count($vm->stack) - 1])) return ['accepted' => true, 'stack' => $stack];
    return ['accepted' => false, 'stack' => $stack, 'error' => 'the lock did not leave a true item on top'];
  }

  /** One script on the current main stack, from byte $from (a tick's lock runs from after its declaration). */
  private function exec(string $script, ?string $checksigData = null, int $from = 0): void
  {
    $this->alt = $this->cond = [];
    $this->opCount = 0;
    $this->script = $script;
    $this->codeFrom = 0;
    $this->checksigData = $checksigData;
    $len = strlen($script);
    if ($len > self::MAX_SCRIPT_BYTES) throw new SvScriptError('a script longer than 500,000 bytes (relay policy)');
    $i = $from;
    $returned = false;

    while ($i < $len) {
      if (++$this->opCount > $this->maxOps) throw new SvScriptError('op budget exhausted');
      $op = ord($script[$i]); $i++;
      // after an OP_RETURN inside an IF nothing more runs but another OP_RETURN; the rest must still parse (Genesis)
      $exec = $this->executing() && (!$returned || $op === 0x6a);
      $this->current = $op;
      if ($exec && $this->steps !== null) $this->charge(1);                  // a tick: each opcode run is a step

      // ── pushes ───────────────────────────────────────────────────────────────────────────────────
      if ($op >= 1 && $op <= 0x4b) {
        if ($i + $op > $len) throw new SvScriptError('push past end of script');
        if ($exec) $this->push(substr($script, $i, $op));
        $i += $op;
        continue;
      }
      if ($op === 0x4c || $op === 0x4d || $op === 0x4e) {
        $w = $op === 0x4c ? 1 : ($op === 0x4d ? 2 : 4);
        if ($i + $w > $len) throw new SvScriptError('truncated pushdata length');
        $n = 0;
        for ($k = 0; $k < $w; $k++) $n |= ord($script[$i + $k]) << (8 * $k);  // little-endian
        $i += $w;
        if ($i + $n > $len) throw new SvScriptError('pushdata past end of script');
        if ($exec) $this->push(substr($script, $i, $n));
        $i += $n;
        continue;
      }

      // ── conditionals run even when not executing; everything else does not ───────────────────────
      switch ($op) {
        case 0x63: case 0x64: case 0x65: case 0x66: {           // OP_IF / OP_NOTIF / OP_VERIF / OP_VERNOTIF
          $v = false;
          if ($exec) {
            $top = $this->pop();
            // VERIF: whether the top is exactly the spending transaction's version, its 4 bytes (Chronicle)
            $v = ($op === 0x65 || $op === 0x66) ? $top === $this->versionBytes() : self::toBool($top);
            if ($op === 0x64 || $op === 0x66) $v = !$v;
          }
          $this->cond[] = [$v, false];
          break;
        }
        case 0x67:                                              // OP_ELSE: one to an IF since Genesis
          if (!$this->cond) throw new SvScriptError('unbalanced conditional: OP_ELSE without OP_IF');
          $k = count($this->cond) - 1;
          if ($this->cond[$k][1]) throw new SvScriptError('unbalanced conditional: a second OP_ELSE');
          $this->cond[$k] = [!$this->cond[$k][0], true];
          break;
        case 0x68:                                              // OP_ENDIF
          if (!$this->cond) throw new SvScriptError('OP_ENDIF without OP_IF');
          array_pop($this->cond);
          break;

        // OP_RETURN does NOT fail (Genesis). At the top level the script ends there and the stack stands, whatever
        // follows (`return.dropsRest`). Inside an IF nothing more runs, but the rest must still parse: its IFs close.
        case 0x6a:
          if (!$exec) break;
          if (!$this->cond) return;
          $returned = true;
          break;

        case 0xab:                                              // OP_CODESEPARATOR
          if ($exec) $this->codeFrom = $i;                      // a signature covers the script from here on
          break;

        default:
          if ($exec) $this->step($op);
      }
    }

    if ($this->cond) throw new SvScriptError('unbalanced OP_IF');
  }

  /** One opcode, executing. */
  private function step(int $op): void
  {
    switch ($op) {
      case 0x00: $this->push(''); return;                                     // OP_0
      case 0x4f: $this->push("\x81"); return;                                 // OP_1NEGATE
      case 0x61: return;                                                      // OP_NOP

      // ── constants 1..16 ───────────────────────────────────────────────────────────────────────────
      case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57: case 0x58:
      case 0x59: case 0x5a: case 0x5b: case 0x5c: case 0x5d: case 0x5e: case 0x5f: case 0x60:
        $this->push(chr($op - 0x50)); return;

      // ── stack ─────────────────────────────────────────────────────────────────────────────────────
      case 0x6b: $this->alt[] = $this->pop(); return;                          // OP_TOALTSTACK
      case 0x6c:                                                              // OP_FROMALTSTACK
        if (!$this->alt) throw new SvScriptError('altstack underflow');
        $this->push(array_pop($this->alt)); return;
      case 0x6d: $this->need(2); array_pop($this->stack); array_pop($this->stack); return;   // 2DROP
      case 0x6e: $this->need(2);                                              // OP_2DUP
        $n = count($this->stack);
        $this->push($this->stack[$n - 2]); $this->push($this->stack[$n - 1]); return;
      case 0x6f: $this->need(3);                                              // OP_3DUP
        $n = count($this->stack);
        $a = $this->stack[$n - 3]; $b = $this->stack[$n - 2]; $c = $this->stack[$n - 1];
        $this->push($a); $this->push($b); $this->push($c); return;
      case 0x70: $this->need(4);                                              // OP_2OVER
        $n = count($this->stack);
        $this->push($this->stack[$n - 4]); $this->push($this->stack[$n - 3]); return;
      case 0x71: $this->need(6);                                              // OP_2ROT
        $x = array_splice($this->stack, count($this->stack) - 6, 2);
        $this->stack = array_merge($this->stack, $x); return;
      case 0x72: $this->need(4);                                              // OP_2SWAP
        $x = array_splice($this->stack, count($this->stack) - 4, 2);
        $this->stack = array_merge($this->stack, $x); return;
      case 0x73: $this->need(1);                                              // OP_IFDUP
        $t = $this->stack[count($this->stack) - 1];
        if (self::toBool($t)) $this->push($t); return;
      case 0x74: $this->pushInt(SvNumber::fromInt(count($this->stack))); return;  // OP_DEPTH
      case 0x75: $this->pop(); return;                                        // OP_DROP
      case 0x76: $this->need(1); $this->push($this->stack[count($this->stack) - 1]); return; // OP_DUP
      case 0x77: $this->need(2); array_splice($this->stack, count($this->stack) - 2, 1); return; // NIP
      case 0x78: $this->need(2); $this->push($this->stack[count($this->stack) - 2]); return; // OP_OVER
      case 0x79: {                                                            // OP_PICK
        $n = $this->depthIndex('OP_PICK');
        $this->push($this->stack[count($this->stack) - 1 - $n]); return;
      }
      case 0x7a: {                                                            // OP_ROLL
        $n = $this->depthIndex('OP_ROLL');
        $v = array_splice($this->stack, count($this->stack) - 1 - $n, 1);
        $this->push($v[0]); return;
      }
      case 0x7b: $this->need(3);                                              // OP_ROT
        $v = array_splice($this->stack, count($this->stack) - 3, 1);
        $this->push($v[0]); return;
      case 0x7c: $this->need(2);                                              // OP_SWAP
        $v = array_splice($this->stack, count($this->stack) - 2, 1);
        $this->push($v[0]); return;
      case 0x7d: $this->need(2);                                              // OP_TUCK
        $t = $this->stack[count($this->stack) - 1];
        if ($this->steps !== null) $this->touched($t);                        // a copy writes what it copies
        array_splice($this->stack, count($this->stack) - 2, 0, [$t]); return;

      // ── byte strings ──────────────────────────────────────────────────────────────────────────────
      case 0x7e: { $b = $this->pop(); $a = $this->pop(); $this->push($a . $b); return; }   // OP_CAT
      case 0x7f: {                                                            // OP_SPLIT: x n → x[0,n) x[n,)
        $n = $this->popInt(); $a = $this->pop();
        if (SvNumber::sign($n) < 0 || SvNumber::cmp($n, SvNumber::fromInt(strlen($a))) > 0) throw new SvScriptError('Invalid OP_SPLIT range');
        $k = SvNumber::toInt($n);
        $this->push(substr($a, 0, $k)); $this->push(substr($a, $k)); return;
      }
      case 0x80: {                                                            // OP_NUM2BIN: x size → x in size bytes
        $size = $this->popInt();
        $raw = SvNumber::minimal($this->pop());                               // minimally encoded first
        if (SvNumber::sign($size) < 0 || SvNumber::cmp($size, SvNumber::fromInt(self::MAX_ELEMENT)) > 0)
          throw new SvScriptError('Push value size limit exceeded');
        $n = SvNumber::toInt($size);
        if (strlen($raw) > $n) throw new SvScriptError('The requested encoding is impossible to satisfy');
        // a tick: the steps for what this writes are counted before the bytes are made, so it never builds a size it
        // could not pay for
        if ($this->steps !== null && $this->steps + intdiv($n, 64) > self::TICK_MAX_STEPS)
          throw new SvScriptError('the tick takes more than 5,000 steps');
        if (strlen($raw) === $n) { $this->push($raw); return; }
        $sign = "\x00";                                                       // the sign moves to the new last byte
        if ($raw !== '') {
          $last = ord($raw[strlen($raw) - 1]);
          $sign = chr($last & 0x80);
          $raw[strlen($raw) - 1] = chr($last & 0x7f);
        }
        $this->push($raw . str_repeat("\x00", $n - strlen($raw) - 1) . $sign); return;
      }
      case 0x81: {                                                            // OP_BIN2NUM: the minimal form, a number
        $b = SvNumber::minimal($this->pop());
        if (strlen($b) > self::MAX_NUM_BYTES) throw new SvScriptError('OP_BIN2NUM: a number longer than 10,000 bytes (relay policy)');
        $this->push($b); return;
      }
      case 0x82: $this->need(1);                                              // OP_SIZE
        $this->pushInt(SvNumber::fromInt(strlen($this->stack[count($this->stack) - 1]))); return;

      case 0x83: {                                                            // OP_INVERT
        $a = $this->pop(); $o = '';
        for ($k = 0; $k < strlen($a); $k++) $o .= chr(~ord($a[$k]) & 0xff);
        $this->push($o); return;
      }
      // ⚠ BSV requires EQUAL LENGTH for the bitwise words and fails otherwise.
      //   0.1.3 pads the shorter operand — that difference is why `and.padshort` is oracle=013 and
      //   lives in the `BT` set's contract, not this one.
      case 0x84: case 0x85: case 0x86: {
        $b = $this->pop(); $a = $this->pop();
        if (strlen($a) !== strlen($b)) throw new SvScriptError('bitwise operands differ in length');
        $o = '';
        for ($k = 0; $k < strlen($a); $k++) {
          $x = ord($a[$k]); $y = ord($b[$k]);
          $o .= chr($op === 0x84 ? ($x & $y) : ($op === 0x85 ? ($x | $y) : ($x ^ $y)));
        }
        $this->push($o); return;
      }

      case 0x87: case 0x88: {                                                 // OP_EQUAL / EQUALVERIFY
        $b = $this->pop(); $a = $this->pop();
        $eq = ($a === $b);                                                    // ⚠ BYTE STRING compare
        if ($op === 0x88) { if (!$eq) throw new SvScriptError('OP_EQUALVERIFY failed'); return; }
        $this->push($eq ? "\x01" : ''); return;
      }

      // ── arithmetic ────────────────────────────────────────────────────────────────────────────────
      case 0x8b: $this->pushResult(SvNumber::add($this->popInt(), SvNumber::fromInt(1))); return;   // OP_1ADD
      case 0x8c: $this->pushResult(SvNumber::sub($this->popInt(), SvNumber::fromInt(1))); return;   // OP_1SUB
      case 0x8d: $this->pushResult(SvNumber::mul($this->popInt(), SvNumber::fromInt(2))); return;   // OP_2MUL
      case 0x8e: $this->pushInt(SvNumber::divTrunc($this->popInt(), SvNumber::fromInt(2))); return; // OP_2DIV
      case 0x8f: $this->pushInt(SvNumber::neg($this->popInt())); return;                            // OP_NEGATE
      case 0x90: $this->pushInt(SvNumber::abs($this->popInt())); return;                            // OP_ABS
      // these read a number, held to 10,000 bytes, where OP_VERIFY and OP_IF only test an item
      case 0x91: $this->push(SvNumber::sign($this->popInt()) === 0 ? "\x01" : ''); return;   // OP_NOT
      case 0x92: $this->push(SvNumber::sign($this->popInt()) !== 0 ? "\x01" : ''); return;   // OP_0NOTEQUAL

      case 0x93: { $b = $this->popInt(); $a = $this->popInt(); $this->pushResult(SvNumber::add($a, $b)); return; }
      case 0x94: { $b = $this->popInt(); $a = $this->popInt(); $this->pushResult(SvNumber::sub($a, $b)); return; }
      case 0x95: { $b = $this->popInt(); $a = $this->popInt(); $this->pushResult(SvNumber::mul($a, $b)); return; }
      case 0x96: {                                                            // OP_DIV
        $b = $this->popInt(); $a = $this->popInt();
        if (SvNumber::sign($b) === 0) throw new SvScriptError('division by zero');
        $this->pushInt(SvNumber::divTrunc($a, $b)); return;
      }
      case 0x97: {                                                            // OP_MOD
        $b = $this->popInt(); $a = $this->popInt();
        if (SvNumber::sign($b) === 0) throw new SvScriptError('modulo by zero');
        $this->pushInt(SvNumber::modTrunc($a, $b)); return;
      }

      case 0x9a: { $b = $this->popInt(); $a = $this->popInt();                // OP_BOOLAND
        $this->push((SvNumber::sign($a) !== 0 && SvNumber::sign($b) !== 0) ? "\x01" : ''); return; }
      case 0x9b: { $b = $this->popInt(); $a = $this->popInt();                // OP_BOOLOR
        $this->push((SvNumber::sign($a) !== 0 || SvNumber::sign($b) !== 0) ? "\x01" : ''); return; }

      case 0x9c: case 0x9d: {                                                 // NUMEQUAL / VERIFY
        $b = $this->popInt(); $a = $this->popInt();
        $eq = SvNumber::cmp($a, $b) === 0;
        if ($op === 0x9d) { if (!$eq) throw new SvScriptError('OP_NUMEQUALVERIFY failed'); return; }
        $this->push($eq ? "\x01" : ''); return;
      }
      case 0x9e: { $b = $this->popInt(); $a = $this->popInt();
        $this->push(SvNumber::cmp($a, $b) !== 0 ? "\x01" : ''); return; }
      case 0x9f: { $b = $this->popInt(); $a = $this->popInt();
        $this->push(SvNumber::cmp($a, $b) < 0 ? "\x01" : ''); return; }
      case 0xa0: { $b = $this->popInt(); $a = $this->popInt();
        $this->push(SvNumber::cmp($a, $b) > 0 ? "\x01" : ''); return; }
      case 0xa1: { $b = $this->popInt(); $a = $this->popInt();
        $this->push(SvNumber::cmp($a, $b) <= 0 ? "\x01" : ''); return; }
      case 0xa2: { $b = $this->popInt(); $a = $this->popInt();
        $this->push(SvNumber::cmp($a, $b) >= 0 ? "\x01" : ''); return; }
      case 0xa3: { $b = $this->popInt(); $a = $this->popInt();
        $this->pushInt(SvNumber::cmp($a, $b) < 0 ? $a : $b); return; }
      case 0xa4: { $b = $this->popInt(); $a = $this->popInt();
        $this->pushInt(SvNumber::cmp($a, $b) > 0 ? $a : $b); return; }
      case 0xa5: {                                                            // OP_WITHIN — min <= x < max
        $max = $this->popInt(); $min = $this->popInt(); $x = $this->popInt();
        $in = SvNumber::cmp($x, $min) >= 0 && SvNumber::cmp($x, $max) < 0;
        $this->push($in ? "\x01" : ''); return;
      }

      case 0x69:                                                              // OP_VERIFY
        if (!self::toBool($this->pop())) throw new SvScriptError('OP_VERIFY failed');
        return;

      // ── digests ───────────────────────────────────────────────────────────────────────────────────
      case 0xa6: $this->push(hash('ripemd160', $this->pop(), true)); return;
      case 0xa7: $this->push(hash('sha1',      $this->pop(), true)); return;
      case 0xa8: $this->push(hash('sha256',    $this->pop(), true)); return;
      case 0xa9: $this->push(hash('ripemd160', hash('sha256', $this->pop(), true), true)); return;
      case 0xaa: $this->push(hash('sha256',    hash('sha256', $this->pop(), true), true)); return;

      // ── signatures ────────────────────────────────────────────────────────────────────────────────
      case 0xac: case 0xad: {                                                 // OP_CHECKSIG / CHECKSIGVERIFY
        if ($this->spend === null && $this->steps === null) throw new SvScriptError('OP_CHECKSIG needs the spending transaction');
        $pub = $this->pop(); $sig = $this->pop();
        $this->checkEncoding($sig, $pub);
        $ok = $this->checkSig($sig, $pub, $this->scriptCode());
        if ($op === 0xad) { if (!$ok) throw new SvScriptError('OP_CHECKSIGVERIFY failed'); return; }
        $this->push($ok ? "\x01" : ''); return;
      }
      case 0xae: case 0xaf: {                                                 // OP_CHECKMULTISIG / …VERIFY
        // ([sig …] m [key …] n -- bool), and one more item below the signatures, taken unchecked. Signatures are
        // tried against the keys in order, the last of each first; it fails once fewer keys are left than
        // signatures.
        if ($this->spend === null && $this->steps === null) throw new SvScriptError('OP_CHECKMULTISIG needs the spending transaction');
        $nKeys = $this->popCount('public key count');
        $this->opCount += $nKeys;
        $keys = [];
        for ($k = 0; $k < $nKeys; $k++) $keys[] = $this->pop();
        $nSigs = $this->popCount('signature count');
        if ($nSigs > $nKeys) throw new SvScriptError('OP_CHECKMULTISIG: more signatures than keys');
        $sigs = [];
        for ($k = 0; $k < $nSigs; $k++) $sigs[] = $this->pop();
        $code = $this->scriptCode();
        $ok = true;
        for ($s = 0, $k = 0; $ok && $s < $nSigs; $k++) {
          $this->checkEncoding($sigs[$s], $keys[$k]);
          if ($this->checkSig($sigs[$s], $keys[$k], $code)) $s++;
          if ($nSigs - $s > $nKeys - $k - 1) $ok = false;
        }
        $this->pop();                                                         // the extra item
        if ($op === 0xaf) { if (!$ok) throw new SvScriptError('OP_CHECKMULTISIGVERIFY failed'); return; }
        $this->push($ok ? "\x01" : ''); return;
      }

      // ── byte shifts: a string as one big-endian bit string of its own length; zeros come in ───────────
      case 0x98: case 0x99: {                                                 // OP_LSHIFT / OP_RSHIFT (x n -- out)
        $n = $this->popInt(); $x = $this->pop();
        if (SvNumber::sign($n) < 0) throw new SvScriptError(sv_op_name($op) . ': a negative shift');
        $size = strlen($x);
        if ($size === 0 || SvNumber::cmp($n, SvNumber::fromInt(8 * $size)) >= 0) { $this->push(str_repeat("\x00", $size)); return; }
        $this->push(self::shiftBits($x, SvNumber::toInt($n), $op === 0x98)); return;
      }

      // ── Chronicle ─────────────────────────────────────────────────────────────────────────────────
      case 0x62: $this->push($this->versionBytes()); return;                // OP_VER
      case 0xb3: {                                                            // OP_SUBSTR (x begin length -- part)
        $len = $this->popInt32('OP_SUBSTR'); $begin = $this->popInt32('OP_SUBSTR'); $x = $this->pop();
        $size = strlen($x);
        if ($begin < 0 || $begin >= $size || $len < 0 || $len > $size - $begin) throw new SvScriptError('OP_SUBSTR: out of range');
        $this->push(substr($x, $begin, $len)); return;
      }
      case 0xb4: case 0xb5: {                                                 // OP_LEFT / OP_RIGHT (x n -- part)
        $k = $this->popInt32(sv_op_name($op)); $x = $this->pop();
        if ($k < 0 || $k > strlen($x)) throw new SvScriptError(sv_op_name($op) . ': out of range');
        $this->push($op === 0xb4 ? substr($x, 0, $k) : substr($x, strlen($x) - $k)); return;
      }
      case 0xb6: case 0xb7: {                                                 // OP_LSHIFTNUM / OP_RSHIFTNUM (x n -- out)
        // x times or divided by 2ⁿ; the division truncates toward zero, as OP_DIV and OP_2DIV do
        $n = $this->popInt(); $x = $this->popInt();
        if (SvNumber::sign($n) < 0) throw new SvScriptError(sv_op_name($op) . ': a negative shift');
        // the node shifts right by at most INT_MAX bits, of any number, 0 too (big_int.cpp: BIG_INT past it)
        if ($op === 0xb7 && SvNumber::cmp($n, SvNumber::fromInt(0x7fffffff)) > 0)
          throw new SvScriptError('OP_RSHIFTNUM: a shift of 2^31 bits or more');
        if (SvNumber::sign($x) === 0) {
          // as the node, which first adds the shift's whole bytes to the number's size (none for 0): n / 8 > 10,000
          if ($op === 0xb6 && SvNumber::cmp($n, SvNumber::fromInt(8 * (self::MAX_NUM_BYTES + 1))) >= 0)
            throw new SvScriptError('OP_LSHIFTNUM: a number longer than 10,000 bytes (relay policy)');
          $this->push(''); return;
        }
        $bits = SvNumber::bitLength($x);
        if ($op === 0xb7) {
          $this->pushInt(SvNumber::cmp($n, SvNumber::fromInt($bits)) >= 0 ? SvNumber::fromInt(0)
                                                                         : SvNumber::shiftRight($x, SvNumber::toInt($n)));
          return;
        }
        if (SvNumber::cmp(SvNumber::add($n, SvNumber::fromInt($bits)), SvNumber::fromInt(8 * self::MAX_NUM_BYTES)) >= 0)
          throw new SvScriptError('OP_LSHIFTNUM: a number longer than 10,000 bytes (relay policy)');
        $this->pushInt(SvNumber::shiftLeft($x, SvNumber::toInt($n))); return;
      }

      // NOP1, NOP9, NOP10, and CHECKLOCKTIMEVERIFY and CHECKSEQUENCEVERIFY, which do nothing on a coin after Genesis:
      // valid in a block, but relay policy refuses a script that runs one (DISCOURAGE_UPGRADABLE_NOPS)
      case 0xb0: case 0xb1: case 0xb2: case 0xb8: case 0xb9:
        throw new SvScriptError(sv_op_name($op) . ': NOPx reserved for soft-fork upgrades (relay policy)');

      default:                                                                // OP_RESERVED, 1 and 2, and 0xba on
        throw new SvScriptError('bad opcode ' . sv_op_name($op) . ': not one BSV runs');
    }
  }

  /** What a signature here signs: this script from the last executed OP_CODESEPARATOR on, and while the unlocking
   *  script runs, the locking script after it (Chronicle). */
  private function scriptCode(): string
  {
    return substr($this->script, $this->codeFrom) . ($this->checksigData ?? '');
  }

  /**
   * The encoding every spend on BSV is held to, its FORKID rule turning strict encoding on: a strict DER signature
   * (BIP66) whose sighash byte is ALL, NONE or SINGLE with FORKID, and a compressed or uncompressed public key.
   * A tick's signature is held to the same, but for its sighash byte, which is 0x01 (spec §3).
   * An empty signature passes, and is false. Low S is not required of a version 2 spend (Chronicle).
   */
  private function checkEncoding(string $sig, string $pub): void
  {
    if ($sig !== '') {
      if (!self::strictDer($sig)) throw new SvScriptError('the signature is not strict DER');
      $type = ord($sig[strlen($sig) - 1]);
      if ($this->steps !== null) {
        if ($type !== 0x01) throw new SvScriptError('a tick\'s signature has sighash type 0x01: SIGHASH_ALL, no FORKID');
      } else {
        $base = $type & 0x1f;                                 // less CHRONICLE, FORKID and ANYONECANPAY
        if ($base < 1 || $base > 3) throw new SvScriptError('an undefined sighash type');
        if (($type & BsvSighash::FORKID) === 0) throw new SvScriptError('Signature must use SIGHASH_FORKID');
      }
    }
    $n = strlen($pub);
    if (!(($n === 33 && ($pub[0] === "\x02" || $pub[0] === "\x03")) || ($n === 65 && $pub[0] === "\x04")))
      throw new SvScriptError('the public key is neither compressed nor uncompressed');
  }

  /**
   * A signature over this spend: DER, then one sighash byte. With CHRONICLE (0x20) it signs Bitcoin's original
   * digest, otherwise BIP143's. A tick's signs the tick's preimage over this script code, which the check reads.
   */
  private function checkSig(string $sig, string $pub, string $scriptCode): bool
  {
    if ($sig === '') return false;
    if ($this->steps !== null) {
      $pre = $this->tickPreimage($scriptCode);
      $this->charge(intdiv(strlen($pre), 64));
      return Secp256k1::verifyDigest(substr($sig, 0, -1), $pub, BsvBytes::dsha256($pre));
    }
    $type = ord($sig[strlen($sig) - 1]);
    [$tx, $input, $amount] = $this->spend;
    $digest = ($type & 0x20) !== 0
      ? self::originalDigest($tx, $input, $scriptCode, $type)
      : BsvSighash::hash($tx, $input, $scriptCode, $amount, $type);
    return Secp256k1::verifyDigest(substr($sig, 0, -1), $pub, $digest);
  }

  /** The tick's preimage over a script code: the BIP143 layout holds 104 bytes before the script code and 52 after. */
  private function tickPreimage(string $scriptCode): string
  {
    $p = $this->preimage;
    if ($p === null || strlen($p) < 157) throw new SvScriptError('OP_CHECKSIG needs the tick\'s preimage');
    return substr($p, 0, 104) . BsvBytes::varint(strlen($scriptCode)) . $scriptCode . substr($p, -52);
  }

  /** BIP66: 0x30 len 0x02 lenR R 0x02 lenS S, then the sighash byte; R and S positive, with no padding byte to spare. */
  public static function strictDer(string $sig): bool
  {
    $n = strlen($sig);
    if ($n < 9 || $n > 73) return false;
    $b = array_values(unpack('C*', $sig));
    if ($b[0] !== 0x30 || $b[1] !== $n - 3) return false;
    $lenR = $b[3];
    if (5 + $lenR >= $n) return false;
    $lenS = $b[5 + $lenR];
    if ($lenR + $lenS + 7 !== $n) return false;
    if ($b[2] !== 0x02 || $lenR === 0 || ($b[4] & 0x80)) return false;
    if ($lenR > 1 && $b[4] === 0x00 && !($b[5] & 0x80)) return false;
    if ($b[$lenR + 4] !== 0x02 || $lenS === 0 || ($b[$lenR + 6] & 0x80)) return false;
    if ($lenS > 1 && $b[$lenR + 6] === 0x00 && !($b[$lenR + 7] & 0x80)) return false;
    return true;
  }

  /**
   * Bitcoin's original signature digest: the transaction with every other input's script blanked, this input's
   * script the script code less its OP_CODESEPARATORs, cut down by NONE, SINGLE and ANYONECANPAY, then the 4-byte
   * sighash type, double SHA-256. SINGLE with no output at the input's index signs the number 1, as it always has.
   */
  public static function originalDigest(BsvTx $tx, int $nIn, string $scriptCode, int $type): string
  {
    $one = "\x01" . str_repeat("\x00", 31);
    $base = $type & 0x1f;
    $anyone = ($type & 0x80) !== 0;
    if ($nIn >= count($tx->inputs) || ($base === 3 && $nIn >= count($tx->outputs))) return $one;
    $code = self::withoutCodeSeparators($scriptCode);
    $ins = $anyone ? [$nIn] : array_keys($tx->inputs);
    $b = pack('V', $tx->version) . BsvBytes::varint(count($ins));
    foreach ($ins as $k) {
      $in = $tx->inputs[$k];
      $b .= $in['txid'] . pack('V', $in['vout'])
          . ($k === $nIn ? BsvBytes::varint(strlen($code)) . $code : "\x00")
          . pack('V', ($k !== $nIn && ($base === 2 || $base === 3)) ? 0 : $in['sequence']);
    }
    $nOut = $base === 2 ? 0 : ($base === 3 ? $nIn + 1 : count($tx->outputs));
    $b .= BsvBytes::varint($nOut);
    for ($k = 0; $k < $nOut; $k++) {
      if ($base === 3 && $k !== $nIn) { $b .= str_repeat("\xff", 8) . "\x00"; continue; }   // value -1, no script
      $o = $tx->outputs[$k];
      $b .= pack('P', $o['value']) . BsvBytes::varint(strlen($o['script'])) . $o['script'];
    }
    return BsvBytes::dsha256($b . pack('V', $tx->locktime) . pack('V', $type));
  }

  /** A script less its OP_CODESEPARATORs; pushed bytes are kept, and a push that runs past the end is kept as it is. */
  private static function withoutCodeSeparators(string $s): string
  {
    $out = '';
    for ($i = 0, $n = strlen($s); $i < $n;) {
      $from = $i;
      $op = ord($s[$i++]);
      if ($op >= 1 && $op <= 0x4b) $i += $op;
      elseif ($op >= 0x4c && $op <= 0x4e) {
        $w = $op === 0x4c ? 1 : ($op === 0x4d ? 2 : 4);
        if ($i + $w > $n) { $out .= substr($s, $from); break; }
        $len = 0;
        for ($k = 0; $k < $w; $k++) $len |= ord($s[$i + $k]) << (8 * $k);
        $i += $w + $len;
      }
      if ($i > $n) { $out .= substr($s, $from); break; }
      if ($op !== 0xab) $out .= substr($s, $from, $i - $from);
    }
    return $out;
  }

  /** The version, its 4 bytes little-endian, as OP_VER pushes it and OP_VERIF compares: the spending transaction's, or
   *  in a tick the version its entry names, the preimage's first 4 bytes (spec §3). */
  private function versionBytes(): string
  {
    if ($this->steps !== null) {
      if ($this->preimage === null || strlen($this->preimage) < 4) throw new SvScriptError('OP_VER needs the tick\'s preimage');
      return substr($this->preimage, 0, 4);
    }
    if ($this->spend === null) throw new SvScriptError('OP_VER needs the spending transaction');
    return pack('V', $this->spend[0]->version);
  }

  /** A CHECKMULTISIG count: a number of at most 4 bytes, not negative. */
  private function popCount(string $what): int
  {
    $b = $this->pop();
    if (strlen($b) > 4) throw new SvScriptError("OP_CHECKMULTISIG: the $what is longer than 4 bytes");
    $n = SvNumber::toInt(SvNumber::fromBytes($b));
    if ($n < 0) throw new SvScriptError("OP_CHECKMULTISIG: a negative $what");
    return $n;
  }

  /** PICK's and ROLL's depth: from 0 to below the depth of what is left, the whole number checked before it is used.
   *  In a tick its bytes take no step (spec §3.3): a copy writes only what it copies, and a move reads nothing. */
  private function depthIndex(string $op): int
  {
    if (!$this->stack) throw new SvScriptError('stack underflow');
    $b = array_pop($this->stack);
    if (strlen($b) > self::MAX_NUM_BYTES) throw new SvScriptError('a number longer than 10,000 bytes (relay policy)');
    $n = SvNumber::fromBytes($b);
    if (SvNumber::sign($n) < 0 || SvNumber::cmp($n, SvNumber::fromInt(count($this->stack))) >= 0)
      throw new SvScriptError("$op out of range");
    return SvNumber::toInt($n);
  }

  /** A byte string as one big-endian row of bits, shifted left or right by $n bits, fewer than it holds: its length
   *  kept, the bits shifted out lost, zeros coming in. */
  private static function shiftBits(string $x, int $n, bool $left): string
  {
    $size = strlen($x); $bytes = intdiv($n, 8); $bits = $n % 8; $out = '';
    for ($i = 0; $i < $size; $i++) {
      if ($left) {
        $hi = $i + $bytes < $size ? ord($x[$i + $bytes]) : 0;
        $lo = $i + $bytes + 1 < $size ? ord($x[$i + $bytes + 1]) : 0;
        $out .= chr((($hi << $bits) | ($lo >> (8 - $bits))) & 0xff);
      } else {
        $lo = $i - $bytes >= 0 ? ord($x[$i - $bytes]) : 0;
        $hi = $i - $bytes - 1 >= 0 ? ord($x[$i - $bytes - 1]) : 0;
        $out .= chr((($lo >> $bits) | ($hi << (8 - $bits))) & 0xff);
      }
    }
    return $out;
  }
}

/**
 * H(result) = sha256( for each stack item: varint(len) ‖ bytes ) — the §2b comparison hash.
 * ⚠ Canonical by construction: one byte string per stack, no optional fields.
 */
function sv_stack_hash(array $items): string {
  $b = '';
  foreach ($items as $d) {
    $n = strlen($d);
    if ($n < 0xfd)        $b .= chr($n);
    elseif ($n <= 0xffff) $b .= "\xfd" . chr($n & 0xff) . chr($n >> 8);
    else                  $b .= "\xfe" . pack('V', $n);
    $b .= $d;
  }
  return hash('sha256', $b);
}
