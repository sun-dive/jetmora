<?php
// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
// Version dispatch (§6b) — the cases that matter, including the ones that must FAIL.
declare(strict_types=1);
require_once __DIR__ . '/dispatch.php';

$pass = 0; $fail = 0;
function ok(bool $c, string $what): void {
  global $pass, $fail;
  if ($c) { $pass++; printf("  ✓ %s\n", $what); }
  else    { $fail++; printf("  ✗ %s\n", $what); }
}
/** assert that a callable throws */
function throws(callable $f, string $what): void {
  try { $f(); ok(false, "$what — DID NOT THROW"); }
  catch (Throwable $e) { ok(true, "$what"); }
}

echo "── the legacy chain must be untouched ──\n";
$v = version_parse(103);
ok(($v['legacy'] ?? null) === 103, 'version 103 parses as LEGACY 103, not a family');
ok(!isset($v['family']), '103 names no family');
$v = version_parse(1);
ok(($v['legacy'] ?? null) === 1, 'version 1 parses as legacy too');

echo "\n── families round-trip ──\n";
foreach ([['SV',1], ['BT',1], ['JF',1], ['JF',65535], ['XY',7]] as [$f,$r]) {
  $n = version_build($f, $r);
  $p = version_parse($n);
  ok(($p['family'] ?? null) === $f && ($p['revision'] ?? null) === $r,
     sprintf('%s rev %-5d → nVersion 0x%08x → back to %s rev %d', $f, $r, $n, $f, $r));
}

echo "\n── the wire layout is what the spec says ──\n";
$n = version_build('SV', 1);
$wire = pack('V', $n);                       // u32 little-endian, as entry.mjs writes it
ok(bin2hex($wire) === '01005356', 'SV rev 1 serializes as 01 00 53 56  (rev, then "SV" readable in a dump)');
ok(bin2hex(pack('V', 103)) === '67000000', 'legacy 103 serializes as 67 00 00 00  — high half zero');

echo "\n── things that MUST be refused ──\n";
// ⚠ BOTH BYTES must be set, or the test passes for the wrong reason: an earlier version used
//    0x00615600, whose FOURTH byte is zero, so it was refused for the wrong character. Mutation testing
//    caught it — relaxing the legality rule to "any printable byte" still passed.
throws(fn() => version_parse(0x76610000), 'lowercase family `av` is refused (one spelling of one thing)');
throws(fn() => version_parse(0x56200000), 'a space in the family is refused');
throws(fn() => version_parse(0x2d2d0000), 'punctuation `--` is refused');
throws(fn() => version_build('S', 1),     'a one-character family is refused');
throws(fn() => version_build('SVX', 1),   'a three-character family is refused');
throws(fn() => version_build('SV', 70000),'a revision above 0xffff is refused');
$z = version_parse(0);
ok(($z['legacy'] ?? null) === 0, 'an all-zero field is LEGACY 0, never a family — uninitialised data cannot dispatch');
throws(fn() => interpreter_for(0),        'and legacy 0 dispatches nowhere');

echo "\n── dispatch ──\n";
throws(fn() => interpreter_for(103), 'legacy 103 has no interpreter and says why');
// in words about the version it was given: the registry knows nothing of what handed it the version
$said = null;
try { interpreter_for(103); } catch (VersionError $e) { $said = $e->getMessage(); }
ok($said === 'legacy version 103: no interpreter is registered for legacy versions. ⚠ Legacy versions predate the family '
   . 'scheme and keep their own semantics (§6b): they are not reinterpretable as a family.',
   "the words name the version and nothing that handed it over: $said");
$bt = interpreter_for(version_build('BT', 1));
ok($bt instanceof InterpreterBT, 'BT rev 1 dispatches to InterpreterBT');
$jf = interpreter_for(version_build('JF', 3));
ok($jf instanceof InterpreterJF, 'JF rev 1 dispatches to InterpreterJF');
// ⚠ Registering JF must not make an UNREGISTERED family fall back to it — that is §6b's whole point,
//   and it is worth re-asserting here now that all three sets exist.
throws(fn() => interpreter_for(version_build('JZ', 1)), 'JZ is not registered — refused, not substituted');
throws(fn() => interpreter_for(version_build('JF', 1)), 'JF revision 1 is not registered — refused');
throws(fn() => interpreter_for(version_build('JF', 2)), 'JF revision 2 is not registered — refused');
throws(fn() => interpreter_for(version_build('JF', 5)), 'JF revision 5 is not registered — refused');
// Two revisions of one family, each with an interpreter of its own: neither stands in for the other.
$jf4 = interpreter_for(version_build('JF', 4));
ok($jf4 instanceof InterpreterJF4 && !$jf instanceof InterpreterJF4, 'JF rev 4 dispatches to InterpreterJF4, and rev 3 still to InterpreterJF');
$said = null;
try { interpreter_for(version_build('JF', 5)); } catch (VersionError $e) { $said = $e->getMessage(); }
ok($said === 'family `JF` is registered, but not revision 5 (has: 3, 4)', "the words list every revision served: $said");
ok(ver_byte(version_build('JF', 3)) === 0xd1 && ver_byte(version_build('JF', 4)) === 0x62 && ver_byte(version_build('SV', 1)) === 0xd1
   && ver_byte(version_build('BT', 1)) === 0xd1 && ver_byte(version_build('JF', 5)) === 0xd1 && ver_byte(103) === 0xd1 && ver_byte(0xffffffff) === 0xd1,
   'VER is 0x62 in JF rev 4, as its set registered it, and 0xd1 in every other version');

// ★★★ THE POINT OF THE WHOLE SET MODEL, IN ONE ASSERTION:
//     byte 0x7f is OP_SUBSTR under BT and OP_SPLIT under SV. The SAME SCRIPT must give DIFFERENT
//     answers, decided by what the entry declared — never by which interpreter happened to be loaded.
$script = hex2bin('05010203040551537f');            // push [1..5], OP_1, OP_3, 0x7f
$btOut = implode(' ', array_map('bin2hex', $bt->run($script)));
ok($btOut === '020304', "0x7f under BT is SUBSTR → $btOut");
$svThrew = false;
try { interpreter_for(version_build('SV', 1))->run($script); } catch (Throwable) { $svThrew = true; }
ok($svThrew, '0x7f under SV is SPLIT and rejects the same bytes — a different set, a different answer');
throws(fn() => interpreter_for(version_build('SV', 2)), 'SV revision 2 is not registered — refused');

$vm = interpreter_for(version_build('SV', 1));
ok($vm instanceof InterpreterSV, 'SV rev 1 dispatches to InterpreterSV');

echo "\n── and the dispatched interpreter actually runs ──\n";
$stack = $vm->run(hex2bin('525393'));          // OP_2 OP_3 OP_ADD
ok(count($stack) === 1 && bin2hex($stack[0]) === '05', 'OP_2 OP_3 OP_ADD → 05 through the dispatcher');

echo "\n── ⚠ the rule §6b actually states ──\n";
// "MUST apply the semantics of the version named in that entry, and MUST NOT apply its own."
// ⇒ There is no fallback, no "nearest", no "latest". An unregistered version is an ERROR, never a guess.
$fellBack = false;
try { interpreter_for(version_build('ZZ', 1)); $fellBack = true; } catch (Throwable) {}
ok(!$fellBack, 'an unknown family NEVER falls back to a registered one');

echo "\n── a host that lacks what a tick needs gives no verdict (spec §3.3) ──\n";
// Without ext/gmp or ext/sodium: `php -n` reads no php.ini, so neither is loaded when it is a shared extension.
// A JF cell is a 64-bit int, and secp256k1.php and ed25519.php compute in 64-bit ints, so JF rev 3 judges a tick, its
// CHECKSIG and its ED25519-CHECKSIG with neither. A PHP with a library built in cannot show its case here, and the
// check is skipped, never counted as passed.
$child = <<<'PHP'
require $argv[1] . '/dispatch.php';
require_once $argv[1] . '/interpreter-jf.php';
require_once $argv[1] . '/interpreter-jf4.php';
$what = function (callable $f): string {
  try { $v = $f(); return is_array($v) ? json_encode($v) : get_class($v); } catch (Throwable $e) { return get_class($e); }
};
$push = fn(string $b): string => chr(strlen($b)) . $b;
$ver = "\xd1\x03\x00\x4a\x46";                          // the lock's declaration, VER JF 3, which every lock starts with
$der = "\x30\x06\x02\x01\x01\x02\x01\x01";              // r = 1, s = 1: strict DER, so the check goes on to the curve
// verify-jf.php's pinned vector, minted with openssl as an oracle: a signature, its key and its digest
[$sig, $pub, $dig] = array_map('hex2bin', [
  '3045022015fc01dd54c6c52a881f276933dfbecfdee11e704e925324f3e6bf27b07be537022100c36bffdda4b0e71e0d244a5a89b7e34f8db2b7ca23bf1446fe9ec6d7e8727ea6',
  '0219b0f59a3a6f44ec2956626e8e6bec3ae57ec4c09e0724099713329460260268',
  'd4cc9c8953d2699f1c7b456ade7099c8376b392eb5c0ae8bf1a90887ce3832de']);
echo json_encode([
  'gmp'      => extension_loaded('gmp'),
  'sodium'   => extension_loaded('sodium'),
  'dispatch' => $what(fn() => interpreter_for(version_build('JF', 3))),
  'tick'     => $what(fn() => InterpreterJF::verifyTick('', $ver . "\x51", null)),
  'nocurve'  => $what(fn() => InterpreterJF::verifyTick('', $ver . str_repeat("\x49", 6) . chr(JF_WORD['CHECKSIG']), null)),
  'checksig' => $what(fn() => InterpreterJF::verifyTick('', $ver . $push($der) . $push(str_repeat("\x02", 33))
                                                       . $push(str_repeat("\x01", 32)) . chr(JF_WORD['CHECKSIG']), null)),
  'signed'   => $what(fn() => InterpreterJF::verifyTick($push($sig), $ver . $push($pub) . $push($dig) . chr(JF_WORD['CHECKSIG']), null)),
  'ed25519'  => $what(fn() => InterpreterJF::verifyTick('', $ver . $push(str_repeat("\x00", 64)) . $push(str_repeat("\x00", 32))
                                                       . $push("\x01") . chr(JF_WORD['ED25519-CHECKSIG']), null)),
  // RFC 8032 section 7.1, TEST 2: its signature, key and one-byte message
  'edsigned' => $what(fn() => InterpreterJF::verifyTick($push(hex2bin('92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da'
                                                       . '085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00')),
                                                       $ver . $push(hex2bin('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c'))
                                                       . $push("\x72") . chr(JF_WORD['ED25519-CHECKSIG']), null)),
  // the same signature in JF rev 4, where VER is 62, and a number of 40 bytes squared, past what an int holds
  'jf4'      => $what(fn() => InterpreterJF4::verifyTick($push(hex2bin('92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da'
                                                       . '085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00')),
                                                       "\x62\x04\x00\x4a\x46" . $push(hex2bin('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c'))
                                                       . $push("\x72") . "\xd2" . $push(str_repeat("\x00", 39) . "\x01") . "\x76\x95\x82\x77", null)),
]);
PHP;
$proc = proc_open([PHP_BINARY, '-n', '-r', $child, '--', __DIR__], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
$out = stream_get_contents($pipes[1]); $err = stream_get_contents($pipes[2]);
fclose($pipes[1]); fclose($pipes[2]); proc_close($proc);
$r = json_decode($out, true);
if (!is_array($r)) {
  ok(false, 'the host without ext/gmp answered: ' . trim($out . ' ' . $err));
} elseif ($r['gmp']) {
  echo "  - skipped: this PHP has ext/gmp built in, so php -n cannot take it away\n";
} else {
  ok($r['dispatch'] === 'InterpreterJF', "without ext/gmp, JF rev 3 dispatches to InterpreterJF → {$r['dispatch']}");
  ok($r['tick'] === '{"accepted":true,"stack":[8]}', "without ext/gmp, a tick is judged: a lock leaving 8 is accepted → {$r['tick']}");
  ok($r['nocurve'] === '{"accepted":false,"stack":[0]}',
     "without ext/gmp, a CHECKSIG of empty spans never reaches the curve, and is judged → {$r['nocurve']}");
  ok($r['checksig'] === '{"accepted":false,"stack":[0]}',
     "without ext/gmp, a CHECKSIG whose signature reaches the curve is judged: r = s = 1 is refused → {$r['checksig']}");
  ok($r['signed'] === '{"accepted":true,"stack":[-1]}',
     "without ext/gmp, a tick whose CHECKSIG checks a real signature is accepted → {$r['signed']}");
}
if (is_array($r) && !$r['sodium']) {
  ok($r['ed25519'] === '{"accepted":false,"stack":[0]}',
     "without ext/sodium, an ED25519-CHECKSIG of a zero key and signature is judged: refused → {$r['ed25519']}");
  ok($r['edsigned'] === '{"accepted":true,"stack":[-1]}',
     "without ext/sodium, a tick whose ED25519-CHECKSIG checks a real signature is accepted → {$r['edsigned']}");
  ok($r['jf4'] === '{"accepted":true,"stack":["01","4f"],"steps":13}',
     "without either, JF rev 4 checks the same signature and squares a number of 40 bytes, leaving 79 → {$r['jf4']}");
} elseif (is_array($r))
  echo "  - skipped: this PHP has ext/sodium built in, so php -n cannot take it away\n";

// A host may ship interpreter-jf.php alone, while dispatch.php registers every set. A tick naming a set
// whose file is not here gets a VersionError, never an error from inside require_once.
// ⚠ Last, because without the check a failed require_once can be fatal.
$absent = __DIR__ . '/no-such-dir/interpreter-xy.php';
ok(!file_exists($absent), 'the file registered for XY is not on this host');
register_set('XY', $absent, 'InterpreterXY', [1]);
$caught = 'no error';
try { interpreter_for(version_build('XY', 1)); } catch (Throwable $e) { $caught = get_class($e); }
ok($caught === 'VersionError', "XY rev 1 names a set this host does not ship → $caught");

printf("\n%s  %d passed, %d failed\n", $fail === 0 ? '✅' : '⚠', $pass, $fail);
exit($fail === 0 ? 0 : 1);
