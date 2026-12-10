<?php
// © 2026 sun-dive — Apache License 2.0.
// The local judge for basic-sv-beta's covenants. Reads a JSON list of cases from stdin; for each,
//   prepare  { tx, input, lock, amount, sigs: [{ key, type }] }  →  { preimage, sigs }
//   judge    { tx, input, lock, amount, unlock }                 →  { ok, depth, error }
// (tx, lock, key, unlock and the results in hex; a key is 32 bytes). The preimage is BsvSighash's, graded by BIP143's
// vectors; a signature is Secp256k1::sign's, DER and the type byte; the verdict is InterpreterSV::runSpend's, valid
// when the top of the stack it leaves is true. `depth` is how many items that stack holds.
//   php basic/test/spend-sv.php prepare|judge < cases.json
require_once __DIR__ . '/../../server/interpreter-sv.php';

$mode = $argv[1] ?? '';
if ($mode !== 'prepare' && $mode !== 'judge') { fwrite(STDERR, "usage: spend-sv.php prepare|judge < cases.json\n"); exit(2); }
$out = [];
foreach (json_decode(stream_get_contents(STDIN), true) as $c) {
  $tx = BsvTx::parse(hex2bin($c['tx']));
  $lock = hex2bin($c['lock']);
  $input = (int)$c['input'];
  $amount = (int)$c['amount'];
  if ($mode === 'prepare') {
    $sigs = [];
    foreach ($c['sigs'] ?? [] as $s) {
      $type = (int)($s['type'] ?? BsvSighash::ALL_FORKID);
      $digest = BsvSighash::hash($tx, $input, $lock, $amount, $type);
      $sigs[] = bin2hex(Secp256k1::sign(hex2bin($s['key']), $digest) . chr($type));
    }
    $out[] = ['preimage' => bin2hex(BsvSighash::preimage($tx, $input, $lock, $amount, BsvSighash::ALL_FORKID)), 'sigs' => $sigs];
    continue;
  }
  try {
    $st = (new InterpreterSV())->runSpend(hex2bin($c['unlock']), $lock, $tx, $input, $amount);
    $ok = count($st) > 0 && InterpreterSV::toBool($st[count($st) - 1]);
    $out[] = ['ok' => $ok, 'depth' => count($st), 'error' => $ok ? null : 'false on top'];
  } catch (Throwable $e) {
    $out[] = ['ok' => false, 'depth' => null, 'error' => $e->getMessage()];
  }
}
echo json_encode($out);
