<?php
// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// Run the `SV` interpreter against the conformance vectors and report.
// ⚠ Only oracle=bsv vectors are this set's contract. oracle=013 belongs to `BT`; oracle=jetmora to
//   jetmora's own set. Running the wrong subset against the wrong interpreter proves nothing.
//
//   php server/verify-sv.php            → the bsv vectors
//   php server/verify-sv.php --all      → every vector, so the misses are visible and attributable
//
// A vector with `tx` is a spend: `script` unlocks, `lock` is the locking script, run with the transaction, the
// input and the amount spent (core.json version 2). A vector with `error` must fail, and for that reason: the
// interpreter's message must contain it. "invalid spend" names no reason: the spend must throw or end false.
declare(strict_types=1);
require_once __DIR__ . '/interpreter-sv.php';

if (!extension_loaded('gmp')) {
  fwrite(STDERR, "⛔ ext-gmp is required. Measured: BCMath is ~1,150× slower at the ceiling and has no\n");
  fwrite(STDERR, "   bitwise operations at all, and PHP's native int silently becomes a float on overflow.\n");
  exit(2);
}

$all = in_array('--all', $argv, true);
$doc = json_decode(file_get_contents(__DIR__ . '/../vectors/core.json'), true);
$want = $all ? ['bsv', '013', 'jetmora'] : ['bsv'];

$pass = $fail = $skip = 0;
$failures = [];

foreach ($doc['vectors'] as $v) {
  if (!in_array($v['oracle'], $want, true)) { $skip++; continue; }
  $vm = new InterpreterSV();
  $mustFail = !isset($v['stack']);
  $why = $v['error'] ?? '';
  try {
    $stack = isset($v['tx'])
      ? $vm->runSpend(hex2bin($v['script']), hex2bin($v['lock']), BsvTx::parse($v['tx']), (int)$v['input'], (int)$v['amount'])
      : $vm->run(hex2bin($v['script']));
    if ($mustFail) {
      // a spend that ends false fails as a node judges it; any other must-fail vector has to throw
      if ($why === 'invalid spend' && !InterpreterSV::toBool($stack ? end($stack) : '')) { $pass++; continue; }
      $fail++;
      $failures[] = [$v['id'], $v['oracle'], "expected to fail: $why",
        'got      ' . implode(' ', array_map('bin2hex', $stack))];
      continue;
    }
    $got   = sv_stack_hash($stack);
    $ok    = isset($v['result_hash']) && $got === $v['result_hash'];
    if ($ok) { $pass++; }
    else {
      $fail++;
      $failures[] = [$v['id'], $v['oracle'],
        'expected ' . implode(' ', $v['stack'] ?? ['?']),
        'got      ' . implode(' ', array_map('bin2hex', $stack))];
    }
  } catch (Throwable $e) {
    // a must-fail vector passes only when it fails for its reason
    if ($mustFail && ($why === '' || $why === 'invalid spend' || str_contains($e->getMessage(), $why))) { $pass++; continue; }
    $fail++;
    $failures[] = [$v['id'], $v['oracle'],
      $mustFail ? "expected to fail: $why" : 'expected ' . implode(' ', $v['stack']), 'threw    ' . $e->getMessage()];
  }
}

foreach ($failures as [$id, $oracle, $exp, $got]) {
  printf("  ✗ %-24s (oracle=%s)\n      %s\n      %s\n", $id, $oracle, $exp, $got);
}
printf("\n%s  %d passed, %d failed%s  [%s]\n",
  $fail === 0 ? '✅' : '⚠',
  $pass, $fail,
  $skip ? sprintf(', %d not this set\'s contract', $skip) : '',
  implode('+', $want));
exit($fail === 0 ? 0 : 1);
