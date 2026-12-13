<?php
// © 2026 sun-dive. Business Source License 1.1 — see LICENSE.
//
// The anchor's transaction, built and signed by jetmora's own BSV wallet (server/wallet/bsv/), for tools/anchor.mjs.
// One JSON request on stdin, so the key never appears in `ps`; one JSON answer on stdout. The key is never written out.
//   key    { wif }                                              → { pub, p2pkh }
//   build  { wif, lock, anchorSats, prev: { tx, vout } | null, funding: { tx, vout } }
//          → { hex, txid, bytes, fee, inSats, outSats }
// (tx, lock, pub, p2pkh and hex in hex.) Input 0 spends the previous anchor, signed alone, as its lock holds the key;
// the funding input is the key's P2PKH, signed and keyed; the change goes back to that P2PKH. Every signature is
// BIP143 with ALL|FORKID (0x41), RFC 6979 and low S. The fee is 100 sat/KB on the signed bytes, rounded up.
// ⚠ an error's trace never carries a function's arguments, which here would include the key
ini_set('zend.exception_ignore_args', '1');
require_once __DIR__ . '/../server/wallet/bsv/transaction.php';
require_once __DIR__ . '/../server/wallet/bsv/bip32.php';
set_exception_handler(function (Throwable $e) { echo json_encode(['error' => $e->getMessage()]); exit(1); });

const FEE_PER_KB = 100;
const ALL_FORKID = 0x41;

function fail(string $why): never { echo json_encode(['error' => $why]); exit(1); }
function push(string $d): string
{
  $n = strlen($d);
  if ($n <= 0x4b) return chr($n) . $d;
  if ($n < 0x100) return "\x4c" . chr($n) . $d;
  return "\x4d" . pack('v', $n) . $d;
}

$req = json_decode((string)stream_get_contents(STDIN), true);
if (!is_array($req)) fail('a JSON request on stdin');
$w = Wif::decode((string)($req['wif'] ?? ''));
if ($w === null || !$w['compressed']) fail('not a compressed-key WIF');
$d = $w['key'];
$pub = Secp256k1::publicKey($d, true);
$p2pkh = "\x76\xa9\x14" . hash('ripemd160', hash('sha256', $pub, true), true) . "\x88\xac";

if (($req['op'] ?? '') === 'key') { echo json_encode(['pub' => bin2hex($pub), 'p2pkh' => bin2hex($p2pkh)]); exit(0); }
if (($req['op'] ?? '') !== 'build') fail('op is key or build');

$lock = hex2bin((string)($req['lock'] ?? ''));
$anchorSats = (int)($req['anchorSats'] ?? 1);
if ($lock === false || $lock === '' || $anchorSats < 1) fail('an anchor lock, and an anchor of at least 1 sat');
// the coins spent: the previous anchor (its lock must begin with this key and CHECKSIG), then the funding P2PKH
$spent = [];
foreach ([['prev', "\x21" . $pub . "\xac"], ['funding', $p2pkh]] as [$name, $want]) {
  if ($name === 'prev' && ($req['prev'] ?? null) === null) continue;
  $src = BsvTx::parse((string)$req[$name]['tx']);
  $vout = (int)$req[$name]['vout'];
  $out = $src->outputs[$vout] ?? fail("$name: no output $vout");
  if ($name === 'prev' ? !str_starts_with($out['script'], $want) : $out['script'] !== $want) fail("$name: not this key's output");
  $spent[] = ['txid' => BsvBytes::dsha256($src->serialize()), 'vout' => $vout, 'lock' => $out['script'],
              'value' => $out['value'], 'keyed' => $name === 'funding'];
}
$in = array_sum(array_column($spent, 'value'));

$tx = new BsvTx(1, array_map(fn($s) => ['txid' => $s['txid'], 'vout' => $s['vout'], 'script' => '', 'sequence' => 0xffffffff], $spent),
  [['value' => $anchorSats, 'script' => $lock], ['value' => 0, 'script' => $p2pkh]], 0);
$sign = function () use ($tx, $spent, $d, $pub) {
  foreach ($spent as $i => $s) $tx->inputs[$i]['script'] = '';
  foreach ($spent as $i => $s) {
    $sig = Secp256k1::sign($d, BsvSighash::hash($tx, $i, $s['lock'], $s['value'], ALL_FORKID), true) . chr(ALL_FORKID);
    $tx->inputs[$i]['script'] = push($sig) . ($s['keyed'] ? push($pub) : '');
  }
};
// the change from the signed size, until the fee paid covers what those bytes ask: a signature's length can move by a
// byte when the change does, so the fee paid is at most a sat over
$fee = 0;
for ($round = 0; ; $round++) {
  $change = $in - $anchorSats - $fee;
  if ($change < 1) fail("not enough funds: $in sat in, the anchor and a $fee sat fee to pay");
  $tx->outputs[1]['value'] = $change;
  $sign();
  $need = (int)ceil(strlen($tx->serialize()) * FEE_PER_KB / 1000);
  if ($need <= $fee) break;
  if ($round > 5) fail('the fee did not settle');
  $fee = $need;
}
echo json_encode(['hex' => $tx->hex(), 'txid' => $tx->txid(), 'bytes' => strlen($tx->serialize()), 'fee' => $fee,
                  'inSats' => $in, 'outSats' => $anchorSats + $change]);
