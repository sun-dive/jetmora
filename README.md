# jetmora — conformance vectors

**The specification is a file of test vectors, not a document.** An implementation that reproduces
`vectors/core.json` is conformant; one that does not is provably wrong at a named opcode.

⚠ This directory is **not** part of grafverse and must never be bundled into one of its pages.

## Why vectors instead of prose

Prose about what `OP_MUL` does cannot be executed. Two honest implementations will still diverge on
overflow, negative zero and minimal encoding — silently. A vector names the divergence and fails.

Each vector carries a **result hash**, so comparison is O(1) regardless of the work done:

```
H(result) = sha256( for each stack item: varint(len) ‖ bytes )
```

**The file only moves forward.** A new version keeps every vector the last one had (a vector may be corrected, never
removed), its number is the last one's plus one, and the file's own `history` says what it changed. Nothing is reset:
every earlier version is in that history, and in git (`tools/vectors-file.mjs`).

## The three oracle classes

| `bsv` | BSV is the oracle: the vectors where 0.1.3 and BSV agree, and the `SV` set's own in BSV numbering, most of them judged on mainnet. **The `SV` set reproduces every one, and the BSV node's own tests and mainnet grade it** (`server/verify-sv.php`, `server/verify-sv-node.php`) |
| `013` | ⚠ **0.1.3 ONLY — BSV differs.** No external oracle exists. Hand-derived from the MIT source. |
| `jetmora` | our own decision (entry-bound `OP_VER`, the extensions). No oracle can exist. |

## ⚠⚠ Divergences found so far — the reason this exists

**`OP_LSHIFT` / `OP_RSHIFT` are NUMERIC in 0.1.3, BYTEWISE in BSV.**
`bn = bn1 << bn2.getulong()` (script.cpp) shifts an arbitrary-precision bignum by N bits. BSV's
post-Genesis version shifts a byte array. **Same opcode number, different meaning, no error raised.**
⇒ Also the canonical case of the output-size hazard: shift size depends on a **value**, not a size.

**0.1.3 has NO numeric size limit.** `CBigNum bn1(stacktop(-2))` — no 4-byte cap, no minimal-encoding
rule. ★ BSV agrees (it removed the limit at Genesis); BTC does not.

**`OP_RETURN` does not fail.** `case OP_RETURN: { pc = pend; } break;` — it jumps to the end and
continues; the stack survives. ⚠ BTC made it an unconditional failure in 2010. **BSV kept 0.1.3's.**
★ This one was found by the cross-check on its first run, correcting a vector written from familiarity
rather than from the source.

## The specification

`spec/log.md` — the thread service, the entry format, appending, the tree, anchoring, portability.
⚠ It says **what**; the reasoning lives elsewhere and is not normative. Seven items are marked ⏭ OPEN
and an implementation must not claim conformance while any remain.

## ⚠ Why fuzzing, when the vectors already pass

The vectors were hand-written and the interpreter was written to satisfy them. **On its own that is
circular.** For the `bsv` subset the `SV` set checks them, and the BSV node's own tests and mainnet grade the `SV`
set (`server/verify-sv.php`); differential fuzzing breaks the circle far harder, by generating scripts nobody curated
and comparing two independent implementations.

It found two real defects on its first run, neither of which any curated vector reached:

- **`OP_AND`/`OP_OR`/`OP_XOR` on unequal lengths.** 0.1.3 calls `MakeSameSize()` and **zero-pads the
  shorter to the longer**; the result takes the longer length. BSV *refuses* unequal sizes. Our first
  implementation *truncated to the shorter* — a third behaviour, matching neither.
- **Unbalanced `OP_IF`.** 0.1.3 has no end-of-script balance check at all; it simply returns
  `CastToBool(stack.back())`. Ours failed, having imported a modern rule by habit.

⇒ **16,000 generated scripts across four seeds diverge zero times** on the shared subset, against the `SV` set:
about 1,590 of each 4,000 run to the end with the same stack on both, and both refuse the rest.

## ⚠⚠ Why transcoding is not optional

BSV places `SPLIT`/`NUM2BIN`/`BIN2NUM` at `0x7f`–`0x81`, overwriting 0.1.3's `SUBSTR`/`LEFT`/`RIGHT`.
Jetmora keeps 0.1.3's range intact and puts its own at `0xb0`–`0xb2`. So the same byte is a different
instruction on each rail:

```
0x7f    BSV: OP_SPLIT       jetmora: OP_SUBSTR
0x80    BSV: OP_NUM2BIN     jetmora: OP_LEFT
0x81    BSV: OP_BIN2NUM     jetmora: OP_RIGHT
```

⇒ Run BSV bytes on jetmora without transcoding and **they will not error. They will quietly compute
something else.** The mapping is therefore explicit, total, and refuses anything it does not recognise.

★ Measured: a state-peeling program renumbers 8 opcodes and **the byte length does not change** —
putting these in the free single-byte range rather than the two-byte space costs nothing.

## ★★★ The acid test

`node tools/acid.mjs`

A real covenant — 212 lines of BASIC, the physics of a slot car, **3,669 bytes and 2,179 opcodes** —
compiled once, by `basic/basic-sv.mjs` to the bytes grafverse's compiler gives, and executed on **three independent
implementations**:

| the `SV` set | on BSV-numbered bytes, graded by the BSV node's own tests and mainnet |
| ours | the same program transcoded to jetmora numbering, 44 opcodes renumbered |
| ★ the JavaScript reference | **not a Script interpreter at all**: its answers recorded from grafverse (`tools/acid-lane.json`) |

**15 of 15 agree. The reference agrees on all 10 that produced output.**

★ The other five are lifted-throttle cases, where the covenant refuses — and **both interpreters refuse
identically.** Agreement on a refusal is still agreement, and it is what identified a harness bug
earlier rather than letting it look like a divergence between implementations.

⇒ This is the claim executed against real work rather than a toy: **H(source) · H(input) → H(output)**,
run anywhere, same answer. The three paths share no code: different opcode numbers, different serializers,
different interpreters, and a reference that is not an interpreter at all.

## The server

`server/merkle.php` is the tree; `server/probe.php` answers what a host can actually do before anything
is built on an assumption about it.

⚠ **The probe is token-gated and meant to be deleted.** Set `PROBE_KEY`, upload it alongside
`merkle.php`, call it as `?k=<key>`, read the verdict, remove both. It 404s rather than 403s so it does
not confirm its own existence.

★ It **runs the real merkle implementation on the host** rather than checking a proxy for it. An earlier
draft compared against a hash written from memory, the hash was wrong, and the probe reported the *host*
as broken — a capability probe producing false negatives is worse than none, because you redesign around
a limitation that isn't there.

## Anchoring

`tools/anchor.mjs` builds the anchor, signed by jetmora's own BSV wallet (`tools/anchor-tx.php`, `server/wallet/bsv/`);
`tools/broadcast.mjs` sends it. `node tools/anchor-chain-test.mjs` builds an anchor over the one before it, offline,
and the `SV` set judges every spend: the link, the funding, and a different key's anchor refusing the same unlock.

⚠⚠ **The key is never asked for, never stored, and never passed as an argument** — arguments appear in
`ps`, the environment does not. It reaches the wallet on stdin:

```
read -s JETMORA_WIF && export JETMORA_WIF
node tools/broadcast.mjs address            # the key's P2PKH script, to fund
node tools/broadcast.mjs status             # what it holds
node tools/broadcast.mjs anchor <root> <n>  # build and show — add --send to broadcast
```

⚠ jetmora's wallet makes no base58 address (its guard for §2c-i), so the key is funded by its P2PKH script, and its
coins are found by that script's hash.

★ **Use a dedicated key.** The anchor chain's key becomes the thread service's identity: it signs every anchor,
forever. Mixing that with a spending wallet is poor hygiene.

⚠ **Dry run by default.** Nothing broadcasts without `--send`, and even then it refuses a fee below the
100 sat/KB floor (it would not relay) or more than 3× above it (money thrown away). The fee is measured
by serializing the **signed** transaction — never hand-counted, and never taken from the figure computed
before signing.

## The thread service

`server/` is a complete thread service: signature-gated append, an incremental merkle tree held on disk, immutable
signed heads, and inclusion and consistency proofs over HTTP.

| `merkle.php` | RFC 6962 |
| `store.php` | the tree is **stored, never rebuilt** — appends touch log(n) nodes, proofs are read |
| `genesis.php` | answers the one question the append rule asks: which key may advance covenant G |
| `append.php` | ⚠ the whole rule: canonical, signed by an authorised key, names the tip, names the version the lock of the output it spends declares, and that lock's script accepts it. **Nothing else** |
| `wallet/jetmora/thread.php` | `CovenantThread::judge`: runs the interpreter the spent lock declares (its first five bytes, `VER` and a version), refuses a tick that names another version, and builds the preimage from the tick |
| `dispatch.php` | the nVersion → interpreter registry (§6b) |
| `preimage.php` | the BIP143 preimage over an entry |
| `interpreter-jf.php`, `ops-jf.php` | the JF interpreter that judges a tick (spec §3.3), and its opcode table. A jump lands only on the start of an instruction, as `GOTO` lands on a line, never inside another instruction's bytes. `VER` is the lock's declaration, its first instruction: `VER` and the four bytes of the version its code is written for. The preimage's fields: `TXVALUE`, `NSEQUENCE` and `LOCKTIME` push a number; `PREVOUTS-HASH`, `SEQUENCES-HASH`, `OUTPOINT`, `SCRIPTCODE` and `OUTPUTS-HASH` write their bytes to a destination you give. 0xD0, 0xD2 and 0xD3 hold no word |
| `ed25519.php` | Ed25519 verification by libsodium 1.0.22's rules, on every host: ED25519-CHECKSIG and 32-byte append keys never depend on the host's sodium |
| `ed25519-sign.php` | Ed25519 keys and signatures for the signed heads and the jetmora wallet: byte for byte libsodium 1.0.22's, with no PHP extension. The secret path has the shape of ref10's constant-time code; the file says what PHP can and cannot promise |
| `head.php` | 90-byte signed head. ⚠ Re-signing a size is impossible, not merely forbidden |
| `threads.php` | the HTTP endpoints of the thread service |
| `probe.php` | ⚠ host capability probe. Token-gated, delete after use |

★ **Verified end to end by an independent implementation:** a JS client checked 200 inclusion proofs and
8 consistency proofs served by the PHP service, and rejected a tampered proof and a false entry claim.

★ **It judges a tick as a node judges a spend:** the output the tick spends must exist, and that output's script, run
against the tick, decides. A tick the script refuses is not recorded (422); a tick this host cannot judge is not recorded either (501).

⚠ **What it deliberately does not do:** adjudicate. A second entry naming a tip that is already ticked is refused as
invalid (§4.4), never weighed against the first. A thread service is a witness. The parties to a thread reach consensus by running its script, without trusting each
other or the host; it is not a global consensus among strangers who care nothing for the tick.

## Releases

`tools/release.mjs` writes a release of this code base to a thread service, as a thread of its own: the genesis
is the code thread's covenant, `basic/code-thread.bas`, owned by the release key, and each tick carries one part of
the archive, in order. Joined, the parts are the archive. Its SHA-256 is what is timestamped.

The archive is every file `git ls-files` lists at the commit, read from git's objects, never the working tree. It
is one tar as GNU tar writes it (owner and group root, mode 0644 or 0755 for an executable, mtime 00:00 of the
commit's date in its own timezone), gzipped as GNU gzip does at level 6, with no name and no time.
`tools/gzip.mjs` is our own port of gzip's deflate, so node alone rebuilds the same bytes on any machine. It is how
the 14 Sept archive was made: 448b796 rebuilds to `8f3884e2…`, 624,949 bytes, the hash in `PROVENANCE.md`.

```
node tools/release.mjs keygen FILE                                         # a new seed, mode 0600, outside any git work tree
node tools/release.mjs archive <commit> [--out FILE]                       # the archive, its hash, its parts
node tools/release.mjs publish <commit> --service URL                      # the plan; add --send to write it
node tools/release.mjs verify <genesis-id> --service URL --owner HASH160   # read back and check every part
```

⚠⚠ **The release key is never asked for, never passed as an argument, and never printed.** `publish` reads it
from the environment, a 32-byte Ed25519 seed in hex. Set it for that one run, so nothing started from the shell
afterwards inherits it:

```
# fish: typed (not shown), or read from the seed file
begin; read -l -x -s JETMORA_RELEASE_SEED; node tools/release.mjs publish <commit> --service URL; end
begin; read -l -x JETMORA_RELEASE_SEED < FILE; node tools/release.mjs publish <commit> --service URL; end
# bash: the same, in a subshell
( read -rs JETMORA_RELEASE_SEED && export JETMORA_RELEASE_SEED && node tools/release.mjs publish <commit> --service URL )
```

The tool takes the variable out of its own environment before git runs, and refuses an argument that holds the
seed.

★ **Use a key for releases only.** Should it leak, only releases are exposed.

⚠ **Dry run by default.** Nothing is written without `--send`, and there is no default service. Publishing again
carries on after the ticks already there.

The tool holds no blockchain key. BTC is stamped with OpenTimestamps (`ots stamp`, as `PROVENANCE.md` describes);
WAX and BSV are stamped from foenjam, which holds those keys. `verify` prints draft rows for
`PROVENANCE.md`.

## Files

| `tools/ops.mjs` | the 0.1.3 opcode table. ⚠ `0x7f`–`0x81` are `SUBSTR`/`LEFT`/`RIGHT`, **not** `SPLIT`/`NUM2BIN`/`BIN2NUM` |
| `tools/scriptnum.mjs` | script-number codec — little-endian sign-magnitude, no size limit |
| `tools/vectors.mjs` | the vectors, hand-derived from the MIT source |
| `tools/hash.mjs` | the O(1) comparison hash |
| `tools/interpreter.mjs` | **the interpreter.** 0.1.3 semantics, arbitrary-precision integers, no build step |
| `tools/verify.mjs` | `node tools/verify.mjs` → runs the vectors against our interpreter |
| `tools/verify-no-sdk.mjs` | `node tools/verify-no-sdk.mjs` → nothing in this repository loads `@bsv/sdk`, or grafverse's code that does: an import, a require, a dynamic import or a script tag that reaches either fails it, in any tracked code file. Each pattern first catches a planted example |
| `tools/fuzz.mjs` | `node tools/fuzz.mjs` → **differential fuzzing** against an independent BSV interpreter, the `SV` set: scripts nobody curated, from the opcodes 0.1.3 and BSV agree on, give both the same answer (`SEED`, `N` choose the run) |
| `tools/serialize.mjs` | chunks ⇄ bytes, including the two-byte space. ⚠ `@bsv/sdk`'s `LockingScript` cannot represent a two-byte opcode, so this had to exist regardless of any licence question |
| `tools/transcode.mjs` | **BSV numbering → jetmora numbering.** ⚠ Not optional — see below |
| `tools/acid.mjs` | **the acid test** — a real covenant on three implementations: the `SV` set, ours, and the JavaScript reference. See *The acid test* |
| `tools/acid-lane.json` | what the acid test takes from grafverse's lane, recorded once from grafverse `e17b931`: its BASIC, inputs and constants, the bytes grafverse's compiler gives it, and the JavaScript reference's 15 answers. Its recorder ran grafverse's modules, which load `@bsv/sdk`, so it is retired (in git history) |
| `tools/crosscompile.mjs` | `node tools/crosscompile.mjs` → compiles BASIC once, with `basic/basic-sv.mjs`, runs it both ways, as BSV bytes on the `SV` set and transcoded to jetmora numbering on ours, and requires one answer |
| `tools/ecdsa.mjs` | secp256k1 verification through node's own crypto (`node:crypto`), so for node only: a page loads `tools/secp256k1.mjs`. ⚠ Takes the **raw preimage**: see the contract note in the file |
| `tools/ed25519.mjs`, `tools/sha512.mjs` | Ed25519 verification by libsodium 1.0.22's rules, as `server/ed25519.php`'s, and the SHA-512 it hashes with. No dependencies, synchronous: the same code in a page and in node. `node tools/verify-ed25519.mjs` holds it to the PHP, case by case |
| `tools/entry.mjs` | the entry — canonical serialization, ⚠ refuses non-minimal varints and trailing bytes |
| `tools/preimage.mjs` | the BIP143 preimage **over an entry**: what lets `OP_PUSH_TX` exist with no transaction. Our own SHA-256, so it runs in a page unchanged, byte for byte `Preimage::build`'s |
| `tools/genesis.mjs` | a thread's genesis: its commitment, its id and the keys it authorises, from SHA-256 alone. A page that finds threads and reads their tips (this, `tools/thread-service.mjs`, `tools/entry.mjs`) loads no interpreter |
| `tools/thread.mjs` | **`CovenantThread`, in JavaScript**: `tick()` builds a tick from the tip (the preimage first, then the caller's unlocking script), `judge(entry, inputIndex, prevLocking, prevValue)` runs the script as the service does, and `create()` and `authorisedHashes()`, from `tools/genesis.mjs`, make a genesis. Ports of the PHP. ⚠ `judge` **throws** when it cannot judge (`VersionError`, `JfHostError`, `SvCryptoError`), and on what `CovenantEntry::decode` refuses (`CovenantEntryError`: an input with no unlocking script, an output with no locking script): no verdict, never a refusal |
| `tools/thread-writer.mjs` | **the writer, for a page**: `ThreadWriter` builds a tick from the tip, naming the version the lock it spends declares, runs its script before it signs the append (a tick the script refuses is never sent), signs, sends, and handles each answer (201, 409, 422, 501). ⚠ **Strict writing**: its tick ledger records each successor before it is signed, keyed by the output it spends and shared by every thread a page writes, so it never signs two successors of one spent output, across a reload (IndexedDB by default in a page) and whatever thread a host files the output under. It extends only a tip it can stand behind (its own tick, or every tick after its newest one linked and accepted), refuses before signing what the service cannot store (over 100,000 bytes, a genesis needing several signatures), and keeps the bytes of every tick it sent, so `resend()` can put a rolled-back thread back, in order. A BASIC covenant's ticks carry what its `INPUT` lines name: `basicUnlock(key, inputs)` in jetForth 3, `jf4Unlock(key, inputs)` in jetForth 4, whose covenant holds the key. An SV thread's ticks are signed with secp256k1, BSV script having no Ed25519: `svUnlock(key)` signs with the caller's key, which in a page is its wallet's, readable in the page's memory, as WebCrypto has no secp256k1 |
| `tools/thread-reader.mjs` | **the reader**: `readBack()` reads a thread from its tip, newest first, a page at a time, each tick proved by itself and the output it spends; `readThread()` reads a thread from the genesis and checks every tick (the link, the canonical form, the judge against the output it spends), reporting each gap, broken link and refusal by position, never skipping one. It checks it read all the service holds (the last page's tip, `op=tip`'s count) and that its pages move forward, within a bound: a shortfall or a page that repeats is a problem, never a loop. Returns the tip and its outputs |
| `tools/thread-service.mjs` | the thread service's HTTP endpoint, from a page or node: genesis (its id checked), tip, entries (oldest first) and back (newest first), each with the time the service received it, register and append, in JSON or packed. fetch only |
| `tools/verify-writer.mjs` | `node tools/verify-writer.mjs [--no-browser]` → the writer and the reader end to end, against the service staged as `.cpanel.yml` deploys it and served by `php -S`: ticks land, a refused tick is never sent, 409s, lost answers, a reload, two tabs on one ledger, a rolled-back host put back by `resend()`, one key on two threads with a host that mixes them up, a forged tick, the service's size and signature limits, hosts whose pages stop short, repeat or never end, 260 ticks paged, a corrupt store, pruned bodies, a lying genesis; the limits pinned to `server/append.php`; each guard of the cross-thread attack alone; SV threads signed with secp256k1, an SV tick and a jetForth 4 tick landing on the service as `.cpanel.yml` deploys it, each given no verdict by a host without its set, then landing by `resend()` once the set is back; mutants that must be caught; and one headless Chromium run with a WebCrypto key and the default ledger, IndexedDB |
| `tools/release.mjs` | **a release of the code base**: the archive of a commit, rebuilt the same anywhere, written as a thread of ticks, read back and verified. See *Releases* |
| `tools/gzip.mjs` | gzip as GNU gzip writes it at level 6, with no name and no time: a port of its deflate, no dependencies, synchronous |
| `tools/verify-release.mjs` | `node tools/verify-release.mjs` → the release tool end to end, against the staged thread service and a lying host in front of it: 448b796 rebuilt to the 14 Sept archive, the gzip port held to GNU gzip and the tar to GNU tar, a local `git replace` and `GIT_DIR` ignored, `keygen` (never in a git work tree; the shell lines it prints leave nothing behind), `publish` (refused without the key, with the seed in an argument, without a service, and for a commit that holds no covenant or whose compiler cannot compile it; a dry run, in full, again, and carried on after a stop), the covenant always the release's commit's (a release still verifies once the working tree, or a later commit, changes the covenant and bumps the compiler), the draft rows in `PROVENANCE.md`'s columns, `verify` refusing a part missing, out of order, changed, empty or cut to another size, another key's thread, the wrong commit, each wrong genesis field and a lying host, a host's control characters kept off the terminal, Ctrl-\ without a core dump, and no seed in anything printed |
| `tools/run-folder.mjs` | a test run's temp folder and the processes it starts, gone however the run ends; a run killed outright is cleared by the next run of the same test |
| `tools/dispatch.mjs` | the nVersion → interpreter registry, a port of `dispatch.php`, its errors in the same words. JF revisions 3 and 4 and SV revision 1 judge ticks here; BT is registered without a judge, so judging under it gives no verdict |
| `tools/jf-crypto.mjs` | the crypto a tick is judged with, JF's or SV's, the same in a page and in node: SHA-256, SHA-1, RIPEMD-160, Ed25519 by libsodium 1.0.22's rules, and secp256k1. All ours, synchronous, and never a browser's own |
| `tools/sha1.mjs`, `tools/ripemd160.mjs` | SHA-1 and RIPEMD-160, no dependencies, synchronous |
| `tools/secp256k1.mjs` | secp256k1 verification over a digest by `server/secp256k1.php`'s rules, no dependencies: the curve a page can load (`tools/ecdsa.mjs` goes through node:crypto) |
| `tools/verify-judge.mjs` | `node tools/verify-judge.mjs [--browser]` → the judge, its preimage and its crypto held to the PHP tick for tick: `verify-tip.php`'s ticks, `verify-wired.php`'s counter, random ticks, the lock's declaration (another version, none, one not served), the preimage's field words on real ticks, bytes `CovenantEntry::decode` refuses (no verdict on either side), and mutants that must be caught. `--browser` runs the judge in headless Chromium too. Its PHP side is `tools/judge-run.php` |
| `tools/preimage-check.mjs` | `node tools/preimage-check.mjs` → an entry's preimage is byte-identical to a transaction's, as the BSV wallet's own `BsvSighash` makes it (`server/wallet/bsv/transaction.php`, graded by BIP143's own worked examples and the BSV node's `sighash.json`) |
| `tools/emit.mjs` | `node tools/emit.mjs "what changed"` → the hand-derived vectors (`tools/vectors.mjs`) into `vectors/core.json` as its next version, every vector made elsewhere kept; with nothing changed, nothing is written |
| `tools/vectors-file.mjs` | `vectors/core.json`, written only forward: a new version keeps every vector the last one had, its number goes up by one, and its `history` entry says what changed. The one way to write a new version |
| `basic/basic-jf.mjs` | **the jetForth BASIC compiler**, 0.8: BASIC to jetForth, served at `/basic.html`. `VERSION JF 3` compiles to the lock's declaration, `VER JF 3`, the script's first five bytes. `compileCovenant` lays a thread's covenant down: its DIM state at its head, each field one push of any width the interpreter's memory holds, rules 1 to 4 written for it, the declaration carried into every successor. `INPUT` names what each tick carries, pushed after the owner's signature and key, each checked for the size it says. A program may check a signature, `ED25519SIG(sig, pub, msg)`, as the frame checks the owner's |
| `basic/unbasic-jf.mjs` | **the decompiler, a view over any jetForth**, whoever wrote it: this compiler, an earlier version, or a person. Symbolic execution on a stack of expressions, as grafverse's Bitcoin reader: byte strings as two cells, memory as variables and as what words wrote there (rebuilt as `CAT` and `REPLACE`), the tick's pushes as `in0`, `in1`…, a covenant's head pushes as its `DIM` fields, a value used twice given a name. What it cannot model stops the reading, by name. A covenant or a program laid out as this compiler writes one reads back to BASIC that compiles to the same bytes; any other script reads as what it computes. A script that declares no version, or another one, is not read |
| `basic/code-thread.bas` | **the covenant of jetmora's own code thread**. A release is a thread of its own: each tick, signed by the release key, carries one part of the code archive and the engine revision; the successor keeps that part's SHA-256 and the revision. It holds no key: the genesis state is given when the thread is made |
| `basic/test/basic-jf.mjs` | `node basic/test/basic-jf.mjs` → every program in both interpreters (every comparison a VERIFY makes, on both sides; bytes made in the scratch, kept, split and hashed over), each read back to the same bytes, `INPUT` compiled, refused and read back, programs that check a signature, and the compiler proved against 0.7 as released, read from git, by results: every program leaves the same values, every program 0.7 refuses is refused in the same words, and every covenant gives the same verdict, by both judges, on its next tick, a next state its program does not write, another key, the value moved by 2 and nSequence not the next number |
| `basic/test/decompiler.mjs` | `node basic/test/decompiler.mjs` → the decompiler on scripts this compiler did not write: the channel covenant written by hand, read line by line; the 7 Sept counter; every covenant here as 0.7 wrote it, read as a covenant with its fields named; every program and covenant this compiler writes, read as any script; and what it cannot follow, stopped by name |
| `basic/test/thread.mjs` | `node basic/test/thread.mjs` → a covenant thread in BASIC, ticked and judged by both interpreters and both judges, every check in it disabled in turn (each `VERIFY`, and the last, the next output's hash, which is the tick's result); a field of the wrong width refused, written in its place or by the rebuild, and its check shown to be what refuses it; one whose program checks an author's signature, up to the 100 checks a tick makes |
| `basic/test/code-thread.mjs` | `node basic/test/code-thread.mjs` → the code thread end to end, with a throwaway key: ticks carrying the engine's code, judged by both judges; another signer, another hash, another revision and the wrong pushes refused; the largest bundle one tick can carry; and two ticks through the staged thread service, read back |
| `basic/test/channel-target.mjs` | `node basic/test/channel-target.mjs` → **the target for the code generator**: foenjam's channel covenant (the BASIC page's channel example) compiled, and the same covenant written by hand in jetForth (`server/jf-asm.php` assembles it): values kept on the stack, the preimage read with its own words, the next tip this script copied once. Both judge the same ten ticks, by both judges, with the same verdict on each; the bytes and instructions of both are shown |
| `server/interpreter-jf4.php`, `server/ops-jf4.php`, `server/number-jf4.php` | **the `JF` set, revision 4: jetForth 4**, a set of its own beside revision 3. A covenant is Bitcoin script's words at 0.1.3's numbers, with loops, definitions, the tick's own fields and Ed25519; an item is a byte string and there is no memory. A loop's count is written in the script, so the most words a covenant can run is counted before it runs. The file's head gives every rule: what is read before a run, what a step is, and the limits. Its numbers are our own arithmetic, no GMP |
| `tools/interpreter-jf4.mjs`, `tools/ops-jf4.mjs` | **the same judge in JavaScript**, for the pages that write and read threads |
| `tools/verify-jf4.mjs` | `node tools/verify-jf4.mjs [random [seed]] [why]` → the two judges of jetForth 4 held to what each word is to do and to each other: the same verdict, stack, steps and words on every case. Every word, every limit at it and one past it, a thread only its owner can tick with each rule broken on purpose, programs and bytes at random, and programs the SV set can run too, judged by it alike |
| `tools/time-jf4.mjs` | `node tools/time-jf4.mjs` → the costliest ticks jetForth 4's limits allow, each judged whole by both judges and timed |
| `tools/verify-host-jf4.mjs` | `node tools/verify-host-jf4.mjs [https://host/threads/]` → whether a thread service judges jetForth 4 as these two judges do, asked over HTTP: a covenant that runs every word but INVOKE, and one only its owner can tick, each broken on purpose and then ticked. ⚠ The host keeps that thread for good, about 1,400 bytes. With no address, a copy of the service staged here |
| `tools/forth-jf4.mjs` | Forth written by hand to the bytes of a jetForth 4 script, for the tests |
| `basic/basic-jf4.mjs` | **the BASIC compiler for jetForth 4**, 0.2, beside `basic-jf.mjs`. `VERSION JF 4` compiles to the declaration, `62 04 00 4A 46`, the script's first five bytes. Bytes are written in hex, `&H666f656e`, or as text in quotes, `"foen"`. `compileCovenant` lays a thread's covenant down: its `DIM` fields pushed first, a check that the tick brought nothing more than it should, the owner's signature (`SIGNED BY owner`), the program, and every output the tick makes, each named: `OUTPUT 0 = THIS TICKED WITH details = SHA256(packed)`. A tick with an output the covenant does not name is refused. Names live on the stack and are brought up where they are read; `FOR … NEXT` is one loop, never written out pass by pass. `covenantUnlock` writes what a tick brings |
| `basic/unbasic-jf4.mjs` | **the decompiler for jetForth 4**, 0.2, beside `unbasic-jf.mjs`: a script read back as BASIC that compiles to exactly its bytes, which it checks before it says so. A covenant comes back with its fields, its inputs and its rules, with the names given or made-up ones. Words BASIC has none for go on as `OP` and `PUSH` lines, with a note saying why; where no BASIC makes a script's bytes, the script is given as the list of its words, never as a guess |
| `basic/test/basic-jf4.mjs` | `node basic/test/basic-jf4.mjs [programs [seed]]` → the compiler held to what each program is to do: programs and covenants written by hand, then programs nobody wrote, each run by both judges, which must agree with what its statements say and with each other; ticks wrong in each way a rule forbids; the saved programs of `basic/test/grafverse-corpus/`, compiled by 1.5 beta too, leaving the same values; every one of these programs compiled by 0.1 too, as released, to the same bytes; and what the compiler refuses, in its own words |
| `basic/test/unbasic-jf4.mjs` | `node basic/test/unbasic-jf4.mjs [covenants [seed]]` → the decompiler: programs read back as they were written, line for line; covenants and programs nobody wrote, read and compiled again to the same bytes; the hardest of them, kept; and scripts by another hand, never said to be the same where they are not |
| `basic/test/random-jf4.mjs` | what those two tests share: programs nobody wrote, what each is to do worked out from its statements alone, and both judges to ask |
| `server/interpreter-sv.php`, `server/ops-sv.php`, `server/number-sv.php` | **the `SV` set: BSV's own Script**, as a BSV node judges a version 2 (Chronicle) spend it relays: every opcode the node runs (its `src/script/opcodes.h`), in BSV numbering (`SPLIT`, `NUM2BIN`, `BIN2NUM` at 0x7f–0x81); a signature in an unlocking script signs the locking script too; CHRONICLE signatures over the original digest; strict encoding; one `ELSE` to an `IF`. Relay policy as the node's defaults: a script that runs an upgradable NOP is refused, a number is at most 10,000 bytes, a script at most 500,000. It also judges a jetmora tick whose lock declares SV revision 1 (`verifyTick`, spec §3.3): a signature signs the tick's preimage with sighash type 0x01, and a tick takes at most 5,000 steps, each opcode run one and one more for every whole 64 bytes it reads or writes. Its numbers are our own arithmetic, `number-sv.php`, so it needs no PHP extension. ⚠ Isolated from the `BT` and `JF` sets: nothing crosses but `vectors/core.json` |
| `server/verify-sv.php` | `php server/verify-sv.php` → the `SV` set against the `bsv` vectors, the spends among them judged on mainnet. `--all` runs every vector, so the misses are visible |
| `server/verify-sv-node.php` | `php server/verify-sv-node.php <script_tests.json> [sighash.json]` → the `SV` set against the BSV node's own script tests and signature digests (bitcoin-sv's `src/test/data/`): each test a spend, built as the node's tests build it, counted where its rules are Chronicle's. ⚠ The node's files are under its own licence and are not kept here: give their paths |
| `server/verify-sv-tick.php` | `php server/verify-sv-tick.php` → SV revision 1's ticks, judged as the thread service judges every tick: each rule with cases on both sides of it, every step count pinned at the limit (5,000 accepted, 5,001 refused), and the same verdicts from a host without GMP |
| `server/verify-sv-number.php` | `php server/verify-sv-number.php [pairs]` → the `SV` set's own arithmetic: worked cases, and, where PHP has GMP, every operation the interpreter uses against GMP over random numbers to 10,000 bytes, the division's rare correction step built to run, and the bytewise shifts as before |
| `tools/interpreter-sv.mjs`, `tools/ops-sv.mjs` | **the `SV` set in JavaScript**, for the pages that write and read SV threads: written from the spec (§3.3) and the node's own rules, not from the PHP, so that the two judges, written apart, can be held to each other. `verifyTick` judges a tick whose lock declares SV revision 1 by the rules `server/interpreter-sv.php` gives above, `SvEngine` runs the scripts, and its numbers are BigInt. Its crypto is the caller's, as JF's is (`tools/jf-crypto.mjs`): a function a script needs that is missing, or fails, is `SvCryptoError`, no verdict. It loads in a page: it imports only its neighbours |
| `tools/spend-sv.mjs` | a BSV spend judged by the JavaScript `SV` set: a transaction read and written, BIP143's digest and the original one (a CHRONICLE signature's), as the node makes them. For the tests |
| `tools/verify-sv.mjs` | `node tools/verify-sv.mjs [script_tests.json [sighash.json]]` → the JavaScript `SV` set held to what the PHP is held to: `core.json`'s bsv vectors, 61 of them spends judged on mainnet; the node's own script tests, counted as `server/verify-sv-node.php` counts them; the node's signatures; every digest in `sighash.json` |
| `tools/verify-sv-tick.mjs` | `node tools/verify-sv-tick.mjs [ticks [seed]]` → SV revision 1's ticks judged by both services' judges, which must agree, each case with the verdict the rules give it: each rule on both sides, every step count at 5,000 and 5,001, and the node's edges (numbers read into 64 bits, results past 10,000 bytes, the shifts' limits). Then ticks at random: the same verdict, stack and kind of refusal, and where the runs finish, the same steps |
| `basic/basic-sv.mjs` | **the Bitcoin BASIC compiler**, 1.0: BASIC to Bitcoin Script for BSV covenants, beside `basic-jf.mjs`. grafverse's `mint/src/basic.ts` carried over without `@bsv/sdk`, the same bytes for every program |
| `basic/basic-sv-beta.mjs` | 1.1 beta: 1.0, and the words a covenant states its rules with: `DIM`, `INPUT`, `OUTPUT n = THIS WITH`, `PAY … TO`, `SIGNED BY`, `NOT BEFORE`, `TXID`. For every program 1.0 compiles, 1.0's bytes |
| `basic/basic-sv-1.2-beta.mjs` | 1.2 beta: every BSV opcode for a program to use, and the smaller one written where it does the same work: `OP_1` to `OP_16`, `DUP`, `OVER`, `SWAP`, `ROT`, `1ADD`, `2MUL`, the `VERIFY` forms, `NOTIF`, and a shift for `*` and `/` by a power of 2. The words the 1.2 decompiler writes (`SUBSTR`, `LEFT`, `RIGHT`, `LSHIFTNUM`, `RSHIFTNUM`, `VER`, `DEPTH`, `PICK(n)`, `CHECKMULTISIG(sig1, sig2 BY key1, key2, key3)`, `CODESEPARATOR`, `INPUT`), and `OP` and `PUSH` lines at a program's end. Never a NOP. A covenant's frame is written as 1.1 beta writes it, so it reads back |
| `basic/basic-sv-1.3-beta.mjs` | 1.3 beta: 1.2 beta, for BSV mainnet or for a jetmora thread, as the program's first line says. With no `VERSION` line, mainnet: 1.2 beta's bytes for every program. `VERSION SV 1`, a thread: the script starts with the lock's declaration, `D1 01 00 53 56`; a covenant's frame signs with the type byte 0x01, `NOT BEFORE t` is the tick index, and `OUTPUT n = PAY amount TO key` an output locked by an SV pay-to-key-hash lock |
| `basic/unbasic-sv.mjs` | **the decompiler for BSV scripts**, Bitcoin Script to BASIC, beside `unbasic-jf.mjs`: grafverse's `mint/src/unbasic.ts` carried over without `@bsv/sdk`, the same reading for every script |
| `basic/unbasic-sv-beta.mjs` | 1.1 beta: `readCovenant` reads a covenant 1.1 beta compiles back with the words it was written in |
| `basic/unbasic-sv-1.2-beta.mjs` | 1.2 beta: reads **any** Bitcoin script, every opcode and push form. The inputs a script takes are named (`INPUT sig$, key$`), multisig reads `CHECKMULTISIG(sig1, sig2 BY key1, key2, key3)`, and what the data shapes (a `ROLL` at a computed depth) reads as a plain listing, one opcode a line, after a `REM` saying why. A byte BSV does not define is shown as exactly that |
| `basic/unbasic-sv-1.3-beta.mjs` | 1.3 beta: every script as 1.2 beta reads it; a thread's lock reads `VERSION SV 1` first, and `readCovenant` reads a thread's covenant back with its words |
| `basic/test/basic-sv.mjs` | `node basic/test/basic-sv.mjs` → 1.0 against grafverse's BASIC 1.0 at work: every program grafverse's own tests compile gives the same script, byte for byte, or the same refusal, word for word |
| `basic/test/basic-sv-beta.mjs` | `node basic/test/basic-sv-beta.mjs` → 1.1 beta gives 1.0's bytes for 1.0's corpus, and its test covenant's spends are judged by the `SV` set as they should be |
| `basic/test/basic-sv-1.2-beta.mjs` | `node basic/test/basic-sv-1.2-beta.mjs` → 1.2 beta against 1.1 beta: every program no larger, with the same stack model, run the same by the `SV` set, and read by the 1.2 decompiler as 1.1 beta's is; the covenant's spends judged as before; multisig and `CODESEPARATOR` with real signatures; the new words; no NOP written |
| `basic/test/basic-sv-1.3-beta.mjs` | `node basic/test/basic-sv-1.3-beta.mjs` → 1.3 beta against 1.2 beta: the corpus and the covenants compiled to 1.2 beta's bytes, or refused in the same words; with `VERSION SV 1`, the declaration and the same bytes; the test covenant's ticks on a thread judged by both judges as they should be, each wrong in a way that matters there (a PAY to a mainnet lock, BSV's type byte, a tick index one short); a thread's covenants read back and compiled again to their bytes; what it refuses |
| `basic/test/unbasic-sv.mjs` | `node basic/test/unbasic-sv.mjs` → 1.0's decompiler against grafverse's at work: every script read the same, line for line, with the same stack, warnings and stop |
| `basic/test/unbasic-sv-beta.mjs` | `node basic/test/unbasic-sv-beta.mjs` → 1.1 beta reads 1.0's corpus as 1.0 does, and a covenant read back with its words compiles again to its own bytes |
| `basic/test/unbasic-sv-1.2-beta.mjs` | `node basic/test/unbasic-sv-1.2-beta.mjs [script_tests.json]` → 1.2 beta reads the same as 1.1 beta every script 1.1 beta reads to its end, and covenants as 1.1 beta does; given the node's script tests, every script in them is read to its end |
| `basic/test/unbasic-sv-1.3-beta.mjs` | `node basic/test/unbasic-sv-1.3-beta.mjs [script_tests.json]` → 1.3 beta reads every corpus script, and given the node's tests every script in them, as 1.2 beta does; with a thread's declaration ahead, `VERSION SV 1` and the same reading |
| `basic/test/every-sv-opcode.mjs` | `node basic/test/every-sv-opcode.mjs [opcodes.h [interpreter.cpp]]` → **every opcode BSV runs, in all three**: the `SV` set runs each as the node does, the 1.2 decompiler reads each by its name, the 1.2 compiler writes each. One missing from any of them, or a byte that is no opcode taken for one, fails it. Given the node's `opcodes.h` and `interpreter.cpp`, its list is checked against them |
| `basic/test/spend-sv.php` | the covenant tests' local judge: a spend's preimage and signatures, and the `SV` set's verdict |
| `basic/test/grafverse-corpus/` | grafverse's compiler and decompiler at work, recorded from grafverse's own tests: the reference 1.0 must match. The recorders ran grafverse's code, which loads `@bsv/sdk`, so they are retired (in git history); the recordings stay |
| `server/wallet/bsv/` | **the wallet's BSV side**, isolated from its jetmora side (`server/wallet/jetmora/`): BIP-32 and WIF, transactions and the BIP143 sighash, the signer, coin selection, SPV proofs, addresses, and the rate-limited path every server call to a BSV service takes |
| `server/verify-bsv-tx.php`, `server/verify-spv.php`, `server/verify-bip32.php`, `server/verify-coins.php`, `server/verify-http.php` | `php server/verify-bsv-tx.php` and the others → the wallet's BSV side: transactions and their sighash graded by BIP143's own worked examples; SPV proofs against real mainnet blocks; BIP-32 and WIF by the BIP's vectors and the BIP-39 vectors' `xprv`; coin selection by the invariants any policy must keep; the rate limiter across real processes |
| `server/verify-bsv-compat.php`, `server/verify-sdk-agreement.php` | `php server/verify-bsv-compat.php` and `php server/verify-sdk-agreement.php` → compatibility with the BSV apps that shipped on `@bsv/sdk`: the keys they derive, byte for byte, and the signatures the SDK made, from frozen vectors, so neither runs the SDK. ⚠ Kept as a reference for compatibility, never for correctness: the SDK was broken in many situations, and the tests needed code to work around it (it accepts a signature BIP-66 refuses; ours refuses it on purpose). The curve is graded by openssl and RFC 6979's own vectors |
| `server/verify-secp256k1.php`, `server/verify-secp256k1-native.php`, `server/verify-rfc6979.php` | `php server/verify-secp256k1.php` and the others → the curve BSV signs on, as `server/secp256k1.php` and `server/rfc6979.php` compute it: against openssl on the same inputs, against the ext/gmp revision it replaced, and the deterministic signer by RFC 6979's own vectors |
| `server/verify-bip39.php`, `server/verify-signers.php`, `server/verify-isolation.php` | `php server/verify-bip39.php` and the others → what the wallet's two sides share and where they part: BIP-39 by the official vectors, the signing path for each scheme checked by the append rule's own verifier, and the chain boundary checked rather than trusted |

⚠ **Licence position.** Expected results are derived from **Bitcoin 0.1.3, which is MIT/X11**.
Nothing in this repository runs or loads `@bsv/sdk` (Open BSV Licence), or grafverse's code, whose modules load it:
`node tools/verify-no-sdk.mjs` checks every code file. Nothing in `vectors/core.json`
is derived from BSV-licensed software. `server/verify-sv-node.php`, `basic/test/unbasic-sv-1.2-beta.mjs` and
`basic/test/every-sv-opcode.mjs` read the BSV node's own files (`script_tests.json`, `sighash.json`, `opcodes.h`,
`interpreter.cpp`) only when given their paths: none of them is kept in this repository.

## Licence

**The code: Business Source License 1.1** — see `LICENSE`. © 2026 sun-dive. Source-available now;
the Additional Use Grant permits running it as a host, witness or mirror for anyone, free or paid, and
building and operating applications on it. What it holds back until the Change Date, **2030-09-14**, is
offering the code itself as a competing hosted product. On that date it becomes Apache 2.0.

**The specification and the papers: Apache License 2.0**, as first published. A specification that could
not be implemented freely would not be one.

**`vectors/core.json` is CC0 / public domain** (`vectors/LICENSE`): the vectors ARE the specification,
so reproducing them must not make an implementation a derivative work of it.

### ⚠⚠ Why not Open BSV, when the rest of the author's work is

> **Licensing jetmora under Open BSV would forbid running it on jetmora.**

Open BSV clause 2 restricts use to the BSV blockchains. Jetmora is not one. The same split already
applies elsewhere in this author's work — portable components under permissive or source-available
terms, BSV-specific components Open BSV — and jetmora is entirely the portable half.

### Why BSL, and why it converts to Apache

Two things at once. Nobody may close a fork before the Change Date, because every copy carries the same
terms; so the author cannot be locked out of improvements to his own design. And nobody is stopped from
building on it, because the grant names the uses the design depends on. Apache follows, with its patent
grant and its termination for anyone who brings a patent claim; contributions are accepted under Apache
2.0 from the start (see `CONTRIBUTING.md`), so nothing added later can bind the author either.
