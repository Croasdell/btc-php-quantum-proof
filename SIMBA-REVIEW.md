# Simba review — BTC-PHP-Quantum-Proof

Date: 2026-12-18 · Reviewer: Simba (Ian Croasdell's local assistant)
Baseline commit reviewed: `fea8124` · Changes committed as: `b51e261`

## What I checked

- `SECURITY.md` — claims vs. implementation spot-checks.
- `src/Crypto/OpenSSLSignatureProvider.php` — temp-file handling (0600,
  deleted in `finally`), no-shell `proc_open` argument arrays, verify
  treats openssl exit-1 as plain `false`. Looks sound.
- `src/Transaction/Signer.php` — sighash commits to domain, network ID,
  full base tx, input index, spent amount and lock; verification checks
  witness pubkey hash against the spent output's lock. Sound.
- `src/Chain/BlockValidator.php` — coinbase placement, BIP34-style height
  commitment, duplicate-txid guard, size/weight, dual merkle roots,
  timestamp and difficulty rules. Sound.
- `src/Chain/Blockchain.php` — connect/accept/reorg paths, undo-based
  disconnect, invalid-block marking, side-branch pruning, coinbase
  subsidy+fees cap, per-tx overflow guards. Sound.
- `src/Chain/ProofOfWork.php` — compact-target encode/decode, strided
  mining. Sound.
- `src/Mempool/Mempool.php` — full admission validation, pooled-parent
  resolution, fee-rate ordering/eviction, refresh() reconciliation.
- `src/Wallet/Wallet.php` — encrypted-at-rest format, load/save, coin
  selection, spend building, history scan.
- `bin/wallet.php` — arg parsing, password handling (env or stty-hidden
  prompt), network checks.
- Test suite layout (`tests/MempoolTest.php`, `tests/WalletTest.php`,
  etc.) to match new tests to existing fixtures.

## Test / static-analysis / demo results

### BEFORE (baseline, commit fea8124 — as verified by Ian)

- `php83 ./vendor/bin/phpunit` → **OK (122 tests, 632 assertions)**
- `php83 ./vendor/bin/phpstan analyse --no-progress` → **[OK] No errors**
  (plus the harmless static-PHP `phpstan_turbo` extension-load warning)
- `rm -rf /tmp/btc-php-quantum-proof-regtest && php83 bin/regtest.php` →
  passed: tip height 101, Alice 5050 QBTC, Bob 50 QBTC
- `php83 bin/regtest-net.php` → passed: 3 nodes at height 3, work 8,
  mempool 0 tx, Alice 150.00100000 QBTC, Bob 49.99900000 QBTC

### AFTER (commit b51e261 — actual outputs from this run)

- `php83 ./vendor/bin/phpunit` → **OK (124 tests, 638 assertions)**
  (Time: 00:08.349, Memory: 20.00 MB)
- `php83 ./vendor/bin/phpstan analyse --no-progress` → **[OK] No errors**
  (same harmless `phpstan_turbo` warning as baseline)
- `rm -rf /tmp/btc-php-quantum-proof-regtest && php83 bin/regtest.php` →
  passed: tip height 101, tip hash
  `0f3d10c655f29c3c2d6363d68096693442d820a97059ae1c637f2f29d9c35174`,
  Alice 5050 QBTC (505000000000), Bob 50 QBTC (5000000000)
- `php83 bin/regtest-net.php` → passed: all 3 nodes height 3, tip
  `59e95b7b0634b4a1…`, work 8, mempool 0 tx, Alice 150.00100000 QBTC,
  Bob 49.99900000 QBTC. (Note: like the single-node demo, it refuses to
  run over a stale `/tmp/btc-php-quantum-proof-regtest-net`; I cleared
  it first.)

## Changes made (commit b51e261)

### 1. `Wallet::createSpend()` rejects amount + fee above the money cap

**File:** `src/Wallet/Wallet.php`

`createSpend()` validated `amount >= 1` and `fee >= 0` but never checked
`amount + fee` against `ChainParams::MAX_MONEY`. A spend of e.g.
`21,000,000 QBTC + 1 sat` built a transaction whose output sum exceeds
the cap; it would only fail later (mempool/block rejection), and with a
large enough fee the `$amount + $fee` addition itself could overflow
into a negative target. Now checked up front, overflow-safe:

```php
if ($amount > ChainParams::MAX_MONEY - $fee) { ... }
```

### 2. `Wallet::save()` checks `mkdir()` when creating the wallet directory

**File:** `src/Wallet/Wallet.php`

The old code called `\mkdir($dir, 0700, true)` and ignored the result;
on failure (permissions, path conflict) the user got a generic
"Could not write wallet file" from the later `file_put_contents`. Now
the mkdir result is checked and a clear
"Could not create wallet directory …" error is thrown. The directory
creation was also moved before the JSON assembly so it happens once,
early.

### 3. New unit tests

**File:** `tests/WalletTest.php`

- `testCreateSpendRejectsAmountPlusFeeAboveMoneyCap` — `MAX_MONEY`
  amount with fee 1 is rejected with the cap error; `MAX_MONEY` with
  fee 0 passes the cap check and fails only on insufficient funds
  (boundary case).
- `testSaveCreatesMissingWalletDirectory` — wallet created at a nested
  non-existent path; asserts file exists with 0600, created directory
  is 0700, and the wallet reloads with the same address.

## Issues / recommendations for Ian (not changed)

1. **`Input::DEFAULT_SEQUENCE = 0xFFFFFFFF` vs. BIP68.** Every test and
   `Wallet::createSpend()` build inputs with the default sequence
   `0xFFFFFFFF`, which in Bitcoin marks a "final" input on which
   relative locktime (BIP68) can never elapse. Since relative
   locktime isn't implemented yet this is consistent, but if BIP68/CSV
   is ever added, the default should become `0xFFFFFFFE` (or
   `0xFFFFFFFD` for nLockTime-enabled) and `Blockchain::validateAndApplyTransactions`
   should reject `0xFFFFFFFF` sequences on non-coinbase inputs. I
   started down that path and reverted it because changing the default
   would ripple through every existing test fixture; flagging it as a
   deliberate future task instead.
2. **`Wallet::scanTransactions()` never prunes `$knownOutputs`.** It
   grows with every output of every block ever scanned and never
   removes spent ones, so history scans get slow and memory-hungry on
   a long chain. Fine for regtest demos; worth a bounded cache or a
   UTXO-set-backed lookup before mainnet-scale use.
3. **`bin/regtest-net.php` doesn't self-clean its data dir.** It fails
   with a clear message if `/tmp/btc-php-quantum-proof-regtest-net`
   exists, but unlike the single-node demo it isn't documented as
   needing a manual `rm -rf` first (RUNNING.md could say so).
4. **`OpenSSLSignatureProvider::verify()` output matching.** It requires
   both exit 0 and the literal string "Signature Verified Successfully"
   on stdout. That's fine for OpenSSL 4.1.1, but the success string has
   varied across OpenSSL versions; a comment pinning the tested version
   (or a fallback) would future-proof it.
5. **`Mempool::evictOverCapacity()` tie-break** evicts the *larger*
   transaction when fee rates tie, which is a reasonable size-preferring
   policy but is undocumented in SECURITY.md; a one-line doc note would
   help.
6. **No persistence for `invalidBlocks` / side-branch state.** After a
   restart, a block that was marked invalid can be re-offered and
   re-validated from scratch. Correctness is preserved (it will fail
   again), but a peer could force repeated expensive PQ verifications
   after restarts; a small persisted invalid-hash set would close that.