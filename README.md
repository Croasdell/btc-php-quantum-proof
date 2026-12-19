# btc-php-quantum-proof

A quantum-resistant Bitcoin-style cryptocurrency written in PHP.
A brand-new chain — not a change to real Bitcoin.

**Experimental, not audited, not for real money.**

Owner and copyright: Ian Croasdell. MIT licence (see `LICENSE`).
Please read `DISCLAIMER.md` before using this software; see
`SECURITY.md` for security notes and known limitations, and
`ARCHITECTURE.md` for how the code is put together.
An open project to help humanity.

The coin's placeholder ticker is `QBTC`, defined in one place only
(`ChainParams::COIN_TICKER`) so it can be renamed easily.

## Quantum-resistance approach

- **Signatures:** NIST post-quantum schemes via the system OpenSSL:
  - **ML-DSA-65** (FIPS 204, Dilithium) — main scheme. Signature ~3309 bytes.
  - **SLH-DSA-SHA2-128s** (FIPS 205, SPHINCS+) — conservative option. Signature ~7856 bytes.
- Behind a `SignatureProvider` interface (`src/Crypto/SignatureProvider.php`), so a
  native PHP implementation can be swapped in later. No crypto primitives are
  implemented by hand — OpenSSL 4.x is the provider.
- **Hashing:** SHA-256 / SHA3-256 (256-bit outputs).
- **Addresses:** fixed short length — a 32-byte hash of the public key
  (`SHA-256(SHA3-256(publicKey))`) plus version byte and checksum, Base58Check
  encoded. The full public key (ML-DSA-65 PEM ~2.7 KB; raw key 1952 bytes) and
  the signature go into the transaction input when spending, not the address.
- **Replay protection:** a chain/network ID is included in every signed message,
  so a signature made for one network cannot be replayed on another.
- **Private keys** are passed to OpenSSL via temp files with `0600` permissions,
  deleted immediately after use.

Real sizes for planning (later milestones):

| Item | Size |
|---|---|
| ML-DSA-65 public key (raw) | 1952 bytes |
| ML-DSA-65 signature | 3309 bytes |
| SLH-DSA-128s signature | 7856 bytes |
| PQ address hash payload | 32 bytes (+1 version +4 checksum) |

## Requirements

- PHP 8.3+
- Composer
- OpenSSL 4.x CLI (`openssl genpkey` / `pkeyutl` with ML-DSA and SLH-DSA)
- For the node daemon: the `pcntl` and `posix` extensions are
  recommended (clean Ctrl+C shutdown; without them the daemon warns
  and falls back), and `pdo_sqlite` is preferred for chain storage
  (a JSON file fallback is built in)

## Quickstart (Download, Run & Mine in 2 Minutes)

This is an **experimental, open-source post-quantum PHP testnet prototype** (mainnet is not launched, MIT licensed — pull requests and bug reports are very welcome).

### Option A: Docker (easiest — includes PHP 8.3 + OpenSSL 4.1.1)

No need to compile OpenSSL 4 on your host machine.

**1. Clone the repository and build the image**

```bash
git clone https://github.com/Croasdell/btc-php-quantum-proof.git
cd btc-php-quantum-proof
docker build -t qbtc .
```

**2. Run the test suite or the instant regtest demo**

```bash
docker run --rm qbtc ./vendor/bin/phpunit   # full test suite
docker run --rm qbtc                        # local regtest demo (101 blocks + PQ spend)
```

**3. Create an encrypted testnet wallet and copy your payout address**

```bash
docker volume create qbtc-data
docker run --rm -it -v qbtc-data:/data qbtc \
  php bin/wallet.php create --wallet=/data/wallet.json --network=testnet
```

(Or pass `-e BQP_WALLET_PASSWORD="your-password"` for non-interactive use.)

**4. Start mining QBTC on your local testnet**

Replace `<YOUR_ADDRESS>` with the address printed in step 3. Each block pays **50 QBTC**; press `Ctrl+C` to stop cleanly whenever you have mined enough blocks:

```bash
docker run --rm -it -v qbtc-data:/data qbtc \
  php bin/node.php --datadir=/data/node --network=testnet --mining=on --payoutaddress=<YOUR_ADDRESS>
```

**5. Check your mined balance**

```bash
docker run --rm -it -v qbtc-data:/data qbtc \
  php bin/wallet.php balance --wallet=/data/wallet.json --datadir=/data/node
```

### Option B: Native PHP 8.3+ & OpenSSL 4.x

If you already have PHP 8.3+, Composer, and OpenSSL 4.x CLI (with ML-DSA-65 / SLH-DSA support) on your `PATH`:

```bash
composer install
./vendor/bin/phpunit    # run the full test suite
php bin/regtest.php     # local demo: mine a chain, spend, print balances
php bin/regtest-net.php # multi-node demo: 3 nodes sync + relay transactions
php bin/wallet.php create --network=testnet
php bin/node.php --network=testnet --datadir=./data/testnet --mining=on --payoutaddress=<YOUR_ADDRESS>
```

## Run the tests

```bash
composer install
./vendor/bin/phpunit
```

With a coverage driver installed (pcov or Xdebug), coverage reports
(source `src/` is already configured in `phpunit.xml`) can be generated
with:

```bash
./vendor/bin/phpunit --coverage-text --coverage-clover coverage/clover.xml
```

## Static analysis

PHPStan is configured at level 6 in `phpstan.neon` (over `src/`,
`tests/`, and `bin/`). Install it once and run:

```bash
composer require --dev phpstan/phpstan:^2.0
vendor/bin/phpstan analyse
```

## Try the regtest demo

```bash
php bin/regtest.php [data-dir]
```

Creates a fresh local chain (genesis + 101 blocks), makes two ML-DSA-65
wallets, mines to Alice until the genesis coinbase matures (100 blocks),
then Alice spends it to Bob. Balances are printed (Alice 5050 coins,
Bob 50 coins) and the chain is persisted under `[data-dir]` (default: a
folder in the system temp directory). Use a fresh data directory per run.

```bash
php bin/regtest-net.php [base-data-dir]
```

Starts three fully connected nodes on `127.0.0.1` with separate data
folders, mines on node 1 and shows the others syncing, submits Alice's
spend of the matured genesis coinbase to Bob (node 3) and shows it being
relayed to every mempool and mined by node 1, then prints each node's
height, tip, cumulative work and QBTC balances.

Both demos need a fresh data directory: if the folder already holds a
chain from an earlier run, the demo stops with "A chain already exists".
Clear that folder yourself before rerunning, or pass a new path.

## Run your own node & wallet

```bash
cp config/node.example.ini node.ini   # then edit network/datadir/mining
php bin/node.php --config=node.ini    # long-running node daemon
```

`bin/node.php` is a daemon with a config file (network, data dir,
bind/port, `--connect` peers, mining on/off + worker threads +
payout address), file logging, clean Ctrl+C shutdown, and a
loopback-only control interface (height/peers/mempool/status,
start/stop mining) authenticated by a cookie file
(`<datadir>/.cookie`, mode 0600). Mining is **off by default**;
when on it runs in background worker processes so the node keeps
syncing and relaying. Testnet has its own magic, port (28742) and
genesis block; **mainnet is not launched** (its params are
placeholders and the daemon refuses to bootstrap a fresh mainnet
chain). For a 24/7 Linux server setup, see **`RUNNING.md`**.

```bash
php bin/wallet.php create --network=testnet
php bin/wallet.php newaddress --network=testnet
php bin/wallet.php balance --network=testnet
php bin/wallet.php listtransactions --network=testnet
php bin/wallet.php send <address> 1.5 --fee=0.001 --network=testnet
```

The wallet file is encrypted (AES-256-GCM under a PBKDF2-derived
key from your password, mode 0600); private keys are never printed.

> **Backing up your wallet (important):** back up the wallet file
> (`<datadir>/wallet.dat`, default `~/.bqp/<network>/wallet.dat`)
> **and** remember its password. Together they are the *only* way
> to recover your keys — there is no seed phrase or password reset.
> Copy the encrypted file somewhere safe (it is useless without the
> password, so an encrypted backup drive/USB is ideal), and store
> the password separately. Lose either one and the coins are gone.
> Never share the password or give anyone the wallet file unless
> you mean to give them the coins.

## Status

- M1 — Keys & addresses: done (ML-DSA-65 + SLH-DSA-SHA2-128s keygen/sign/verify,
  PQ addresses, network IDs)
- M2 — Transactions & signing: done. Big PQ keys/signatures live in a separate
  witness section excluded from the txid (SegWit-style, no malleability); each
  input's sighash commits to the network ID, the whole base transaction, and
  the amount + lock of the output being spent.
- M3 — Blocks & proof-of-work: done. Header (112 bytes) commits to both a
  txid merkle root and a witness merkle root over full transactions, so
  signatures cannot be swapped inside a mined block. Duplicate txids are
  rejected (CVE-2012-2459 guard). Limits sized for PQ signatures:
  max block size 2,000,000 bytes; max weight 4,000,000 where
  weight = 3·baseBytes + totalBytes (witness bytes at ¼ rate) — roughly
  370 ML-DSA-65 inputs per block by size. Witness public keys are stored
  as raw bytes (1952 B ML-DSA-65 instead of ~2.7 KB PEM; PEM rebuilt only
  for OpenSSL calls). Difficulty retargets every interval (clamped ×4/÷4,
  capped at pow limit); timestamps must beat the median of the last 11
  blocks and be at most 2 h in the future. Regtest difficulty is trivial.
- M4 — Local single-node chain: done. Blocks connect against a UTXO set
  (`Blockchain`): inputs must exist, be mature (coinbase outputs need
  100 confirmations by default) and carry valid PQ signatures; double
  spends (within a block or against the UTXO set), outputs exceeding
  inputs, and amounts above the 21M-coin money cap are rejected. Supply
  follows Bitcoin's schedule by default (50-coin subsidy halving every
  210,000 blocks, ~21M cap; all values are `ChainParams` settings) and a
  coinbase may claim at most subsidy + fees. The coinbase input commits
  to its block height (BIP34-style) so repeated identical rewards still
  get unique txids. Each block stores undo data, so best-chain reorgs
  roll the UTXO set back cleanly (tested with a 2-block reorg). The chain
  persists to disk — SQLite via PDO when available, JSON file otherwise —
  and state is rebuilt by replaying stored blocks after a restart, which
  also revalidates signatures. `php bin/regtest.php` runs a local demo:
  two wallets, mining, and a spend, with balances printed.
- M5 — Polish & docs: done. PHPStan configured (level 5, `phpstan.neon`),
  coverage wired up in `phpunit.xml` (needs a pcov/Xdebug driver locally),
  `DISCLAIMER.md` added (author-only, experimental, unaffiliated with
  Bitcoin, no liability as far as UK law allows), plus `ARCHITECTURE.md`
  and `SECURITY.md` (including known limitations). The placeholder ticker
  `QBTC` lives in the single constant `ChainParams::COIN_TICKER`.
- M6a — Wire protocol & handshake: done. Bitcoin-style framing
  (per-network magic, command, length, double-SHA256 checksum) with a
  maximum message size that fits a full maximum-size block
  (2,000,000 bytes, the validator-enforced serialized bound) plus
  overhead and nothing bigger; `version`/`verack` handshake (protocol
  version, chain ID, best height, anti-self-connect nonce) and
  `ping`/`pong` over non-blocking TCP. Binds `127.0.0.1` by default
  (public bind needs an explicit flag), no DNS seeds or hard-coded
  peers — peers are added manually as `host:port`. Protocol violations
  ban-score and disconnect the peer. PHPStan raised to level 6, clean.
- M6b — Block sync: done. Headers-first synchronisation
  (`getheaders`/`headers` with block locators, ≤2,000 headers per
  message): each header's parent link, proof-of-work, required
  difficulty bits and timestamp rules are validated before its body is
  requested (≤16 blocks in flight per peer), and bodies are fully
  validated through the normal chain rules before anything is stored —
  peer data is never persisted unvalidated. Out-of-order blocks wait
  in a bounded in-memory orphan pool (count + byte caps; never on
  disk). `inv`/`getdata`/`notfound` carry block announcements,
  locally mined blocks are announced to peers, and reorgs from peers
  go through the existing undo logic (tested: two nodes mine competing
  chains, the shorter switches to the longer). Peers are penalised for
  invalid headers/blocks (+100, disconnect), unsolicited blocks (+20)
  and junk floods, with a per-peer message rate limit (50/sec).
- M6c — Mempool, transaction relay, mining & most-work chain selection:
  done. The mempool fully validates transactions on admission (UTXO/
  pooled-parent resolution, signature verification, coinbase maturity,
  no in-pool double spends, money-cap and output≤input checks), enforces
  a minimum fee rate and a byte cap with lowest-fee-rate eviction, and
  is refreshed after every best-chain change — confirmed/conflicting
  entries drop out and still-valid transactions from disconnected
  blocks are re-admitted after reorgs. Transactions relay with
  `inv`/`getdata`/`tx` (known transactions are never re-relayed;
  invalid/conflicting ones from a peer earn the full +100 penalty and a
  disconnect). `Node::mineBlock()` pulls pooled transactions in
  fee-rate order within the block size/weight limits and the coinbase
  collects subsidy + fees. The best chain is now selected by
  **cumulative work, not block count** (a shorter, heavier chain wins;
  losing branches are held in a bounded in-memory side pool), and if a
  fork block fails validation after the tip was disconnected, the
  original chain is restored exactly and the bad block (plus
  descendants) is marked invalid — all covered by tests including a
  cross-node relay-and-mine scenario. `php bin/regtest-net.php` runs
  three connected nodes through mine → sync → relay → mine and prints
  QBTC balances.
- M7 — Runnable node daemon & wallet: done. `bin/node.php` runs a
  long-lived node from a config file (network/data dir/bind/port,
  repeatable `--connect` peers, mining on/off + thread count + payout
  address), logs to a file, shuts down cleanly on Ctrl+C, and exposes a
  loopback-only, cookie-authenticated (0600) control interface for
  status/peers/height/mempool and start/stop mining. Mining is off by
  default and, when on, runs in separate worker processes
  (`--mine-worker`, strided nonce search) so sync/relay never block.
  `bin/wallet.php` creates an encrypted wallet (PBKDF2 + AES-256-GCM,
  0600, keys never printed), manages addresses, shows balances and
  transaction history, and sends with a fee (broadcast over P2P).
  Testnet gets its own magic, port and deterministic genesis block;
  every network's genesis subsidy is locked to an unspendable hash
  (no premine) and coinbase maturity is **100 on mainnet, testnet and
  regtest alike** (the regtest-net *demo* alone shortens it to 2;
  locked in by test). Mainnet stays unlaunched. Verified live
  end-to-end on regtest (daemon mining past a difficulty retarget,
  a wallet payment relayed, mined and reflected in the recipient's
  balance, clean Ctrl+C shutdown); the smoke test caught and fixed
  two bugs — mining workers retrying a fixed nonce chunk, and
  wallet broadcasts lost when the wallet disconnected right after
  sending — both regression-tested. See `RUNNING.md` for running
  a node 24/7 on a Linux server.

This project studied the (Unlicense) `bitcoin-php` library for structure and
ideas only; all code here is written fresh.
