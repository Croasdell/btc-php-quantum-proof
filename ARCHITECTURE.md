# Architecture

BTC-PHP-Quantum-Proof (placeholder ticker `QBTC`, defined once in
`ChainParams::COIN_TICKER`) is a brand-new Bitcoin-style chain written in
PHP. This document describes how the codebase is organised and why. For
security properties and limitations, see `SECURITY.md`; for the legal
position, see `DISCLAIMER.md`.

## Layers

Code lives under `src/` in PSR-4 namespaces mirroring the layering:

| Layer | Namespace | Responsibility |
|---|---|---|
| Crypto | `BtcQuantumProof\Crypto` | Hashing (SHA-256/SHA3-256), Base58Check, keys, and post-quantum signatures behind the `SignatureProvider` interface |
| Address | `BtcQuantumProof\Address` | Fixed-length PQ addresses (32-byte public-key hash) |
| Serializer | `BtcQuantumProof\Serializer` | Canonical varints; transaction/block byte formats |
| Transaction | `BtcQuantumProof\Transaction` | Inputs, outputs, witnesses, sighash signing/verification |
| Block | `BtcQuantumProof\Block` | 112-byte header, merkle roots, coinbase construction |
| Chain | `BtcQuantumProof\Chain` | Params, proof-of-work, block validation, UTXO set, `Blockchain`, persistence stores |
| Network | `BtcQuantumProof\Network` | Wire framing, handshake, headers-first block sync (`Node`), orphan pool, daemon config/control server/mining coordinator |
| Mempool | `BtcQuantumProof\Mempool` | Transaction pool: full admission validation, conflict tracking, fee-rate eviction, refresh after chain changes |
| Wallet | `BtcQuantumProof\Wallet` | Encrypted wallet file (PBKDF2 + AES-256-GCM), balances, history scan, spend construction |
| Demo | `BtcQuantumProof\RegtestRunner`, `bin/regtest.php`, `bin/regtest-net.php` | Local regtest demos (single-node and multi-node) |
| Entrypoints | `bin/node.php`, `bin/wallet.php` | Long-running node daemon (config file, loopback control, worker-process mining); wallet CLI |

All files use `declare(strict_types=1)`. The only runtime dependency is
PHP 8.3+ with the system OpenSSL 4.x CLI; PHPUnit and PHPStan are
dev-only tools.

## Post-quantum signatures

No signature scheme is implemented by hand. `OpenSSLSignatureProvider`
calls the system `openssl` binary via `proc_open` with an argument array
(no shell), behind the `SignatureProvider` interface so a native PHP
library can be swapped in later without touching callers:

- **ML-DSA-65** (FIPS 204) — main scheme: 1952-byte raw public key,
  3309-byte signature.
- **SLH-DSA-SHA2-128s** (FIPS 205) — conservative option: 32-byte raw
  public key, 7856-byte signature.

Private keys are written to temp files with `0600` permissions for the
duration of a single OpenSSL call and deleted immediately afterwards.
Public keys are stored in their **raw** form (1952 bytes for ML-DSA-65
instead of ~2.7 KB of PEM); PEM is rebuilt on demand by
`PublicKeyEncoding`, which converts between raw keys and SPKI DER/PEM
(pure-PHP DER encoding, verified byte-identical to OpenSSL's output).

## Addresses and replay protection

An address is a fixed short string regardless of signature scheme: a
32-byte hash `SHA-256(SHA3-256(rawPublicKey))` plus a version byte and a
4-byte checksum, Base58Check-encoded. The full public key and signature
appear only in a transaction's witness when spending.

Every signed message includes the chain/network ID, and the sighash
additionally commits to it, so a signature created for one network
(mainnet/testnet/regtest) cannot be replayed on another.

## Transactions

Transactions follow a SegWit-style split:

- The **base** serialization (version, inputs, outputs, locktime) is
  what the txid (`SHA256d`) commits to — witnesses are excluded, so
  signing cannot malleate a txid.
- The **witness** per input carries the raw public key, signature, and
  algorithm name. A transaction serializes its witnesses only if at
  least one input is signed.
- The **sighash** for an input commits to a domain separator
  (`BQP-SIGHASH-V1`), the network ID, the whole base transaction, the
  input index, and the spent output's amount and lock (version + hash).
  A signature therefore cannot be moved to another transaction, input,
  amount, or recipient.

All length prefixes are canonical Bitcoin varints; non-canonical
encodings are rejected on parse.

## Blocks and proof-of-work

The 112-byte header commits to two merkle roots: the txid root over base
transactions and a **witness root** over full transactions (witnesses
included), so nobody can swap PQ signatures inside a mined block without
invalidating proof-of-work. Blocks with duplicate txids are rejected
outright (the CVE-2012-2459 guard).

Limits are sized for PQ signatures (`ChainParams`):

- Max block size **2,000,000 bytes** (≈370 ML-DSA-65 inputs).
- Max block weight **4,000,000**, where
  `weight = 3·baseBytes + totalBytes` — witness bytes count at ¼ the
  base rate.

Proof-of-work is `SHA256d(header) ≤ target` using Bitcoin's compact
`bits` encoding. Difficulty retargets every interval using the **full**
interval timespan (N gaps for N blocks — a deliberate fix of Bitcoin's
N−1 off-by-one, since this is a new chain), clamped to ×4/÷4 and capped
at the pow limit. Block timestamps must exceed the median of the last 11
block timestamps and be at most 2 hours ahead of the local clock.
Regtest params (pow limit `0x207FFFFF`, retarget interval 16) mine in a
try or two, keeping tests fast.

## Chain, UTXO set, and reorgs

`Blockchain` connects blocks against an in-memory UTXO set and enforces,
on top of structural block validation:

- inputs exist and are unspent; no double spends within a block or
  against the UTXO set;
- coinbase outputs are immature for 100 blocks (configurable);
- every input's PQ signature verifies against the spent output;
- outputs ≤ inputs per transaction; no amount or running sum above
  `MAX_MONEY` (21M coins in smallest units);
- the coinbase claims at most `subsidy(height) + fees`;
- the coinbase input's sequence commits to its block height
  (BIP34-style), so identical miners/rewards still produce unique
  coinbase txids that cannot overwrite earlier UTXOs.

Connection is speculative: transactions are applied to a copy of the
UTXO set and only committed on success, so a rejected block never
mutates chain state. Each connected block records **undo data** (spent
UTXOs and created outpoint keys). `acceptBlock()` handles forks by
disconnecting tips via undo data until the fork point, then connecting
the new branch — best-chain reorganisation without replaying history.

**Chain selection is by cumulative work, not block count** (M6c).
Each header's work (`ProofOfWork::blockWork`, Bitcoin's
`(2^256 − 1 − target) / (target + 1) + 1`, computed exactly on decimal
strings) accumulates along a branch, and only a branch whose total
work exceeds the best chain's displaces it — a shorter chain with
more work wins over a longer lighter one. Branches that have not yet
won are kept in a bounded in-memory side pool (2,000 blocks,
unvalidated-then-validated exactly like best-chain blocks, never
persisted until connected). If a fork block fails UTXO-level
validation *after* the current tip has been disconnected to make
room, the switch is rolled back: the original blocks are reconnected
from a snapshot (restoring tip and UTXO set exactly), and the failing
block plus any descendants are marked permanently invalid. The
sender is still penalised by the sync layer, but an attacker cannot
profitably force a node off a valid chain — this is covered by tests
at both the `Blockchain` and `Node` levels.

Supply follows Bitcoin's schedule by default, all as `ChainParams`
values: 50-coin initial subsidy, halving every 210,000 blocks, 21M cap.
There is no premine: the genesis coinbase follows the same schedule and
maturity rules as every other coinbase.

## Persistence

`ChainStore` is the storage interface; implementations:

- **SQLite via PDO** (preferred when `pdo_sqlite` is loaded): blocks and
  undo records as blobs keyed by height, each block+undo written in one
  transaction (WAL mode). A crash can therefore never leave a block
  without its undo record.
- **JSON file** fallback (entire file rewritten per change — fine for
  local use).
- **In-memory** store for tests.

On startup a `Blockchain` reloads stored blocks through the normal
connection path, which rebuilds the UTXO set **by replaying and
revalidating every block, signatures included**. A restart can therefore
never resurrect state that current rules would reject.

## Peer-to-peer networking (M6a)

`src/Network/` implements the wire layer on plain TCP sockets
(`stream_socket_server`/`stream_socket_client`, non-blocking with
`stream_select`). There are no DNS seeds and no hard-coded peers —
outbound peers are added by hand as `host:port`.

- **Framing** (`WireProtocol`): 4-byte network magic (different for
  mainnet/testnet/regtest) + 12-byte command + uint32 length + 4-byte
  checksum (first 4 bytes of double SHA-256 of the payload). Bad magic,
  bad checksums, invalid commands, and oversized length fields are
  rejected immediately. The maximum message size is
  `MAX_BLOCK_SIZE + 1024` bytes on the wire: a serialized block
  (witnesses included) can never exceed `MAX_BLOCK_SIZE` because the
  validator rejects larger blocks, so that bound plus a small overhead
  allowance covers the biggest legitimate message. (The weight limit
  discounts witness bytes, but bytes are what travel on the wire.)
- **Handshake** (`VersionMessage`, `PeerConnection`): `version`/`verack`
  exchange (protocol version, chain ID, best height, random nonce).
  Wrong chain, incompatible protocol, duplicate versions, payloads on
  `verack`, or a matching nonce (self-connection) all drop the peer.
  The handshake is a pumpable state machine (`beginHandshake` /
  `pollHandshake`) so tests can interleave both sides in one process,
  with a blocking `handshake()` loop for real peers. `ping` is answered
  automatically with `pong`.
- **Server** (`NetworkServer`): binds `127.0.0.1` by default; binding a
  non-loopback address requires an explicit `allowPublicBind` flag.
  Inbound peers are auto-handshaked with a timeout, the peer count is
  capped, and any protocol violation scores the peer's address 100 ban
  points and disconnects it. Framing/handshake validation is *not*
  trust — block validation happens in the sync layer below before
  anything from a peer is stored.

## Block sync (M6b)

`Node` wires a `Blockchain` to a `NetworkServer` and speaks
headers-first sync (`SyncMessages` codecs; `BlockLocator` builds and
matches Bitcoin-style locators — newest-first, exponential step-back):

- **Find the fork:** the requester sends `getheaders` with a locator;
  the responder returns up to 2,000 headers after the fork point
  (`headers` messages are capped at 2,000; continuation batches follow
  when the peer is further ahead).
- **Validate headers before bodies:** each header is checked for
  parent linkage, proof-of-work, the exact required difficulty bits
  (retarget rule) and both timestamp rules (median-of-11, ≤2 h future)
  against the branch it extends. Bodies are requested (`getdata`,
  ≤16 in flight per peer) only for headers that pass.
- **Validate bodies before storage:** a block is structurally
  pre-validated (`BlockValidator` against its parent branch), then
  connected via `Blockchain::acceptBlock` — UTXO, signature, maturity
  and supply rules, with undo-based reorgs when the peer's branch wins.
  The `ChainStore` is written only inside that path, after success, so
  unvalidated peer data never reaches disk.
- **Orphans:** blocks whose parent is not yet connected (e.g. delivered
  out of order during sync) wait in `OrphanPool` — memory only, capped
  by count (100) and bytes (16 MB) with FIFO eviction, PoW checked
  before storing — and connect automatically once their parent does.
- **Announcements:** `inv`/`getdata`/`notfound` carry block hashes;
  `Node::announceBlock()` announces locally mined (and relayed) blocks
  to established peers. Transaction entries (`inv`/`getdata`/`tx`)
  are handled by the M6c mempool layer below.
- **Penalties & rate limits:** invalid headers/blocks and codec junk
  +100 (disconnect), unsolicited blocks +20 and dropped unvalidated,
  `notfound` for advertised blocks +10, and inbound application
  messages rate-limited per peer (50/sec → +100). Oversized `inv`/
  `getdata` entry counts and >2,000-header messages are rejected by
  the codec before allocation.

## Mempool, transaction relay, and mining (M6c)

`src/Mempool/Mempool` is a validating transaction pool, and `Node`
relays transactions between peers with the Bitcoin-style
`inv`/`getdata`/`tx` messages (transaction entries in the same
`SyncMessages` inventory format as blocks):

- **Full admission validation.** Every candidate transaction is
  checked exactly as block connection would check it: inputs resolve
  against the chain UTXO set or outputs of pooled transactions
  (children may follow parents), coinbase outputs must be mature at
  the next height, every signature must verify, no input may be
  double-spent within the transaction or against the pool, amounts
  are capped at `MAX_MONEY`, outputs may not exceed inputs, and
  coinbase-shaped transactions are refused. Rejections carry a
  category (`invalid`, `conflict`, `fee`, `known`) via
  `MempoolReject`.
- **Policy:** a minimum fee rate (default 1 smallest unit per
  serialized byte) and a byte cap (default 1,000,000 bytes ≈ 180
  ML-DSA-65 spends) with lowest-fee-rate-first eviction (compared by
  cross-multiplication, no floats).
- **Relay discipline.** A newly admitted transaction is announced to
  established peers; known transactions are never re-requested or
  re-relayed. An `invalid` or `conflict` transaction from a peer is
  charged the full +100 ban penalty and disconnects the sender;
  fee-policy refusals are dropped silently.
- **Refresh after every best-chain change.** `Node` calls
  `Mempool::refresh()` with any just-disconnected blocks: pooled
  transactions are revalidated against the new UTXO set (confirmed,
  conflicting or invalidated ones drop out), then still-valid
  non-coinbase transactions from disconnected blocks are re-admitted,
  so a reorg does not lose spendable transactions.
- **Mining.** `Node::mineBlock()` greedily pulls pooled transactions
  in fee-rate order (dependencies first, within the block
  size/weight limits), builds the coinbase for subsidy + collected
  fees, mines, connects, refreshes the pool, and announces the block.

## Node daemon, control interface, wallet (M7)

- **Networks & genesis (`ChainParams`).** Mainnet/testnet/regtest
  each have their own wire magic (M6a), default P2P port
  (28741/28742/28743), genesis timestamp, and difficulty params.
  `genesisBlock()` is deterministic and identical on every node;
  its subsidy output is locked to `SHA256d("BQP-GENESIS-V1-<network>")`,
  a hash with no known key preimage, so the genesis 50 coins are
  unspendable (no premine). Testnet starts at ~512-tries difficulty
  so the PHP miner keeps up; mainnet params are placeholders for an
  unlaunched network (the daemon refuses to bootstrap a fresh
  mainnet chain). Coinbase maturity is **100 everywhere by default**
  — the `bin/regtest-net.php` demo (and tests) override it to 2
  locally, which is a test/demo-only setting, not a network param.
- **Daemon (`bin/node.php`, `NodeConfig`).** INI config file
  (`config/node.example.ini`) + CLI overrides: network, data dir,
  bind/port, repeatable `connect=` peers (retried every 60 s),
  mining on/off, mining worker count, payout address, control
  toggle/port, log file. Logs go to `<datadir>/node.log` + stdout;
  SIGINT/SIGTERM (pcntl) set a shutdown flag checked by the main
  loop for clean exit. A fresh data dir is booted with
  `Blockchain::initNetworkGenesis()`; an existing one is replayed
  and revalidated as usual.
- **Mining without blocking the node.** `Node::buildMiningBlock()`
  produces an unmined template (same fee-rate selection as
  `mineBlock()`); `MiningCoordinator` spawns N worker *processes*
  (`bin/node.php --mine-worker <template> <result> <start> <stride>`),
  each searching a strided nonce range chunk by chunk via
  `ProofOfWork::mineStrided()` — the nonce range must *advance*
  after every chunk (retrying a fixed first chunk would never find
  a solution beyond it; caught live in the M7 smoke test) — and
  writing a solved block to a result file. The daemon polls results, stops workers when the
  tip/template changes, and connects solutions via
  `Node::connectLocalBlock()` (connect + mempool refresh + announce).
  Workers also exit if their parent disappears.
- **Control interface (`ControlServer`).** Minimal non-blocking
  HTTP/1.1 JSON API bound to **127.0.0.1 only** (enforced in the
  constructor), Basic-authenticated against the cookie file
  `<datadir>/.cookie` (`user:password`, created mode 0600 on first
  start). Endpoints: `GET /status`, `/peers`, `/height`, `/mempool`,
  `POST /mining/start`, `POST /mining/stop`.
- **Wallet (`bin/wallet.php`, `src/Wallet/Wallet`).** The wallet
  file encrypts the serialized keys (JSON per key) with AES-256-GCM
  under a PBKDF2-HMAC-SHA256-derived key (200k iterations, random
  salt/IV), mode 0600. One key = one address (testnet uses the
  testnet version byte); `newaddress` appends a key. Balances and
  history are computed by scanning the local chain store
  (`balance()`, `scanTransactions()`); spends select mature UTXOs
  largest-first, add change to the first wallet address, sign every
  input, and broadcast the transaction to the node over the normal
  P2P protocol. Broadcast connects, handshakes, sends one `tx`
  message and disconnects immediately, so
  `PeerConnection::readAvailable()` returns complete buffered
  messages even when EOF follows them at a message boundary (and
  the server prunes the hung-up peer on the next poll) — otherwise
  the transaction would be silently lost to the disconnect
  (regression-tested; found in the M7 live smoke test). Passwords come from the terminal (echo disabled)
  or `$BQP_WALLET_PASSWORD` for scripts; keys are never printed.
- **Server deployment.** `RUNNING.md` documents copying the project
  to a Linux server (e.g. Simba), a dedicated service user, the
  example config, and a systemd unit (to be installed manually on
  the server; the build environment's permission rules block
  writing service files, so the project ships the unit text in the
  guide instead of as an installable file).

## Regtest demo

`RegtestRunner` + `bin/regtest.php` create two ML-DSA-65 wallets, mine a
genesis block plus 101 blocks to Alice, spend the matured genesis
coinbase to Bob at height 100, print balances (Alice 5050 coins,
Bob 50), and persist the chain under a data directory.

`bin/regtest-net.php [base-data-dir]` runs three fully connected
nodes on `127.0.0.1` (ephemeral ports, separate `node1/2/3` data
folders): node 1 mines two blocks and the others sync, Alice's spend
of the matured genesis coinbase (demo maturity shortened to 2) is
submitted to node 3, relayed to every mempool, and mined by node 1
with the fee going to its coinbase; final heights, tips, cumulative
work and QBTC balances are printed per node.

## Development tooling

- **Tests:** PHPUnit (`./vendor/bin/phpunit`). `phpunit.xml` defines the
  coverage source (`src/`); generating reports needs a coverage driver
  (pcov or Xdebug), e.g.
  `./vendor/bin/phpunit --coverage-text --coverage-clover coverage/clover.xml`.
- **Static analysis:** PHPStan, configured in `phpstan.neon` at level 6
  over `src/`, `tests/`, and `bin/`. Install once with
  `composer require --dev phpstan/phpstan:^2.0`, then run
  `vendor/bin/phpstan analyse`.

## Roadmap

M6 adds peer-to-peer networking in three sub-steps: M6a wire protocol
and handshake (done, above), M6b block sync (done, above), and M6c
mempool, transaction relay, mining, and most-work chain selection
(done, above), with the multi-node `bin/regtest-net.php` demo. M7
(done, above) makes the node runnable: daemon + config + loopback
control, worker-process mining, encrypted wallet CLI, and distinct
mainnet/testnet/regtest params with deterministic unspendable-genesis
blocks. See `SECURITY.md` for the full list of known limitations.
