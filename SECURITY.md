# Security notes and known limitations

**This software is experimental and unaudited. Do not use it with real
money.** See `DISCLAIMER.md` for the full legal statement. This document
summarises the security design so reviewers know what is and is not
protected, and lists known limitations honestly.

## What is implemented

- **Standardised post-quantum signatures.** ML-DSA-65 (FIPS 204) and
  SLH-DSA-SHA2-128s (FIPS 205) via the system OpenSSL — no home-grown
  signature primitives. Hashing is SHA-256/SHA3-256 (256-bit).
- **Replay protection between networks.** Every signed message includes
  the network ID, and the sighash commits to it too.
- **Spending authorisation.** Each input's sighash commits to the whole
  base transaction, input index, and the spent output's amount and lock,
  so signatures cannot be transplanted across transactions, amounts, or
  recipients. Verification also checks the witness public key hashes to
  the spent output's lock.
- **Witness integrity in blocks.** The header's witness merkle root
  commits to full transactions, so PQ signatures/pubkeys inside a mined
  block cannot be altered undetected.
- **Ledger rules.** Double spends (within a block and against the UTXO
  set), outputs exceeding inputs, amounts above the 21M money cap,
  immature coinbase spends (100 blocks), and coinbase over-claims
  (more than subsidy + fees) are all rejected. Duplicate txids in a
  block are rejected (CVE-2012-2459 guard).
- **Canonical encoding.** Non-canonical varints and trailing bytes are
  rejected; DER public-key parsing rejects malformed structures.
- **Private-key handling at the OpenSSL boundary.** Key material passed
  to the `openssl` CLI goes through temp files with `0600` permissions,
  deleted immediately after each call. OpenSSL is invoked with an
  argument array (no shell), so key/message content cannot be interpreted
  as shell syntax.
- **Crash-safe persistence.** Each block and its undo record are written
  in a single SQLite transaction. On load, the chain is replayed through
  full validation (signatures included) before use.

Hand-written code is limited to non-cryptographic mechanics: Base58Check,
varints, SPKI DER encode/decode for public keys, compact-target byte
arithmetic (PHP has no GMP here), and hashing orchestration. These are
covered by tests, including known-answer vectors and byte-identical PEM
reconstruction checks — but they have not had an external audit either.

## Networking (M6a: wire protocol and handshake; M6b: block sync; M6c: mempool, relay, mining, most-work selection)

Peers are unauthenticated plaintext TCP connections — like Bitcoin,
identity comes from the work and signatures inside messages, never from
the connection. M6a implements framing and handshaking; M6b adds
headers-first block sync on top; M6c adds the mempool, transaction
relay, local mining, and cumulative-work chain selection.

Protections in these layers:

- Per-network wire magic, double-SHA256 checksums, and a hard maximum
  message size (a full maximum-size block — the validator-enforced
  2,000,000-byte serialized bound — plus overhead). Bad magic, bad
  checksums, invalid commands, and oversized length fields are
  rejected from the header alone, before payloads are buffered.
- Handshake checks: matching chain ID and protocol version, no
  duplicate `version`, empty `verack`, and self-connection detection
  via the version nonce. Slow handshakes time out.
- Loopback bind by default (`127.0.0.1`); a public bind requires an
  explicit flag. No DNS seeds, no hard-coded peers — outbound peers are
  added manually as `host:port`.
- Peer count cap, and ban score + disconnect for protocol violations
  (garbage framing, oversized headers, handshake abuse).
- **Headers are validated before bodies are requested.** In M6b sync,
  each header's parent link, proof-of-work, required difficulty bits
  and timestamp rules (median-of-11, ≤2 h future) are checked against
  the branch it extends; only then is the body fetched (≤16 blocks in
  flight per peer, ≤2,000 headers per message).
- **Nothing from a peer is stored before full validation.** Bodies go
  through structural validation, then `Blockchain::acceptBlock`
  (UTXO/signature/maturity/supply rules; persistence happens only
  inside that path after success). Orphan blocks — whose parent is not
  yet connected — live only in a bounded in-memory pool (count and
  byte caps, FIFO eviction, PoW pre-checked) and are never written to
  disk.
- **Penalties for sync misbehaviour:** invalid headers/blocks and
  malformed sync messages +100 (disconnect); unsolicited blocks +20
  and dropped unvalidated; `notfound` for advertised blocks +10;
  oversized `inv`/`getdata`/`headers` messages rejected by the codec
  before allocation. Inbound application messages are rate-limited
  per peer (50/sec → +100 disconnect).
- **Most-work chain selection with fork rollback.** The best chain is
  the branch with the most cumulative work (not the most blocks);
  losing branches are held only in a bounded in-memory side pool
  (2,000 blocks) and never persisted until they win. If a fork block
  fails UTXO-level validation after the current tip was disconnected
  to switch branches, the original chain is restored from a snapshot
  (identical tip and UTXO set — tested) and the failing block plus
  its descendants are marked permanently invalid, so a peer cannot
  force a node off its valid chain with a heavier-but-invalid branch.
- **Mempool admission is full validation, not a cursory check.**
  Relayed transactions must resolve every input against the chain
  UTXO set or pooled parents, respect coinbase maturity at the next
  height, carry valid signatures for the outputs they spend, contain
  no double spends (within the transaction or against the pool), and
  satisfy the money cap and outputs ≤ inputs. A minimum fee rate
  applies, and the pool is byte-capped with lowest-fee-rate eviction.
  After every best-chain change the pool is revalidated: confirmed
  or conflicting entries drop out, and still-valid transactions from
  disconnected blocks are re-admitted.
- **Relay discipline and penalties.** Known transactions are never
  re-requested or re-relayed. An invalid or conflicting transaction
  from a peer earns the full +100 penalty and disconnects the sender;
  fee-policy refusals are dropped silently (a low-fee transaction is
  not misbehaviour worth a ban). Locally mined blocks pull pooled
  transactions in fee-rate order within the block size/weight limits,
  and the coinbase may claim at most subsidy + collected fees.
- **Control interface is loopback-only and cookie-authenticated.**
  The daemon's HTTP control API refuses any non-loopback bind in its
  constructor, compares credentials with `hash_equals`, and reads
  them from `<datadir>/.cookie` created with mode 0600. It can
  start/stop mining and report status, but it cannot move funds.
- **Wallet keys are encrypted at rest.** The wallet file uses
  AES-256-GCM with a PBKDF2-HMAC-SHA256-derived key (200,000
  iterations, per-file random salt and IV), is written with mode
  0600, and a wrong password fails decryption rather than loading
  partial keys. The CLI never prints private keys. Passwords can
  come from `$BQP_WALLET_PASSWORD` for scripts — prefer the
  interactive prompt on shared machines, where environment variables
  are visible to other local processes.

Known networking limitations:

- **Mempool scope is deliberately narrow.** There is no orphan-
  transaction pool: a transaction whose parent is neither in the
  chain UTXO set nor already pooled is refused (its parent must
  arrive first). Fee/minimum-rate and size-cap policies are local
  defaults, not consensus rules, so pools may differ between nodes
  without affecting chain agreement. Mempool contents are not
  persisted across restarts.
- **Rate limiting is basic.** There is a per-peer message-rate limit
  and the caps above, but no per-message-type budgets, no persistent
  IP bans (ban scores live in memory for the process lifetime), and
  `ping` is answered below the rate limiter.
- **Fork-switch failure handling (fixed in M6c).** Previously a
  structurally valid but UTXO-invalid fork block could disconnect
  the current tip before failing, leaving the node to re-fetch its
  own branch. `acceptBlock` now snapshots the disconnected branch
  and, on any validation failure during the switch, reconnects the
  original blocks (restoring the exact tip and UTXO set) and marks
  the bad block and its descendants invalid. The sender is still
  penalised; no funds were ever created or lost in either design.
- **Plaintext, unauthenticated transport.** Anyone who can reach the
  port can connect and handshake; there is no TLS or peer identity.
  This matches Bitcoin's model (content is self-validating) but means
  network metadata is exposed to anyone on the path.
- **Control interface is plaintext HTTP on loopback.** Anyone with
  shell access to the machine (or the cookie file) can control the
  node; the daemon assumes the host itself is trusted. Never port-
  forward the control port — the server refuses non-loopback binds,
  but the data directory permissions are the real boundary.

## Known limitations

- **Wallet is minimal.** There is an encrypted wallet file and CLI
  (create/new address/balance/history/send — M7), but no HD/seed
  derivation, no coin control, and no general RPC beyond the node's
  loopback control endpoints. Back up wallet file + password
  together; losing either loses the keys. Treat any machine
  running key-signing code as trusted: decrypted keys exist as PEM
  strings in process memory while the wallet is unlocked.
- **Mining is only practical at easy difficulty.** PoW hashing is
  PHP SHA256d, now fanned out over worker processes, but throughput
  is still far below optimised miners. Regtest/testnet targets
  succeed readily; mainnet-style difficulty would need a fast
  native miner before any real launch (mainnet is unlaunched and
  the daemon refuses to bootstrap it). Difficulty parameters in
  `ChainParams` are inherited from Bitcoin's shape and will need
  deliberate tuning for real hardware.
- **OpenSSL CLI dependency.** Signatures depend on a system OpenSSL 4.x
  with ML-DSA/SLH-DSA support, invoked by spawning processes. Algorithm
  naming and availability vary between OpenSSL versions
  (`SLH-DSA-SHA2-128s` naming, for example, is OpenSSL-4-specific), and
  process-spawn signing is far too slow for high-throughput use. The
  `SignatureProvider` interface exists so a native library can replace
  this later.
- **Restart cost grows with chain length.** Loading replays and
  re-verifies every block and signature. Correct, but O(chain size) in
  OpenSSL process spawns; a long chain will be slow to load. The JSON
  file fallback additionally rewrites the whole chain file per block.
- **Large signatures limit throughput.** An ML-DSA-65 spend carries
  ~5.3 KB of witness data; SLH-DSA spends ~7.9 KB. The 2 MB block size
  therefore holds only a few hundred spends — roughly two orders of
  magnitude fewer inputs per block than ECDSA Bitcoin.
- **Clock trust.** Timestamp rules (median-of-11, ≤2h future) assume
  nodes have broadly correct clocks, as in Bitcoin. A badly skewed node
  clock can cause it to reject valid blocks or accept stale work.
- **No checkpoints.** A joining node validates headers and blocks from
  genesis (headers-first sync helps find the fork quickly, but every
  header on the way is still fully checked). There are no checkpoints,
  compact sync modes, or pruning.
- **64-bit amount assumption.** Amounts are PHP ints; the money cap
  (~2.1×10¹⁵ smallest units) fits comfortably in signed 64-bit, but this
  code must never run on a 32-bit PHP build.
- **Regtest address version.** The regtest/demo paths reuse the mainnet
  address version byte with a `regtest` network ID (replay protection
  comes from the network ID in signatures, not the address byte). A
  dedicated regtest version byte may be added later; changing it would
  be a consensus-visible change.
- **Supply params are defaults, not physics.** The 21M cap, halving
  schedule, and maturity are `ChainParams` values. Changing them changes
  consensus rules and would split the network; they are defaults for a
  chain that has not launched, not guarantees.
- **No premine — by design, enforced only socially.** Genesis pays the
  normal height-0 subsidy under the same rules as any block. Nothing in
  code stops a future operator from proposing different genesis params;
  the protection is that the code and params are public and reviewable
  before launch.

## Reporting a problem

This is a local, pre-launch project with no public issue tracker yet.
If you find a security problem, please tell Ian Croasdell (project
owner) directly rather than posting exploit details publicly, so it can
be fixed before any wider release.
