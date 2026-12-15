# btc-php-quantum-proof

A quantum-resistant Bitcoin-style cryptocurrency written in PHP.
A brand-new chain — not a change to real Bitcoin.

**Experimental, not audited, not for real money.**

Owner and copyright: Ian Croasdell. MIT licence (see `LICENSE`).
An open project to help humanity.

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

## Run the tests

```bash
composer install
./vendor/bin/phpunit
```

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
- M4 — Local single-node chain
- M5 — Full test suite polish + docs

This project studied the (Unlicense) `bitcoin-php` library for structure and
ideas only; all code here is written fresh.
