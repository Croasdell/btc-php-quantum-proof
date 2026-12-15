<?php

declare(strict_types=1);

namespace BtcQuantumProof\Transaction;

use BtcQuantumProof\Crypto\Hash;

/**
 * The witness for one input: the spender's raw PQ public key bytes
 * (ML-DSA-65: 1952 bytes; SLH-DSA-128s: 32 bytes), the signature,
 * and which algorithm produced it.
 *
 * Raw bytes are stored rather than PEM to save ~750 bytes per input;
 * the PEM (SPKI DER) is rebuilt only when calling OpenSSL to verify.
 *
 * Witnesses live in a separate section of the serialized transaction
 * and are excluded from the txid hash (SegWit-style), so tweaking a
 * signature can never change (malleate) the transaction id.
 */
final class Witness
{
    public function __construct(
        private readonly string $publicKeyRaw,
        private readonly string $signature,
        private readonly string $algorithm,
    ) {
        if ($this->publicKeyRaw === '' || $this->signature === '' || $this->algorithm === '') {
            throw new \InvalidArgumentException('Witness fields must not be empty');
        }
    }

    public function getPublicKeyRaw(): string
    {
        return $this->publicKeyRaw;
    }

    public function getSignature(): string
    {
        return $this->signature;
    }

    public function getAlgorithm(): string
    {
        return $this->algorithm;
    }

    /** 32-byte hash of the witness public key — must match the spent output's lock. */
    public function publicKeyHash(): string
    {
        return Hash::publicKeyHash($this->publicKeyRaw);
    }
}
