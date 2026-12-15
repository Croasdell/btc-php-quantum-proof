<?php

declare(strict_types=1);

namespace BtcQuantumProof\Transaction;

use BtcQuantumProof\Crypto\Hash;

/**
 * The witness for one input: the spender's full PQ public key and
 * signature (both large), plus which algorithm produced them.
 *
 * Witnesses live in a separate section of the serialized transaction
 * and are excluded from the txid hash (SegWit-style), so tweaking a
 * signature can never change (malleate) the transaction id.
 */
final class Witness
{
    public function __construct(
        private readonly string $publicKeyPem,
        private readonly string $signature,
        private readonly string $algorithm,
    ) {
        if ($this->publicKeyPem === '' || $this->signature === '' || $this->algorithm === '') {
            throw new \InvalidArgumentException('Witness fields must not be empty');
        }
    }

    public function getPublicKeyPem(): string
    {
        return $this->publicKeyPem;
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
        return Hash::publicKeyHash($this->publicKeyPem);
    }
}
