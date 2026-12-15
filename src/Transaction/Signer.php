<?php

declare(strict_types=1);

namespace BtcQuantumProof\Transaction;

use BtcQuantumProof\Crypto\Hash;
use BtcQuantumProof\Crypto\Key;
use BtcQuantumProof\Crypto\SignatureProvider;
use BtcQuantumProof\Serializer\TransactionSerializer;
use InvalidArgumentException;
use function chr;
use function hash_equals;
use function pack;

/**
 * Signs and verifies transaction inputs with post-quantum signatures.
 *
 * The sighash for input i commits to:
 *  - a domain separator and the chain/network ID (no cross-network replay),
 *  - the entire base transaction (all inputs, outputs, locktime — no witnesses),
 *  - the input index i,
 *  - the amount and lock (version + pubkey hash) of the output being spent,
 *    so a signature cannot be reused for a different amount or recipient lock.
 *
 * sighash = SHA-256(domain || networkId || baseTx || i || amount || lockVersion || lockHash)
 *
 * The actual signature is produced by Key::sign(), which additionally
 * prepends the key's network ID to the sighash bytes before calling the
 * SignatureProvider. Verification also requires the witness public key
 * to hash to the spent output's lock.
 */
final class Signer
{
    private const DOMAIN = "BQP-SIGHASH-V1\x00";

    public function __construct(
        private readonly SignatureProvider $provider,
        private readonly string $networkId,
    ) {
        if ($this->networkId === '') {
            throw new InvalidArgumentException('Signer network ID must not be empty');
        }
    }

    public function getNetworkId(): string
    {
        return $this->networkId;
    }

    /** 32-byte sighash digest for input $index spending $prevOutput. */
    public function sighash(Transaction $tx, int $index, Output $prevOutput): string
    {
        $preimage = self::DOMAIN
            . $this->networkId . "\x00"
            . TransactionSerializer::serializeBase($tx)
            . pack('V', $index)
            . pack('P', $prevOutput->getAmount())
            . chr($prevOutput->getLockVersion())
            . $prevOutput->getLockHash();

        return Hash::sha256($preimage);
    }

    /**
     * Sign input $index of $tx (spending $prevOutput) with $key and
     * attach the resulting witness to the transaction.
     */
    public function signInput(Transaction $tx, int $index, Key $key, Output $prevOutput): void
    {
        if (!$key->hasPrivateKey()) {
            throw new InvalidArgumentException('Key has no private key for signing');
        }
        if ($key->getNetworkId() !== $this->networkId) {
            throw new InvalidArgumentException('Key network does not match signer network');
        }
        // The key must own the output being spent.
        if (!hash_equals($prevOutput->getLockHash(), $key->publicKeyHash())) {
            throw new InvalidArgumentException('Key does not own the output being spent');
        }

        $signature = $key->sign($this->sighash($tx, $index, $prevOutput), $this->provider);
        $tx->setWitness($index, new Witness($key->getPublicKeyRaw(), $signature, $key->getAlgorithm()));
    }

    /**
     * Verify input $index of $tx against the output it spends.
     * Returns false (never throws) for a missing/mismatched witness,
     * a lock mismatch, or an invalid signature.
     */
    public function verifyInput(Transaction $tx, int $index, Output $prevOutput): bool
    {
        $witness = $tx->getWitness($index);
        if ($witness === null) {
            return false;
        }
        // Witness public key must be the key locked by the spent output.
        if (!hash_equals($witness->publicKeyHash(), $prevOutput->getLockHash())) {
            return false;
        }

        try {
            $publicKeyPem = $this->provider->publicKeyPemFromRaw($witness->getPublicKeyRaw(), $witness->getAlgorithm());
        } catch (\Throwable) {
            return false; // malformed raw key for the claimed algorithm
        }

        return Key::verify(
            $this->sighash($tx, $index, $prevOutput),
            $witness->getSignature(),
            $publicKeyPem,
            $witness->getAlgorithm(),
            $this->networkId,
            $this->provider
        );
    }
}
