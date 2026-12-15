<?php

declare(strict_types=1);

namespace BtcQuantumProof\Transaction;

use BtcQuantumProof\Address\PQAddress;
use InvalidArgumentException;
use function strlen;

/**
 * A transaction output: an amount locked to a 32-byte post-quantum
 * public-key hash (the same hash payload used in a PQAddress).
 */
final class Output
{
    public function __construct(
        private readonly int $amount,
        private readonly string $lockHash,
        private readonly int $lockVersion,
    ) {
        if ($this->amount < 0) {
            throw new InvalidArgumentException('Output amount cannot be negative');
        }
        if (strlen($this->lockHash) !== 32) {
            throw new InvalidArgumentException('Output lock hash must be exactly 32 bytes');
        }
        if ($this->lockVersion < 0 || $this->lockVersion > 0xFF) {
            throw new InvalidArgumentException('Output lock version out of range');
        }
    }

    /** Create an output paying a PQ address. */
    public static function payToAddress(int $amount, PQAddress $address): self
    {
        return new self($amount, $address->getHash32(), $address->getVersion());
    }

    public function getAmount(): int
    {
        return $this->amount;
    }

    /** 32-byte hash of the recipient's PQ public key. */
    public function getLockHash(): string
    {
        return $this->lockHash;
    }

    public function getLockVersion(): int
    {
        return $this->lockVersion;
    }

    public function withAmount(int $amount): self
    {
        return new self($amount, $this->lockHash, $this->lockVersion);
    }

    public function withLock(string $lockHash, int $lockVersion): self
    {
        return new self($this->amount, $lockHash, $lockVersion);
    }
}
