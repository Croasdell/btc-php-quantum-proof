<?php

declare(strict_types=1);

namespace BtcQuantumProof\Transaction;

/** A transaction input: a reference to a previous output being spent. */
final class Input
{
    public const DEFAULT_SEQUENCE = 0xFFFFFFFF;

    public function __construct(
        private readonly OutPoint $outPoint,
        private readonly int $sequence = self::DEFAULT_SEQUENCE,
    ) {
        if ($this->sequence < 0 || $this->sequence > 0xFFFFFFFF) {
            throw new \InvalidArgumentException('Input sequence out of range');
        }
    }

    public function getOutPoint(): OutPoint
    {
        return $this->outPoint;
    }

    public function getSequence(): int
    {
        return $this->sequence;
    }
}
