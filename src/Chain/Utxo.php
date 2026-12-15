<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

use BtcQuantumProof\Transaction\Output;

/** An unspent transaction output, annotated with its origin height. */
final class Utxo
{
    public function __construct(
        private readonly Output $output,
        private readonly bool $coinbase,
        private readonly int $height,
    ) {
    }

    public function getOutput(): Output
    {
        return $this->output;
    }

    public function isCoinbase(): bool
    {
        return $this->coinbase;
    }

    public function getHeight(): int
    {
        return $this->height;
    }

    public function getAmount(): int
    {
        return $this->output->getAmount();
    }

    public function getLockHash(): string
    {
        return $this->output->getLockHash();
    }

    public function getLockVersion(): int
    {
        return $this->output->getLockVersion();
    }
}
