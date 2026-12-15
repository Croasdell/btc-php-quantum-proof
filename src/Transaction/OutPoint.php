<?php

declare(strict_types=1);

namespace BtcQuantumProof\Transaction;

use InvalidArgumentException;
use function bin2hex;
use function strlen;

/** Reference to a previous transaction output: (txid, output index). */
final class OutPoint
{
    public function __construct(
        private readonly string $txid,
        private readonly int $vout,
    ) {
        if (strlen($this->txid) !== 32) {
            throw new InvalidArgumentException('OutPoint txid must be exactly 32 bytes');
        }
        if ($this->vout < 0 || $this->vout > 0xFFFFFFFF) {
            throw new InvalidArgumentException('OutPoint vout out of range');
        }
    }

    /** Raw 32-byte transaction id (internal byte order, as hashed). */
    public function getTxid(): string
    {
        return $this->txid;
    }

    public function getVout(): int
    {
        return $this->vout;
    }

    /** Point at output $vout of $tx. */
    public static function fromTransaction(Transaction $tx, int $vout): self
    {
        return new self($tx->txid(), $vout);
    }

    public function txidHex(): string
    {
        return bin2hex($this->txid);
    }

    /** Array/DB key: "<txidHex>:<vout>". */
    public function key(): string
    {
        return $this->txidHex() . ':' . $this->vout;
    }
}
