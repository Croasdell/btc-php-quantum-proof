<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

use BtcQuantumProof\Transaction\OutPoint;

/** In-memory UTXO set keyed by outpoint ("<txidHex>:<vout>"). */
final class UtxoSet
{
    /** @var array<string, Utxo> */
    private array $utxos = [];

    public function add(OutPoint $outPoint, Utxo $utxo): void
    {
        $this->utxos[$outPoint->key()] = $utxo;
    }

    public function addByKey(string $key, Utxo $utxo): void
    {
        $this->utxos[$key] = $utxo;
    }

    public function get(OutPoint $outPoint): ?Utxo
    {
        return $this->utxos[$outPoint->key()] ?? null;
    }

    public function getByKey(string $key): ?Utxo
    {
        return $this->utxos[$key] ?? null;
    }

    public function has(OutPoint $outPoint): bool
    {
        return isset($this->utxos[$outPoint->key()]);
    }

    public function remove(OutPoint $outPoint): ?Utxo
    {
        $key = $outPoint->key();
        $utxo = $this->utxos[$key] ?? null;
        unset($this->utxos[$key]);
        return $utxo;
    }

    public function removeByKey(string $key): void
    {
        unset($this->utxos[$key]);
    }

    public function count(): int
    {
        return \count($this->utxos);
    }

    /** Sum of amounts locked to a 32-byte public-key hash. */
    public function balanceForLockHash(string $lockHash): int
    {
        $total = 0;
        foreach ($this->utxos as $utxo) {
            if (\hash_equals($utxo->getLockHash(), $lockHash)) {
                $total += $utxo->getAmount();
            }
        }
        return $total;
    }

    /**
     * Shallow copy for speculative validation (Utxo objects are immutable).
     */
    public function copy(): self
    {
        $clone = new self();
        $clone->utxos = $this->utxos;
        return $clone;
    }

    /** Replace contents with another set's (commit a validated copy). */
    public function replaceWith(self $other): void
    {
        $this->utxos = $other->utxos;
    }

    /** @return array<string, Utxo> */
    public function all(): array
    {
        return $this->utxos;
    }
}
