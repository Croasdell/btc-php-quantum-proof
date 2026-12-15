<?php

declare(strict_types=1);

namespace BtcQuantumProof\Block;

use BtcQuantumProof\Transaction\Input;
use BtcQuantumProof\Transaction\OutPoint;
use BtcQuantumProof\Transaction\Output;
use BtcQuantumProof\Transaction\Transaction;
use OutOfBoundsException;
use function str_repeat;

/**
 * A block: header + transactions. The first transaction is the
 * coinbase (created from nothing); all others spend earlier outputs.
 */
final class Block
{
    /** @var Transaction[] */
    private array $transactions;

    /** @param Transaction[] $transactions */
    public function __construct(
        private readonly BlockHeader $header,
        array $transactions,
    ) {
        $this->transactions = array_values($transactions);
    }

    /**
     * Build a block for $transactions on top of $prevHash, computing
     * both merkle roots. Nonce starts at 0 — see ProofOfWork::mine().
     *
     * @param Transaction[] $transactions
     */
    public static function create(string $prevHash, array $transactions, int $timestamp, int $bits, int $version = 1): self
    {
        $header = new BlockHeader(
            $version,
            $prevHash,
            MerkleRoot::txidRoot($transactions),
            MerkleRoot::witnessRoot($transactions),
            $timestamp,
            $bits,
            0
        );
        return new self($header, $transactions);
    }

    /**
     * The coinbase transaction paying $rewardOutput.
     *
     * The coinbase input's sequence commits to the block $height
     * (BIP34-style): without it, two blocks paying the same reward to
     * the same address would produce coinbases with identical txids,
     * and the later UTXO would overwrite the earlier one. BlockValidator
     * enforces sequence == height.
     */
    public static function coinbaseTx(Output $rewardOutput, int $height = 0): Transaction
    {
        $tx = new Transaction(version: 1);
        $tx->addInput(new Input(new OutPoint(str_repeat("\x00", 32), 0xFFFFFFFF), $height));
        $tx->addOutput($rewardOutput);
        return $tx;
    }

    /** True iff $tx is shaped like a coinbase: one input from the null outpoint. */
    public static function isCoinbaseTx(Transaction $tx): bool
    {
        if ($tx->getInputCount() !== 1) {
            return false;
        }
        $outPoint = $tx->getInput(0)->getOutPoint();
        return $outPoint->getVout() === 0xFFFFFFFF
            && $outPoint->getTxid() === str_repeat("\x00", 32);
    }

    public function getHeader(): BlockHeader
    {
        return $this->header;
    }

    /** @return Transaction[] */
    public function getTransactions(): array
    {
        return $this->transactions;
    }

    public function getTransaction(int $index): Transaction
    {
        return $this->transactions[$index] ?? throw new OutOfBoundsException("No transaction at index {$index}");
    }

    public function getTransactionCount(): int
    {
        return \count($this->transactions);
    }

    public function hash(): string
    {
        return $this->header->hash();
    }

    public function hashHex(): string
    {
        return $this->header->hashHex();
    }

    public function withHeader(BlockHeader $header): self
    {
        return new self($header, $this->transactions);
    }

    /** @param Transaction[] $transactions */
    public function withTransactions(array $transactions): self
    {
        return new self($this->header, $transactions);
    }
}
