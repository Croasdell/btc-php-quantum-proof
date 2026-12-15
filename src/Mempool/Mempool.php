<?php

declare(strict_types=1);

namespace BtcQuantumProof\Mempool;

use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Chain\Blockchain;
use BtcQuantumProof\Chain\ChainParams;
use BtcQuantumProof\Crypto\SignatureProvider;
use BtcQuantumProof\Serializer\TransactionSerializer;
use BtcQuantumProof\Transaction\OutPoint;
use BtcQuantumProof\Transaction\Output;
use BtcQuantumProof\Transaction\Signer;
use BtcQuantumProof\Transaction\Transaction;
use function strlen;

/**
 * Transaction memory pool.
 *
 * Admission is full validation, not a cursory check: every input must
 * resolve against the chain UTXO set or an output created by a pooled
 * transaction, coinbase outputs must be mature at the next height,
 * signatures must verify against the spent output, no pooled output
 * may be double-spent, outputs may not exceed inputs, amounts are
 * capped like block validation, and the fee rate must clear the
 * configured minimum. The pool is size-capped in bytes with
 * lowest-fee-rate-first eviction.
 *
 * The pool holds a reference to the live Blockchain; call refresh()
 * after every best-chain change to drop confirmed/conflicting entries
 * and re-add still-valid transactions from disconnected blocks.
 */
final class Mempool
{
    /** Default pool size cap (~180 ML-DSA-65 spends at ~5.4 KB each). */
    public const DEFAULT_MAX_BYTES = 1_000_000;

    /** Default minimum fee rate, in smallest units per serialized byte. */
    public const DEFAULT_MIN_FEE_RATE_PER_BYTE = 1;

    /**
     * txid => entry, in insertion order.
     *
     * @var array<string, array{tx: Transaction, fee: int, size: int}>
     */
    private array $entries = [];

    /** @var array<string, string> outpoint key => spending txid */
    private array $spentBy = [];

    private int $totalBytes = 0;

    private readonly Signer $signer;

    public function __construct(
        private readonly Blockchain $chain,
        SignatureProvider $provider,
        private readonly int $maxBytes = self::DEFAULT_MAX_BYTES,
        private readonly int $minFeeRatePerByte = self::DEFAULT_MIN_FEE_RATE_PER_BYTE,
    ) {
        if ($maxBytes < 1 || $minFeeRatePerByte < 0) {
            throw new \InvalidArgumentException('Invalid mempool limits');
        }
        $this->signer = new Signer($provider, $chain->getParams()->getNetworkId());
    }

    // -------------------------------------------------------------- admission

    /**
     * Validate and enter a transaction.
     *
     * @throws MempoolReject with a category when refused
     */
    public function add(Transaction $tx): void
    {
        $fee = $this->validate($tx);
        $txid = $tx->txid();
        $size = \strlen(TransactionSerializer::serialize($tx));
        $this->entries[$txid] = ['tx' => $tx, 'fee' => $fee, 'size' => $size];
        $this->totalBytes += $size;
        foreach ($tx->getInputs() as $input) {
            $this->spentBy[$input->getOutPoint()->key()] = $txid;
        }
        $this->evictOverCapacity();
    }

    /**
     * Full admission validation. Returns the fee on success.
     *
     * @throws MempoolReject
     */
    private function validate(Transaction $tx): int
    {
        $params = $this->chain->getParams();
        $txid = $tx->txid();

        if (isset($this->entries[$txid])) {
            throw MempoolReject::known('Transaction already in mempool');
        }
        if ($tx->getInputCount() === 0) {
            throw MempoolReject::invalid('Transaction has no inputs');
        }
        if (Block::isCoinbaseTx($tx)) {
            throw MempoolReject::invalid('Coinbase transactions are not admitted to the mempool');
        }
        $size = \strlen(TransactionSerializer::serialize($tx));
        if ($size > $params->getMaxBlockSize()) {
            throw MempoolReject::invalid("Transaction size {$size} exceeds block size limit");
        }

        $outputSum = 0;
        foreach ($tx->getOutputs() as $output) {
            $amount = $output->getAmount();
            if ($amount < 0 || $amount > ChainParams::MAX_MONEY) {
                throw MempoolReject::invalid("Output amount {$amount} out of range");
            }
            $outputSum += $amount;
            if ($outputSum > ChainParams::MAX_MONEY) {
                throw MempoolReject::invalid('Transaction output sum overflow');
            }
        }

        $nextHeight = $this->chain->getHeight() + 1;
        $inputSum = 0;
        $seenInputs = [];
        foreach ($tx->getInputs() as $index => $input) {
            $outPoint = $input->getOutPoint();
            $key = $outPoint->key();
            if (isset($seenInputs[$key])) {
                throw MempoolReject::invalid("Transaction spends {$key} twice");
            }
            $seenInputs[$key] = true;
            if (isset($this->spentBy[$key])) {
                throw MempoolReject::conflict("Input {$key} already spent by pooled transaction {$this->spentBy[$key]}");
            }

            [$prevOutput, $coinbaseHeight] = $this->resolvePrevOutput($outPoint);
            if ($coinbaseHeight !== null
                && $nextHeight < $coinbaseHeight + $params->getCoinbaseMaturity()
            ) {
                throw MempoolReject::invalid(
                    "Coinbase output {$key} is immature (created {$coinbaseHeight}, next height {$nextHeight})"
                );
            }
            if (!$this->signer->verifyInput($tx, $index, $prevOutput)) {
                throw MempoolReject::invalid("Invalid signature for input {$key}");
            }
            $inputSum += $prevOutput->getAmount();
            if ($inputSum > ChainParams::MAX_MONEY) {
                throw MempoolReject::invalid('Transaction input sum overflow');
            }
        }

        if ($outputSum > $inputSum) {
            throw MempoolReject::invalid("Outputs ({$outputSum}) exceed inputs ({$inputSum})");
        }
        $fee = $inputSum - $outputSum;
        if ($fee < $this->minFeeRatePerByte * $size) {
            throw MempoolReject::fee(
                "Fee {$fee} below minimum rate {$this->minFeeRatePerByte}/byte for size {$size}"
            );
        }
        return $fee;
    }

    /**
     * Resolve an outpoint to the output it would spend: the chain UTXO
     * set first, then outputs created by pooled transactions. Returns
     * the output and, for chain coinbase outputs, the creating height.
     *
     * @return array{0: Output, 1: ?int}
     *
     * @throws MempoolReject when the outpoint is unknown
     */
    private function resolvePrevOutput(OutPoint $outPoint): array
    {
        $utxo = $this->chain->getUtxoSet()->get($outPoint);
        if ($utxo !== null) {
            return [$utxo->getOutput(), $utxo->isCoinbase() ? $utxo->getHeight() : null];
        }
        $parentTxid = $outPoint->getTxid();
        $parent = $this->entries[$parentTxid]['tx'] ?? null;
        if ($parent !== null && $outPoint->getVout() < $parent->getOutputCount()) {
            // Outputs of pooled transactions are never coinbase outputs.
            return [$parent->getOutput($outPoint->getVout()), null];
        }
        throw MempoolReject::invalid("Input {$outPoint->key()} spends an unknown output");
    }

    // ---------------------------------------------------------------- queries

    public function has(string $txid): bool
    {
        return isset($this->entries[$txid]);
    }

    public function get(string $txid): ?Transaction
    {
        return $this->entries[$txid]['tx'] ?? null;
    }

    public function getFee(string $txid): ?int
    {
        return $this->entries[$txid]['fee'] ?? null;
    }

    public function count(): int
    {
        return \count($this->entries);
    }

    public function totalBytes(): int
    {
        return $this->totalBytes;
    }

    /** @return list<string> pooled txids in insertion order */
    public function txids(): array
    {
        return array_keys($this->entries);
    }

    /**
     * Pooled transactions sorted by fee rate (fee per byte) descending,
     * ties broken by larger fee then insertion order. For the miner.
     *
     * @return list<Transaction>
     */
    public function getTransactionsByFeeRate(): array
    {
        $entries = array_values($this->entries);
        $position = [];
        foreach ($entries as $i => $entry) {
            $position[$entry['tx']->txid()] = $i;
        }
        usort($entries, static function (array $a, array $b) use ($position): int {
            // Compare fee/size without floats: a.fee*b.size vs b.fee*a.size.
            $left = $a['fee'] * $b['size'];
            $right = $b['fee'] * $a['size'];
            if ($left !== $right) {
                return $right <=> $left;
            }
            if ($a['fee'] !== $b['fee']) {
                return $b['fee'] <=> $a['fee'];
            }
            return $position[$a['tx']->txid()] <=> $position[$b['tx']->txid()];
        });
        return array_map(static fn (array $e): Transaction => $e['tx'], $entries);
    }

    // ------------------------------------------------------------- maintenance

    /**
     * Reconcile with the best chain after it changed: revalidate every
     * pooled transaction against the new UTXO set (dropping confirmed,
     * conflicting, immature-now or otherwise invalid ones), then try to
     * re-admit the non-coinbase transactions of blocks that were just
     * disconnected by a reorg.
     *
     * @param Block[] $disconnectedBlocks ascending by height
     */
    public function refresh(array $disconnectedBlocks = []): void
    {
        $snapshot = [];
        foreach ($this->entries as $entry) {
            $snapshot[] = $entry['tx'];
        }
        $this->entries = [];
        $this->spentBy = [];
        $this->totalBytes = 0;

        foreach ($snapshot as $tx) {
            try {
                $this->add($tx);
            } catch (MempoolReject) {
                // Confirmed, invalidated, or evicted by capacity: drop.
            }
        }

        foreach ($disconnectedBlocks as $block) {
            foreach ($block->getTransactions() as $index => $tx) {
                if ($index === 0 || Block::isCoinbaseTx($tx)) {
                    continue;
                }
                try {
                    $this->add($tx);
                } catch (MempoolReject) {
                    // No longer valid against the new best chain: skip.
                }
            }
        }
    }

    public function remove(string $txid): void
    {
        $entry = $this->entries[$txid] ?? null;
        if ($entry === null) {
            return;
        }
        unset($this->entries[$txid]);
        $this->totalBytes -= $entry['size'];
        foreach ($entry['tx']->getInputs() as $input) {
            unset($this->spentBy[$input->getOutPoint()->key()]);
        }
    }

            /** Evict lowest-fee-rate entries until the byte cap holds. */
    private function evictOverCapacity(): void
    {
        while ($this->totalBytes > $this->maxBytes && \count($this->entries) > 0) {
            $worstTxid = null;
            $worstFeeLane = 0; // fee * worstSize for cross-multiplication
            $worstSize = 1;
            foreach ($this->entries as $txid => $entry) {
                if ($worstTxid === null) {
                    $worstTxid = $txid;
                    $worstFeeLane = $entry['fee'];
                    $worstSize = $entry['size'];
                    continue;
                }
                // entry.fee/entry.size < worst.fee/worst.size ?
                if ($entry['fee'] * $worstSize < $worstFeeLane * $entry['size']
                    || ($entry['fee'] * $worstSize === $worstFeeLane * $entry['size'] && $entry['size'] > $worstSize)
                ) {
                    $worstTxid = $txid;
                    $worstFeeLane = $entry['fee'];
                    $worstSize = $entry['size'];
                }
            }
            // $worstTxid is always set here: entries is non-empty
            // (while condition) and foreach runs at least once.
            $this->remove($worstTxid);
        }
    }
}
