<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Block\BlockHeader;
use BtcQuantumProof\Block\InvalidBlockException;
use BtcQuantumProof\Block\MerkleRoot;
use BtcQuantumProof\Serializer\BlockSerializer;
use BtcQuantumProof\Serializer\TransactionSerializer;
use Closure;
use function count;
use function hash_equals;
use function sort;
use function time;

/**
 * Validates blocks against consensus rules for this chain.
 *
 * Checks, in order:
 *  1. at least one transaction, first is coinbase, no other coinbase;
 *  2. no duplicate txids (Bitcoin CVE-2012-2459: a duplicated last
 *     transaction could otherwise be used to forge merkle roots —
 *     we simply reject any block containing duplicate txids);
 *  3. serialized size and weight limits (witness bytes discounted);
 *  4. txid merkle root and witness merkle root committed in the header;
 *  5. timestamp not more than MAX_FUTURE_BLOCK_TIME ahead of the
 *     validator's clock, and strictly later than the median of the
 *     previous MEDIAN_TIME_SPAN block timestamps;
 *  6. difficulty bits equal the retarget rule's requirement;
 *  7. proof-of-work meets the target.
 *
 * Throws InvalidBlockException with a reason on the first failure.
 */
final class BlockValidator
{
    /** @var Closure(): int */
    private Closure $clock;

    public function __construct(
        private readonly ChainParams $params,
        ?Closure $clock = null,
    ) {
        $this->clock = $clock ?? static fn (): int => time();
    }

    /** Fully serialized size in bytes (header + transactions). */
    public function serializedSize(Block $block): int
    {
        return \strlen(BlockSerializer::serialize($block));
    }

    /**
     * Weight = 3 * baseBytes + totalBytes over transaction bytes,
     * so witness bytes effectively count at 1/4 the base rate.
     */
    public function blockWeight(Block $block): int
    {
        $base = 0;
        $total = 0;
        foreach ($block->getTransactions() as $tx) {
            $base += \strlen(TransactionSerializer::serializeBase($tx));
            $total += \strlen(TransactionSerializer::serialize($tx));
        }
        return 3 * $base + $total;
    }

    /**
     * @param BlockHeader[] $previousHeaders ascending by height (index == height);
     *                                       empty for the genesis block (height 0)
     *
     * @throws InvalidBlockException
     */
    public function validate(Block $block, array $previousHeaders = [], int $height = 0): void
    {
        $header = $block->getHeader();
        $transactions = $block->getTransactions();

        // 1. Coinbase placement.
        if (count($transactions) === 0) {
            throw new InvalidBlockException('Block contains no transactions');
        }
        if (!Block::isCoinbaseTx($transactions[0])) {
            throw new InvalidBlockException('First transaction is not a coinbase');
        }
        if ($transactions[0]->getOutputCount() !== 1) {
            throw new InvalidBlockException('Coinbase must have exactly one output');
        }
        // BIP34-style height commitment: keeps every coinbase txid unique
        // even when miner, amount and lock are identical across blocks.
        if ($transactions[0]->getInput(0)->getSequence() !== $height) {
            throw new InvalidBlockException(
                "Coinbase input does not commit to block height {$height}"
            );
        }
        for ($i = 1; $i < count($transactions); $i++) {
            if (Block::isCoinbaseTx($transactions[$i])) {
                throw new InvalidBlockException('Block contains a second coinbase transaction');
            }
        }

        // 2. Duplicate txids (CVE-2012-2459 guard).
        $seen = [];
        foreach ($transactions as $tx) {
            $txid = $tx->txid();
            if (isset($seen[$txid])) {
                throw new InvalidBlockException('Duplicate transaction id in block');
            }
            $seen[$txid] = true;
        }

        // 3. Size / weight limits.
        $size = $this->serializedSize($block);
        if ($size > $this->params->getMaxBlockSize()) {
            throw new InvalidBlockException(
                "Block size {$size} exceeds maximum block size {$this->params->getMaxBlockSize()}"
            );
        }
        $weight = $this->blockWeight($block);
        if ($weight > $this->params->getMaxBlockWeight()) {
            throw new InvalidBlockException(
                "Block weight {$weight} exceeds maximum block weight {$this->params->getMaxBlockWeight()}"
            );
        }

        // 4. Merkle commitments in the header.
        if (!hash_equals(MerkleRoot::txidRoot($transactions), $header->getMerkleRoot())) {
            throw new InvalidBlockException('Merkle root mismatch');
        }
        if (!hash_equals(MerkleRoot::witnessRoot($transactions), $header->getWitnessRoot())) {
            throw new InvalidBlockException('Witness merkle root mismatch');
        }

        // 5. Timestamp rules.
        $now = ($this->clock)();
        if ($header->getTimestamp() > $now + $this->params::MAX_FUTURE_BLOCK_TIME) {
            throw new InvalidBlockException('Block timestamp too far in the future');
        }
        if ($previousHeaders !== []) {
            $median = self::medianTimestamp($previousHeaders);
            if ($header->getTimestamp() <= $median) {
                throw new InvalidBlockException('Block timestamp not later than median of previous blocks');
            }
        }

        // 6. Difficulty.
        $requiredBits = $height === 0
            ? $this->params->getGenesisBits()
            : ProofOfWork::nextRequiredBits($height, $previousHeaders, $this->params);
        if ($header->getBits() !== $requiredBits) {
            throw new InvalidBlockException(
                \sprintf('Unexpected difficulty bits 0x%08X (expected 0x%08X)', $header->getBits(), $requiredBits)
            );
        }

        // 7. Proof-of-work.
        if (!ProofOfWork::isValid($header)) {
            throw new InvalidBlockException('Proof of work does not meet target');
        }
    }

    /**
     * Median of the timestamps of the last MEDIAN_TIME_SPAN headers.
     *
     * @param BlockHeader[] $previousHeaders ascending
     */
    public static function medianTimestamp(array $previousHeaders): int
    {
        $recent = \array_slice($previousHeaders, -ChainParams::MEDIAN_TIME_SPAN);
        $timestamps = array_map(static fn (BlockHeader $h) => $h->getTimestamp(), $recent);
        sort($timestamps);
        return $timestamps[intdiv(\count($timestamps), 2)];
    }
}
