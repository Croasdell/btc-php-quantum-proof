<?php

declare(strict_types=1);

namespace BtcQuantumProof\Network;

use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Serializer\BlockSerializer;
use function strlen;

/**
 * Bounded in-memory pool for blocks whose parent is not (yet) known —
 * e.g. header sync delivered a child before its parent, or a competing
 * branch arrived out of order.
 *
 * Orphans are NEVER persisted: nothing reaches the ChainStore until a
 * block has passed full validation through Blockchain. The pool is
 * capped by both count and total serialized bytes, evicting the oldest
 * entries first, so a hostile peer can at most churn a bounded slice of
 * memory. The sender is remembered so that an orphan which later turns
 * out to be invalid can be charged to the peer that sent it.
 */
final class OrphanPool
{
    /**
     * hash => entry, in insertion (FIFO) order.
     *
     * @var array<string, array{block: Block, source: ?PeerConnection, size: int}>
     */
    private array $entries = [];

    private int $totalBytes = 0;

    public function __construct(
        private readonly int $maxCount = 100,
        private readonly int $maxBytes = 16_000_000,
    ) {
        if ($maxCount < 1 || $maxBytes < 1) {
            throw new \InvalidArgumentException('Orphan pool limits must be positive');
        }
    }

    /**
     * Store a block (replacing any existing entry for its hash, which
     * refreshes its FIFO position). Evicts oldest entries until both
     * caps hold; a single block larger than the byte cap is itself
     * evicted — effectively refused — rather than stored.
     */
    public function add(Block $block, ?PeerConnection $source = null): void
    {
        $hash = $block->hash();
        $this->remove($hash);
        $size = strlen(BlockSerializer::serialize($block));
        $this->entries[$hash] = ['block' => $block, 'source' => $source, 'size' => $size];
        $this->totalBytes += $size;

        while ($this->entries !== [] && (\count($this->entries) > $this->maxCount || $this->totalBytes > $this->maxBytes)) {
            $oldest = array_key_first($this->entries);
            $this->totalBytes -= $this->entries[$oldest]['size'];
            unset($this->entries[$oldest]);
        }
    }

    public function has(string $hash): bool
    {
        return isset($this->entries[$hash]);
    }

    public function get(string $hash): ?Block
    {
        return $this->entries[$hash]['block'] ?? null;
    }

    /** The peer that sent this orphan, for charging later failures to it. */
    public function getSource(string $hash): ?PeerConnection
    {
        return $this->entries[$hash]['source'] ?? null;
    }

    /** Oldest stored child of $prevHash, if any. */
    public function findByParent(string $prevHash): ?Block
    {
        foreach ($this->entries as $entry) {
            if ($entry['block']->getHeader()->getPrevHash() === $prevHash) {
                return $entry['block'];
            }
        }
        return null;
    }

    public function remove(string $hash): void
    {
        if (isset($this->entries[$hash])) {
            $this->totalBytes -= $this->entries[$hash]['size'];
            unset($this->entries[$hash]);
        }
    }

    public function count(): int
    {
        return \count($this->entries);
    }

    public function totalBytes(): int
    {
        return $this->totalBytes;
    }
}
