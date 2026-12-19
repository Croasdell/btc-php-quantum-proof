<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

use BtcQuantumProof\Block\Block;

/**
 * Persistence for blocks and their undo records, keyed by height.
 * Implementations: SQLite (preferred) and a JSON file fallback.
 */
interface ChainStore
{
    public function saveBlock(int $height, Block $block, UndoData $undo): void;

    public function deleteBlock(int $height): void;

    /** @return Block[] all stored blocks in ascending height order */
    public function loadBlocks(): array;

    /**
     * Hashes of blocks previously marked invalid and persistently refused,
     * replayed into Blockchain on open so a restart does not re-accept them.
     *
     * @return string[] raw 32-byte block hashes
     */
    public function loadInvalidBlockHashes(): array;

    /** Remember a block hash as permanently invalid (survives restart). */
    public function saveInvalidBlockHash(string $hash): void;

    public function loadUndo(int $height): ?UndoData;

    public function count(): int;
}
