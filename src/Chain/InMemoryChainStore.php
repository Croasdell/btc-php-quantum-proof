<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

use BtcQuantumProof\Block\Block;

final class InMemoryChainStore implements ChainStore
{
    /** @var array<int, Block> */
    private array $blocks = [];
    /** @var array<int, UndoData> */
    private array $undos = [];
    /** @var array<string, true> raw 32-byte hashes of invalid blocks */
    private array $invalidHashes = [];

    public function saveBlock(int $height, Block $block, UndoData $undo): void
    {
        $this->blocks[$height] = $block;
        $this->undos[$height] = $undo;
    }

    public function deleteBlock(int $height): void
    {
        unset($this->blocks[$height], $this->undos[$height]);
    }

    public function loadBlocks(): array
    {
        \ksort($this->blocks);
        return array_values($this->blocks);
    }

    public function loadUndo(int $height): ?UndoData
    {
        return $this->undos[$height] ?? null;
    }

    public function count(): int
    {
        return \count($this->blocks);
    }

    public function loadInvalidBlockHashes(): array
    {
        return \array_keys($this->invalidHashes);
    }

    public function saveInvalidBlockHash(string $hash): void
    {
        $this->invalidHashes[$hash] = true;
    }
}
