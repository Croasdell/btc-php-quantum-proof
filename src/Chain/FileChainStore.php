<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Serializer\BlockSerializer;

/**
 * JSON-file fallback store (used when pdo_sqlite is unavailable).
 * Whole chain is rewritten on each change — fine for a local node.
 */
final class FileChainStore implements ChainStore
{
    /** @var array<int, array{hash: string, block: string, undo: string}> */
    private array $rows = [];
    /** @var array<string, true> raw 32-byte hashes of invalid blocks */
    private array $invalidHashes = [];

    public function __construct(private readonly string $path)
    {
        $dir = \dirname($path);
        if (!\is_dir($dir)) {
            \mkdir($dir, 0700, true);
        }
        if (\is_file($path)) {
            $json = \file_get_contents($path);
            $data = $json === false ? null : \json_decode($json, true);
            if (\is_array($data)) {
                foreach ($data as $height => $row) {
                    $this->rows[(int)$height] = $row;
                }
            }
        }
        $invalidPath = $path . '.invalid';
        if (\is_file($invalidPath)) {
            $json = \file_get_contents($invalidPath);
            $list = $json === false ? null : \json_decode($json, true);
            if (\is_array($list)) {
                foreach ($list as $hex) {
                    // Skip anything that is not a 32-byte hex block hash, so a
                    // damaged or hand-edited file cannot raise warnings.
                    if (!\is_string($hex) || \preg_match('/^[0-9a-fA-F]{64}$/', $hex) !== 1) {
                        continue;
                    }
                    $this->invalidHashes[\hex2bin($hex)] = true;
                }
            }
        }
    }

    public function saveBlock(int $height, Block $block, UndoData $undo): void
    {
        $this->rows[$height] = [
            'hash' => $block->hashHex(),
            'block' => \base64_encode(BlockSerializer::serialize($block)),
            'undo' => \base64_encode($undo->toBytes()),
        ];
        $this->flush();
    }

    public function deleteBlock(int $height): void
    {
        unset($this->rows[$height]);
        $this->flush();
    }

    public function loadBlocks(): array
    {
        \ksort($this->rows);
        $blocks = [];
        foreach ($this->rows as $row) {
            $blocks[] = BlockSerializer::deserialize(\base64_decode($row['block']));
        }
        return $blocks;
    }

    public function loadUndo(int $height): ?UndoData
    {
        return isset($this->rows[$height])
            ? UndoData::fromBytes(\base64_decode($this->rows[$height]['undo']))
            : null;
    }

    public function count(): int
    {
        return \count($this->rows);
    }

    public function loadInvalidBlockHashes(): array
    {
        return \array_keys($this->invalidHashes);
    }

    public function saveInvalidBlockHash(string $hash): void
    {
        if (isset($this->invalidHashes[$hash])) {
            return;
        }
        $this->invalidHashes[$hash] = true;
        \file_put_contents(
            $this->path . '.invalid',
            \json_encode(\array_map('\bin2hex', \array_keys($this->invalidHashes))),
            \LOCK_EX
        );
    }

    private function flush(): void
    {
        \ksort($this->rows);
        \file_put_contents($this->path, \json_encode($this->rows), LOCK_EX);
    }
}
