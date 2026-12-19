<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Serializer\BlockSerializer;
use PDO;
use RuntimeException;

/**
 * SQLite-backed chain store (PDO). Blocks and undo records are stored
 * as serialized blobs keyed by height:
 *
 *   blocks(height INTEGER PRIMARY KEY, hash TEXT, data BLOB)
 *   undo(height INTEGER PRIMARY KEY, data BLOB)
 *
 * The UTXO set is rebuilt on load by replaying blocks (which also
 * revalidates signatures), so a restart is safe even if the process
 * died mid-write: each block+undo pair is written in one transaction.
 */
final class SqliteChainStore implements ChainStore
{
    private PDO $pdo;

    public function __construct(string $path)
    {
        if (!\extension_loaded('pdo_sqlite')) {
            throw new RuntimeException('pdo_sqlite extension is not available');
        }
        $dir = \dirname($path);
        if (!\is_dir($dir)) {
            \mkdir($dir, 0700, true);
        }
        $this->pdo = new PDO('sqlite:' . $path);
        $this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $this->pdo->exec('PRAGMA journal_mode=WAL');
        $this->pdo->exec('CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, hash TEXT NOT NULL UNIQUE, data BLOB NOT NULL)');
        $this->pdo->exec('CREATE TABLE IF NOT EXISTS undo (height INTEGER PRIMARY KEY, data BLOB NOT NULL)');
        $this->pdo->exec('CREATE TABLE IF NOT EXISTS invalid_blocks (hash TEXT PRIMARY KEY)');
    }

    public function saveBlock(int $height, Block $block, UndoData $undo): void
    {
        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare('INSERT OR REPLACE INTO blocks (height, hash, data) VALUES (:h, :hash, :data)');
            $stmt->execute([
                ':h' => $height,
                ':hash' => $block->hashHex(),
                ':data' => BlockSerializer::serialize($block),
            ]);
            $stmt = $this->pdo->prepare('INSERT OR REPLACE INTO undo (height, data) VALUES (:h, :data)');
            $stmt->execute([':h' => $height, ':data' => $undo->toBytes()]);
            $this->pdo->commit();
        } catch (\Throwable $e) {
            $this->pdo->rollBack();
            throw $e;
        }
    }

    public function deleteBlock(int $height): void
    {
        $stmt = $this->pdo->prepare('DELETE FROM blocks WHERE height = :h');
        $stmt->execute([':h' => $height]);
        $stmt = $this->pdo->prepare('DELETE FROM undo WHERE height = :h');
        $stmt->execute([':h' => $height]);
    }

    public function loadBlocks(): array
    {
        $stmt = $this->pdo->query('SELECT data FROM blocks ORDER BY height ASC');
        $blocks = [];
        while (($row = $stmt->fetch(PDO::FETCH_ASSOC)) !== false) {
            $blocks[] = BlockSerializer::deserialize((string)$row['data']);
        }
        return $blocks;
    }

    public function loadUndo(int $height): ?UndoData
    {
        $stmt = $this->pdo->prepare('SELECT data FROM undo WHERE height = :h');
        $stmt->execute([':h' => $height]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $row === false ? null : UndoData::fromBytes((string)$row['data']);
    }

    public function count(): int
    {
        return (int)$this->pdo->query('SELECT COUNT(*) FROM blocks')->fetchColumn();
    }

    public function loadInvalidBlockHashes(): array
    {
        $rows = $this->pdo->query('SELECT hash FROM invalid_blocks')->fetchAll(PDO::FETCH_COLUMN);
        $hashes = [];
        foreach ($rows as $hex) {
            $hashes[] = \hex2bin((string)$hex);
        }
        return $hashes;
    }

    public function saveInvalidBlockHash(string $hash): void
    {
        $stmt = $this->pdo->prepare('INSERT OR IGNORE INTO invalid_blocks (hash) VALUES (:hash)');
        $stmt->execute([':hash' => \bin2hex($hash)]);
    }
}
