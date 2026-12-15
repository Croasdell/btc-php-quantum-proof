<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

final class ChainStoreFactory
{
    /** Persistent store at $path: SQLite when available, JSON file otherwise. */
    public static function create(string $path): ChainStore
    {
        if (\extension_loaded('pdo_sqlite')) {
            return new SqliteChainStore($path);
        }
        return new FileChainStore($path);
    }

    public static function inMemory(): ChainStore
    {
        return new InMemoryChainStore();
    }
}
