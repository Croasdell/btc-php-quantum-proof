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

    /** Persistent store for a data directory: the daemon and demos use this. */
    public static function open(string $dataDir, string $networkId = 'regtest'): ChainStore
    {
        $ext = \extension_loaded('pdo_sqlite') ? 'sqlite3' : 'json';
        return self::create($dataDir . '/chain.' . $ext);
    }

    public static function inMemory(): ChainStore
    {
        return new InMemoryChainStore();
    }
}
