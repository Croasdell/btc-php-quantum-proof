<?php

declare(strict_types=1);

namespace BtcQuantumProof\Network;

/**
 * Block locators for headers-first sync (the same shape Bitcoin uses).
 *
 * A locator lists block hashes newest-first, stepping back one block at
 * a time for the first few entries and then doubling the step, so a
 * locator stays short (≤ ~11 + log2(height) entries) while still letting
 * the other side find the fork point even when the chains diverged long
 * ago. The genesis hash is always the last entry, so a locator always
 * intersects any chain that shares our genesis.
 */
final class BlockLocator
{
    /**
     * Build a locator from block hashes in ascending height order
     * (index 0 = genesis).
     *
     * @param list<string> $hashesAsc
     *
     * @return list<string> locator hashes, newest first
     */
    public static function build(array $hashesAsc): array
    {
        $count = \count($hashesAsc);
        if ($count === 0) {
            return [];
        }
        $locator = [];
        $step = 1;
        $index = $count - 1;
        while (true) {
            $locator[] = $hashesAsc[$index];
            if ($index === 0) {
                break;
            }
            $index = max(0, $index - $step);
            if (\count($locator) > 10) {
                $step *= 2;
            }
        }
        return $locator;
    }

    /**
     * Find the height of the first locator hash the other chain knows —
     * the fork point from which headers should be sent. Null when the
     * locator shares nothing with us (different genesis).
     *
     * @param list<string>          $locatorHashes
     * @param array<string, int>    $heightByHash
     */
    public static function findForkHeight(array $locatorHashes, array $heightByHash): ?int
    {
        foreach ($locatorHashes as $hash) {
            if (isset($heightByHash[$hash])) {
                return $heightByHash[$hash];
            }
        }
        return null;
    }
}
