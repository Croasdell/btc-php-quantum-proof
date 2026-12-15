<?php

declare(strict_types=1);

namespace BtcQuantumProof\Block;

use BtcQuantumProof\Crypto\Hash;
use BtcQuantumProof\Serializer\TransactionSerializer;
use BtcQuantumProof\Transaction\Transaction;
use function str_repeat;

/**
 * Binary merkle trees over 32-byte hashes (Bitcoin algorithm: pair
 * hashes are SHA256d(left||right); an odd last hash is duplicated).
 *
 * Two roots per block:
 *  - txid root: over transaction ids (base serialization hashes).
 *  - witness root: over full transaction hashes (including witnesses).
 *    Committed in the header so witnesses cannot be swapped inside a
 *    mined block — swapping a signature changes the full-tx hash and
 *    therefore the witness root, invalidating the proof-of-work.
 */
final class MerkleRoot
{
    /** @param string[] $hashes raw 32-byte hashes */
    public static function fromHashes(array $hashes): string
    {
        if ($hashes === []) {
            return str_repeat("\x00", 32);
        }
        $level = array_values($hashes);
        while (\count($level) > 1) {
            $next = [];
            $count = \count($level);
            for ($i = 0; $i < $count; $i += 2) {
                $left = $level[$i];
                $right = $level[$i + 1] ?? $left; // duplicate odd last hash
                $next[] = Hash::doubleSha256($left . $right);
            }
            $level = $next;
        }
        return $level[0];
    }

    /** @param Transaction[] $transactions */
    public static function txidRoot(array $transactions): string
    {
        return self::fromHashes(array_map(static fn (Transaction $tx) => $tx->txid(), $transactions));
    }

    /** @param Transaction[] $transactions */
    public static function witnessRoot(array $transactions): string
    {
        return self::fromHashes(array_map(
            static fn (Transaction $tx) => Hash::doubleSha256(TransactionSerializer::serialize($tx)),
            $transactions
        ));
    }
}
