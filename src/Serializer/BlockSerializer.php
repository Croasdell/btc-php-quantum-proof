<?php

declare(strict_types=1);

namespace BtcQuantumProof\Serializer;

use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Block\BlockHeader;
use BtcQuantumProof\Transaction\Transaction;
use RuntimeException;
use function strlen;
use function substr;
use function unpack;

/**
 * Block serialization:
 *   header(112) | varint(nTx) | full transactions...
 */
final class BlockSerializer
{
    public static function serializeHeader(BlockHeader $header): string
    {
        return $header->toBytes();
    }

    public static function deserializeHeader(string $bytes, int &$offset = 0): BlockHeader
    {
        if ($offset + BlockHeader::SERIALIZED_SIZE > strlen($bytes)) {
            throw new RuntimeException('Truncated block header');
        }
        $chunk = substr($bytes, $offset, BlockHeader::SERIALIZED_SIZE);
        $offset += BlockHeader::SERIALIZED_SIZE;

        $version = unpack('V', substr($chunk, 0, 4))[1];
        $prevHash = substr($chunk, 4, 32);
        $merkleRoot = substr($chunk, 36, 32);
        $witnessRoot = substr($chunk, 68, 32);
        $timestamp = unpack('V', substr($chunk, 100, 4))[1];
        $bits = unpack('V', substr($chunk, 104, 4))[1];
        $nonce = unpack('V', substr($chunk, 108, 4))[1];

        return new BlockHeader($version, $prevHash, $merkleRoot, $witnessRoot, $timestamp, $bits, $nonce);
    }

    public static function serialize(Block $block): string
    {
        $bytes = $block->getHeader()->toBytes();
        $bytes .= Varint::encode($block->getTransactionCount());
        foreach ($block->getTransactions() as $tx) {
            $bytes .= TransactionSerializer::serialize($tx);
        }
        return $bytes;
    }

    public static function deserialize(string $bytes): Block
    {
        $offset = 0;
        $header = self::deserializeHeader($bytes, $offset);
        $nTx = Varint::decode($bytes, $offset);
        $transactions = [];
        for ($i = 0; $i < $nTx; $i++) {
            $transactions[] = TransactionSerializer::deserializeFrom($bytes, $offset);
        }
        if ($offset !== strlen($bytes)) {
            throw new RuntimeException('Trailing bytes after block');
        }
        return new Block($header, $transactions);
    }

    // (kept for symmetry with TransactionSerializer)
    public static function baseSizeOf(Transaction $tx): int
    {
        return strlen(TransactionSerializer::serializeBase($tx));
    }
}
