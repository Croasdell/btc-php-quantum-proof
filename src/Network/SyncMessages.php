<?php

declare(strict_types=1);

namespace BtcQuantumProof\Network;

use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Block\BlockHeader;
use BtcQuantumProof\Serializer\BlockSerializer;
use BtcQuantumProof\Serializer\Varint;
use InvalidArgumentException;
use RuntimeException;
use Throwable;
use function strlen;
use function substr;

/**
 * Payload codecs for the block-sync messages (M6b):
 *
 *  - getheaders: varint(nLocators) | locator hashes... | stop hash (32 B)
 *  - headers:    varint(nHeaders ≤ 2000) | 112-byte headers...
 *  - inv / getdata / notfound:
 *                varint(nEntries ≤ 1000) | (varint(type) | 32-byte hash)...
 *                types: 1 = block, 2 = transaction (transactions are
 *                relayed from M6c; the type exists now so the format
 *                does not change then)
 *  - block:      the serialized block, exactly as BlockSerializer writes it
 *
 * All decoding is strict: counts are capped before any allocation driven
 * by them, truncation and trailing bytes are rejected, and every failure
 * surfaces as a ProtocolException (peer misbehaviour) so callers can ban.
 */
final class SyncMessages
{
    public const TYPE_BLOCK = 1;
    public const TYPE_TX = 2;

    /** Headers per `headers` message (Bitcoin uses the same cap). */
    public const MAX_HEADERS_PER_MESSAGE = 2000;

    /** Entries per inv/getdata/notfound message. */
    public const MAX_ENTRIES_PER_MESSAGE = 1000;

    /** Hashes in a block locator. */
    public const MAX_LOCATOR_HASHES = 500;

    private const HASH_SIZE = 32;

    // ------------------------------------------------------------- getheaders

    /**
     * @param list<string> $locatorHashes newest first, each 32 bytes
     */
    public static function encodeGetHeaders(array $locatorHashes, string $stopHash): string
    {
        if (\count($locatorHashes) > self::MAX_LOCATOR_HASHES) {
            throw new InvalidArgumentException('Locator exceeds maximum hash count');
        }
        if (strlen($stopHash) !== self::HASH_SIZE) {
            throw new InvalidArgumentException('Stop hash must be 32 bytes');
        }
        $payload = Varint::encode(\count($locatorHashes));
        foreach ($locatorHashes as $hash) {
            if (strlen($hash) !== self::HASH_SIZE) {
                throw new InvalidArgumentException('Locator hash must be 32 bytes');
            }
            $payload .= $hash;
        }
        return $payload . $stopHash;
    }

    /**
     * @return array{locator: list<string>, stopHash: string}
     *
     * @throws ProtocolException on any malformation
     */
    public static function decodeGetHeaders(string $payload): array
    {
        $offset = 0;
        try {
            $count = Varint::decode($payload, $offset);
        } catch (Throwable $e) {
            throw new ProtocolException('Malformed getheaders: ' . $e->getMessage(), 0, $e);
        }
        if ($count > self::MAX_LOCATOR_HASHES) {
            throw new ProtocolException("getheaders locator of {$count} hashes exceeds maximum");
        }
        $expected = $offset + $count * self::HASH_SIZE + self::HASH_SIZE;
        if (\strlen($payload) !== $expected) {
            throw new ProtocolException('Malformed getheaders length');
        }
        $locator = [];
        for ($i = 0; $i < $count; $i++) {
            $locator[] = substr($payload, $offset, self::HASH_SIZE);
            $offset += self::HASH_SIZE;
        }
        return [
            'locator' => $locator,
            'stopHash' => substr($payload, $offset, self::HASH_SIZE),
        ];
    }

    // ---------------------------------------------------------------- headers

    /**
     * @param BlockHeader[] $headers
     *
     * @throws ProtocolException if there are more than the per-message cap
     */
    public static function encodeHeaders(array $headers): string
    {
        if (\count($headers) > self::MAX_HEADERS_PER_MESSAGE) {
            throw new ProtocolException(
                'Refusing to encode ' . \count($headers)
                . ' headers: per-message cap is ' . self::MAX_HEADERS_PER_MESSAGE
            );
        }
        $payload = Varint::encode(\count($headers));
        foreach ($headers as $header) {
            $payload .= $header->toBytes();
        }
        return $payload;
    }

    /**
     * @return BlockHeader[]
     *
     * @throws ProtocolException on any malformation, including > cap
     */
    public static function decodeHeaders(string $payload): array
    {
        $offset = 0;
        try {
            $count = Varint::decode($payload, $offset);
        } catch (Throwable $e) {
            throw new ProtocolException('Malformed headers: ' . $e->getMessage(), 0, $e);
        }
        if ($count > self::MAX_HEADERS_PER_MESSAGE) {
            throw new ProtocolException(
                "Headers message carries {$count} headers, cap is " . self::MAX_HEADERS_PER_MESSAGE
            );
        }
        if (\strlen($payload) !== $offset + $count * BlockHeader::SERIALIZED_SIZE) {
            throw new ProtocolException('Malformed headers length');
        }
        $headers = [];
        try {
            for ($i = 0; $i < $count; $i++) {
                $headers[] = BlockSerializer::deserializeHeader($payload, $offset);
            }
        } catch (Throwable $e) {
            throw new ProtocolException('Malformed header bytes: ' . $e->getMessage(), 0, $e);
        }
        return $headers;
    }

    // ----------------------------------------------------- inv/getdata/notfound

    /**
     * @param list<array{type: int, hash: string}> $entries
     *
     * @throws ProtocolException if there are more than the per-message cap
     */
    public static function encodeEntries(array $entries): string
    {
        if (\count($entries) > self::MAX_ENTRIES_PER_MESSAGE) {
            throw new ProtocolException(
                'Refusing to encode ' . \count($entries)
                . ' entries: per-message cap is ' . self::MAX_ENTRIES_PER_MESSAGE
            );
        }
        $payload = Varint::encode(\count($entries));
        foreach ($entries as $entry) {
            if (strlen($entry['hash']) !== self::HASH_SIZE) {
                throw new InvalidArgumentException('Entry hash must be 32 bytes');
            }
            $payload .= Varint::encode($entry['type']) . $entry['hash'];
        }
        return $payload;
    }

    /**
     * @return list<array{type: int, hash: string}>
     *
     * @throws ProtocolException on any malformation, including > cap
     */
    public static function decodeEntries(string $payload): array
    {
        $offset = 0;
        try {
            $count = Varint::decode($payload, $offset);
        } catch (Throwable $e) {
            throw new ProtocolException('Malformed inventory message: ' . $e->getMessage(), 0, $e);
        }
        if ($count > self::MAX_ENTRIES_PER_MESSAGE) {
            throw new ProtocolException(
                "Inventory message carries {$count} entries, cap is " . self::MAX_ENTRIES_PER_MESSAGE
            );
        }
        $entries = [];
        $length = \strlen($payload);
        try {
            for ($i = 0; $i < $count; $i++) {
                $type = Varint::decode($payload, $offset);
                if ($type !== self::TYPE_BLOCK && $type !== self::TYPE_TX) {
                    throw new ProtocolException("Unknown inventory entry type {$type}");
                }
                if ($offset + self::HASH_SIZE > $length) {
                    throw new ProtocolException('Truncated inventory entry hash');
                }
                $entries[] = ['type' => $type, 'hash' => substr($payload, $offset, self::HASH_SIZE)];
                $offset += self::HASH_SIZE;
            }
        } catch (ProtocolException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new ProtocolException('Malformed inventory message: ' . $e->getMessage(), 0, $e);
        }
        if ($offset !== $length) {
            throw new ProtocolException('Trailing bytes in inventory message');
        }
        return $entries;
    }

    // ------------------------------------------------------------------- block

    public static function encodeBlock(Block $block): string
    {
        return BlockSerializer::serialize($block);
    }

    /**
     * Parse a block payload. Throws RuntimeException (from the serializer)
     * on malformed bytes; callers treating this as peer input should map
     * that to peer misbehaviour, as Node does.
     */
    public static function decodeBlock(string $payload): Block
    {
        return BlockSerializer::deserialize($payload);
    }
}
