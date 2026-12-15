<?php

declare(strict_types=1);

namespace BtcQuantumProof\Serializer;

use InvalidArgumentException;
use RuntimeException;
use function chr;
use function ord;
use function pack;
use function unpack;

/**
 * Canonical Bitcoin-style variable-length integer encoding.
 *
 * Values < 0xFD are a single byte; larger values use a 0xFD/0xFE/0xFF
 * marker followed by a little-endian 16/32/64-bit integer. Lengths of
 * PQ public keys (~2.7 KB PEM) and signatures (3309 / 7856 bytes) need
 * the multi-byte forms, so this is used for every length prefix.
 */
final class Varint
{
    public static function encode(int $value): string
    {
        if ($value < 0) {
            throw new InvalidArgumentException('Varint cannot be negative');
        }
        if ($value < 0xFD) {
            return chr($value);
        }
        if ($value <= 0xFFFF) {
            return "\xFD" . pack('v', $value);
        }
        if ($value <= 0xFFFFFFFF) {
            return "\xFE" . pack('V', $value);
        }
        return "\xFF" . pack('P', $value);
    }

    /**
     * Decode one varint from $data starting at $offset (advanced past it).
     * Rejects non-canonical encodings (a value encoded in more bytes
     * than necessary), matching Bitcoin's "non-negative canonical" rule.
     */
    public static function decode(string $data, int &$offset): int
    {
        $len = \strlen($data);
        if ($offset >= $len) {
            throw new RuntimeException('Unexpected end of data reading varint');
        }
        $first = ord($data[$offset]);
        $offset++;

        if ($first < 0xFD) {
            return $first;
        }

        if ($first === 0xFD) {
            if ($offset + 2 > $len) {
                throw new RuntimeException('Truncated varint');
            }
            $value = unpack('v', substr($data, $offset, 2))[1];
            $offset += 2;
            if ($value < 0xFD) {
                throw new InvalidArgumentException('Non-canonical varint');
            }
            return $value;
        }

        if ($first === 0xFE) {
            if ($offset + 4 > $len) {
                throw new RuntimeException('Truncated varint');
            }
            $value = unpack('V', substr($data, $offset, 4))[1];
            $offset += 4;
            if ($value <= 0xFFFF) {
                throw new InvalidArgumentException('Non-canonical varint');
            }
            return $value;
        }

        if ($offset + 8 > $len) {
            throw new RuntimeException('Truncated varint');
        }
        $value = unpack('P', substr($data, $offset, 8))[1];
        $offset += 8;
        if ($value <= 0xFFFFFFFF) {
            throw new InvalidArgumentException('Non-canonical varint');
        }
        return $value;
    }
}
