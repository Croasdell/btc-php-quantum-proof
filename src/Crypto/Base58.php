<?php

declare(strict_types=1);

namespace BtcQuantumProof\Crypto;

use InvalidArgumentException;
use function chr;
use function hash;
use function hash_equals;
use function ord;
use function strlen;
use function strpos;
use function substr;
use function str_repeat;
use function unpack;

class Base58
{
    private const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

    /**
     * Standard Base58 encode: treat the input as a big-endian big integer
     * held in an array of bytes, repeatedly divide by 58.
     */
    public static function encode(string $data): string
    {
        if ($data === '') {
            return '';
        }

        $leadingZeros = 0;
        $len = strlen($data);
        while ($leadingZeros < $len && $data[$leadingZeros] === "\x00") {
            $leadingZeros++;
        }

        // Work on a mutable copy of the byte values.
        $bytes = array_values(unpack('C*', $data));
        $digits = '';

        $start = $leadingZeros;
        while ($start < $len) {
            $remainder = 0;
            for ($i = $start; $i < $len; $i++) {
                $acc = $remainder * 256 + $bytes[$i];
                $bytes[$i] = intdiv($acc, 58);
                $remainder = $acc % 58;
            }
            $digits = self::ALPHABET[$remainder] . $digits;
            while ($start < $len && $bytes[$start] === 0) {
                $start++;
            }
        }

        return str_repeat('1', $leadingZeros) . $digits;
    }

    /**
     * Standard Base58 decode: build a big-endian byte array by
     * repeatedly multiplying by 58 and adding the digit value.
     */
    public static function decode(string $encoded): string
    {
        if ($encoded === '') {
            return '';
        }

        $leadingOnes = 0;
        $len = strlen($encoded);
        while ($leadingOnes < $len && $encoded[$leadingOnes] === '1') {
            $leadingOnes++;
        }

        $bytes = [];
        for ($i = 0; $i < $len; $i++) {
            $value = strpos(self::ALPHABET, $encoded[$i]);
            if ($value === false) {
                throw new InvalidArgumentException('Invalid base58 character');
            }
            $carry = $value;
            for ($j = count($bytes) - 1; $j >= 0; $j--) {
                $acc = $carry + 58 * $bytes[$j];
                $bytes[$j] = $acc % 256;
                $carry = intdiv($acc, 256);
            }
            while ($carry > 0) {
                array_unshift($bytes, $carry % 256);
                $carry = intdiv($carry, 256);
            }
        }

        $result = str_repeat("\x00", $leadingOnes);
        foreach ($bytes as $b) {
            $result .= chr($b);
        }
        return $result;
    }

    public static function encodeCheck(int $version, string $data): string
    {
        $payload = chr($version) . $data;
        $checksum = substr(self::doubleSha256($payload), 0, 4);
        return self::encode($payload . $checksum);
    }

    /** @return array{version: int, data: string} */
    public static function decodeCheck(string $encoded, int $expectedVersion): array
    {
        $decoded = self::decode($encoded);
        if (strlen($decoded) < 5) {
            throw new InvalidArgumentException('Address too short');
        }
        $version = ord($decoded[0]);
        if ($version !== $expectedVersion) {
            throw new InvalidArgumentException('Wrong network version');
        }
        $data = substr($decoded, 1, strlen($decoded) - 5);
        $checksum = substr($decoded, -4);
        $payload = chr($version) . $data;
        $expected = substr(self::doubleSha256($payload), 0, 4);
        if (!hash_equals($checksum, $expected)) {
            throw new InvalidArgumentException('Bad checksum');
        }
        return ['version' => $version, 'data' => $data];
    }

    private static function doubleSha256(string $data): string
    {
        return hash('sha256', hash('sha256', $data, true), true);
    }
}
