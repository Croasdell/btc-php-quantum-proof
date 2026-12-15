<?php

declare(strict_types=1);

namespace BtcQuantumProof\Crypto;

use function bin2hex;
use function hash;
use function hash_equals;
use function hex2bin;

class Hash
{
    public static function sha256(string $data): string
    {
        return hash('sha256', $data, true);
    }

    public static function sha3_256(string $data): string
    {
        return hash('sha3-256', $data, true);
    }

    public static function doubleSha256(string $data): string
    {
        return self::sha256(self::sha256($data));
    }

    public static function sha256dHex(string $data): string
    {
        return bin2hex(self::doubleSha256($data));
    }

    /**
     * Hash a public key PEM blob to a fixed 32-byte address payload.
     * Uses SHA-256(SHA3-256(publicKeyPem)).
     */
    public static function publicKeyHash(string $publicKeyPem): string
    {
        return self::sha256(self::sha3_256($publicKeyPem));
    }
}