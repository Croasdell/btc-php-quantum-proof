<?php

declare(strict_types=1);

namespace BtcQuantumProof\Crypto;

use InvalidArgumentException;
use RuntimeException;
use function chr;
use function ord;
use function strlen;
use function substr;

/**
 * Converts between PEM (SubjectPublicKeyInfo DER, base64) and the raw
 * public key bytes for our two signature algorithms.
 *
 * Storing the raw key (ML-DSA-65: 1952 bytes) instead of PEM (~2.7 KB)
 * saves roughly 750 bytes per witness input; the PEM is rebuilt only
 * when calling OpenSSL. SPKI structure:
 *
 *   SEQUENCE { SEQUENCE { OID algo }, BIT STRING (0x00 || rawKey) }
 *
 * Algorithm OIDs (NIST CSOR, id-ml-dsa / id-slh-dsa-sha2):
 *   ML-DSA-65        2.16.840.1.101.3.4.3.18
 *   SLH-DSA-SHA2-128s 2.16.840.1.101.3.4.3.20
 */
final class PublicKeyEncoding
{
    /** @var array<string, string> algorithm => OID content bytes (without tag/length) */
    private const OID_BYTES = [
        SignatureProvider::ALGO_ML_DSA_65 => "\x60\x86\x48\x01\x65\x03\x04\x03\x12",
        SignatureProvider::ALGO_SLH_DSA_SHA2_128S => "\x60\x86\x48\x01\x65\x03\x04\x03\x14",
    ];

    /** @var array<string, int> algorithm => raw public key length in bytes */
    private const RAW_LENGTHS = [
        SignatureProvider::ALGO_ML_DSA_65 => 1952,
        SignatureProvider::ALGO_SLH_DSA_SHA2_128S => 32,
    ];

    public static function rawLength(string $algorithm): int
    {
        return self::RAW_LENGTHS[$algorithm]
            ?? throw new InvalidArgumentException("Unknown algorithm: {$algorithm}");
    }

    /** PEM string -> raw public key bytes. */
    public static function pemToRaw(string $pem, string $algorithm): string
    {
        $expectedLength = self::rawLength($algorithm);
        $der = self::pemToDer($pem);
        $raw = self::extractBitStringKey($der);

        if (strlen($raw) !== $expectedLength) {
            throw new InvalidArgumentException(
                "Raw public key for {$algorithm} must be {$expectedLength} bytes, got " . strlen($raw)
            );
        }
        return $raw;
    }

    /** Raw public key bytes -> PEM string. */
    public static function rawToPem(string $raw, string $algorithm): string
    {
        $expectedLength = self::rawLength($algorithm);
        if (strlen($raw) !== $expectedLength) {
            throw new InvalidArgumentException(
                "Raw public key for {$algorithm} must be {$expectedLength} bytes, got " . strlen($raw)
            );
        }

        $oid = self::OID_BYTES[$algorithm]
            ?? throw new InvalidArgumentException("Unknown algorithm: {$algorithm}");
        $algorithmId = "\x30" . self::derLength(strlen($oid) + 2) . "\x06\x09" . $oid;
        $bitString = "\x03" . self::derLength(strlen($raw) + 1) . "\x00" . $raw;
        $der = "\x30" . self::derLength(strlen($algorithmId) + strlen($bitString)) . $algorithmId . $bitString;

        return "-----BEGIN PUBLIC KEY-----\n"
            . \chunk_split(\base64_encode($der), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }

    public static function pemToDer(string $pem): string
    {
        $body = \preg_replace('/-----.*-----|\s+/', '', $pem);
        if ($body === null || $body === '') {
            throw new InvalidArgumentException('Invalid PEM public key');
        }
        $der = \base64_decode($body, true);
        if ($der === false || $der === '') {
            throw new InvalidArgumentException('Invalid PEM public key encoding');
        }
        return $der;
    }

    /** DER length encoding (short and long form). */
    private static function derLength(int $length): string
    {
        if ($length < 0x80) {
            return chr($length);
        }
        $bytes = '';
        for ($n = $length; $n > 0; $n >>= 8) {
            $bytes = chr($n & 0xFF) . $bytes;
        }
        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    /**
     * Read one DER TLV at $offset.
     *
     * @return array{0: int, 1: int, 2: int} [tag, contentOffset, contentLength]
     */
    private static function readTlv(string $der, int $offset): array
    {
        $len = strlen($der);
        if ($offset + 2 > $len) {
            throw new RuntimeException('Truncated DER');
        }
        $tag = ord($der[$offset]);
        $firstLenByte = ord($der[$offset + 1]);
        $headerSize = 2;
        if ($firstLenByte < 0x80) {
            $contentLength = $firstLenByte;
        } else {
            $numBytes = $firstLenByte & 0x7F;
            if ($numBytes === 0 || $offset + 2 + $numBytes > $len) {
                throw new RuntimeException('Invalid DER length');
            }
            $contentLength = 0;
            for ($i = 0; $i < $numBytes; $i++) {
                $contentLength = ($contentLength << 8) | ord($der[$offset + 2 + $i]);
            }
            $headerSize += $numBytes;
        }
        if ($offset + $headerSize + $contentLength > $len) {
            throw new RuntimeException('Truncated DER content');
        }
        return [$tag, $offset + $headerSize, $contentLength];
    }

    /** Extract the BIT STRING payload (minus the unused-bits byte) from an SPKI DER. */
    private static function extractBitStringKey(string $der): string
    {
        [$tag, $contentOffset] = self::readTlv($der, 0);
        if ($tag !== 0x30) {
            throw new InvalidArgumentException('SPKI must start with a SEQUENCE');
        }
        // Skip the algorithm identifier SEQUENCE.
        [, $algContentOffset, $algContentLength] = self::readTlv($der, $contentOffset);
        $bitStringOffset = $algContentOffset + $algContentLength;
        [$bitTag, $bitContentOffset, $bitContentLength] = self::readTlv($der, $bitStringOffset);
        if ($bitTag !== 0x03 || $bitContentLength < 1) {
            throw new InvalidArgumentException('SPKI missing BIT STRING public key');
        }
        if (ord($der[$bitContentOffset]) !== 0) {
            throw new InvalidArgumentException('BIT STRING must have zero unused bits for a public key');
        }
        return substr($der, $bitContentOffset + 1, $bitContentLength - 1);
    }
}
