<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Block\BlockHeader;
use InvalidArgumentException;
use RuntimeException;
use function chr;
use function ord;
use function strcmp;
use function strlen;
use function str_repeat;
use function substr;

/**
 * Proof-of-work: SHA256d of the block header must be numerically
 * <= the target encoded by the compact `bits` field (Bitcoin scheme).
 *
 * Targets are handled as 32-byte big-endian strings. PHP has no GMP
 * here, so the retarget multiplication/division by small integers
 * (timespans) is done directly on byte arrays — sufficient because
 * retargeting only ever multiplies/divides by a 32-bit timespan.
 */
final class ProofOfWork
{
    /** Decode compact bits (uint32) to a 32-byte big-endian target. */
    public static function bitsToTarget(int $bits): string
    {
        $exponent = ($bits >> 24) & 0xFF;
        $mantissa = $bits & 0x007FFFFF;
        if (($bits & 0x00800000) !== 0) {
            throw new InvalidArgumentException('Compact target has sign bit set');
        }
        if ($mantissa === 0) {
            return str_repeat("\x00", 32);
        }

        // value = mantissa * 256^(exponent-3)
        if ($exponent > 3) {
            $bytes = self::intToBytes($mantissa) . str_repeat("\x00", $exponent - 3);
        } else {
            $shift = 8 * (3 - $exponent);
            $bytes = self::intToBytes($mantissa >> $shift);
        }

        if (strlen($bytes) > 32) {
            throw new InvalidArgumentException('Compact target exceeds 256 bits');
        }
        return str_pad($bytes, 32, "\x00", STR_PAD_LEFT);
    }

    /** Encode a 32-byte big-endian target to compact bits. */
    public static function targetToBits(string $target): int
    {
        $target = self::normalize32($target);

        $leadingZeros = 0;
        while ($leadingZeros < 32 && $target[$leadingZeros] === "\x00") {
            $leadingZeros++;
        }
        if ($leadingZeros === 32) {
            return 0;
        }
        $size = 32 - $leadingZeros;

        if ($size <= 3) {
            $mantissa = 0;
            for ($i = $leadingZeros; $i < 32; $i++) {
                $mantissa = ($mantissa << 8) | ord($target[$i]);
            }
            $mantissa <<= 8 * (3 - $size);
            $exponent = $size;
        } else {
            $mantissa = (ord($target[$leadingZeros]) << 16)
                | (ord($target[$leadingZeros + 1]) << 8)
                | ord($target[$leadingZeros + 2]);
            $exponent = $size;
        }

        // Keep the mantissa's sign bit clear, Bitcoin-style.
        if (($mantissa & 0x00800000) !== 0) {
            $mantissa >>= 8;
            $exponent++;
        }

        return ($exponent << 24) | $mantissa;
    }

    /** True iff the header hash meets the header's own difficulty target. */
    public static function isValid(BlockHeader $header): bool
    {
        return strcmp($header->hash(), self::bitsToTarget($header->getBits())) <= 0;
    }

    /**
     * Increment the nonce until the block satisfies its target.
     * Returns the mined block (header nonce updated). Regtest targets
     * succeed within a few tries; throws if $maxTries is exhausted.
     */
    public static function mine(Block $block, int $maxTries = 10_000_000): Block
    {
        $header = $block->getHeader();
        $target = self::bitsToTarget($header->getBits());
        for ($nonce = $header->getNonce(); $nonce < $maxTries; $nonce++) {
            $candidate = $header->withNonce($nonce);
            if (strcmp($candidate->hash(), $target) <= 0) {
                return new Block($candidate, $block->getTransactions());
            }
        }
        throw new RuntimeException("Mining failed: no nonce found within {$maxTries} tries");
    }

    /**
     * Difficulty required for the block at $height, given all previous
     * headers in ascending height order (index = height).
     *
     * Every `retargetInterval` blocks, the target is scaled by
     * actualTimespan/targetTimespan of the previous interval, clamped
     * to [targetTimespan/4, targetTimespan*4] and capped at powLimit.
     * At all other heights the previous block's bits carry over.
     *
     * @param BlockHeader[] $previousHeaders ascending, index == height
     */
    public static function nextRequiredBits(int $height, array $previousHeaders, ChainParams $params): int
    {
        if ($height === 0) {
            return $params->getGenesisBits();
        }
        if ($previousHeaders === []) {
            throw new InvalidArgumentException('No previous headers supplied for height > 0');
        }
        $prev = $previousHeaders[\count($previousHeaders) - 1];

        $interval = $params->getRetargetInterval();
        if ($height % $interval !== 0) {
            return $prev->getBits();
        }

        $firstIndex = $height - $interval;
        if (!isset($previousHeaders[$firstIndex])) {
            throw new InvalidArgumentException("Missing header at height {$firstIndex} for retarget");
        }
        // Full-interval measurement (N gaps for N blocks): start from the
        // block just before the interval. For the first interval that
        // block does not exist, so a virtual predecessor one first-gap
        // before genesis is assumed. (Bitcoin measures only N-1 gaps;
        // we fix that off-by-one for this new chain.)
        if ($firstIndex > 0) {
            $startTimestamp = $previousHeaders[$firstIndex - 1]->getTimestamp()
                ?? throw new InvalidArgumentException('Missing pre-interval header for retarget');
        } elseif (\count($previousHeaders) > 1) {
            $startTimestamp = $previousHeaders[0]->getTimestamp()
                - ($previousHeaders[1]->getTimestamp() - $previousHeaders[0]->getTimestamp());
        } else {
            $startTimestamp = $previousHeaders[0]->getTimestamp() - $params->getTargetSpacing();
        }

        $targetTimespan = $params->getTargetTimespan();
        $actualTimespan = $prev->getTimestamp() - $startTimestamp;
        $clamped = max((int)($targetTimespan / 4), min($targetTimespan * 4, $actualTimespan));

        $newTarget = self::divSmall(self::mulSmall(self::bitsToTarget($prev->getBits()), $clamped), $targetTimespan)[0];
        $powLimit = self::bitsToTarget($params->getPowLimitBits());
        if (strcmp(self::normalize32($newTarget), $powLimit) > 0) {
            $newTarget = $powLimit;
        }

        /** @var int $bits */
        $bits = self::targetToBits($newTarget);
        return $bits;
    }

    /** @return array{0: string, 1: int} [quotient big-endian bytes, remainder] */
    public static function divSmall(string $bytesBE, int $divisor): array
    {
        if ($divisor <= 0) {
            throw new InvalidArgumentException('Divisor must be positive');
        }
        $quotient = '';
        $remainder = 0;
        $len = strlen($bytesBE);
        for ($i = 0; $i < $len; $i++) {
            $current = $remainder * 256 + ord($bytesBE[$i]);
            $quotient .= chr(intdiv($current, $divisor));
            $remainder = $current % $divisor;
        }
        return [$quotient, $remainder];
    }

    /** Multiply big-endian bytes by a small (<= ~2^31) non-negative integer. */
    public static function mulSmall(string $bytesBE, int $multiplier): string
    {
        if ($multiplier < 0) {
            throw new InvalidArgumentException('Multiplier must not be negative');
        }
        $result = '';
        $carry = 0;
        for ($i = strlen($bytesBE) - 1; $i >= 0; $i--) {
            $acc = ord($bytesBE[$i]) * $multiplier + $carry;
            $result = chr($acc % 256) . $result;
            $carry = intdiv($acc, 256);
        }
        while ($carry > 0) {
            $result = chr($carry % 256) . $result;
            $carry = intdiv($carry, 256);
        }
        return $result;
    }

    private static function intToBytes(int $value): string
    {
        $bytes = '';
        for ($n = $value; $n > 0; $n >>= 8) {
            $bytes = chr($n & 0xFF) . $bytes;
        }
        return $bytes === '' ? "\x00" : $bytes;
    }

    /** Left-pad/trim a big-endian byte string to exactly 32 bytes (shorter loses leading zeros only). */
    private static function normalize32(string $bytes): string
    {
        $len = strlen($bytes);
        if ($len > 32) {
            // Keep the low 32 bytes; values above 256 bits are capped by callers.
            return substr($bytes, $len - 32);
        }
        return str_pad($bytes, 32, "\x00", STR_PAD_LEFT);
    }
}
