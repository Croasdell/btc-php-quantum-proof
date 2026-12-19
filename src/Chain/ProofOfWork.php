<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Block\BlockHeader;
use InvalidArgumentException;
use RuntimeException;
use function chr;
use function ltrim;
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
     * Search a strided nonce range for a valid header: tries
     * $startNonce, $startNonce+$stride, ... for up to $rounds values
     * (stopping at the uint32 nonce ceiling). Returns the solved
     * block, or null when this slice found nothing.
     *
     * This is the unit of work for out-of-process mining workers
     * (see bin/node.php --mine-worker): each worker owns one stride
     * (e.g. worker i of n tries nonces i, i+n, i+2n, ...), so the
     * node process itself never blocks on hashing.
     */
    public static function tryMineRange(Block $block, int $startNonce, int $stride, int $rounds): ?Block
    {
        if ($startNonce < 0 || $stride < 1 || $rounds < 1) {
            throw new InvalidArgumentException('Invalid mining range parameters');
        }
        $header = $block->getHeader();
        $target = self::bitsToTarget($header->getBits());
        for ($k = 0; $k < $rounds; $k++) {
            $nonce = $startNonce + $k * $stride;
            if ($nonce > 0xFFFFFFFF) {
                break;
            }
            $candidate = $header->withNonce($nonce);
            if (strcmp($candidate->hash(), $target) <= 0) {
                return new Block($candidate, $block->getTransactions());
            }
        }
        return null;
    }

    /**
     * Search an endless strided nonce range, advancing chunk by chunk
     * until a solution is found: $startNonce, $startNonce+$stride, ...
     * The start nonce MUST advance by $chunkRounds*$stride after each
     * chunk — retrying the same chunk would loop forever whenever the
     * first chunk happens to contain no solution (found live in the
     * M7 smoke test: workers rehashed the same 2,000 nonces at a
     * retarget boundary where the expected search exceeded the chunk).
     *
     * On reaching the uint32 nonce ceiling the search wraps back to
     * the start of this worker's residue class and rescans (in
     * practice the template is stale long before then). Returns null
     * only if $shouldContinue reports false (e.g. the parent node
     * process has gone away).
     *
     * @param null|\Closure(): bool $shouldContinue checked before each chunk
     */
    public static function mineStrided(Block $block, int $startNonce, int $stride, int $chunkRounds = 2000, ?\Closure $shouldContinue = null): ?Block
    {
        if ($startNonce < 0 || $startNonce > 0xFFFFFFFF || $stride < 1 || $chunkRounds < 1) {
            throw new InvalidArgumentException('Invalid mining range parameters');
        }
        $firstNonce = $startNonce % $stride;
        while (true) {
            if ($shouldContinue !== null && !$shouldContinue()) {
                return null;
            }
            $found = self::tryMineRange($block, $startNonce, $stride, $chunkRounds);
            if ($found !== null) {
                return $found;
            }
            $startNonce += $chunkRounds * $stride;
            if ($startNonce > 0xFFFFFFFF) {
                $startNonce = $firstNonce;
            }
        }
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
            $startTimestamp = $previousHeaders[$firstIndex - 1]->getTimestamp();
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
        $trimmed = ltrim($newTarget, "\x00");
        if (strlen($trimmed) > 32) {
            // Exceeded 256 bits — clamp to powLimit before normalize32() can truncate the high byte.
            $newTarget = $powLimit;
        } else {
            $newTarget = self::normalize32($trimmed);
            if ($newTarget === str_repeat("\x00", 32)) {
                // Defensive floor: retargeting must never produce an unminable zero target.
                $newTarget = str_repeat("\x00", 31) . "\x01";
            } elseif (strcmp($newTarget, $powLimit) > 0) {
                $newTarget = $powLimit;
            }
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

    /**
     * Work represented by one header, as a decimal string (Bitcoin's
     * GetBlockWork: floor((2^256 - 1 - target) / (target + 1)) + 1).
     * Decimal strings are used for cumulative work so comparisons stay
     * exact for arbitrarily long chains without GMP/bcmath.
     */
    public static function blockWork(BlockHeader $header): string
    {
        $target = self::bitsToTarget($header->getBits());
        // Denominator (target + 1) and numerator (2^256 - 1 - target),
        // both widened to 33 bytes so target+1 cannot overflow.
        $denominator = self::addOne33(self::widen33($target));
        $numerator = self::widen33(self::subFromMax32($target));
        $quotient = self::divMod33($numerator, $denominator);
        return self::addWork(self::bytesToDecimal($quotient), '1');
    }

    /** Add two non-negative decimal strings. */
    public static function addWork(string $a, string $b): string
    {
        $i = \strlen($a) - 1;
        $j = \strlen($b) - 1;
        $carry = 0;
        $result = '';
        while ($i >= 0 || $j >= 0 || $carry > 0) {
            $sum = $carry
                + ($i >= 0 ? (int) $a[$i] : 0)
                + ($j >= 0 ? (int) $b[$j] : 0);
            $result = (string) ($sum % 10) . $result;
            $carry = intdiv($sum, 10);
            $i--;
            $j--;
        }
        return $result === '' ? '0' : $result;
    }

    /** Compare two non-negative decimal strings: -1, 0 or 1. */
    public static function compareWork(string $a, string $b): int
    {
        $a = ltrim($a, '0');
        $b = ltrim($b, '0');
        $a = $a === '' ? '0' : $a;
        $b = $b === '' ? '0' : $b;
        $byLength = \strlen($a) <=> \strlen($b);
        return $byLength !== 0 ? $byLength : (strcmp($a, $b) <=> 0);
    }

    /** Convert a big-endian byte string to a decimal string via divSmall. */
    private static function bytesToDecimal(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        if ($bytes === '') {
            return '0';
        }
        $digits = '';
        while ($bytes !== '' && $bytes !== "\x00") {
            [$bytes, $remainder] = self::divSmall($bytes, 10);
            $digits = (string) $remainder . $digits;
            $bytes = ltrim($bytes, "\x00");
        }
        return $digits === '' ? '0' : $digits;
    }

    private static function widen33(string $bytes32): string
    {
        return "\x00" . self::normalize32($bytes32);
    }

    /** (2^256 - 1) - $target32, as 32-byte big-endian. */
    private static function subFromMax32(string $target): string
    {
        // Bitwise NOT of each byte equals (2^256 - 1) - target for 32 bytes.
        return ~$target;
    }

    private static function addOne33(string $bytes33): string
    {
        $carry = 1;
        for ($i = 32; $i >= 0 && $carry > 0; $i--) {
            $sum = ord($bytes33[$i]) + $carry;
            $bytes33[$i] = chr($sum % 256);
            $carry = intdiv($sum, 256);
        }
        return $bytes33;
    }

    /**
     * Binary long division of 33-byte big-endian values; returns the
     * 33-byte quotient. 257 shift/subtract steps over byte arrays.
     */
    private static function divMod33(string $numerator, string $denominator): string
    {
        $quotient = str_repeat("\x00", 33);
        $remainder = str_repeat("\x00", 33);
        for ($bit = 256; $bit >= 0; $bit--) {
            // remainder = (remainder << 1) | next numerator bit
            $carry = self::getBit33($numerator, $bit);
            for ($i = 32; $i >= 0; $i--) {
                $byte = ord($remainder[$i]);
                $remainder[$i] = chr((($byte << 1) | $carry) & 0xFF);
                $carry = $byte >> 7;
            }
            if (strcmp($remainder, $denominator) >= 0) {
                $remainder = self::sub33($remainder, $denominator);
                $qByte = 32 - intdiv($bit, 8);
                $quotient[$qByte] = chr(ord($quotient[$qByte]) | (1 << ($bit % 8)));
            }
        }
        return $quotient;
    }

    /** $a - $b for 33-byte big-endian strings with $a >= $b. */
    private static function sub33(string $a, string $b): string
    {
        $result = $a;
        $borrow = 0;
        for ($i = 32; $i >= 0; $i--) {
            $diff = ord($a[$i]) - ord($b[$i]) - $borrow;
            if ($diff < 0) {
                $diff += 256;
                $borrow = 1;
            } else {
                $borrow = 0;
            }
            $result[$i] = chr($diff);
        }
        return $result;
    }

    private static function getBit33(string $bytes33, int $bit): int
    {
        $index = 32 - intdiv($bit, 8);
        return (ord($bytes33[$index]) >> ($bit % 8)) & 1;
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
