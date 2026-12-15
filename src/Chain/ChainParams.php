<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

/**
 * Consensus parameters for a chain/network.
 *
 * Block size/weight limits are sized for post-quantum signatures, which
 * are far larger than ECDSA: one ML-DSA-65 spend carries a 3309-byte
 * signature plus a 1952-byte raw public key (~5.3 KB of witness data),
 * and an SLH-DSA-128s spend carries a 7856-byte signature.
 *
 *  - MAX_BLOCK_SIZE   = 2,000,000 bytes of fully serialized block.
 *    Holds roughly 370 ML-DSA-65 inputs (or ~250 SLH-DSA inputs).
 *  - MAX_BLOCK_WEIGHT = 4,000,000 weight units, where
 *        weight = 3 * (base bytes) + (total bytes)
 *    i.e. witness bytes are counted at 1/4 the rate of base bytes
 *    (a 25% discount relative to a flat size count, SegWit-style).
 *    Counting only transaction bytes; the 112-byte header is excluded.
 */
final class ChainParams
{
    public const MAX_BLOCK_SIZE = 2_000_000;
    public const MAX_BLOCK_WEIGHT = 4_000_000;
    public const MAX_FUTURE_BLOCK_TIME = 7200; // seconds (2 hours)
    public const MEDIAN_TIME_SPAN = 11;

    private readonly int $genesisBits;

    public function __construct(
        private readonly string $networkId,
        private readonly int $powLimitBits,
        private readonly int $targetSpacing,
        private readonly int $retargetInterval,
        private readonly int $maxBlockSize = self::MAX_BLOCK_SIZE,
        private readonly int $maxBlockWeight = self::MAX_BLOCK_WEIGHT,
        int $genesisBits = 0,
        private readonly int $coinbaseReward = 50 * 100_000_000, // 50 coins (smallest units)
    ) {
        // 0 means: genesis uses the easiest allowed difficulty.
        $this->genesisBits = $genesisBits !== 0 ? $genesisBits : $this->powLimitBits;
    }

    public function getNetworkId(): string { return $this->networkId; }
    public function getPowLimitBits(): int { return $this->powLimitBits; }
    public function getTargetSpacing(): int { return $this->targetSpacing; }
    public function getRetargetInterval(): int { return $this->retargetInterval; }
    public function getMaxBlockSize(): int { return $this->maxBlockSize; }
    public function getMaxBlockWeight(): int { return $this->maxBlockWeight; }
    public function getGenesisBits(): int { return $this->genesisBits; }
    public function getCoinbaseReward(): int { return $this->coinbaseReward; }

    public function getTargetTimespan(): int
    {
        return $this->targetSpacing * $this->retargetInterval;
    }

    /** Return a copy with different size/weight limits (used by tests). */
    public function withLimits(int $maxBlockSize, int $maxBlockWeight): self
    {
        return new self(
            $this->networkId,
            $this->powLimitBits,
            $this->targetSpacing,
            $this->retargetInterval,
            $maxBlockSize,
            $maxBlockWeight,
            $this->genesisBits,
            $this->coinbaseReward,
        );
    }

    public static function mainnet(): self
    {
        return new self('mainnet', 0x1D00FFFF, 600, 2016);
    }

    public static function testnet(): self
    {
        return new self('testnet', 0x1D00FFFF, 600, 2016);
    }

    /** Regtest: trivial difficulty (mines in ~1 try) and a short retarget interval. */
    public static function regtest(): self
    {
        return new self('regtest', 0x207FFFFF, 600, 16);
    }
}
