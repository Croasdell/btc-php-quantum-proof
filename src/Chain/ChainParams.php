<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

use BtcQuantumProof\Address\PQAddress;
use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Crypto\Hash;
use BtcQuantumProof\Transaction\Output;
use InvalidArgumentException;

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
    /**
     * Coin ticker (placeholder name — kept in this one constant so the
     * coin can be renamed by changing a single value).
     */
    public const COIN_TICKER = 'QBTC';

    public const MAX_BLOCK_SIZE = 2_000_000;
    public const MAX_BLOCK_WEIGHT = 4_000_000;
    public const MAX_FUTURE_BLOCK_TIME = 7200; // seconds (2 hours)
    public const MEDIAN_TIME_SPAN = 11;

    /** Smallest units per coin. */
    public const COIN = 100_000_000;
    /** Money-cap: no output or input/output sum may exceed this (21M coins). */
    public const MAX_MONEY = 21_000_000 * self::COIN;
    /** Bitcoin-like default emission schedule (Ian may change these). */
    public const DEFAULT_SUBSIDY = 50 * self::COIN;
    public const DEFAULT_HALVING_INTERVAL = 210_000;
    public const DEFAULT_COINBASE_MATURITY = 100;

    private readonly int $genesisBits;

    public function __construct(
        private readonly string $networkId,
        private readonly int $powLimitBits,
        private readonly int $targetSpacing,
        private readonly int $retargetInterval,
        private readonly int $maxBlockSize = self::MAX_BLOCK_SIZE,
        private readonly int $maxBlockWeight = self::MAX_BLOCK_WEIGHT,
        int $genesisBits = 0,
        private readonly int $coinbaseReward = self::DEFAULT_SUBSIDY,
        private readonly int $halvingInterval = self::DEFAULT_HALVING_INTERVAL,
        private readonly int $coinbaseMaturity = self::DEFAULT_COINBASE_MATURITY,
        private readonly int $genesisTimestamp = 1_700_000_000,
        private readonly int $defaultPort = 0,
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
    public function getHalvingInterval(): int { return $this->halvingInterval; }
    public function getCoinbaseMaturity(): int { return $this->coinbaseMaturity; }
    public function getGenesisTimestamp(): int { return $this->genesisTimestamp; }
    /** Default P2P listen port for this network (0 = none set). */
    public function getDefaultPort(): int { return $this->defaultPort; }

    /** Address version byte used on this network (regtest reuses mainnet's). */
    public function getAddressVersion(): int
    {
        return $this->networkId === 'testnet' ? PQAddress::VERSION_TESTNET : PQAddress::VERSION_MAINNET;
    }

    /**
     * The (identical-on-every-node) genesis coinbase output for this
     * network: the normal height-0 subsidy, locked to
     * SHA256d("BQP-GENESIS-V1-<network>"). Nobody knows a public key
     * whose hash is that value, so the genesis subsidy is unspendable
     * — there is no premine anyone can ever move.
     */
    public function genesisOutput(): Output
    {
        return new Output(
            $this->subsidyAtHeight(0),
            Hash::doubleSha256('BQP-GENESIS-V1-' . $this->networkId),
            $this->getAddressVersion(),
        );
    }

    /** The mined genesis block for this network (deterministic). */
    public function genesisBlock(): Block
    {
        $block = Block::create(
            str_repeat("\x00", 32),
            [Block::coinbaseTx($this->genesisOutput(), 0)],
            $this->genesisTimestamp,
            $this->genesisBits,
        );
        return ProofOfWork::mine($block);
    }

    /**
     * Block subsidy at $height under the halving schedule:
     * starts at the initial subsidy and halves (integer shift) every
     * halvingInterval blocks, reaching zero after 63 halvings worth.
     * With the defaults this mirrors Bitcoin: 50 coins, halving every
     * 210,000 blocks, total supply approaching but not exceeding 21M.
     */
    public function subsidyAtHeight(int $height): int
    {
        if ($height < 0) {
            throw new \InvalidArgumentException('Height cannot be negative');
        }
        $halvings = intdiv($height, $this->halvingInterval);
        if ($halvings >= 63) {
            return 0;
        }
        return $this->coinbaseReward >> $halvings;
    }

    /** Total coins ever issued under this schedule (approaches MAX_MONEY with defaults). */
    public function maxSupply(): int
    {
        $total = 0;
        for ($halvings = 0; $halvings < 63; $halvings++) {
            $subsidy = $this->coinbaseReward >> $halvings;
            if ($subsidy === 0) {
                break;
            }
            $total += $this->halvingInterval * $subsidy;
        }
        return $total;
    }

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
            $this->halvingInterval,
            $this->coinbaseMaturity,
            $this->genesisTimestamp,
            $this->defaultPort,
        );
    }

    /** Return a copy with a different coinbase maturity (used by tests). */
    public function withCoinbaseMaturity(int $maturity): self
    {
        return new self(
            $this->networkId,
            $this->powLimitBits,
            $this->targetSpacing,
            $this->retargetInterval,
            $this->maxBlockSize,
            $this->maxBlockWeight,
            $this->genesisBits,
            $this->coinbaseReward,
            $this->halvingInterval,
            $maturity,
            $this->genesisTimestamp,
            $this->defaultPort,
        );
    }

    /** Return a copy with a different subsidy/halving schedule (used by tests). */
    public function withSubsidy(int $subsidy, int $halvingInterval): self
    {
        return new self(
            $this->networkId,
            $this->powLimitBits,
            $this->targetSpacing,
            $this->retargetInterval,
            $this->maxBlockSize,
            $this->maxBlockWeight,
            $this->genesisBits,
            $subsidy,
            $halvingInterval,
            $this->coinbaseMaturity,
            $this->genesisTimestamp,
            $this->defaultPort,
        );
    }

    /**
     * Mainnet: NOT LAUNCHED. Params/difficulty/genesis here are
     * placeholders to be deliberately re-tuned (and the genesis block
     * pre-mined with a fast miner) before any real launch.
     */
    public static function mainnet(): self
    {
        return new self(
            'mainnet',
            0x1D00FFFF,
            600,
            2016,
            genesisTimestamp: 1_700_000_000,
            defaultPort: 28741,
        );
    }

    /**
     * Testnet: its own magic, ports and genesis block. Difficulty
     * starts ~512 tries/block so the PHP nonce miner can keep up on
     * a home server; retargeting clamps ×4/÷4 every 2,016 blocks.
     * Still placeholder tuning for a pre-launch network.
     */
    public static function testnet(): self
    {
        return new self(
            'testnet',
            0x1F7FFFFF,
            600,
            2016,
            genesisTimestamp: 1_710_000_000,
            defaultPort: 28742,
        );
    }

    /** Regtest: trivial difficulty (mines in ~1 try) and a short retarget interval. */
    public static function regtest(): self
    {
        return new self(
            'regtest',
            0x207FFFFF,
            600,
            16,
            genesisTimestamp: 1_720_000_000,
            defaultPort: 28743,
        );
    }

    /** Params for a network id ('mainnet'|'testnet'|'regtest'). */
    public static function forNetwork(string $networkId): self
    {
        return match ($networkId) {
            'mainnet' => self::mainnet(),
            'testnet' => self::testnet(),
            'regtest' => self::regtest(),
            default => throw new InvalidArgumentException("Unknown network '{$networkId}' (expected mainnet, testnet or regtest)"),
        };
    }
}
