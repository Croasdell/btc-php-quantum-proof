<?php

declare(strict_types=1);

namespace BtcQuantumProof\Block;

use BtcQuantumProof\Crypto\Hash;
use InvalidArgumentException;
use function bin2hex;
use function chr;
use function pack;
use function strlen;

/**
 * Block header (112 bytes serialized):
 *
 *   version(4 LE) | prevHash(32) | merkleRoot(32) | witnessRoot(32) |
 *   timestamp(4 LE) | bits(4 LE) | nonce(4 LE)
 *
 * The witness root commits the header to every transaction's full
 * serialized form (including witnesses), so nobody can swap or alter
 * signatures/public keys inside a mined block without invalidating
 * the proof-of-work. (Bitcoin commits witnesses indirectly via the
 * coinbase; we commit them directly in the header.)
 */
final class BlockHeader
{
    public const SERIALIZED_SIZE = 112;

    public function __construct(
        private readonly int $version,
        private readonly string $prevHash,
        private readonly string $merkleRoot,
        private readonly string $witnessRoot,
        private readonly int $timestamp,
        private readonly int $bits,
        private readonly int $nonce = 0,
    ) {
        foreach (['prevHash' => $this->prevHash, 'merkleRoot' => $this->merkleRoot, 'witnessRoot' => $this->witnessRoot] as $name => $value) {
            if (strlen($value) !== 32) {
                throw new InvalidArgumentException("{$name} must be exactly 32 bytes");
            }
        }
        foreach (['version' => $this->version, 'timestamp' => $this->timestamp, 'bits' => $this->bits, 'nonce' => $this->nonce] as $name => $value) {
            if ($value < 0 || $value > 0xFFFFFFFF) {
                throw new InvalidArgumentException("{$name} out of uint32 range");
            }
        }
    }

    public function getVersion(): int { return $this->version; }
    public function getPrevHash(): string { return $this->prevHash; }
    public function getMerkleRoot(): string { return $this->merkleRoot; }
    public function getWitnessRoot(): string { return $this->witnessRoot; }
    public function getTimestamp(): int { return $this->timestamp; }
    public function getBits(): int { return $this->bits; }
    public function getNonce(): int { return $this->nonce; }

    public function toBytes(): string
    {
        return pack('V', $this->version)
            . $this->prevHash
            . $this->merkleRoot
            . $this->witnessRoot
            . pack('V', $this->timestamp)
            . pack('V', $this->bits)
            . pack('V', $this->nonce);
    }

    /** Raw 32-byte block hash: SHA256d of the header (internal byte order). */
    public function hash(): string
    {
        return Hash::doubleSha256($this->toBytes());
    }

    public function hashHex(): string
    {
        return bin2hex($this->hash());
    }

    public function withNonce(int $nonce): self
    {
        return new self($this->version, $this->prevHash, $this->merkleRoot, $this->witnessRoot, $this->timestamp, $this->bits, $nonce);
    }

    public function withMerkleRoot(string $merkleRoot): self
    {
        return new self($this->version, $this->prevHash, $merkleRoot, $this->witnessRoot, $this->timestamp, $this->bits, $this->nonce);
    }

    public function withWitnessRoot(string $witnessRoot): self
    {
        return new self($this->version, $this->prevHash, $this->merkleRoot, $witnessRoot, $this->timestamp, $this->bits, $this->nonce);
    }

    public function withTimestamp(int $timestamp): self
    {
        return new self($this->version, $this->prevHash, $this->merkleRoot, $this->witnessRoot, $timestamp, $this->bits, $this->nonce);
    }

    public function withBits(int $bits): self
    {
        return new self($this->version, $this->prevHash, $this->merkleRoot, $this->witnessRoot, $this->timestamp, $bits, $this->nonce);
    }
}
