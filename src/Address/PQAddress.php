<?php

declare(strict_types=1);

namespace BtcQuantumProof\Address;

use BtcQuantumProof\Crypto\Base58;
use BtcQuantumProof\Crypto\Hash;
use RuntimeException;

/**
 * A post-quantum-resistant Bitcoin-style address.
 *
 * The address is derived from a fixed 32-byte hash of the PQ public key,
 * encoded with Base58Check.  The full public key and signature go into the
 * transaction input when spending; the address itself stays short.
 *
 * Address format: version byte (1) + 32-byte hash + 4-byte SHA256d checksum,
 * all Base58-encoded.
 */
class PQAddress
{
    /** Mainnet version byte for P2PKH-style PQ addresses */
    public const VERSION_MAINNET = 0x00;
    /** Testnet version byte for P2PKH-style PQ addresses */
    public const VERSION_TESTNET = 0x6f;

    private string $hash32;   // exactly 32 bytes
    private int $version;
    private string $networkId;

    public function __construct(string $hash32, int $version, string $networkId = 'mainnet')
    {
        if (strlen($hash32) !== 32) {
            throw new RuntimeException('PQ address hash must be exactly 32 bytes');
        }
        $this->hash32 = $hash32;
        $this->version = $version;
        $this->networkId = $networkId;
    }

    /**
     * Derive an address from raw PQ public key bytes.
     * Hash = SHA-256(SHA3-256(rawPublicKey)).
     */
    public static function fromPublicKeyRaw(string $rawPublicKey, int $version = self::VERSION_MAINNET, string $networkId = 'mainnet'): self
    {
        $hash = Hash::publicKeyHash($rawPublicKey);
        return new self($hash, $version, $networkId);
    }

    /** 32-byte hash payload */
    public function getHash32(): string
    {
        return $this->hash32;
    }

    /** Version byte (0x00 for mainnet, 0x6f for testnet) */
    public function getVersion(): int
    {
        return $this->version;
    }

    /** Chain/network identifier */
    public function getNetworkId(): string
    {
        return $this->networkId;
    }

    /** Full address string, Base58Check encoded */
    public function toString(): string
    {
        return Base58::encodeCheck($this->version, $this->hash32);
    }

    public function __toString(): string
    {
        return $this->toString();
    }

    /**
     * Parse a Base58Check address string and return a PQAddress instance.
     *
     * @throws \InvalidArgumentException if the address is malformed, has a wrong version byte, or a bad checksum
     */
    public static function fromString(string $address, int $expectedVersion = self::VERSION_MAINNET, string $networkId = 'mainnet'): self
    {
        $decoded = Base58::decodeCheck($address, $expectedVersion);
        return new self($decoded['data'], $decoded['version'], $networkId);
    }

    public function equals(self $other): bool
    {
        return $this->version === $other->version
            && hash_equals($this->hash32, $other->hash32)
            && $this->networkId === $other->networkId;
    }
}