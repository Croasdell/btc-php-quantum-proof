<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

class Network
{
    public const MAINNET = 'mainnet';
    public const TESTNET = 'testnet';

    private string $id;
    private int $addressVersion;
    private string $name;

    public function __construct(string $id, int $addressVersion, string $name)
    {
        $this->id = $id;
        $this->addressVersion = $addressVersion;
        $this->name = $name;
    }

    public function getId(): string { return $this->id; }
    public function getAddressVersion(): int { return $this->addressVersion; }
    public function getName(): string { return $this->name; }

    /** Mainnet with PQ address version 0x00 */
    public static function mainnet(): self
    {
        return new self(self::MAINNET, 0x00, 'Mainnet');
    }

    /** Testnet with PQ address version 0x6f */
    public static function testnet(): self
    {
        return new self(self::TESTNET, 0x6f, 'Testnet');
    }
}