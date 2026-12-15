<?php

declare(strict_types=1);

namespace BtcQuantumProof\Tests;

use BtcQuantumProof\Address\PQAddress;
use BtcQuantumProof\Chain\Network;
use BtcQuantumProof\Crypto\Hash;
use BtcQuantumProof\Crypto\OpenSSLSignatureProvider;
use BtcQuantumProof\Crypto\PublicKeyEncoding;
use BtcQuantumProof\Crypto\SignatureProvider;
use PHPUnit\Framework\TestCase;

class AddressTest extends TestCase
{
    private OpenSSLSignatureProvider $provider;

    protected function setUp(): void
    {
        $this->provider = new OpenSSLSignatureProvider();
    }

    public function testAddressFromPublicKey(): void
    {
        $keys = $this->provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        $address = PQAddress::fromPublicKeyRaw(PublicKeyEncoding::pemToRaw($keys['publicKey'], SignatureProvider::ALGO_ML_DSA_65), PQAddress::VERSION_MAINNET, Network::mainnet()->getId());

        $this->assertIsString($address->toString());
        $this->assertGreaterThan(20, strlen($address->toString()));
        $this->assertLessThanOrEqual(100, strlen($address->toString()));

        // Hash is exactly 32 bytes
        $this->assertEquals(32, strlen($address->getHash32()));
    }

    public function testAddressFromString(): void
    {
        $keys = $this->provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        $address = PQAddress::fromPublicKeyRaw(PublicKeyEncoding::pemToRaw($keys['publicKey'], SignatureProvider::ALGO_ML_DSA_65), PQAddress::VERSION_MAINNET, Network::mainnet()->getId());
        $string = $address->toString();

        $parsed = PQAddress::fromString($string, PQAddress::VERSION_MAINNET);

        $this->assertEquals($address->getHash32(), $parsed->getHash32());
        $this->assertEquals($address->toString(), $parsed->toString());
    }

    public function testAddressIsSameForSameKey(): void
    {
        $keys = $this->provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        $addr1 = PQAddress::fromPublicKeyRaw(PublicKeyEncoding::pemToRaw($keys['publicKey'], SignatureProvider::ALGO_ML_DSA_65), PQAddress::VERSION_MAINNET, Network::mainnet()->getId());
        $addr2 = PQAddress::fromPublicKeyRaw(PublicKeyEncoding::pemToRaw($keys['publicKey'], SignatureProvider::ALGO_ML_DSA_65), PQAddress::VERSION_MAINNET, Network::mainnet()->getId());

        $this->assertEquals($addr1->toString(), $addr2->toString());
    }

    public function testAddressDifferentForDifferentKeys(): void
    {
        $keys1 = $this->provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        $keys2 = $this->provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);

        $addr1 = PQAddress::fromPublicKeyRaw(PublicKeyEncoding::pemToRaw($keys1['publicKey'], SignatureProvider::ALGO_ML_DSA_65), PQAddress::VERSION_MAINNET, Network::mainnet()->getId());
        $addr2 = PQAddress::fromPublicKeyRaw(PublicKeyEncoding::pemToRaw($keys2['publicKey'], SignatureProvider::ALGO_ML_DSA_65), PQAddress::VERSION_MAINNET, Network::mainnet()->getId());

        $this->assertNotEquals($addr1->toString(), $addr2->toString());
    }

    public function testHashEqualsSHA256OfSHA3(): void
    {
        $pem = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA...\n-----END PUBLIC KEY-----\n";
        $expected = Hash::sha256(Hash::sha3_256($pem));

        // Hash::publicKeyHash must equal SHA-256(SHA3-256(publicKeyPem))
        $this->assertEquals($expected, Hash::publicKeyHash($pem));
    }

    public function testConstructorRejectsWrongHashLength(): void
    {
        $this->expectException(\RuntimeException::class);
        new PQAddress('short', PQAddress::VERSION_MAINNET);
    }

    public function testNetworkVersions(): void
    {
        $this->assertEquals(0x00, PQAddress::VERSION_MAINNET);
        $this->assertEquals(0x6f, PQAddress::VERSION_TESTNET);

        $this->assertEquals(Network::mainnet()->getAddressVersion(), 0x00);
        $this->assertEquals(Network::testnet()->getAddressVersion(), 0x6f);
    }
}