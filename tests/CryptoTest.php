<?php

declare(strict_types=1);

namespace BtcQuantumProof\Tests;

use BtcQuantumProof\Crypto\Hash;
use BtcQuantumProof\Crypto\Key;
use BtcQuantumProof\Crypto\OpenSSLSignatureProvider;
use BtcQuantumProof\Crypto\SignatureProvider;
use PHPUnit\Framework\TestCase;

class CryptoTest extends TestCase
{
    private OpenSSLSignatureProvider $provider;

    protected function setUp(): void
    {
        $this->provider = new OpenSSLSignatureProvider();
    }

    public function testGenerateKeyPairMLDSA65(): void
    {
        $keys = $this->provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);

        $this->assertArrayHasKey('publicKey', $keys);
        $this->assertArrayHasKey('privateKey', $keys);
        $this->assertIsString($keys['publicKey']);
        $this->assertIsString($keys['privateKey']);
        $this->assertStringContainsString('-----BEGIN PUBLIC KEY-----', $keys['publicKey']);
        $this->assertStringContainsString('-----BEGIN PRIVATE KEY-----', $keys['privateKey']);
    }

    public function testGenerateKeyPairSLHDSA(): void
    {
        $keys = $this->provider->generateKeyPair(SignatureProvider::ALGO_SLH_DSA_SHA2_128S);

        $this->assertArrayHasKey('publicKey', $keys);
        $this->assertArrayHasKey('privateKey', $keys);
        $this->assertIsString($keys['publicKey']);
        $this->assertIsString($keys['privateKey']);
        $this->assertStringContainsString('-----BEGIN PUBLIC KEY-----', $keys['publicKey']);
        $this->assertStringContainsString('-----BEGIN PRIVATE KEY-----', $keys['privateKey']);
    }

    public function testSignVerifyMLDSA65(): void
    {
        $keys = $this->provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        $message = 'test message for quantum-resistant signing';

        $signature = $this->provider->sign($message, $keys['privateKey'], SignatureProvider::ALGO_ML_DSA_65);

        $this->assertIsString($signature);
        $this->assertGreaterThan(3000, strlen($signature)); // ML-DSA-65 sig ~3309 bytes

        $valid = $this->provider->verify($message, $signature, $keys['publicKey'], SignatureProvider::ALGO_ML_DSA_65);
        $this->assertTrue($valid, 'Signature should verify');

        // Wrong message should fail
        $invalid = $this->provider->verify('different message', $signature, $keys['publicKey'], SignatureProvider::ALGO_ML_DSA_65);
        $this->assertFalse($invalid, 'Wrong message should not verify');

        // Wrong key should fail
        $keys2 = $this->provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        $invalid2 = $this->provider->verify($message, $signature, $keys2['publicKey'], SignatureProvider::ALGO_ML_DSA_65);
        $this->assertFalse($invalid2, 'Wrong key should not verify');
    }

    public function testSignVerifySLHDSA(): void
    {
        $keys = $this->provider->generateKeyPair(SignatureProvider::ALGO_SLH_DSA_SHA2_128S);
        $message = 'test message for SLH-DSA';

        $signature = $this->provider->sign($message, $keys['privateKey'], SignatureProvider::ALGO_SLH_DSA_SHA2_128S);

        $this->assertIsString($signature);
        $this->assertGreaterThan(7000, strlen($signature)); // SLH-DSA-128s sig ~7856 bytes

        $valid = $this->provider->verify($message, $signature, $keys['publicKey'], SignatureProvider::ALGO_SLH_DSA_SHA2_128S);
        $this->assertTrue($valid, 'SLH-DSA signature should verify');

        // Wrong message should fail
        $invalid = $this->provider->verify('different message', $signature, $keys['publicKey'], SignatureProvider::ALGO_SLH_DSA_SHA2_128S);
        $this->assertFalse($invalid, 'Wrong message should not verify');
    }

    public function testKeyClassWrapAndSignVerify(): void
    {
        $keys = $this->provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        $key = new Key(
            $keys['publicKey'],
            SignatureProvider::ALGO_ML_DSA_65,
            'mainnet',
            $keys['privateKey']
        );

        $this->assertEquals(SignatureProvider::ALGO_ML_DSA_65, $key->getAlgorithm());
        $this->assertEquals('mainnet', $key->getNetworkId());
        $this->assertTrue($key->hasPrivateKey());

        $message = 'transaction data';
        $signature = $key->sign($message, $this->provider);

        $this->assertTrue(Key::verify($message, $signature, $keys['publicKey'], SignatureProvider::ALGO_ML_DSA_65, 'mainnet', $this->provider));

        // Network ID mismatch should fail
        $this->assertFalse(Key::verify($message, $signature, $keys['publicKey'], SignatureProvider::ALGO_ML_DSA_65, 'testnet', $this->provider));
    }

    public function testKeySerialization(): void
    {
        $keys = $this->provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        $key = new Key(
            $keys['publicKey'],
            SignatureProvider::ALGO_ML_DSA_65,
            'mainnet',
            $keys['privateKey']
        );

        $serialized = $key->serialize();
        $restored = Key::deserialize($serialized);

        $this->assertEquals($key->getPublicKeyPem(), $restored->getPublicKeyPem());
        $this->assertEquals($key->getPrivateKeyPem(), $restored->getPrivateKeyPem());
        $this->assertEquals($key->getAlgorithm(), $restored->getAlgorithm());
        $this->assertEquals($key->getNetworkId(), $restored->getNetworkId());
    }

    public function testPublicKeyHashLength(): void
    {
        $keys = $this->provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        $key = new Key($keys['publicKey'], SignatureProvider::ALGO_ML_DSA_65);

        $hash = $key->publicKeyHash();
        $this->assertEquals(32, strlen($hash), 'Public key hash must be exactly 32 bytes');
    }

    public function testHashSHA256SHA3(): void
    {
        $data = 'test data';
        $sha256 = Hash::sha256($data);
        $sha3 = Hash::sha3_256($data);

        $this->assertEquals(32, strlen($sha256));
        $this->assertEquals(32, strlen($sha3));
        $this->assertNotEquals($sha256, $sha3);
    }
}