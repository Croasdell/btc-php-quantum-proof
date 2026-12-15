<?php

declare(strict_types=1);

namespace BtcQuantumProof\Crypto;

/**
 * Interface for post-quantum signature providers.
 *
 * Implementations must produce signatures that are existentially unforgeable
 * under quantum chosen-message attacks (EU-qCMA). Default: ML-DSA-65 (FIPS 204).
 * Conservative option: SLH-DSA-SHA2-128s (FIPS 205, SPHINCS+).
 */
interface SignatureProvider
{
    public const ALGO_ML_DSA_65 = 'ML-DSA-65';
    public const ALGO_SLH_DSA_SHA2_128S = 'SLH-DSA-SHA2-128s';

    /**
     * Generate a fresh keypair for the given algorithm.
     *
     * @return array{publicKey: string, privateKey: string} PEM-encoded key material
     */
    public function generateKeyPair(string $algorithm): array;

    /**
     * Sign a message. The caller is responsible for including the chain/network
     * ID in $message so signatures cannot be replayed on another network.
     */
    public function sign(string $message, string $privateKeyPem, string $algorithm): string;

    /**
     * Verify a signature. Returns true only if the signature is valid for the
     * message and public key under the given algorithm.
     */
    public function verify(string $message, string $signature, string $publicKeyPem, string $algorithm): bool;

    /** Extract raw public key bytes from a PEM public key. */
    public function extractRawPublicKey(string $publicKeyPem, string $algorithm): string;

    /** Rebuild a PEM public key from raw public key bytes. */
    public function publicKeyPemFromRaw(string $rawPublicKey, string $algorithm): string;

    public function publicKeyLength(string $algorithm): int;
    public function privateKeyLength(string $algorithm): int;
    public function signatureLength(string $algorithm): int;
}