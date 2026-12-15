<?php

declare(strict_types=1);

namespace BtcQuantumProof\Crypto;

use RuntimeException;

class Key
{
    private string $publicKeyPem;
    private string $publicKeyRaw;
    private ?string $privateKeyPem;
    private string $algorithm;
    private string $networkId;

    /**
     * @param string $publicKeyPem PEM-encoded public key
     * @param string $algorithm One of SignatureProvider::ALGO_*
     * @param string $networkId Chain/network ID (included in signed messages for replay protection)
     * @param string|null $privateKeyPem PEM-encoded private key, if available
     */
    public function __construct(
        string $publicKeyPem,
        string $algorithm,
        string $networkId = 'mainnet',
        ?string $privateKeyPem = null
    ) {
        $this->publicKeyPem = $publicKeyPem;
        $this->publicKeyRaw = PublicKeyEncoding::pemToRaw($publicKeyPem, $algorithm);
        $this->algorithm = $algorithm;
        $this->networkId = $networkId;
        $this->privateKeyPem = $privateKeyPem;
    }

    public function getPublicKeyPem(): string
    {
        return $this->publicKeyPem;
    }

    /** Raw public key bytes (ML-DSA-65: 1952 bytes; SLH-DSA-128s: 32 bytes). */
    public function getPublicKeyRaw(): string
    {
        return $this->publicKeyRaw;
    }

    public function getPrivateKeyPem(): ?string
    {
        return $this->privateKeyPem;
    }

    public function getAlgorithm(): string
    {
        return $this->algorithm;
    }

    public function getNetworkId(): string
    {
        return $this->networkId;
    }

    public function hasPrivateKey(): bool
    {
        return $this->privateKeyPem !== null;
    }

    /**
     * Hash of the public key (fixed 32-byte address payload).
     * Address = Base58Check(version || hash), where hash = SHA-256(SHA3-256(rawPublicKey)).
     */
    public function publicKeyHash(): string
    {
        return Hash::publicKeyHash($this->publicKeyRaw);
    }

    /**
     * Sign a message. The network ID is prepended to the message before signing,
     * so signatures cannot be replayed on another network.
     */
    public function sign(string $message, SignatureProvider $provider): string
    {
        if (!$this->hasPrivateKey()) {
            throw new RuntimeException('No private key available for signing');
        }
        $signedMessage = $this->networkId . "\x00" . $message;
        return $provider->sign($signedMessage, $this->privateKeyPem, $this->algorithm);
    }

    /**
     * Verify a signature. Reconstructs the message with the network ID prepended.
     */
    public static function verify(
        string $message,
        string $signature,
        string $publicKeyPem,
        string $algorithm,
        string $networkId,
        SignatureProvider $provider
    ): bool {
        $signedMessage = $networkId . "\x00" . $message;
        return $provider->verify($signedMessage, $signature, $publicKeyPem, $algorithm);
    }

    public function serialize(): string
    {
        return json_encode([
            'publicKey' => $this->publicKeyPem,
            'privateKey' => $this->privateKeyPem,
            'algorithm' => $this->algorithm,
            'networkId' => $this->networkId,
        ]);
    }

    /**
     * @return self
     */
    public static function deserialize(string $data): self
    {
        $obj = json_decode($data, true);
        if (!is_array($obj)) {
            throw new RuntimeException('Invalid key serialization');
        }
        return new self(
            $obj['publicKey'],
            $obj['algorithm'],
            $obj['networkId'] ?? 'mainnet',
            $obj['privateKey'] ?? null
        );
    }
}