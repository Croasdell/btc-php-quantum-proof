<?php

declare(strict_types=1);

namespace BtcQuantumProof\Network;

use BtcQuantumProof\Serializer\Varint;
use function strlen;
use function substr;

/**
 * The `version` handshake payload:
 *
 *   protocol version (uint32 LE)
 *   chain id         (varint length + bytes, e.g. "regtest")
 *   best height      (uint64 LE)
 *   nonce            (8 random bytes — equal nonces mean we connected
 *                     to ourselves, so the connection is dropped)
 *   user agent       (varint length + bytes)
 */
final class VersionMessage
{
    public const USER_AGENT = '/QBTC-Node:0.1.0/';
    public const NONCE_SIZE = 8;
    public const MAX_CHAIN_ID_SIZE = 64;
    public const MAX_USER_AGENT_SIZE = 256;

    /** Serialize a version payload (see class docblock for the format). */
    public static function encode(
        int $protocolVersion,
        string $chainId,
        int $bestHeight,
        string $nonce,
        string $userAgent = self::USER_AGENT,
    ): string {
        if (strlen($nonce) !== self::NONCE_SIZE) {
            throw new ProtocolException('Version nonce must be exactly ' . self::NONCE_SIZE . ' bytes');
        }
        if ($chainId === '' || strlen($chainId) > self::MAX_CHAIN_ID_SIZE) {
            throw new ProtocolException('Version chain id out of range');
        }
        if ($bestHeight < 0) {
            throw new ProtocolException('Version best height cannot be negative');
        }
        return pack('V', $protocolVersion)
            . Varint::encode(strlen($chainId)) . $chainId
            . pack('P', $bestHeight)
            . $nonce
            . Varint::encode(strlen($userAgent)) . $userAgent;
    }

    /**
     * @return array{
     *     protocolVersion: int,
     *     chainId: string,
     *     bestHeight: int,
     *     nonce: string,
     *     userAgent: string
     * }
     *
     * @throws ProtocolException on truncated, oversized, or trailing data
     */
    public static function decode(string $payload): array
    {
        $offset = 0;
        $total = strlen($payload);
        $need = static function (int $bytes) use (&$offset, $total): void {
            if ($offset + $bytes > $total) {
                throw new ProtocolException('Truncated version payload');
            }
        };

        $need(4);
        $protocolVersion = unpack('V', substr($payload, $offset, 4))[1];
        $offset += 4;

        try {
            $chainIdLength = Varint::decode($payload, $offset);
        } catch (\Throwable $e) {
            throw new ProtocolException('Invalid chain id length in version payload: ' . $e->getMessage());
        }
        if ($chainIdLength <= 0 || $chainIdLength > self::MAX_CHAIN_ID_SIZE) {
            throw new ProtocolException("Version chain id length {$chainIdLength} out of range");
        }
        $need($chainIdLength);
        $chainId = substr($payload, $offset, $chainIdLength);
        $offset += $chainIdLength;

        $need(8);
        $bestHeight = unpack('P', substr($payload, $offset, 8))[1];
        $offset += 8;

        $need(self::NONCE_SIZE);
        $nonce = substr($payload, $offset, self::NONCE_SIZE);
        $offset += self::NONCE_SIZE;

        try {
            $userAgentLength = Varint::decode($payload, $offset);
        } catch (\Throwable $e) {
            throw new ProtocolException('Invalid user agent length in version payload: ' . $e->getMessage());
        }
        if ($userAgentLength > self::MAX_USER_AGENT_SIZE) {
            throw new ProtocolException("Version user agent length {$userAgentLength} out of range");
        }
        $need($userAgentLength);
        $userAgent = substr($payload, $offset, $userAgentLength);
        $offset += $userAgentLength;

        if ($offset !== $total) {
            throw new ProtocolException('Trailing bytes in version payload');
        }

        return [
            'protocolVersion' => $protocolVersion,
            'chainId' => $chainId,
            'bestHeight' => $bestHeight,
            'nonce' => $nonce,
            'userAgent' => $userAgent,
        ];
    }

    /**
     * Reject a peer whose version payload cannot be talking to us:
     * different chain, incompatible protocol, or our own nonce echoed
     * back (self-connection).
     *
     * @param array{protocolVersion: int, chainId: string, bestHeight: int, nonce: string, userAgent: string} $peer
     *
     * @throws ProtocolException
     */
    public static function assertCompatible(array $peer, string $ownNetworkId, string $ownNonce): void
    {
        if ($peer['chainId'] !== $ownNetworkId) {
            throw new ProtocolException(
                "Peer is on chain '{$peer['chainId']}', we are on '{$ownNetworkId}'"
            );
        }
        if ($peer['protocolVersion'] !== WireProtocol::PROTOCOL_VERSION) {
            throw new ProtocolException(
                "Peer protocol version {$peer['protocolVersion']} is incompatible with "
                . WireProtocol::PROTOCOL_VERSION
            );
        }
        if (hash_equals($peer['nonce'], $ownNonce)) {
            throw new ProtocolException('Connected to ourselves (matching version nonce)');
        }
    }
}
