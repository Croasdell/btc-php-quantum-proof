<?php

declare(strict_types=1);

namespace BtcQuantumProof\Network;

use BtcQuantumProof\Chain\ChainParams;
use BtcQuantumProof\Crypto\Hash;
use InvalidArgumentException;
use function preg_match;
use function rtrim;
use function str_pad;
use function strlen;
use function substr;
use function unpack;

/**
 * Peer wire framing, modelled on Bitcoin's message format:
 *
 *   magic (4 bytes) | command (12 bytes, NUL-padded ASCII)
 *   | payload length (uint32 LE) | checksum (4 bytes)
 *   | payload
 *
 * The checksum is the first 4 bytes of the double SHA-256 of the
 * payload. The magic differs per network so a mainnet peer can never
 * accidentally talk to a testnet/regtest peer.
 *
 * Size limits are sized for post-quantum blocks: the maximum message
 * fits a full maximum-weight block (4,000,000 weight units, whose
 * serialized form is at most the 2,000,000-byte block size limit) plus
 * framing overhead, and nothing larger is ever accepted.
 */
final class WireProtocol
{
    public const PROTOCOL_VERSION = 1;

    public const COMMAND_SIZE = 12;
    public const HEADER_SIZE = 4 + self::COMMAND_SIZE + 4 + 4; // magic+command+length+checksum

    /**
     * Total on-wire size ceiling (framing + payload), in bytes.
     *
     * A serialized block (header + transactions, witnesses included)
     * can never exceed ChainParams::MAX_BLOCK_SIZE — BlockValidator
     * rejects anything larger — so that bound plus a small overhead
     * allowance covers the biggest legitimate message. (The weight
     * limit allows witness bytes at 1/4 rate, but the byte size itself
     * is what travels on the wire, and it is byte-capped.)
     */
    public const MAX_MESSAGE_SIZE = ChainParams::MAX_BLOCK_SIZE + 1024;

    /** Largest payload accepted inside one message, in bytes. */
    public const MAX_PAYLOAD_SIZE = self::MAX_MESSAGE_SIZE - self::HEADER_SIZE;

    /** @var array<string, string> network id => 4-byte magic */
    private const MAGICS = [
        'mainnet' => "\x51\x42\x50\x51", // "QBPQ"
        'testnet' => "\x51\x54\x50\x51", // "QTPQ"
        'regtest' => "\x51\x52\x50\x51", // "QRPQ"
    ];

    /** 4-byte network magic for a chain/network id. */
    public static function magicFor(string $networkId): string
    {
        return self::MAGICS[$networkId]
            ?? throw new InvalidArgumentException("Unknown network id '{$networkId}': no wire magic defined");
    }

    /** First 4 bytes of the double SHA-256 of $payload. */
    public static function checksum(string $payload): string
    {
        return substr(Hash::doubleSha256($payload), 0, 4);
    }

    /**
     * Frame one message.
     *
     * @throws InvalidArgumentException on an invalid command name
     * @throws ProtocolException        if the payload exceeds the size limit
     */
    public static function encode(string $networkId, string $command, string $payload): string
    {
        self::assertValidCommand($command);
        if (strlen($payload) > self::MAX_PAYLOAD_SIZE) {
            throw new ProtocolException(
                'Payload of ' . strlen($payload) . ' bytes exceeds maximum message payload '
                . self::MAX_PAYLOAD_SIZE . ' bytes'
            );
        }
        return self::magicFor($networkId)
            . str_pad($command, self::COMMAND_SIZE, "\x00")
            . pack('V', strlen($payload))
            . self::checksum($payload)
            . $payload;
    }

    /**
     * Try to decode one message from the front of $buffer.
     *
     * Returns null when $buffer does not yet hold a complete message
     * (caller should read more bytes and retry). Throws
     * ProtocolException on bad magic, an oversized length field, an
     * invalid command, or a checksum mismatch — all peer misbehaviour.
     *
     * @return array{command: string, payload: string, consumed: int}|null
     */
    public static function tryDecode(string $networkId, string $buffer): ?array
    {
        $magic = self::magicFor($networkId);
        $available = strlen($buffer);
        if ($available < self::HEADER_SIZE) {
            // Not even a header yet — but a wrong magic prefix can already
            // be rejected once 4 bytes are in.
            if ($available >= 4 && substr($buffer, 0, 4) !== $magic) {
                throw new ProtocolException('Bad network magic');
            }
            return null;
        }

        if (substr($buffer, 0, 4) !== $magic) {
            throw new ProtocolException('Bad network magic');
        }

        $command = rtrim(substr($buffer, 4, self::COMMAND_SIZE), "\x00");
        if (!self::isValidCommand($command)) {
            throw new ProtocolException("Invalid command name in message header");
        }

        $length = unpack('V', substr($buffer, 16, 4))[1];
        if ($length > self::MAX_PAYLOAD_SIZE) {
            throw new ProtocolException(
                "Message payload length {$length} exceeds maximum " . self::MAX_PAYLOAD_SIZE
            );
        }

        $total = self::HEADER_SIZE + $length;
        if ($available < $total) {
            return null; // incomplete payload — wait for more bytes
        }

        $payload = substr($buffer, self::HEADER_SIZE, $length);
        $expectedChecksum = substr($buffer, 20, 4);
        if (!hash_equals(self::checksum($payload), $expectedChecksum)) {
            throw new ProtocolException('Checksum mismatch');
        }

        return ['command' => $command, 'payload' => $payload, 'consumed' => $total];
    }

    /**
     * Decode a buffer holding exactly one complete message.
     *
     * @return array{command: string, payload: string}
     *
     * @throws ProtocolException on any framing violation or trailing bytes
     */
    public static function decode(string $networkId, string $bytes): array
    {
        $decoded = self::tryDecode($networkId, $bytes);
        if ($decoded === null) {
            throw new ProtocolException('Incomplete message');
        }
        if ($decoded['consumed'] !== strlen($bytes)) {
            throw new ProtocolException('Trailing bytes after message');
        }
        return ['command' => $decoded['command'], 'payload' => $decoded['payload']];
    }

    /** Command names are short lowercase ASCII identifiers, Bitcoin-style. */
    private static function isValidCommand(string $command): bool
    {
        return $command !== ''
            && strlen($command) <= self::COMMAND_SIZE
            && preg_match('/^[a-z][a-z0-9]*$/', $command) === 1;
    }

    private static function assertValidCommand(string $command): void
    {
        if (!self::isValidCommand($command)) {
            throw new InvalidArgumentException("Invalid command name '{$command}'");
        }
    }
}
