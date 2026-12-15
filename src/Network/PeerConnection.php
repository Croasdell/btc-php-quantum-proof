<?php

declare(strict_types=1);

namespace BtcQuantumProof\Network;

use LogicException;
use function microtime;
use function random_bytes;
use function stream_select;
use function stream_set_blocking;
use function stream_socket_client;
use function stream_socket_get_name;
use function strlen;
use function substr;

/**
 * One TCP connection to a peer, framed with WireProtocol.
 *
 * Sockets are non-blocking and pumped with stream_select. Nothing read
 * from the wire is trusted: framing/checksum/size errors raise
 * ProtocolException, and the handshake state machine rejects wrong
 * chains, incompatible protocol versions, unexpected commands, and
 * self-connections (matching version nonce).
 *
 * The handshake is deliberately pumpable — beginHandshake() sends our
 * version, pollHandshake() advances the state on whatever has arrived
 * and returns the peer's version info once verack has been exchanged
 * both ways. handshake() is the blocking convenience loop for talking
 * to a peer in another process.
 */
final class PeerConnection
{
    /** @var resource */
    private $stream;
    private string $buffer = '';
    private string $nonce;
    private bool $closed = false;
    private int $banScore = 0;

    private bool $begunHandshake = false;
    private ?float $handshakeDeadline = null;
    private bool $sentVerack = false;
    private bool $receivedVerack = false;
    private bool $handshakeComplete = false;
    /** @var array{protocolVersion: int, chainId: string, bestHeight: int, nonce: string, userAgent: string}|null */
    private ?array $peerInfo = null;

    /**
     * @param resource $stream connected, non-blocking socket stream
     */
    public function __construct(
        $stream,
        private readonly string $networkId,
        ?string $nonce = null,
        private readonly string $remoteAddress = '',
        private readonly bool $inbound = false,
    ) {
        $this->stream = $stream;
        $this->nonce = $nonce ?? random_bytes(VersionMessage::NONCE_SIZE);
        if (strlen($this->nonce) !== VersionMessage::NONCE_SIZE) {
            throw new ProtocolException('Peer nonce must be exactly ' . VersionMessage::NONCE_SIZE . ' bytes');
        }
    }

    /**
     * Open a TCP connection to "host:port" (manual peer — there are no
     * DNS seeds and no hard-coded peers in this project).
     */
    public static function connect(
        string $hostPort,
        string $networkId,
        float $timeoutSec = 10.0,
        ?string $nonce = null,
    ): self {
        NetworkServer::parsePeerAddress($hostPort); // validation only
        $stream = stream_socket_client('tcp://' . $hostPort, $errno, $errstr, $timeoutSec);
        if ($stream === false) {
            throw new ProtocolException("Failed to connect to {$hostPort}: [{$errno}] {$errstr}");
        }
        stream_set_blocking($stream, false);
        $remote = stream_socket_get_name($stream, true);
        return new self($stream, $networkId, $nonce, $remote === false ? $hostPort : $remote, false);
    }

    /** @return resource */
    public function getStream()
    {
        return $this->stream;
    }

    public function getRemoteAddress(): string
    {
        return $this->remoteAddress;
    }

    public function getNetworkId(): string
    {
        return $this->networkId;
    }

    public function getNonce(): string
    {
        return $this->nonce;
    }

    public function isInbound(): bool
    {
        return $this->inbound;
    }

    public function isClosed(): bool
    {
        return $this->closed;
    }

    public function getBanScore(): int
    {
        return $this->banScore;
    }

    public function addBanScore(int $points): void
    {
        $this->banScore += $points;
    }

    public function hasBegunHandshake(): bool
    {
        return $this->begunHandshake;
    }

    public function isHandshakeComplete(): bool
    {
        return $this->handshakeComplete;
    }

    /**
     * The peer's version payload fields, once received.
     *
     * @return array{protocolVersion: int, chainId: string, bestHeight: int, nonce: string, userAgent: string}|null
     */
    public function getPeerInfo(): ?array
    {
        return $this->peerInfo;
    }

    /** Send one framed message. Blocks briefly on a full socket buffer. */
    public function sendMessage(string $command, string $payload): void
    {
        $bytes = WireProtocol::encode($this->networkId, $command, $payload);
        $this->writeAll($bytes);
    }

    /**
     * Read all complete messages currently available. `ping` is answered
     * automatically with `pong` and not returned; everything else is
     * returned in arrival order as ['command' => ..., 'payload' => ...].
     *
     * @return list<array{command: string, payload: string}>
     *
     * If the peer disconnects right after sending (EOF at a message
     * boundary), the complete messages buffered so far are still
     * returned rather than discarded — a wallet that broadcasts one
     * transaction and immediately hangs up must not lose it.
     *
     * @return list<array{command: string, payload: string}>
     *
     * @throws ProtocolException on framing violations
     */
    public function readAvailable(int $waitMs = 0): array
    {
        $messages = [];
        $first = true;
        try {
            while (($message = $this->nextMessage($first ? $waitMs : 0)) !== null) {
                $first = false;
                if ($message['command'] === 'ping') {
                    $this->handlePing($message['payload']);
                    continue;
                }
                $messages[] = $message;
            }
        } catch (ProtocolException $e) {
            if (!$this->closed) {
                throw $e;
            }
        }
        return $messages;
    }

    /** Start the handshake by sending our version message. */
    public function beginHandshake(int $bestHeight, float $timeoutSec = 10.0): void
    {
        if ($this->begunHandshake) {
            throw new LogicException('Handshake already begun');
        }
        $this->begunHandshake = true;
        $this->handshakeDeadline = microtime(true) + $timeoutSec;
        $this->sendMessage('version', VersionMessage::encode(
            WireProtocol::PROTOCOL_VERSION,
            $this->networkId,
            $bestHeight,
            $this->nonce
        ));
    }

    /**
     * Advance the handshake on whatever has arrived. Returns the peer's
     * version info once complete, null while still pending.
     *
     * @return array{protocolVersion: int, chainId: string, bestHeight: int, nonce: string, userAgent: string}|null
     *
     * @throws ProtocolException on timeout or any handshake violation
     */
    public function pollHandshake(): ?array
    {
        if ($this->handshakeComplete) {
            return $this->peerInfo;
        }
        if (!$this->begunHandshake) {
            throw new LogicException('Call beginHandshake() before polling');
        }

        while (($message = $this->nextMessage(0)) !== null) {
            switch ($message['command']) {
                case 'version':
                    if ($this->peerInfo !== null) {
                        throw new ProtocolException('Duplicate version message');
                    }
                    $info = VersionMessage::decode($message['payload']);
                    VersionMessage::assertCompatible($info, $this->networkId, $this->nonce);
                    $this->peerInfo = $info;
                    if (!$this->sentVerack) {
                        $this->sendMessage('verack', '');
                        $this->sentVerack = true;
                    }
                    break;
                case 'verack':
                    if ($message['payload'] !== '') {
                        throw new ProtocolException('verack message must have an empty payload');
                    }
                    $this->receivedVerack = true;
                    break;
                case 'ping':
                    $this->handlePing($message['payload']);
                    break;
                default:
                    throw new ProtocolException("Unexpected command '{$message['command']}' during handshake");
            }

            if ($this->peerInfo !== null && $this->sentVerack && $this->receivedVerack) {
                $this->handshakeComplete = true;
                return $this->peerInfo;
            }
        }

        if ($this->handshakeDeadline !== null && microtime(true) > $this->handshakeDeadline) {
            throw new ProtocolException('Handshake timed out');
        }
        return null;
    }

    /**
     * Blocking handshake convenience loop (for peers in other processes).
     *
     * @return array{protocolVersion: int, chainId: string, bestHeight: int, nonce: string, userAgent: string}
     */
    public function handshake(int $bestHeight, float $timeoutSec = 10.0): array
    {
        $this->beginHandshake($bestHeight, $timeoutSec);
        while (($info = $this->pollHandshake()) === null) {
            $this->waitReadable(10);
        }
        return $info;
    }

    public function close(): void
    {
        if (!$this->closed) {
            $this->closed = true;
            \fclose($this->stream);
        }
    }

    public function __destruct()
    {
        $this->close();
    }

    private function handlePing(string $payload): void
    {
        if (strlen($payload) !== VersionMessage::NONCE_SIZE) {
            throw new ProtocolException('ping payload must be exactly ' . VersionMessage::NONCE_SIZE . ' bytes');
        }
        $this->sendMessage('pong', $payload);
    }

    /**
     * Next complete framed message, or null if none is available yet.
     * Waits up to $waitMs for the first bytes of a new message.
     *
     * @return array{command: string, payload: string}|null
     */
    private function nextMessage(int $waitMs = 0): ?array
    {
        while (true) {
            $decoded = WireProtocol::tryDecode($this->networkId, $this->buffer);
            if ($decoded !== null) {
                $this->buffer = substr($this->buffer, $decoded['consumed']);
                return ['command' => $decoded['command'], 'payload' => $decoded['payload']];
            }
            if ($this->closed) {
                throw new ProtocolException('Connection closed by peer');
            }
            if (!$this->fillBuffer($waitMs)) {
                return null;
            }
            $waitMs = 0;
        }
    }

    /** Read once from the socket, waiting up to $waitMs. False = nothing arrived. */
    private function fillBuffer(int $waitMs): bool
    {
        $read = [$this->stream];
        $write = null;
        $except = null;
        // @: EINTR (signal during daemon shutdown) reads as "nothing arrived".
        $ready = @stream_select($read, $write, $except, intdiv($waitMs, 1000), ($waitMs % 1000) * 1000);
        if ($ready === false || $ready === 0) {
            return false;
        }
        $chunk = \fread($this->stream, 65536);
        if ($chunk === false) {
            throw new ProtocolException('Socket read failed');
        }
        if ($chunk === '') {
            if (\feof($this->stream)) {
                $this->closed = true;
                return true;
            }
            return false;
        }
        $this->buffer .= $chunk;
        return true;
    }

    private function waitReadable(int $waitMs): void
    {
        $read = [$this->stream];
        $write = null;
        $except = null;
        @stream_select($read, $write, $except, intdiv($waitMs, 1000), ($waitMs % 1000) * 1000);
    }

    /** Write every byte, waiting politely when the socket buffer is full. */
    private function writeAll(string $bytes): void
    {
        $length = strlen($bytes);
        $offset = 0;
        $deadline = microtime(true) + 10.0;
        while ($offset < $length) {
            $written = \fwrite($this->stream, substr($bytes, $offset));
            if ($written === false) {
                throw new ProtocolException('Socket write failed');
            }
            if ($written === 0) {
                $read = null;
                $write = [$this->stream];
                $except = null;
                $ready = @stream_select($read, $write, $except, 0, 100000);
                if (($ready === false || $ready === 0) && microtime(true) > $deadline) {
                    throw new ProtocolException('Socket write timed out');
                }
                continue;
            }
            $offset += $written;
        }
    }
}
