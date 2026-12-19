<?php

declare(strict_types=1);

namespace BtcQuantumProof\Network;

use InvalidArgumentException;
use RuntimeException;
use function ltrim;
use function random_bytes;
use function stream_set_blocking;
use function stream_socket_accept;
use function stream_socket_get_name;
use function stream_socket_server;
use function substr;
use function trim;

/**
 * Listening TCP peer server (loopback by default) plus manual outbound
 * connections. There are deliberately no DNS seeds and no hard-coded
 * peers: outbound peers are added by hand as "host:port" strings.
 *
 * Safety rails already active in this layer:
 *  - binding a non-loopback address requires an explicit flag;
 *  - accepted inbound peers are auto-handed-shaked (version/verack)
 *    with a timeout;
 *  - any ProtocolException from a peer (bad magic/checksum, oversized
 *    message, handshake violation, disconnect mid-message) scores that
 *    peer's address 100 ban points and drops the connection;
 *  - the peer count is capped; excess inbound connections are refused.
 *
 * poll() is the single pump: it accepts new peers, advances handshakes,
 * auto-answers ping, and returns application messages from established
 * peers. Nothing returned here has been validated beyond framing and
 * handshake — block/transaction validation happens in later layers and
 * a peer is never trusted before it.
 */
final class NetworkServer
{
    public const BAN_SCORE_PROTOCOL_ERROR = 100;

    /** @var resource|null */
    private $listenSocket = null;
    /** @var PeerConnection[] */
    private array $peers = [];
    /** @var array<string, int> remote address => ban score */
    private array $banScores = [];
    private readonly string $nonce;
    private int $bestHeight = 0;
    private int $droppedPeers = 0;

    /**
     * @param string[] $initialPeers manual outbound peers as "host:port"
     *                               (connected during start(); handshakes
     *                               are driven by the caller via poll() or
     *                               PeerConnection::handshake())
     */
    public function __construct(
        private readonly string $networkId,
        private readonly string $bindAddress = '127.0.0.1',
        private readonly int $port = 0,
        private readonly bool $allowPublicBind = false,
        private readonly int $maxPeers = 8,
        private readonly array $initialPeers = [],
        private readonly float $handshakeTimeoutSec = 10.0,
    ) {
        WireProtocol::magicFor($networkId); // fail fast on unknown networks
        if ($port < 0 || $port > 65535) {
            throw new InvalidArgumentException("Port {$port} out of range");
        }
        if ($maxPeers < 1) {
            throw new InvalidArgumentException('Max peers must be at least 1');
        }
        if (!$allowPublicBind && !self::isLoopbackHost($bindAddress)) {
            throw new InvalidArgumentException(
                "Refusing to bind non-loopback address '{$bindAddress}' without allowPublicBind"
            );
        }
        foreach ($initialPeers as $peer) {
            self::parsePeerAddress($peer);
        }
        $this->nonce = random_bytes(VersionMessage::NONCE_SIZE);
    }

    /** Start listening and connect any manually configured outbound peers. */
    public function start(): void
    {
        if ($this->listenSocket !== null) {
            throw new RuntimeException('Server already started');
        }
        $socket = stream_socket_server(
            "tcp://{$this->bindAddress}:{$this->port}",
            $errno,
            $errstr,
            \STREAM_SERVER_BIND | \STREAM_SERVER_LISTEN
        );
        if ($socket === false) {
            throw new RuntimeException("Failed to listen on {$this->bindAddress}:{$this->port}: [{$errno}] {$errstr}");
        }
        stream_set_blocking($socket, false);
        $this->listenSocket = $socket;

        foreach ($this->initialPeers as $peer) {
            $this->connectTo($peer);
        }
    }

    /** Actual bound address, e.g. "127.0.0.1:51234". */
    public function getAddress(): string
    {
        if ($this->listenSocket === null) {
            throw new RuntimeException('Server not started');
        }
        $name = stream_socket_get_name($this->listenSocket, false);
        if ($name === false) {
            throw new RuntimeException('Could not determine bound address');
        }
        return $name;
    }

    public function getPort(): int
    {
        $address = $this->getAddress();
        $colon = \strrpos($address, ':');
        return $colon === false ? 0 : (int)substr($address, $colon + 1);
    }

    public function setBestHeight(int $height): void
    {
        $this->bestHeight = $height;
    }

    /** @return PeerConnection[] */
    public function getPeers(): array
    {
        return $this->peers;
    }

    /**
     * Disconnect one peer and forget it (used by the sync layer when a
     * peer's ban score reaches the threshold). Counts as dropped.
     */
    public function removePeer(PeerConnection $peer): void
    {
        $kept = [];
        $found = false;
        foreach ($this->peers as $candidate) {
            if ($candidate === $peer) {
                $found = true;
                continue;
            }
            $kept[] = $candidate;
        }
        if (!$found) {
            return;
        }
        $this->peers = $kept;
        $peer->close();
        $this->droppedPeers++;
    }

    public function getPeerCount(): int
    {
        return \count($this->peers);
    }

    /** Connections refused (peer cap) or dropped for misbehaviour. */
    public function getDroppedPeerCount(): int
    {
        return $this->droppedPeers;
    }

    public function getBanScore(string $remoteAddress): int
    {
        return $this->banScores[$remoteAddress] ?? 0;
    }

    /** @return array<string, int> */
    public function getBanScores(): array
    {
        return $this->banScores;
    }

    /**
     * Manually connect to one peer ("host:port"). The caller drives the
     * handshake (beginHandshake/pollHandshake, or blocking handshake()).
     */
    public function connectTo(string $hostPort): PeerConnection
    {
        if (\count($this->peers) >= $this->maxPeers) {
            throw new RuntimeException("Maximum peer count ({$this->maxPeers}) reached");
        }
        $peer = PeerConnection::connect($hostPort, $this->networkId, 10.0, $this->nonce);
        $this->peers[] = $peer;
        return $peer;
    }

    /**
     * Pump the network once: wait up to $waitMs for activity, accept new
     * inbound peers, advance every handshake, and collect application
     * messages from established peers.
     *
     * @return array{
     *     newPeers: PeerConnection[],
     *     messages: list<array{peer: PeerConnection, command: string, payload: string}>,
     *     errors: list<array{peer: string, error: string}>
     * }
     */
    public function poll(int $waitMs = 0): array
    {
        if ($this->listenSocket === null) {
            throw new RuntimeException('Server not started');
        }
        $newPeers = [];
        $messages = [];
        $errors = [];

        // Drop peers whose disconnect was noticed at the end of the
        // previous poll (their final buffered messages were already
        // returned then; keeping the corpse would leak a peer slot).
        $this->peers = \array_values(\array_filter(
            $this->peers,
            static fn (PeerConnection $peer): bool => !$peer->isClosed(),
        ));

        // Wait for the listener or any peer socket, up to the timeout.
        $read = [$this->listenSocket];
        foreach ($this->peers as $peer) {
            if (!$peer->isClosed()) {
                $read[] = $peer->getStream();
            }
        }
        $write = null;
        $except = null;
        // @: a signal (e.g. SIGINT during daemon shutdown) interrupts
        // the select with EINTR; treat that as "nothing ready".
        @\stream_select($read, $write, $except, intdiv($waitMs, 1000), ($waitMs % 1000) * 1000);
        $listenReady = \in_array($this->listenSocket, $read, true);

        // Accept pending inbound connections (only when the listener was
        // reported readable, so accept() never blocks or warns).
        while ($listenReady) {
            // A queued connection can vanish between select() and accept();
            // a failed accept just means "nothing pending right now".
            $accepted = @stream_socket_accept($this->listenSocket, 0);
            if ($accepted === false) {
                break;
            }
            stream_set_blocking($accepted, false);
            if (\count($this->peers) >= $this->maxPeers) {
                \fclose($accepted);
                $this->droppedPeers++;
                continue;
            }
            $remote = stream_socket_get_name($accepted, true);
            $peer = new PeerConnection(
                $accepted,
                $this->networkId,
                $this->nonce,
                $remote === false ? '' : $remote,
                true
            );
            try {
                $peer->beginHandshake($this->bestHeight, $this->handshakeTimeoutSec);
            } catch (ProtocolException $e) {
                $address = $peer->getRemoteAddress();
                if ($address !== '') {
                    $this->banScores[$address] = ($this->banScores[$address] ?? 0) + self::BAN_SCORE_PROTOCOL_ERROR;
                }
                $errors[] = ['peer' => $address, 'error' => $e->getMessage()];
                $peer->close();
                $this->droppedPeers++;
                continue;
            }
            $this->peers[] = $peer;
            $newPeers[] = $peer;

            // More connections already queued?
            $check = [$this->listenSocket];
            $checkWrite = null;
            $checkExcept = null;
            $listenReady = @\stream_select($check, $checkWrite, $checkExcept, 0, 0) > 0;
        }

        // Advance handshakes and read application messages per peer.
        foreach ($this->peers as $index => $peer) {
            try {
                if (!$peer->isHandshakeComplete()) {
                    if (!$peer->hasBegunHandshake()) {
                        // Outbound peer whose handshake the caller owns:
                        // leave it alone until they begin it.
                        continue;
                    }
                    $peer->pollHandshake();
                }
                if ($peer->isHandshakeComplete()) {
                    foreach ($peer->readAvailable(0) as $message) {
                        $messages[] = [
                            'peer' => $peer,
                            'command' => $message['command'],
                            'payload' => $message['payload'],
                        ];
                    }
                }
            } catch (ProtocolException $e) {
                $address = $peer->getRemoteAddress();
                if ($address !== '') {
                    $this->banScores[$address] = ($this->banScores[$address] ?? 0) + self::BAN_SCORE_PROTOCOL_ERROR;
                }
                $errors[] = ['peer' => $address, 'error' => $e->getMessage()];
                $peer->close();
                $this->droppedPeers++;
                unset($this->peers[$index]);
            }
        }
        $this->peers = array_values($this->peers);

        return ['newPeers' => $newPeers, 'messages' => $messages, 'errors' => $errors];
    }

    public function stop(): void
    {
        foreach ($this->peers as $peer) {
            $peer->close();
        }
        $this->peers = [];
        if ($this->listenSocket !== null) {
            \fclose($this->listenSocket);
            $this->listenSocket = null;
        }
    }

    /**
     * Parse and validate a manual peer address "host:port"
     * (IPv6 literals must be bracketed, e.g. "[::1]:8333").
     *
     * @return array{host: string, port: int}
     */
    public static function parsePeerAddress(string $hostPort): array
    {
        $hostPort = trim($hostPort);
        if ($hostPort === '' || preg_match('/\s/', $hostPort) === 1 || str_contains($hostPort, '://')) {
            throw new InvalidArgumentException("Invalid peer address '{$hostPort}' (expected host:port)");
        }

        if (str_starts_with($hostPort, '[')) {
            $close = strpos($hostPort, ']');
            if ($close === false || substr($hostPort, $close + 1, 1) !== ':') {
                throw new InvalidArgumentException("Invalid peer address '{$hostPort}' (expected [ipv6]:port)");
            }
            $host = substr($hostPort, 1, $close - 1);
            $portString = substr($hostPort, $close + 2);
        } else {
            $colon = strrpos($hostPort, ':');
            if ($colon === false) {
                throw new InvalidArgumentException("Invalid peer address '{$hostPort}' (expected host:port)");
            }
            $host = substr($hostPort, 0, $colon);
            $portString = substr($hostPort, $colon + 1);
            if (str_contains($host, ':')) {
                throw new InvalidArgumentException("IPv6 peer address must be bracketed: '{$hostPort}'");
            }
        }

        if ($host === '' || !ctype_digit($portString)) {
            throw new InvalidArgumentException("Invalid peer address '{$hostPort}' (expected host:port)");
        }
        $port = (int)$portString;
        if ($port < 1 || $port > 65535) {
            throw new InvalidArgumentException("Peer port {$port} out of range in '{$hostPort}'");
        }
        return ['host' => ltrim($host, '['), 'port' => $port];
    }

    /** True for 127.0.0.0/8, ::1, and "localhost". */
    public static function isLoopbackHost(string $host): bool
    {
        $host = trim($host, '[]');
        if ($host === 'localhost' || $host === '::1') {
            return true;
        }
        return preg_match('/^127(?:\.\d{1,3}){3}$/', $host) === 1;
    }
}
