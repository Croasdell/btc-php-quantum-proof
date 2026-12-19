<?php

declare(strict_types=1);

namespace BtcQuantumProof\Tests;

use BtcQuantumProof\Chain\ChainParams;
use BtcQuantumProof\Network\NetworkServer;
use BtcQuantumProof\Network\PeerConnection;
use BtcQuantumProof\Network\ProtocolException;
use BtcQuantumProof\Network\VersionMessage;
use BtcQuantumProof\Network\WireProtocol;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

class NetworkTest extends TestCase
{
    /** @var NetworkServer[] */
    private array $servers = [];
    /** @var PeerConnection[] */
    private array $clients = [];

    protected function tearDown(): void
    {
        foreach ($this->clients as $client) {
            $client->close();
        }
        $this->clients = [];
        foreach ($this->servers as $server) {
            $server->stop();
        }
        $this->servers = [];
    }

    private function makeServer(int $maxPeers = 8, string $networkId = 'regtest'): NetworkServer
    {
        $server = new NetworkServer($networkId, '127.0.0.1', 0, false, $maxPeers);
        $server->start();
        $this->servers[] = $server;
        return $server;
    }

    private function connectClient(string $address, string $networkId = 'regtest', ?string $nonce = null): PeerConnection
    {
        $client = PeerConnection::connect($address, $networkId, 5.0, $nonce);
        $this->clients[] = $client;
        return $client;
    }

    /**
     * Drive a client/server handshake to completion in one process by
     * pumping both sides alternately.
     *
     * @return array{0: PeerConnection, 1: PeerConnection} [client, server-side peer]
     */
    private function completedPair(NetworkServer $server, PeerConnection $client, int $clientHeight = 5): array
    {
        $client->beginHandshake($clientHeight, 10.0);
        $serverPeer = null;
        for ($i = 0; $i < 500; $i++) {
            $events = $server->poll(5);
            foreach ($events['newPeers'] as $peer) {
                $serverPeer = $peer;
            }
            $client->pollHandshake();
            if ($client->isHandshakeComplete() && $serverPeer !== null) {
                // One more pump lets the server see our verack.
                $server->poll(5);
                if ($serverPeer->isHandshakeComplete()) {
                    return [$client, $serverPeer];
                }
            }
        }
        $this->fail('Handshake did not complete');
    }

    // ---------------------------------------------------------------- framing

    public function testFramingRoundTrip(): void
    {
        $payload = "\x00\x01binary\xFFpayload\x00";
        $frame = WireProtocol::encode('regtest', 'ping', $payload);
        $this->assertSame(WireProtocol::HEADER_SIZE + strlen($payload), strlen($frame));

        $decoded = WireProtocol::decode('regtest', $frame);
        $this->assertSame('ping', $decoded['command']);
        $this->assertSame($payload, $decoded['payload']);
    }

    public function testMagicDiffersPerNetwork(): void
    {
        $magics = [
            WireProtocol::magicFor('mainnet'),
            WireProtocol::magicFor('testnet'),
            WireProtocol::magicFor('regtest'),
        ];
        foreach ($magics as $magic) {
            $this->assertSame(4, strlen($magic));
        }
        $this->assertCount(3, array_unique($magics));

        $this->expectException(InvalidArgumentException::class);
        WireProtocol::magicFor('nosuchnet');
    }

    public function testBadMagicRejected(): void
    {
        $frame = WireProtocol::encode('mainnet', 'ping', '12345678');
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessageMatches('/magic/');
        WireProtocol::decode('regtest', $frame);
    }

    public function testBadChecksumRejected(): void
    {
        $frame = WireProtocol::encode('regtest', 'ping', '12345678');
        $frame[strlen($frame) - 1] = $frame[strlen($frame) - 1] === "\x00" ? "\x01" : "\x00";
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessageMatches('/Checksum/');
        WireProtocol::decode('regtest', $frame);
    }

    public function testOversizedPayloadRejected(): void
    {
        // Just over the payload ceiling cannot even be encoded.
        try {
            WireProtocol::encode('regtest', 'block', str_repeat('a', WireProtocol::MAX_PAYLOAD_SIZE + 1));
            $this->fail('Expected oversized encode to throw');
        } catch (ProtocolException $e) {
            $this->assertStringContainsString('exceeds', $e->getMessage());
        }

        // A hostile length field is rejected from the header alone.
        $hostile = WireProtocol::magicFor('regtest')
            . str_pad('version', WireProtocol::COMMAND_SIZE, "\x00")
            . pack('V', WireProtocol::MAX_PAYLOAD_SIZE + 1)
            . "\x00\x00\x00\x00";
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessageMatches('/exceeds/');
        WireProtocol::tryDecode('regtest', $hostile);
    }

    public function testMaxMessageSizeCoversFullBlockPlusOverheadOnly(): void
    {
        // A serialized block (witnesses included) can never exceed
        // MAX_BLOCK_SIZE — the validator enforces it — so the wire
        // ceiling is that plus overhead, NOT the (larger) weight limit.
        $this->assertGreaterThanOrEqual(
            ChainParams::MAX_BLOCK_SIZE + WireProtocol::HEADER_SIZE,
            WireProtocol::MAX_MESSAGE_SIZE
        );
        $this->assertLessThanOrEqual(
            ChainParams::MAX_BLOCK_SIZE + 1024,
            WireProtocol::MAX_MESSAGE_SIZE
        );
        $this->assertLessThan(ChainParams::MAX_BLOCK_WEIGHT, WireProtocol::MAX_MESSAGE_SIZE);

        // A payload at the ceiling round-trips.
        $payload = str_repeat('a', WireProtocol::MAX_PAYLOAD_SIZE);
        $decoded = WireProtocol::decode('testnet', WireProtocol::encode('testnet', 'block', $payload));
        $this->assertSame($payload, $decoded['payload']);
    }

    public function testIncompleteAndTrailingData(): void
    {
        $frame = WireProtocol::encode('regtest', 'ping', '12345678');

        $this->assertNull(WireProtocol::tryDecode('regtest', substr($frame, 0, 10)));
        $this->assertNull(WireProtocol::tryDecode('regtest', substr($frame, 0, strlen($frame) - 2)));

        $decoded = WireProtocol::tryDecode('regtest', $frame . $frame);
        $this->assertNotNull($decoded);
        $this->assertSame(strlen($frame), $decoded['consumed']);

        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessageMatches('/Trailing/');
        WireProtocol::decode('regtest', $frame . $frame);
    }

    public function testInvalidCommandNamesRejected(): void
    {
        foreach (['', 'PING', 'toolongcommandx', 'bad-name', "pi\x00ng"] as $command) {
            try {
                WireProtocol::encode('regtest', $command, '');
                $this->fail("Command '{$command}' should be rejected");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    // ----------------------------------------------------------------- version

    public function testVersionRoundTrip(): void
    {
        $nonce = "\x01\x02\x03\x04\x05\x06\x07\x08";
        $payload = VersionMessage::encode(WireProtocol::PROTOCOL_VERSION, 'regtest', 12345, $nonce);
        $decoded = VersionMessage::decode($payload);

        $this->assertSame(WireProtocol::PROTOCOL_VERSION, $decoded['protocolVersion']);
        $this->assertSame('regtest', $decoded['chainId']);
        $this->assertSame(12345, $decoded['bestHeight']);
        $this->assertSame($nonce, $decoded['nonce']);
        $this->assertSame(VersionMessage::USER_AGENT, $decoded['userAgent']);
    }

    public function testVersionTruncatedAndTrailingRejected(): void
    {
        $payload = VersionMessage::encode(1, 'regtest', 1, random_bytes(8));
        try {
            VersionMessage::decode(substr($payload, 0, strlen($payload) - 3));
            $this->fail('Truncated version payload should throw');
        } catch (ProtocolException) {
            $this->addToAssertionCount(1);
        }

        $this->expectException(ProtocolException::class);
        VersionMessage::decode($payload . 'x');
    }

    public function testVersionCompatibilityChecks(): void
    {
        $base = [
            'protocolVersion' => WireProtocol::PROTOCOL_VERSION,
            'chainId' => 'regtest',
            'bestHeight' => 0,
            'nonce' => random_bytes(8),
            'userAgent' => 'test',
        ];

        // Wrong chain.
        $other = $base;
        $other['chainId'] = 'mainnet';
        try {
            VersionMessage::assertCompatible($other, 'regtest', random_bytes(8));
            $this->fail('Wrong-chain peer should be rejected');
        } catch (ProtocolException $e) {
            $this->assertStringContainsString('chain', $e->getMessage());
        }

        // Wrong protocol version.
        $other = $base;
        $other['protocolVersion'] = 999;
        try {
            VersionMessage::assertCompatible($other, 'regtest', random_bytes(8));
            $this->fail('Incompatible protocol should be rejected');
        } catch (ProtocolException $e) {
            $this->assertStringContainsString('protocol', $e->getMessage());
        }

        // Self-connection: identical nonce.
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessageMatches('/ourselves/');
        VersionMessage::assertCompatible($base, 'regtest', $base['nonce']);
    }

    // ------------------------------------------------------------------ socket

    public function testParsePeerAddress(): void
    {
        $this->assertSame(['host' => '127.0.0.1', 'port' => 8333], NetworkServer::parsePeerAddress('127.0.0.1:8333'));
        $this->assertSame(['host' => 'localhost', 'port' => 18333], NetworkServer::parsePeerAddress('localhost:18333'));
        $this->assertSame(['host' => '::1', 'port' => 8333], NetworkServer::parsePeerAddress('[::1]:8333'));

        foreach (['127.0.0.1', '127.0.0.1:0', '127.0.0.1:abc', ':8333', 'tcp://127.0.0.1:8333', '::1:8333', ''] as $bad) {
            try {
                NetworkServer::parsePeerAddress($bad);
                $this->fail("Address '{$bad}' should be rejected");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testPublicBindRequiresExplicitFlag(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageMatches('/non-loopback/');
        new NetworkServer('regtest', '0.0.0.0');
    }

    public function testLoopbackHandshakeAndPeerInfo(): void
    {
        $server = $this->makeServer();
        $server->setBestHeight(42);
        $client = $this->connectClient($server->getAddress());

        [$client, $serverPeer] = $this->completedPair($server, $client, 5);

        $clientInfo = $client->getPeerInfo();
        $serverInfo = $serverPeer->getPeerInfo();
        $this->assertNotNull($clientInfo);
        $this->assertNotNull($serverInfo);
        $this->assertSame('regtest', $clientInfo['chainId']);
        $this->assertSame(42, $clientInfo['bestHeight']);
        $this->assertSame(5, $serverInfo['bestHeight']);
        $this->assertTrue($client->isHandshakeComplete());
        $this->assertTrue($serverPeer->isHandshakeComplete());
    }

    public function testPingPong(): void
    {
        $server = $this->makeServer();
        $client = $this->connectClient($server->getAddress());
        [$client, $serverPeer] = $this->completedPair($server, $client);

        $nonce = random_bytes(8);
        $client->sendMessage('ping', $nonce);

        // Pump the server: it must auto-answer pong and not surface the ping.
        for ($i = 0; $i < 50; $i++) {
            $events = $server->poll(5);
            $this->assertSame([], $events['messages']);
            usleep(1000);
        }

        $messages = [];
        for ($i = 0; $i < 200 && $messages === []; $i++) {
            $messages = $client->readAvailable(20);
        }
        $this->assertCount(1, $messages);
        $this->assertSame('pong', $messages[0]['command']);
        $this->assertSame($nonce, $messages[0]['payload']);
    }

    public function testMessageSentJustBeforeDisconnectIsDelivered(): void
    {
        [$a, $b] = stream_socket_pair(\STREAM_PF_UNIX, \STREAM_SOCK_STREAM, 0);
        $this->assertNotFalse($a);
        $this->assertNotFalse($b);
        stream_set_blocking($a, false);
        stream_set_blocking($b, false);
        $sender = new PeerConnection($a, 'regtest');
        $receiver = new PeerConnection($b, 'regtest');
        $this->clients[] = $sender;
        $this->clients[] = $receiver;

        // A wallet broadcast sends one transaction and hangs up
        // immediately (bin/wallet.php). The complete message must
        // survive the EOF that follows it — regression: readAvailable
        // used to throw on that EOF and discard buffered messages,
        // silently losing the transaction.
        $sender->sendMessage('tx', 'payload-bytes');
        $sender->close();

        $messages = $receiver->readAvailable(50);
        $this->assertCount(1, $messages);
        $this->assertSame('tx', $messages[0]['command']);
        $this->assertSame('payload-bytes', $messages[0]['payload']);
        $this->assertTrue($receiver->isClosed());
    }

    public function testServerDeliversFinalMessageFromDisconnectingPeerAndPrunesIt(): void
    {
        $server = $this->makeServer();
        $client = $this->connectClient($server->getAddress());
        [$client, $serverPeer] = $this->completedPair($server, $client);

        $client->sendMessage('tx', 'last-words');
        $client->close();

        $seen = [];
        for ($i = 0; $i < 200; $i++) {
            $events = $server->poll(5);
            foreach ($events['messages'] as $message) {
                $seen[] = $message;
            }
            if ($seen !== [] && $server->getPeers() === []) {
                break;
            }
        }
        $this->assertCount(1, $seen);
        $this->assertSame('tx', $seen[0]['command']);
        $this->assertSame('last-words', $seen[0]['payload']);
        $this->assertSame([], $server->getPeers(), 'disconnected peer must be pruned, not leaked');
        $this->assertSame(0, $server->getDroppedPeerCount(), 'hanging up after sending is not a protocol error');
    }

    public function testSelfConnectionDetectedOverSocketPair(): void
    {
        [$a, $b] = stream_socket_pair(\STREAM_PF_UNIX, \STREAM_SOCK_STREAM, 0);
        $this->assertNotFalse($a);
        $this->assertNotFalse($b);
        stream_set_blocking($a, false);
        stream_set_blocking($b, false);
        $nonce = random_bytes(8);
        $left = new PeerConnection($a, 'regtest', $nonce);
        $right = new PeerConnection($b, 'regtest', $nonce);
        $this->clients[] = $left;
        $this->clients[] = $right;

        $left->beginHandshake(0, 5.0);
        $right->beginHandshake(0, 5.0);

        $threw = false;
        for ($i = 0; $i < 200 && !$threw; $i++) {
            try {
                $left->pollHandshake();
                $right->pollHandshake();
            } catch (ProtocolException $e) {
                $this->assertStringContainsString('ourselves', $e->getMessage());
                $threw = true;
            }
            usleep(1000);
        }
        $this->assertTrue($threw, 'Matching nonces must be detected as a self-connection');
    }

    public function testHandshakeTimeout(): void
    {
        [$a, $b] = stream_socket_pair(\STREAM_PF_UNIX, \STREAM_SOCK_STREAM, 0);
        $this->assertNotFalse($a);
        $this->assertNotFalse($b);
        stream_set_blocking($a, false);
        stream_set_blocking($b, false);
        $lonely = new PeerConnection($a, 'regtest');
        $this->clients[] = $lonely;
        // $b stays open but silent: no version/verack ever comes back.

        $lonely->beginHandshake(0, 0.05);
        usleep(70_000);

        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessageMatches('/timed out/');
        $lonely->pollHandshake();
    }

    public function testHostileBadMagicPeerIsBannedAndDropped(): void
    {
        $server = $this->makeServer();
        $raw = stream_socket_client('tcp://' . $server->getAddress(), $errno, $errstr, 5.0);
        $this->assertNotFalse($raw);
        stream_set_blocking($raw, false);
        fwrite($raw, str_repeat('X', 64)); // garbage: wrong magic, no valid framing

        for ($i = 0; $i < 500 && $server->getDroppedPeerCount() === 0; $i++) {
            $server->poll(5);
            usleep(1000);
        }
        \fclose($raw);

        $this->assertGreaterThanOrEqual(1, $server->getDroppedPeerCount());
        $this->assertSame(0, $server->getPeerCount());
        $scores = array_values($server->getBanScores());
        $this->assertNotEmpty($scores);
        $this->assertGreaterThanOrEqual(NetworkServer::BAN_SCORE_PROTOCOL_ERROR, max($scores));
    }

    public function testHostileOversizedHeaderPeerIsBannedAndDropped(): void
    {
        $server = $this->makeServer();
        $raw = stream_socket_client('tcp://' . $server->getAddress(), $errno, $errstr, 5.0);
        $this->assertNotFalse($raw);
        stream_set_blocking($raw, false);
        $hostile = WireProtocol::magicFor('regtest')
            . str_pad('version', WireProtocol::COMMAND_SIZE, "\x00")
            . pack('V', WireProtocol::MAX_PAYLOAD_SIZE + 1)
            . "\x00\x00\x00\x00";
        fwrite($raw, $hostile);

        for ($i = 0; $i < 500 && $server->getDroppedPeerCount() === 0; $i++) {
            $server->poll(5);
            usleep(1000);
        }
        \fclose($raw);

        $this->assertGreaterThanOrEqual(1, $server->getDroppedPeerCount());
        $this->assertSame(0, $server->getPeerCount());
    }

    public function testTryDecodeRejectsMalformedCommandAsProtocolException(): void
    {
        $magic = WireProtocol::magicFor('regtest');
        $zeroLenAndChecksum = pack('V', 0) . WireProtocol::checksum('');

        foreach (['PING', '', "pi\x00ng", "\xff\x01\x02bad", 'bad-cmd'] as $badCommand) {
            $frame = $magic . str_pad($badCommand, WireProtocol::COMMAND_SIZE, "\x00") . $zeroLenAndChecksum;
            $this->assertSame(WireProtocol::HEADER_SIZE, strlen($frame));
            try {
                WireProtocol::tryDecode('regtest', $frame);
                $this->fail("Malformed wire command should have thrown ProtocolException");
            } catch (ProtocolException $e) {
                $this->assertStringContainsString('Invalid command', $e->getMessage());
            }
        }
    }

    public function testHostileMalformedCommandPacketDropsPeerWithoutCrashing(): void
    {
        $server = $this->makeServer();
        $raw = stream_socket_client('tcp://' . $server->getAddress(), $errno, $errstr, 5.0);
        $this->assertNotFalse($raw);
        stream_set_blocking($raw, false);

        // Exact 24-byte frame: valid regtest magic, invalid uppercase command, 0-byte payload.
        $hostile = WireProtocol::magicFor('regtest')
            . str_pad('PING', WireProtocol::COMMAND_SIZE, "\x00")
            . pack('V', 0)
            . WireProtocol::checksum('');
        $this->assertSame(24, strlen($hostile));
        fwrite($raw, $hostile);

        for ($i = 0; $i < 500 && $server->getDroppedPeerCount() === 0; $i++) {
            $server->poll(5);
            usleep(1000);
        }
        \fclose($raw);

        $this->assertGreaterThanOrEqual(1, $server->getDroppedPeerCount());
        $this->assertSame(0, $server->getPeerCount());
        $scores = array_values($server->getBanScores());
        $this->assertNotEmpty($scores);
        $this->assertGreaterThanOrEqual(NetworkServer::BAN_SCORE_PROTOCOL_ERROR, max($scores));
    }

    public function testMaxPeersEnforced(): void
    {
        $server = $this->makeServer(maxPeers: 1);
        $first = $this->connectClient($server->getAddress());
        $server->poll(10);
        $this->assertSame(1, $server->getPeerCount());

        $second = $this->connectClient($server->getAddress());
        for ($i = 0; $i < 200 && $server->getDroppedPeerCount() === 0; $i++) {
            $server->poll(5);
            usleep(1000);
        }
        $this->assertEquals(1, $server->getPeerCount());
        $this->assertGreaterThanOrEqual(1, $server->getDroppedPeerCount());

        // The refused second client sees the connection closed: no
        // messages arrive and the connection reports itself closed
        // (EOF at a message boundary returns what was buffered —
        // here, nothing — rather than throwing).
        $this->assertSame([], $second->readAvailable(50));
        $this->assertTrue($second->isClosed());
    }
}
