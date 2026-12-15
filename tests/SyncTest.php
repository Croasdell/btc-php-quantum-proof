<?php

declare(strict_types=1);

namespace BtcQuantumProof\Tests;

use BtcQuantumProof\Address\PQAddress;
use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Block\BlockHeader;
use BtcQuantumProof\Chain\Blockchain;
use BtcQuantumProof\Chain\ChainParams;
use BtcQuantumProof\Chain\ChainStoreFactory;
use BtcQuantumProof\Chain\ProofOfWork;
use BtcQuantumProof\Crypto\Key;
use BtcQuantumProof\Crypto\OpenSSLSignatureProvider;
use BtcQuantumProof\Crypto\SignatureProvider;
use BtcQuantumProof\Network\BlockLocator;
use BtcQuantumProof\Network\Node;
use BtcQuantumProof\Network\OrphanPool;
use BtcQuantumProof\Network\PeerConnection;
use BtcQuantumProof\Network\ProtocolException;
use BtcQuantumProof\Network\SyncMessages;
use BtcQuantumProof\Serializer\BlockSerializer;
use BtcQuantumProof\Serializer\Varint;
use BtcQuantumProof\Transaction\Input;
use BtcQuantumProof\Transaction\OutPoint;
use BtcQuantumProof\Transaction\Output;
use BtcQuantumProof\Transaction\Signer;
use BtcQuantumProof\Transaction\Transaction;
use BtcQuantumProof\Transaction\Witness;
use PHPUnit\Framework\TestCase;

class SyncTest extends TestCase
{
    private static OpenSSLSignatureProvider $provider;
    private static Key $alice;
    private static Key $bob;

    private int $now;
    private int $genesisTs;

    /** @var Node[] */
    private array $nodes = [];
    /** @var PeerConnection[] */
    private array $clients = [];

    public static function setUpBeforeClass(): void
    {
        self::$provider = new OpenSSLSignatureProvider();
        self::$alice = self::makeKey();
        self::$bob = self::makeKey();
    }

    protected function setUp(): void
    {
        $this->now = 1_700_000_000;
        $this->genesisTs = $this->now - 100_000;
    }

    protected function tearDown(): void
    {
        foreach ($this->clients as $client) {
            $client->close();
        }
        $this->clients = [];
        foreach ($this->nodes as $node) {
            $node->stop();
        }
        $this->nodes = [];
    }

    private static function makeKey(): Key
    {
        $keys = self::$provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        return new Key($keys['publicKey'], SignatureProvider::ALGO_ML_DSA_65, 'regtest', $keys['privateKey']);
    }

    private function clock(): \Closure
    {
        $now = $this->now;
        return static fn (): int => $now;
    }

    private function params(): ChainParams
    {
        return ChainParams::regtest()->withCoinbaseMaturity(2);
    }

    private function addressFor(Key $key): PQAddress
    {
        return PQAddress::fromPublicKeyRaw($key->getPublicKeyRaw(), PQAddress::VERSION_MAINNET, 'regtest');
    }

    /** A chain with only the (identical-across-nodes) genesis block. */
    private function genesisChain(): Blockchain
    {
        return $this->genesisChainWith($this->params());
    }

    private function genesisChainWith(ChainParams $params): Blockchain
    {
        $chain = new Blockchain($params, self::$provider, ChainStoreFactory::inMemory(), $this->clock());
        $chain->initGenesis(Output::payToAddress(50 * ChainParams::COIN, $this->addressFor(self::$alice)), $this->genesisTs);
        return $chain;
    }

    /** Mine one empty block paying $payTo and connect it locally. */
    private function mineNext(Blockchain $chain, Key $payTo, int $timestamp): Block
    {
        $height = $chain->getHeight() + 1;
        $coinbase = Block::coinbaseTx(
            Output::payToAddress(50 * ChainParams::COIN, $this->addressFor($payTo)),
            $height,
        );
        $bits = ProofOfWork::nextRequiredBits($height, $chain->getHeaders(), $chain->getParams());
        $block = Block::create($chain->getTipHash(), [$coinbase], $timestamp, $bits);
        $block = ProofOfWork::mine($block);
        $chain->connectBlock($block);
        return $block;
    }

    /** A signed spend of $prevAmount paying $toAmount to $to, keeping $fee. */
    private function spendTx(
        OutPoint $prevOutPoint,
        Output $prevOutput,
        Key $signerKey,
        Key $to,
        int $toAmount,
    ): Transaction {
        $tx = new Transaction(version: 1);
        $tx->addInput(new Input($prevOutPoint));
        $tx->addOutput(Output::payToAddress($toAmount, $this->addressFor($to)));
        $signer = new Signer(self::$provider, 'regtest');
        $signer->signInput($tx, 0, $signerKey, $prevOutput);
        return $tx;
    }

    private function makeNode(Blockchain $chain, bool $withMempool = false): Node
    {
        $node = new Node(
            $chain,
            new \BtcQuantumProof\Network\NetworkServer('regtest', '127.0.0.1', 0),
            $this->clock(),
            null,
            $withMempool ? self::$provider : null,
        );
        $node->start();
        $this->nodes[] = $node;
        return $node;
    }

    /**
     * Height check for pump conditions. Routed through a method so
     * PHPStan analysis stays independent of literal-height assertions
     * earlier in the test body.
     */
    private function chainHeightAtLeast(Blockchain $chain, int $height): bool
    {
        return $chain->getHeight() >= $height;
    }

    /** @param callable(): bool $cond */
    private function pumpUntil(callable $cond, callable $pump, string $what): void
    {
        for ($i = 0; $i < 2000; $i++) {
            if ($cond()) {
                return;
            }
            $pump();
            usleep(1000);
        }
        $this->fail("Timed out waiting for: {$what}");
    }

    /**
     * Connect a raw manual client to a node's server and complete the
     * handshake, capturing the server-side peer.
     *
     * @return array{0: PeerConnection, 1: PeerConnection}
     */
    private function manualHandshake(Node $node, int $height): array
    {
        $client = PeerConnection::connect($node->getAddress(), 'regtest', 5.0);
        $this->clients[] = $client;
        $client->beginHandshake($height);
        $serverPeer = null;
        for ($i = 0; $i < 2000; $i++) {
            $events = $node->poll(5);
            foreach ($events['newPeers'] as $peer) {
                $serverPeer = $peer;
            }
            $client->pollHandshake();
            if ($client->isHandshakeComplete() && $serverPeer !== null) {
                $node->poll(5);
                if ($serverPeer->isHandshakeComplete()) {
                    return [$client, $serverPeer];
                }
            }
            usleep(1000);
        }
        $this->fail('Manual handshake did not complete');
    }

    /**
     * Pump a manual client + node until the client receives a message
     * with $command; returns its payload.
     */
    private function awaitClientMessage(Node $node, PeerConnection $client, string $command): string
    {
        for ($i = 0; $i < 2000; $i++) {
            $node->poll(5);
            foreach ($client->readAvailable(0) as $message) {
                if ($message['command'] === $command) {
                    return $message['payload'];
                }
            }
            usleep(1000);
        }
        $this->fail("Timed out waiting for client message {$command}");
    }

    // ------------------------------------------------------------ codec tests

    public function testHeadersCodecRoundTripAndCap(): void
    {
        $headers = [];
        for ($i = 0; $i < SyncMessages::MAX_HEADERS_PER_MESSAGE; $i++) {
            $headers[] = new BlockHeader(1, str_repeat("\x00", 32), str_repeat("\x01", 32), str_repeat("\x02", 32), 1000 + $i, 0x207FFFFF, $i);
        }
        $decoded = SyncMessages::decodeHeaders(SyncMessages::encodeHeaders($headers));
        $this->assertCount(SyncMessages::MAX_HEADERS_PER_MESSAGE, $decoded);
        $this->assertSame($headers[0]->hash(), $decoded[0]->hash());
        $this->assertSame($headers[1999]->hash(), $decoded[1999]->hash());

        // 2001 headers cannot be encoded…
        $tooMany = [...$headers, $headers[0]];
        try {
            SyncMessages::encodeHeaders($tooMany);
            $this->fail('Encoding 2001 headers should throw');
        } catch (ProtocolException) {
            $this->addToAssertionCount(1);
        }

        // …and a hostile count claiming 2001 is rejected from the count.
        try {
            SyncMessages::decodeHeaders(Varint::encode(2001) . str_repeat("\x00", 2001 * 112));
            $this->fail('Decoding 2001 headers should throw');
        } catch (ProtocolException $e) {
            $this->assertStringContainsString('2001', $e->getMessage());
        }

        // Truncated payload.
        $this->expectException(ProtocolException::class);
        SyncMessages::decodeHeaders(substr(SyncMessages::encodeHeaders(\array_slice($headers, 0, 2)), 0, 50));
    }

    public function testEntriesCodecRoundTripAndCaps(): void
    {
        $entries = [
            ['type' => SyncMessages::TYPE_BLOCK, 'hash' => str_repeat("\xAA", 32)],
            ['type' => SyncMessages::TYPE_TX, 'hash' => str_repeat("\xBB", 32)],
        ];
        $this->assertSame($entries, SyncMessages::decodeEntries(SyncMessages::encodeEntries($entries)));

        // Hostile count over the cap.
        try {
            SyncMessages::decodeEntries(Varint::encode(SyncMessages::MAX_ENTRIES_PER_MESSAGE + 1));
            $this->fail('Oversized inventory should throw');
        } catch (ProtocolException) {
            $this->addToAssertionCount(1);
        }

        // Unknown entry type.
        try {
            SyncMessages::decodeEntries(Varint::encode(1) . Varint::encode(99) . str_repeat("\x00", 32));
            $this->fail('Unknown entry type should throw');
        } catch (ProtocolException) {
            $this->addToAssertionCount(1);
        }

        // Trailing bytes.
        SyncMessages::decodeEntries(SyncMessages::encodeEntries($entries));
        $this->expectException(ProtocolException::class);
        SyncMessages::decodeEntries(SyncMessages::encodeEntries($entries) . 'x');
    }

    public function testGetHeadersCodec(): void
    {
        $locator = [str_repeat("\x01", 32), str_repeat("\x02", 32)];
        $stop = str_repeat("\x03", 32);
        $decoded = SyncMessages::decodeGetHeaders(SyncMessages::encodeGetHeaders($locator, $stop));
        $this->assertSame($locator, $decoded['locator']);
        $this->assertSame($stop, $decoded['stopHash']);

        // Locator over the cap.
        $payload = Varint::encode(SyncMessages::MAX_LOCATOR_HASHES + 1)
            . str_repeat("\x00", (SyncMessages::MAX_LOCATOR_HASHES + 1) * 32 + 32);
        $this->expectException(ProtocolException::class);
        SyncMessages::decodeGetHeaders($payload);
    }

    public function testBlockLocatorBuildAndForkFind(): void
    {
        $hashes = [];
        for ($i = 0; $i < 30; $i++) {
            $hashes[] = str_pad((string) $i, 32, "\x00", \STR_PAD_LEFT);
        }
        $locator = BlockLocator::build($hashes);
        $this->assertSame($hashes[29], $locator[0]); // newest first
        $this->assertSame($hashes[28], $locator[1]); // steps back one at first
        $this->assertSame($hashes[0], $locator[\count($locator) - 1]); // always ends at genesis

        $heightByHash = [\hash('sha256', 'a') => 3];
        $heightByHash[$hashes[7]] = 7;
        $heightByHash[$hashes[29]] = 29;
        $this->assertSame(29, BlockLocator::findForkHeight($locator, $heightByHash));
        $this->assertSame(3, BlockLocator::findForkHeight([\hash('sha256', 'x'), \hash('sha256', 'a')], $heightByHash));
        $this->assertNull(BlockLocator::findForkHeight([str_repeat("\xFF", 32)], $heightByHash));
        $this->assertSame([], BlockLocator::build([]));
    }

    // ------------------------------------------------------------- orphan pool

    public function testOrphanPoolCountAndByteLimits(): void
    {
        $makeBlock = function (int $i): Block {
            $coinbase = Block::coinbaseTx(
                Output::payToAddress(50 * ChainParams::COIN, $this->addressFor(self::$alice)),
                $i,
            );
            return Block::create(str_repeat("\x00", 32), [$coinbase], $this->genesisTs + $i, 0x207FFFFF);
        };

        // Count cap with FIFO eviction.
        $pool = new OrphanPool(3, 16_000_000);
        $blocks = [$makeBlock(0), $makeBlock(1), $makeBlock(2), $makeBlock(3)];
        foreach ($blocks as $block) {
            $pool->add($block);
        }
        $this->assertSame(3, $pool->count());
        $this->assertFalse($pool->has($blocks[0]->hash()), 'oldest orphan evicted');
        $this->assertTrue($pool->has($blocks[3]->hash()));

        // Byte cap sized to exactly one block: the second evicts the first.
        $size = \strlen(BlockSerializer::serialize($blocks[0]));
        $bytePool = new OrphanPool(100, $size);
        $bytePool->add($blocks[0]);
        $bytePool->add($blocks[1]);
        $this->assertSame(1, $bytePool->count());
        $this->assertFalse($bytePool->has($blocks[0]->hash()));
        $this->assertTrue($bytePool->has($blocks[1]->hash()));
        $this->assertLessThanOrEqual($size, $bytePool->totalBytes());

        // findByParent + remove.
        $child = $makeBlock(9);
        $bytePool->add($child);
        $this->assertSame($child->hash(), $bytePool->findByParent(str_repeat("\x00", 32))?->hash());
        $bytePool->remove($child->hash());
        $this->assertFalse($bytePool->has($child->hash()));
        $this->assertSame(0, (new OrphanPool())->count());
    }

    // ------------------------------------------------------------ sync flows

    public function testTwoNodeSyncReorgsShorterChainOntoLonger(): void
    {
        $chainA = $this->genesisChain();
        $chainB = $this->genesisChain();
        $this->assertSame($chainA->getTipHash(), $chainB->getTipHash(), 'genesis identical on both nodes');

        // A builds a 2-block branch paying Alice; B a competing 1-block
        // branch paying Bob.
        $this->mineNext($chainA, self::$alice, $this->genesisTs + 600);
        $a2 = $this->mineNext($chainA, self::$alice, $this->genesisTs + 1200);
        $this->mineNext($chainB, self::$bob, $this->genesisTs + 600);
        $this->assertSame(1, $chainB->getHeight());

        $nodeA = $this->makeNode($chainA);
        $nodeB = $this->makeNode($chainB);
        $nodeB->connectToPeer($nodeA->getAddress());

        $this->pumpUntil(
            function () use ($chainA, $chainB): bool {
                // Tip equality with A's height-2 tip implies B reorged onto it.
                return $this->chainHeightAtLeast($chainB, 2)
                    && $chainB->getTipHash() === $chainA->getTipHash();
            },
            static function () use ($nodeA, $nodeB): void {
                $nodeA->poll(5);
                $nodeB->poll(5);
            },
            'node B syncing onto node A chain',
        );

        $this->assertSame(2, $chainB->getHeight());
        $this->assertSame($a2->hash(), $chainB->getTipHash());
        // B's competing coinbase was disconnected via undo…
        $this->assertSame(0, $chainB->getBalanceForLockHash(self::$bob->publicKeyHash()));
        // …and A's branch is now B's chain: genesis + A1 + A2 to Alice.
        $this->assertSame(150 * ChainParams::COIN, $chainB->getBalanceForLockHash(self::$alice->publicKeyHash()));
        $this->assertSame(2, $chainA->getHeight());
    }

    public function testInvAnnounceSyncsNewBlock(): void
    {
        $chainA = $this->genesisChain();
        $chainB = $this->genesisChain();
        $nodeA = $this->makeNode($chainA);
        $nodeB = $this->makeNode($chainB);
        $outbound = $nodeB->connectToPeer($nodeA->getAddress());

        $this->pumpUntil(
            static function () use ($outbound, $nodeA): bool {
                if (!$outbound->isHandshakeComplete()) {
                    return false;
                }
                // Both sides must see the handshake complete: announcements
                // only go to established peers.
                foreach ($nodeA->getServer()->getPeers() as $peer) {
                    if ($peer->isHandshakeComplete()) {
                        return true;
                    }
                }
                return false;
            },
            static function () use ($nodeA, $nodeB): void {
                $nodeA->poll(5);
                $nodeB->poll(5);
            },
            'handshake between nodes',
        );

        // Mine on A after connecting, then announce: B should fetch it
        // via inv -> getdata -> block, no headers exchange needed.
        $a1 = $this->mineNext($chainA, self::$alice, $this->genesisTs + 600);
        $nodeA->announceBlock($a1);

        $this->pumpUntil(
            static fn (): bool => $chainB->getHeight() === 1 && $chainB->getTipHash() === $a1->hash(),
            static function () use ($nodeA, $nodeB): void {
                $nodeA->poll(5);
                $nodeB->poll(5);
            },
            'node B receiving announced block',
        );
        $this->assertSame(100 * ChainParams::COIN, $chainB->getBalanceForLockHash(self::$alice->publicKeyHash()));
    }

    public function testOutOfOrderBlocksReconnectFromOrphanPool(): void
    {
        $chainA = $this->genesisChain();
        $a1 = $this->mineNext($chainA, self::$alice, $this->genesisTs + 600);
        $a2 = $this->mineNext($chainA, self::$alice, $this->genesisTs + 1200);

        $chainB = $this->genesisChain();
        $nodeB = $this->makeNode($chainB);
        [$client] = $this->manualHandshake($nodeB, 2);

        // Node asks for headers (peer claims height 2); the manual
        // client answers with A's two headers.
        $this->awaitClientMessage($nodeB, $client, 'getheaders');
        $client->sendMessage('headers', SyncMessages::encodeHeaders([$a1->getHeader(), $a2->getHeader()]));

        $getdataPayload = $this->awaitClientMessage($nodeB, $client, 'getdata');
        $requested = SyncMessages::decodeEntries($getdataPayload);
        $this->assertSame(
            [$a1->hash(), $a2->hash()],
            array_map(static fn (array $e): string => $e['hash'], $requested),
        );

        // Deliver the child first: parent unknown (only pending) -> orphan pool.
        $client->sendMessage('block', SyncMessages::encodeBlock($a2));
        $this->pumpUntil(
            static fn (): bool => $nodeB->getOrphanPool()->has($a2->hash()),
            static function () use ($nodeB, $client): void {
                $nodeB->poll(5);
                $client->readAvailable(0);
            },
            'A2 entering orphan pool',
        );
        $this->assertSame(0, $chainB->getHeight());
        $this->assertSame(1, $nodeB->getOrphanPool()->count());

        // Deliver the parent: connects, then the orphan child follows.
        $client->sendMessage('block', SyncMessages::encodeBlock($a1));
        $this->pumpUntil(
            function () use ($chainB, $a2): bool {
                return $this->chainHeightAtLeast($chainB, 2) && $chainB->getTipHash() === $a2->hash();
            },
            static function () use ($nodeB, $client): void {
                $nodeB->poll(5);
                $client->readAvailable(0);
            },
            'orphan chain reconnecting',
        );
        $this->assertFalse($nodeB->getOrphanPool()->has($a2->hash()));
        $this->assertSame(0, $nodeB->getOrphanPool()->count());
    }

    // ------------------------------------------------------------- hostile peers

    public function testInvalidHeaderPoWIsBannedAndDropped(): void
    {
        $chainB = $this->genesisChain();
        $nodeB = $this->makeNode($chainB);
        [$client, $serverPeer] = $this->manualHandshake($nodeB, 1);
        $this->awaitClientMessage($nodeB, $client, 'getheaders');

        // A header linking to genesis but failing its own PoW target.
        $bad = new BlockHeader(
            1,
            $chainB->getTipHash(),
            str_repeat("\x00", 32),
            str_repeat("\x00", 32),
            $this->genesisTs + 600,
            $chainB->getParams()->getGenesisBits(),
            0,
        );
        while (ProofOfWork::isValid($bad)) {
            $bad = $bad->withNonce($bad->getNonce() + 1);
        }
        $client->sendMessage('headers', SyncMessages::encodeHeaders([$bad]));

        $this->pumpUntil(
            static fn (): bool => !\in_array($serverPeer, $nodeB->getServer()->getPeers(), true),
            static function () use ($nodeB, $client): void {
                $nodeB->poll(5);
                try {
                    $client->readAvailable(0);
                } catch (ProtocolException) {
                    // closed by the node — expected
                }
            },
            'node disconnecting invalid-header peer',
        );
        $this->assertGreaterThanOrEqual(Node::BAN_THRESHOLD, $serverPeer->getBanScore());
        $this->assertSame(0, $chainB->getHeight());
    }

    public function testTamperedBlockBodyIsBannedAndNotStored(): void
    {
        $chainA = $this->genesisChain();
        $a1 = $this->mineNext($chainA, self::$alice, $this->genesisTs + 600);

        $chainB = $this->genesisChain();
        $nodeB = $this->makeNode($chainB);
        [$client, $serverPeer] = $this->manualHandshake($nodeB, 1);
        $this->awaitClientMessage($nodeB, $client, 'getheaders');
        $client->sendMessage('headers', SyncMessages::encodeHeaders([$a1->getHeader()]));
        $this->awaitClientMessage($nodeB, $client, 'getdata');

        // Same header (so the hash is the requested one) but a coinbase
        // claiming 51 coins: witness/txid merkle roots no longer match.
        $tamperedTx = Block::coinbaseTx(
            Output::payToAddress(51 * ChainParams::COIN, $this->addressFor(self::$alice)),
            1,
        );
        $tampered = new Block($a1->getHeader(), [$tamperedTx]);
        $client->sendMessage('block', SyncMessages::encodeBlock($tampered));

        $this->pumpUntil(
            static fn (): bool => !\in_array($serverPeer, $nodeB->getServer()->getPeers(), true),
            static function () use ($nodeB, $client): void {
                $nodeB->poll(5);
                try {
                    $client->readAvailable(0);
                } catch (ProtocolException) {
                }
            },
            'node disconnecting tampered-block peer',
        );
        $this->assertGreaterThanOrEqual(Node::BAN_THRESHOLD, $serverPeer->getBanScore());
        $this->assertSame(0, $chainB->getHeight(), 'invalid block must not be stored');
        $this->assertSame(50 * ChainParams::COIN, $chainB->getBalanceForLockHash(self::$alice->publicKeyHash()));
    }

    public function testUnrequestedBlockPenalizedAndDropped(): void
    {
        $chainA = $this->genesisChain();
        $a1 = $this->mineNext($chainA, self::$alice, $this->genesisTs + 600);

        $chainB = $this->genesisChain();
        $nodeB = $this->makeNode($chainB);
        [$client, $serverPeer] = $this->manualHandshake($nodeB, 0);

        $client->sendMessage('block', SyncMessages::encodeBlock($a1));
        for ($i = 0; $i < 100; $i++) {
            $nodeB->poll(5);
            usleep(1000);
        }

        $this->assertSame(Node::PENALTY_UNREQUESTED_BLOCK, $serverPeer->getBanScore());
        $this->assertSame(0, $chainB->getHeight(), 'unrequested block must not connect');
        $this->assertSame(0, $nodeB->getOrphanPool()->count(), 'unrequested block must not be pooled');
        $this->assertTrue(
            \in_array($serverPeer, $nodeB->getServer()->getPeers(), true),
            'a single unsolicited block penalizes but does not yet disconnect',
        );
    }

    public function testMessageRateLimitDisconnectsFloodingPeer(): void
    {
        $chainB = $this->genesisChain();
        $nodeB = $this->makeNode($chainB);
        [$client, $serverPeer] = $this->manualHandshake($nodeB, 0);

        // 60 valid-but-empty inv messages in a burst: over the 50/sec cap.
        $emptyInv = SyncMessages::encodeEntries([]);
        for ($i = 0; $i < Node::RATE_LIMIT_MESSAGES_PER_SECOND + 10; $i++) {
            $client->sendMessage('inv', $emptyInv);
        }

        $this->pumpUntil(
            static fn (): bool => !\in_array($serverPeer, $nodeB->getServer()->getPeers(), true),
            static function () use ($nodeB): void {
                $nodeB->poll(5);
            },
            'rate-limited peer being disconnected',
        );
        $this->assertGreaterThanOrEqual(Node::BAN_THRESHOLD, $serverPeer->getBanScore());
    }

    // ------------------------------------------------- M6c fix 1: fork rollback

    public function testFailedForkSwitchRollsBackToOriginalChain(): void
    {
        $coin = ChainParams::COIN;
        $chain = $this->genesisChain();
        $genesis = $chain->getBlock(0);
        \assert($genesis !== null);
        $this->mineNext($chain, self::$alice, $this->genesisTs + 600);
        $t2 = $this->mineNext($chain, self::$alice, $this->genesisTs + 1200);

        $utxoKeysBefore = array_keys($chain->getUtxoSet()->all());
        sort($utxoKeysBefore);
        $aliceBefore = $chain->getBalanceForLockHash(self::$alice->publicKeyHash());

        // Fork from genesis: F1, F2 valid (side branch, equal work each
        // step), F3 claims 51 coins — structurally fine, but its
        // coinbase exceeds subsidy+fees, so it fails at connect time,
        // after the switch has disconnected T1/T2.
        $mkFork = function (string $prev, int $height, int $ts, int $amount) use ($chain): Block {
            $cb = Block::coinbaseTx(
                Output::payToAddress($amount, $this->addressFor(self::$bob)),
                $height,
            );
            $bits = ProofOfWork::nextRequiredBits($height, $chain->getHeaders(), $chain->getParams());
            return ProofOfWork::mine(Block::create($prev, [$cb], $ts, $bits));
        };
        $f1 = $mkFork($genesis->hash(), 1, $this->genesisTs + 600, 50 * $coin);
        $f2 = $mkFork($f1->hash(), 2, $this->genesisTs + 1200, 50 * $coin);
        $f3 = $mkFork($f2->hash(), 3, $this->genesisTs + 1800, 51 * $coin);

        $this->assertSame(2, $chain->acceptBlock($f1), 'F1 side-stored (equal work path)');
        $this->assertSame(2, $chain->acceptBlock($f2), 'F2 side-stored (ties tip work)');
        $this->assertSame($t2->hash(), $chain->getTipHash());

        try {
            $chain->acceptBlock($f3);
            $this->fail('Overclaiming fork block should be rejected');
        } catch (\BtcQuantumProof\Block\InvalidBlockException $e) {
            $this->assertStringContainsString('exceeds subsidy', $e->getMessage());
        }

        // Rolled back onto the original best chain, UTXO set identical.
        $this->assertSame($t2->hash(), $chain->getTipHash());
        $this->assertSame(2, $chain->getHeight());
        $utxoKeysAfter = array_keys($chain->getUtxoSet()->all());
        sort($utxoKeysAfter);
        $this->assertSame($utxoKeysBefore, $utxoKeysAfter);
        $this->assertSame($aliceBefore, $chain->getBalanceForLockHash(self::$alice->publicKeyHash()));
        $this->assertSame(0, $chain->getBalanceForLockHash(self::$bob->publicKeyHash()));

        // The bad block is remembered invalid and never retried; its
        // child is marked invalid on arrival too.
        $this->assertTrue($chain->isBlockInvalid($f3->hash()));
        $f4 = $mkFork($f3->hash(), 4, $this->genesisTs + 2400, 50 * $coin);
        try {
            $chain->acceptBlock($f4);
            $this->fail('Descendant of invalid block should be rejected');
        } catch (\BtcQuantumProof\Block\InvalidBlockException) {
            $this->addToAssertionCount(1);
        }
        $this->assertTrue($chain->isBlockInvalid($f4->hash()));
        $this->assertSame($t2->hash(), $chain->getTipHash());
    }

    public function testNodeRollsBackWhenForkBlockFailsValidation(): void
    {
        $coin = ChainParams::COIN;
        // Node's local chain: genesis + T1 (Alice).
        $chainB = $this->genesisChain();
        $genesis = $chainB->getBlock(0);
        \assert($genesis !== null);
        $t1 = $this->mineNext($chainB, self::$alice, $this->genesisTs + 600);
        $nodeB = $this->makeNode($chainB);

        // Fork branch F1 (valid), F2 (coinbase overclaim -> UTXO-stage
        // failure after T1 is disconnected during the switch).
        $mkFork = function (string $prev, int $height, int $ts, int $amount): Block {
            $cb = Block::coinbaseTx(
                Output::payToAddress($amount, $this->addressFor(self::$bob)),
                $height,
            );
            return ProofOfWork::mine(Block::create($prev, [$cb], $ts, 0x207FFFFF));
        };
        $f1 = $mkFork($genesis->hash(), 1, $this->genesisTs + 600, 50 * $coin);
        $f2 = $mkFork($f1->hash(), 2, $this->genesisTs + 1200, 51 * $coin);

        [$client, $serverPeer] = $this->manualHandshake($nodeB, 2);
        $this->awaitClientMessage($nodeB, $client, 'getheaders');
        $client->sendMessage('headers', SyncMessages::encodeHeaders([$f1->getHeader(), $f2->getHeader()]));
        $this->awaitClientMessage($nodeB, $client, 'getdata');
        $client->sendMessage('block', SyncMessages::encodeBlock($f1));
        $client->sendMessage('block', SyncMessages::encodeBlock($f2));

        $this->pumpUntil(
            static fn (): bool => !\in_array($serverPeer, $nodeB->getServer()->getPeers(), true),
            static function () use ($nodeB, $client): void {
                $nodeB->poll(5);
                try {
                    $client->readAvailable(0);
                } catch (ProtocolException) {
                }
            },
            'node banning the invalid fork block sender',
        );

        // Back on the original tip with the original UTXO set.
        $this->assertSame($t1->hash(), $chainB->getTipHash());
        $this->assertSame(1, $chainB->getHeight());
        $this->assertSame(100 * $coin, $chainB->getBalanceForLockHash(self::$alice->publicKeyHash()));
        $this->assertSame(0, $chainB->getBalanceForLockHash(self::$bob->publicKeyHash()));
        $this->assertTrue($chainB->isBlockInvalid($f2->hash()));
        $this->assertGreaterThanOrEqual(Node::BAN_THRESHOLD, $serverPeer->getBanScore());
    }

    // ---------------------------------------------- M6c fix 2: most-work wins

    private function retargetParams(): ChainParams
    {
        return new ChainParams(
            networkId: 'regtest',
            powLimitBits: 0x207FFFFF,
            targetSpacing: 600,
            retargetInterval: 2,
            genesisBits: 0x207FFFFF,
            coinbaseMaturity: 2,
        );
    }

    public function testShorterChainWithMoreWorkWins(): void
    {
        $params = $this->retargetParams();

        // Long, easy chain: on-schedule timestamps keep bits at genesis.
        $long = $this->genesisChainWith($params);
        for ($i = 1; $i <= 4; $i++) {
            $this->mineNext($long, self::$alice, $this->genesisTs + 600 * $i);
        }
        $this->assertSame(4, $long->getHeight());

        // Short, hard chain: fast timestamps retarget to harder bits at
        // height 2, so it outweighs the longer chain with fewer blocks.
        $short = $this->genesisChainWith($params);
        $this->assertSame($long->getBlock(0)?->hash(), $short->getBlock(0)?->hash(), 'identical genesis');
        $this->mineNext($short, self::$bob, $this->genesisTs + 10);
        $shortH2 = $this->mineNext($short, self::$bob, $this->genesisTs + 20);
        $shortH3 = $this->mineNext($short, self::$bob, $this->genesisTs + 30);
        $this->assertNotSame($params->getGenesisBits(), $shortH2->getHeader()->getBits(), 'retarget made it harder');

        $this->assertGreaterThan(
            0,
            ProofOfWork::compareWork($short->getCumulativeWork(), $long->getCumulativeWork()),
            'short chain carries more cumulative work',
        );

        $long->acceptBlock($short->getBlock(1) ?? throw new \RuntimeException('missing'));
        $this->assertSame(4, $long->getHeight(), 'first short block alone does not outweigh');
        $long->acceptBlock($shortH2);
        $this->assertSame(2, $long->getHeight(), 'switched once cumulative work passed');
        $long->acceptBlock($shortH3);
        $this->assertSame(3, $long->getHeight());
        $this->assertSame($shortH3->hash(), $long->getTipHash());
        $this->assertSame(150 * ChainParams::COIN, $long->getBalanceForLockHash(self::$bob->publicKeyHash()));
    }

    public function testNodeSyncsOntoShorterHeavierChain(): void
    {
        $params = $this->retargetParams();
        $long = $this->genesisChainWith($params);
        for ($i = 1; $i <= 4; $i++) {
            $this->mineNext($long, self::$alice, $this->genesisTs + 600 * $i);
        }
        $short = $this->genesisChainWith($params);
        $this->mineNext($short, self::$bob, $this->genesisTs + 10);
        $this->mineNext($short, self::$bob, $this->genesisTs + 20);
        $shortTip = $this->mineNext($short, self::$bob, $this->genesisTs + 30);

        $nodeLong = $this->makeNode($long);
        $nodeShort = $this->makeNode($short);
        $nodeLong->connectToPeer($nodeShort->getAddress());

        $this->pumpUntil(
            static function () use ($long, $shortTip): bool {
                return $long->getHeight() === 3 && $long->getTipHash() === $shortTip->hash();
            },
            static function () use ($nodeLong, $nodeShort): void {
                $nodeLong->poll(5);
                $nodeShort->poll(5);
            },
            'long node switching to shorter heavier chain',
        );
        $this->assertSame(150 * ChainParams::COIN, $long->getBalanceForLockHash(self::$bob->publicKeyHash()));
        $this->assertSame(50 * ChainParams::COIN, $long->getBalanceForLockHash(self::$alice->publicKeyHash()));
    }

    public function testBlockWorkKnownVectors(): void
    {
        $mk = static fn (int $bits): BlockHeader => new BlockHeader(
            1,
            str_repeat("\x00", 32),
            str_repeat("\x00", 32),
            str_repeat("\x00", 32),
            0,
            $bits,
            0,
        );
        $this->assertSame('2', ProofOfWork::blockWork($mk(0x207FFFFF)));
        $this->assertSame('4295032833', ProofOfWork::blockWork($mk(0x1D00FFFF)), 'Bitcoin genesis work');
        $this->assertSame('512', ProofOfWork::blockWork($mk(0x1F7FFFFF)));
        $this->assertSame('4295032835', ProofOfWork::addWork('4295032833', '2'));
        $this->assertGreaterThan(0, ProofOfWork::compareWork('1000', '999'));
        $this->assertSame(0, ProofOfWork::compareWork('0042', '42'));
    }

    // ------------------------------------------------------- M6c: tx relay

    public function testTxRelayAndMiningAcrossNodes(): void
    {
        $coin = ChainParams::COIN;
        $chainA = $this->genesisChain();
        $chainB = $this->genesisChain();
        // Identical height-1 blocks on both (genesis matures at height 2).
        $this->mineNext($chainA, self::$alice, $this->genesisTs + 600);
        $this->mineNext($chainB, self::$alice, $this->genesisTs + 600);

        $nodeA = $this->makeNode($chainA, true);
        $nodeB = $this->makeNode($chainB, true);
        $outbound = $nodeB->connectToPeer($nodeA->getAddress());
        $this->pumpUntil(
            static function () use ($outbound, $nodeA): bool {
                if (!$outbound->isHandshakeComplete()) {
                    return false;
                }
                foreach ($nodeA->getServer()->getPeers() as $peer) {
                    if ($peer->isHandshakeComplete()) {
                        return true;
                    }
                }
                return false;
            },
            static function () use ($nodeA, $nodeB): void {
                $nodeA->poll(5);
                $nodeB->poll(5);
            },
            'handshake between mempool nodes',
        );

        $genesisTx = $chainA->getBlock(0)?->getTransaction(0) ?? throw new \RuntimeException('missing genesis');
        $fee = 100_000;
        $tx = $this->spendTx(
            new OutPoint($genesisTx->txid(), 0),
            $genesisTx->getOutput(0),
            self::$alice,
            self::$bob,
            50 * $coin - $fee,
        );
        $nodeB->submitTransaction($tx);

        $mempoolA = $nodeA->getMempool() ?? throw new \RuntimeException('missing mempool');
        $this->pumpUntil(
            static fn (): bool => $mempoolA->has($tx->txid()),
            static function () use ($nodeA, $nodeB): void {
                $nodeA->poll(5);
                $nodeB->poll(5);
            },
            'transaction relayed from B to A',
        );

        $mined = $nodeA->mineBlock(self::$alice, $this->genesisTs + 1200);
        $minedTxids = array_map(
            static fn (\BtcQuantumProof\Transaction\Transaction $t): string => $t->txid(),
            $mined->getTransactions(),
        );
        $this->assertContains($tx->txid(), $minedTxids);
        $this->assertSame(50 * $coin + $fee, $mined->getTransaction(0)->getOutput(0)->getAmount());
        $this->assertSame(0, $mempoolA->count(), 'confirmed tx leaves the mempool');

        $this->pumpUntil(
            static function () use ($chainB, $mined): bool {
                return $chainB->getHeight() === 2 && $chainB->getTipHash() === $mined->hash();
            },
            static function () use ($nodeA, $nodeB): void {
                $nodeA->poll(5);
                $nodeB->poll(5);
            },
            'node B syncing the mined block',
        );
        $mempoolB = $nodeB->getMempool() ?? throw new \RuntimeException('missing mempool');
        $this->assertSame(0, $mempoolB->count());
        $this->assertSame(50 * $coin - $fee, $chainB->getBalanceForLockHash(self::$bob->publicKeyHash()));
        $this->assertSame(100 * $coin + $fee, $chainA->getBalanceForLockHash(self::$alice->publicKeyHash()));
    }

    public function testInvalidTxFromPeerIsPenalized(): void
    {
        $coin = ChainParams::COIN;
        $chainB = $this->genesisChain();
        $this->mineNext($chainB, self::$alice, $this->genesisTs + 600);
        $this->mineNext($chainB, self::$alice, $this->genesisTs + 1200);
        $nodeB = $this->makeNode($chainB, true);

        $genesisTx = $chainB->getBlock(0)?->getTransaction(0) ?? throw new \RuntimeException('missing genesis');
        // Properly signed spend with Alice's key, then tamper the witness
        // signature so verification fails: transaction structure is valid but
        // the signature does not match the public key, triggering
        // MempoolReject::invalid → peer penalisation + disconnect.
        $badTx = $this->spendTx(
            new OutPoint($genesisTx->txid(), 0),
            $genesisTx->getOutput(0),
            self::$alice,
            self::$bob,
            50 * $coin - 100_000,
        );
        $witness = $badTx->getWitness(0);
        \assert($witness !== null, 'tx should have a witness');
        $sig = $witness->getSignature();
        // Flip the first byte of the signature to make it invalid.
        $tamperedSig = "\x01" . substr($sig, 1);
        $badTx->setWitness(0, new Witness($witness->getPublicKeyRaw(), $tamperedSig, $witness->getAlgorithm()));

        [$client, $serverPeer] = $this->manualHandshake($nodeB, 2);
        $client->sendMessage('tx', \BtcQuantumProof\Serializer\TransactionSerializer::serialize($badTx));

        $this->pumpUntil(
            static fn (): bool => !\in_array($serverPeer, $nodeB->getServer()->getPeers(), true),
            static function () use ($nodeB, $client): void {
                $nodeB->poll(5);
                try {
                    $client->readAvailable(0);
                } catch (ProtocolException) {
                }
            },
            'node disconnecting invalid-tx sender',
        );
        $this->assertGreaterThanOrEqual(Node::BAN_THRESHOLD, $serverPeer->getBanScore());
        $mempool = $nodeB->getMempool() ?? throw new \RuntimeException('missing mempool');
        $this->assertSame(0, $mempool->count());
    }
}
