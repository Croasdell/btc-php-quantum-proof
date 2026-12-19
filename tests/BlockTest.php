<?php

declare(strict_types=1);

namespace BtcQuantumProof\Tests;

use BtcQuantumProof\Address\PQAddress;
use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Block\BlockHeader;
use BtcQuantumProof\Block\InvalidBlockException;
use BtcQuantumProof\Chain\BlockValidator;
use BtcQuantumProof\Chain\ChainParams;
use BtcQuantumProof\Chain\ProofOfWork;
use BtcQuantumProof\Crypto\Key;
use BtcQuantumProof\Crypto\OpenSSLSignatureProvider;
use BtcQuantumProof\Crypto\SignatureProvider;
use BtcQuantumProof\Serializer\BlockSerializer;
use BtcQuantumProof\Transaction\Input;
use BtcQuantumProof\Transaction\OutPoint;
use BtcQuantumProof\Transaction\Output;
use BtcQuantumProof\Transaction\Signer;
use BtcQuantumProof\Transaction\Transaction;
use BtcQuantumProof\Transaction\Witness;
use PHPUnit\Framework\TestCase;

class BlockTest extends TestCase
{
    private static OpenSSLSignatureProvider $provider;
    private static Key $alice;
    private static Key $bob;

    private ChainParams $params;
    private BlockValidator $validator;
    private Signer $signer;
    private int $now;

    public static function setUpBeforeClass(): void
    {
        self::$provider = new OpenSSLSignatureProvider();
        self::$alice = self::makeKey();
        self::$bob = self::makeKey();
    }

    protected function setUp(): void
    {
        $this->now = 1_700_000_000;
        $this->params = ChainParams::regtest();
        $now = $this->now;
        $this->validator = new BlockValidator($this->params, static fn () => $now);
        $this->signer = new Signer(self::$provider, 'regtest');
    }

    private static function makeKey(): Key
    {
        $keys = self::$provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        return new Key($keys['publicKey'], SignatureProvider::ALGO_ML_DSA_65, 'regtest', $keys['privateKey']);
    }

    private function coinbaseFor(Key $miner, int $amount = 50 * 100_000_000, int $height = 0): Transaction
    {
        $addr = PQAddress::fromPublicKeyRaw($miner->getPublicKeyRaw(), PQAddress::VERSION_MAINNET, 'regtest');
        return Block::coinbaseTx(Output::payToAddress($amount, $addr), $height);
    }

    /** Mine a genesis block paying $miner, at the fixed test clock. */
    private function genesis(Key $miner): Block
    {
        $block = Block::create(
            str_repeat("\x00", 32),
            [$this->coinbaseFor($miner)],
            $this->now - 600,
            $this->params->getGenesisBits()
        );
        return ProofOfWork::mine($block, 100_000);
    }

    /** A signed spend of the genesis coinbase from Alice to Bob. */
    private function aliceSpend(Block $genesis): Transaction
    {
        $prev = $genesis->getTransaction(0)->getOutput(0);
        $tx = new Transaction(version: 1);
        $tx->addInput(new Input(OutPoint::fromTransaction($genesis->getTransaction(0), 0)));
        $bobAddr = PQAddress::fromPublicKeyRaw(self::$bob->getPublicKeyRaw(), PQAddress::VERSION_MAINNET, 'regtest');
        $tx->addOutput(Output::payToAddress(40 * 100_000_000, $bobAddr));
        $this->signer->signInput($tx, 0, self::$alice, $prev);
        return $tx;
    }

    private function secondBlock(Block $genesis): Block
    {
        $block = Block::create(
            $genesis->hash(),
            [$this->coinbaseFor(self::$bob, height: 1), $this->aliceSpend($genesis)],
            $this->now,
            $this->params->getGenesisBits()
        );
        return ProofOfWork::mine($block, 100_000);
    }

    public function testValidBlocks(): void
    {
        $genesis = $this->genesis(self::$alice);
        $this->validator->validate($genesis, [], 0);

        $block2 = $this->secondBlock($genesis);
        $this->validator->validate($block2, [$genesis->getHeader()], 1);

        $this->assertTrue(ProofOfWork::isValid($block2->getHeader()));
        $this->assertSame(2, $block2->getTransactionCount());
        $this->addToAssertionCount(1); // reaching here means both validate() calls passed
    }

    public function testBlockSerializationRoundTrip(): void
    {
        $genesis = $this->genesis(self::$alice);
        $block2 = $this->secondBlock($genesis);

        $parsed = BlockSerializer::deserialize(BlockSerializer::serialize($block2));
        $this->assertSame($block2->hashHex(), $parsed->hashHex());
        $this->assertSame(2, $parsed->getTransactionCount());
        $this->assertSame(
            $block2->getTransaction(1)->getWitness(0)->getSignature(),
            $parsed->getTransaction(1)->getWitness(0)->getSignature()
        );
        $this->assertSame(
            $genesis->getTransaction(0)->txid(),
            $parsed->getTransaction(1)->getInput(0)->getOutPoint()->getTxid()
        );
    }

    public function testBadProofOfWorkRejected(): void
    {
        $genesis = $this->genesis(self::$alice);

        // Find a nonce whose hash misses the (easy regtest) target.
        $header = $genesis->getHeader();
        $badNonce = $header->getNonce();
        while (ProofOfWork::isValid($header->withNonce($badNonce))) {
            $badNonce++;
        }
        $bad = new Block($header->withNonce($badNonce), $genesis->getTransactions());

        $this->expectException(InvalidBlockException::class);
        $this->validator->validate($bad, [], 0);
    }

    public function testWrongMerkleRootRejected(): void
    {
        $genesis = $this->genesis(self::$alice);
        $bad = new Block(
            $genesis->getHeader()->withMerkleRoot(str_repeat("\xAB", 32)),
            $genesis->getTransactions()
        );

        $this->expectException(InvalidBlockException::class);
        $this->expectExceptionMessageMatches('/Merkle root mismatch/');
        $this->validator->validate($bad, [], 0);
    }

    public function testTamperedWitnessInMinedBlockRejected(): void
    {
        $genesis = $this->genesis(self::$alice);
        $block2 = $this->secondBlock($genesis);

        // Flip a signature byte inside the mined block. The txid (and
        // hence the txid merkle root) is unchanged, but the witness
        // root committed in the header no longer matches.
        $spend = $block2->getTransaction(1);
        $w = $spend->getWitness(0);
        $badSig = $w->getSignature();
        $badSig[0] = $badSig[0] === "\x00" ? "\x01" : "\x00";
        $spend->setWitness(0, new Witness($w->getPublicKeyRaw(), $badSig, $w->getAlgorithm()));

        $this->expectException(InvalidBlockException::class);
        $this->expectExceptionMessageMatches('/Witness merkle root mismatch/');
        $this->validator->validate($block2, [$genesis->getHeader()], 1);
    }

    public function testDuplicateTxidRejected(): void
    {
        $genesis = $this->genesis(self::$alice);
        $spend = $this->aliceSpend($genesis);
        // Same spend twice — the CVE-2012-2459 shape (merkle root computed
        // over a duplicated last transaction could be forged; we reject
        // any block containing duplicate txids outright).
        $block = Block::create(
            $genesis->hash(),
            [$this->coinbaseFor(self::$bob, height: 1), $spend, $spend],
            $this->now,
            $this->params->getGenesisBits()
        );

        $this->expectException(InvalidBlockException::class);
        $this->expectExceptionMessageMatches('/Duplicate transaction id/');
        $this->validator->validate($block, [$genesis->getHeader()], 1);
    }

    public function testOversizeBlockRejected(): void
    {
        // Tight limits for the test; production regtest limits are
        // asserted in testDocumentedSizeAndWeightLimits.
        $params = $this->params->withLimits(10_000, 40_000);
        $validator = new BlockValidator($params, fn () => $this->now);

        // A normal coinbase plus a transaction padded with many outputs
        // until the block exceeds 10 KB (coinbase itself must have
        // exactly one output, so the padding lives in a second tx).
        $addr = PQAddress::fromPublicKeyRaw(self::$alice->getPublicKeyRaw(), PQAddress::VERSION_MAINNET, 'regtest');
        $big = new Transaction(version: 1);
        $big->addInput(new Input(new OutPoint(str_repeat("\x07", 32), 0)));
        $total = 0;
        while ($total <= 12_000) {
            $big->addOutput(Output::payToAddress(1, $addr));
            $total += 41; // amount(8) + version(1) + hash(32)
        }
        $block = Block::create(
            str_repeat("\x00", 32),
            [$this->coinbaseFor(self::$alice), $big],
            $this->now - 600,
            $params->getGenesisBits()
        );

        $this->expectException(InvalidBlockException::class);
        $this->expectExceptionMessageMatches('/exceeds maximum block size/');
        $validator->validate($block, [], 0);
    }

    public function testDocumentedSizeAndWeightLimits(): void
    {
        // Production regtest numbers, also documented in README/ChainParams.
        $this->assertSame(2_000_000, ChainParams::MAX_BLOCK_SIZE);
        $this->assertSame(4_000_000, ChainParams::MAX_BLOCK_WEIGHT);
        $this->assertSame(7200, ChainParams::MAX_FUTURE_BLOCK_TIME);

        // Witness bytes count at a discount: weight < 4 * total size when
        // the block carries a large PQ witness.
        $genesis = $this->genesis(self::$alice);
        $block2 = $this->secondBlock($genesis);
        $weight = $this->validator->blockWeight($block2);
        $size = $this->validator->serializedSize($block2);
        $this->assertLessThan(4 * $size, $weight);
        $this->assertLessThanOrEqual(ChainParams::MAX_BLOCK_WEIGHT, $weight);
    }

    public function testFutureTimestampRejected(): void
    {
        $genesis = $this->genesis(self::$alice);
        $block = Block::create(
            $genesis->hash(),
            [$this->coinbaseFor(self::$bob, height: 1)],
            $this->now + ChainParams::MAX_FUTURE_BLOCK_TIME + 1,
            $this->params->getGenesisBits()
        );

        $this->expectException(InvalidBlockException::class);
        $this->expectExceptionMessageMatches('/too far in the future/');
        $this->validator->validate($block, [$genesis->getHeader()], 1);
    }

    public function testTimestampNotAfterMedianRejected(): void
    {
        // Previous headers at t = 1000,1010,1020,1030,1040 -> median 1020.
        $previous = [];
        for ($i = 0; $i < 5; $i++) {
            $previous[] = $this->dummyHeader(1000 + 10 * $i, $this->params->getGenesisBits());
        }

        $futureOk = 1_700_000_000; // far ahead of the tiny dummy timestamps, passes future check with real clock below
        $validator = new BlockValidator($this->params, static fn () => $futureOk);
        $block = Block::create(
            str_repeat("\x11", 32),
            [$this->coinbaseFor(self::$bob, height: 5)],
            1020, // equal to the median -> must be strictly later
            $this->params->getGenesisBits()
        );

        $this->expectException(InvalidBlockException::class);
        $this->expectExceptionMessageMatches('/median/');
        $validator->validate($block, $previous, 5);
    }

    private function dummyHeader(int $timestamp, int $bits): BlockHeader
    {
        return new BlockHeader(
            1,
            str_repeat("\x00", 32),
            str_repeat("\x00", 32),
            str_repeat("\x00", 32),
            $timestamp,
            $bits,
            0
        );
    }

    public function testRetargetMaths(): void
    {
        // Interval of 10 blocks, 600s spacing -> target timespan 6000s.
        $params = new ChainParams(
            networkId: 'regtest',
            powLimitBits: 0x207FFFFF,
            targetSpacing: 600,
            retargetInterval: 10,
            genesisBits: 0x2000000A,
        );

        // Previous block bits carry over between retarget boundaries,
        // and height 0 uses genesis bits.
        $this->assertSame(0x2000000A, ProofOfWork::nextRequiredBits(0, [], $params));
        $history = $this->history(10, 600, 0x2000000A, 1_000_000);
        $this->assertSame(0x2000000A, ProofOfWork::nextRequiredBits(5, $history, $params));

        // Exactly on schedule (600s spacing): the FULL interval is
        // measured (N gaps for N blocks = 6000s, unlike Bitcoin) so the
        // target is unchanged: canonical compact form of 10 * 256^29.
        $this->assertSame(0x1E0A0000, ProofOfWork::nextRequiredBits(10, $history, $params));

        // Twice as fast (300s spacing, full timespan 3000): target / 2.
        // prev target = 10 * 256^29; new = 5 * 256^29 -> compact 0x1E050000.
        $fast = $this->history(10, 300, 0x2000000A, 1_000_000);
        $this->assertSame(0x1E050000, ProofOfWork::nextRequiredBits(10, $fast, $params));

        // Very fast (100s spacing, full timespan 1000 clamped to 1500): target / 4.
        // new = 2.5 * 256^29 -> compact 0x1E028000.
        $veryFast = $this->history(10, 100, 0x2000000A, 1_000_000);
        $this->assertSame(0x1E028000, ProofOfWork::nextRequiredBits(10, $veryFast, $params));

        // Very slow (3000s spacing, full timespan 30000 clamped to 24000): target * 4.
        // new = 40 * 256^29 -> compact 0x1E280000.
        $slow = $this->history(10, 3000, 0x2000000A, 1_000_000);
        $this->assertSame(0x1E280000, ProofOfWork::nextRequiredBits(10, $slow, $params));

        // At the pow limit already, a slow interval cannot ease further.
        $atLimit = $this->history(10, 3000, 0x207FFFFF, 1_000_000);
        $this->assertSame(0x207FFFFF, ProofOfWork::nextRequiredBits(10, $atLimit, $params));
    }

    /**
     * @return BlockHeader[] timestamps spaced $spacing apart, last block bits $bits
     */
    private function history(int $count, int $spacing, int $bits, int $start): array
    {
        $headers = [];
        for ($i = 0; $i < $count; $i++) {
            $headers[] = $this->dummyHeader($start + $i * $spacing, $bits);
        }
        return $headers;
    }

    public function testCompactBitsRoundTrip(): void
    {
        foreach ([0x1D00FFFF, 0x207FFFFF, 0x1B0404CB, 0x20399999] as $bits) {
            $this->assertSame($bits, ProofOfWork::targetToBits(ProofOfWork::bitsToTarget($bits)));
        }
    }

    public function testRetargetClamps256BitOverflowInsteadOfWrappingToZero(): void
    {
        $params = new ChainParams(
            networkId: 'regtest',
            powLimitBits: 0x207FFFFF,
            targetSpacing: 600,
            retargetInterval: 10,
            genesisBits: 0x20400000,
        );

        // 0x20400000 * 4 = 2^256 (33 bytes: 0x01 followed by 32 zero bytes).
        // Previously normalize32() truncated the high byte to all zeros, returning bits = 0.
        $exactWrap = $this->history(10, 3000, 0x20400000, 1_000_000);
        $bitsExact = ProofOfWork::nextRequiredBits(10, $exactWrap, $params);
        $this->assertSame(0x207FFFFF, $bitsExact);

        // 0x20500000 * 4 overflows 256 bits with non-zero low bytes below powLimit.
        $nonZeroWrap = $this->history(10, 3000, 0x20500000, 1_000_000);
        $bitsNonZero = ProofOfWork::nextRequiredBits(10, $nonZeroWrap, $params);
        $this->assertSame(0x207FFFFF, $bitsNonZero);

        // Very fast interval on a tiny target must never underflow to an unminable zero target.
        $tinyFast = $this->history(10, 100, 0x01010000, 1_000_000);
        $bitsTiny = ProofOfWork::nextRequiredBits(10, $tinyFast, $params);
        $this->assertNotSame(0, $bitsTiny);
        $this->assertSame(0x01010000, $bitsTiny);
    }
}
