<?php

declare(strict_types=1);

namespace BtcQuantumProof\Tests;

use BtcQuantumProof\Address\PQAddress;
use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Block\InvalidBlockException;
use BtcQuantumProof\Chain\Blockchain;
use BtcQuantumProof\Chain\ChainParams;
use BtcQuantumProof\Chain\ChainStoreFactory;
use BtcQuantumProof\Chain\ProofOfWork;
use BtcQuantumProof\Crypto\Key;
use BtcQuantumProof\Crypto\OpenSSLSignatureProvider;
use BtcQuantumProof\Crypto\SignatureProvider;
use BtcQuantumProof\RegtestRunner;
use BtcQuantumProof\Transaction\Input;
use BtcQuantumProof\Transaction\OutPoint;
use BtcQuantumProof\Transaction\Output;
use BtcQuantumProof\Transaction\Signer;
use BtcQuantumProof\Transaction\Transaction;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

class ChainTest extends TestCase
{
    private static OpenSSLSignatureProvider $provider;
    private static Key $alice;
    private static Key $bob;

    private int $now;
    private int $genesisTs;
    private Signer $signer;
    /** @var string[] temp directories to remove in tearDown */
    private array $tempDirs = [];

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
        $this->signer = new Signer(self::$provider, 'regtest');
    }

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            $this->removeDir($dir);
        }
        $this->tempDirs = [];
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

    /** Regtest params with a short coinbase maturity for fast tests. */
    private function params(int $maturity = 2): ChainParams
    {
        return ChainParams::regtest()->withCoinbaseMaturity($maturity);
    }

    private function newChain(ChainParams $params): Blockchain
    {
        return new Blockchain($params, self::$provider, ChainStoreFactory::inMemory(), $this->clock());
    }

    private function addressFor(Key $key): PQAddress
    {
        return PQAddress::fromPublicKeyRaw($key->getPublicKeyRaw(), PQAddress::VERSION_MAINNET, 'regtest');
    }

    private function coinbaseFor(Key $miner, int $amount, int $height): Transaction
    {
        return Block::coinbaseTx(Output::payToAddress($amount, $this->addressFor($miner)), $height);
    }

    /** Fresh chain whose genesis pays the params' height-0 subsidy to $miner. */
    private function chainWithGenesis(ChainParams $params, Key $miner): Blockchain
    {
        $chain = $this->newChain($params);
        $chain->initGenesis(
            Output::payToAddress($params->subsidyAtHeight(0), $this->addressFor($miner)),
            $this->genesisTs
        );
        return $chain;
    }

    /**
     * Build and mine (but do not connect) a block.
     *
     * @param Transaction[] $transactions
     * @param array<int, \BtcQuantumProof\Block\BlockHeader> $headers history for difficulty
     */
    private function buildMinedBlock(
        string $prevHash,
        array $headers,
        int $height,
        array $transactions,
        int $timestamp,
        ChainParams $params,
    ): Block {
        $bits = $height === 0
            ? $params->getGenesisBits()
            : ProofOfWork::nextRequiredBits($height, $headers, $params);
        $block = Block::create($prevHash, $transactions, $timestamp, $bits);
        return ProofOfWork::mine($block, 1_000_000);
    }

    /**
     * Build and mine a block extending the chain tip (not connected).
     *
     * @param Transaction[] $transactions
     */
    private function tipBlock(Blockchain $chain, array $transactions, int $height): Block
    {
        return $this->buildMinedBlock(
            $chain->getTipHash(),
            $chain->getHeaders(),
            $height,
            $transactions,
            $this->genesisTs + $height * 600,
            $chain->getParams()
        );
    }

    /** A signed spend of $prevTx output $vout from $from to $to. */
    private function spendTx(Transaction $prevTx, int $vout, Key $from, Key $to, int $amount): Transaction
    {
        $prevOutput = $prevTx->getOutput($vout);
        $tx = new Transaction(version: 1);
        $tx->addInput(new Input(OutPoint::fromTransaction($prevTx, $vout)));
        $tx->addOutput(Output::payToAddress($amount, $this->addressFor($to)));
        $this->signer->signInput($tx, 0, $from, $prevOutput);
        return $tx;
    }

    /** Assert connecting $block fails with $pattern and leaves the chain untouched. */
    private function assertConnectFails(Blockchain $chain, Block $block, string $pattern): void
    {
        $heightBefore = $chain->getHeight();
        $tipBefore = $chain->getTipHash();
        try {
            $chain->connectBlock($block);
            $this->fail("Expected InvalidBlockException matching {$pattern}");
        } catch (InvalidBlockException $e) {
            $this->assertMatchesRegularExpression($pattern, $e->getMessage());
        }
        $this->assertSame($heightBefore, $chain->getHeight());
        $this->assertSame($tipBefore, $chain->getTipHash());
    }

    private function balanceOf(Blockchain $chain, Key $key): int
    {
        return $chain->getBalanceForLockHash($key->publicKeyHash());
    }

    public function testValidChainAndBalances(): void
    {
        $params = $this->params();
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis($params, self::$alice);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);

        // Height 1: empty block pays Alice again.
        $chain->connectBlock($this->tipBlock($chain, [
            $this->coinbaseFor(self::$alice, 50 * $coin, 1),
        ], 1));

        // Height 2: genesis coinbase is mature (maturity 2). Alice
        // spends 50 to Bob 40 (10 coin fee); Bob mines the block.
        $spend = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 40 * $coin);
        $chain->connectBlock($this->tipBlock($chain, [
            $this->coinbaseFor(self::$bob, 50 * $coin, 2),
            $spend,
        ], 2));

        $this->assertSame(2, $chain->getHeight());
        $this->assertSame(50 * $coin, $this->balanceOf($chain, self::$alice)); // height-1 coinbase
        $this->assertSame(90 * $coin, $this->balanceOf($chain, self::$bob));   // coinbase 50 + spend 40
        $this->assertSame(3, $chain->getUtxoSet()->count());
    }

    public function testDoubleSpendAgainstUtxoSetRejected(): void
    {
        $params = $this->params();
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis($params, self::$alice);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);

        $chain->connectBlock($this->tipBlock($chain, [
            $this->coinbaseFor(self::$alice, 50 * $coin, 1),
        ], 1));
        $spend = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 40 * $coin);
        $chain->connectBlock($this->tipBlock($chain, [
            $this->coinbaseFor(self::$bob, 50 * $coin, 2),
            $spend,
        ], 2));

        // Height 3 spends the already-spent genesis output again.
        $again = $this->tipBlock($chain, [
            $this->coinbaseFor(self::$bob, 50 * $coin, 3),
            $spend,
        ], 3);
        $this->assertConnectFails($chain, $again, '/non-existent or already spent/');
    }

    public function testDoubleSpendWithinBlockRejected(): void
    {
        $params = $this->params();
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis($params, self::$alice);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);

        $chain->connectBlock($this->tipBlock($chain, [
            $this->coinbaseFor(self::$alice, 50 * $coin, 1),
        ], 1));

        // Two different spends (different txids) of the same output.
        $txA = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 40 * $coin);
        $txB = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 39 * $coin);
        $block = $this->tipBlock($chain, [
            $this->coinbaseFor(self::$bob, 50 * $coin, 2),
            $txA,
            $txB,
        ], 2);
        $this->assertConnectFails($chain, $block, '/Double spend within block/');
    }

    public function testOutputsExceedInputsRejected(): void
    {
        $params = $this->params();
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis($params, self::$alice);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);

        $chain->connectBlock($this->tipBlock($chain, [
            $this->coinbaseFor(self::$alice, 50 * $coin, 1),
        ], 1));

        // Creates money from nothing: 51 out for 50 in. The signature
        // is perfectly valid — the chain rule must reject it.
        $tx = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 51 * $coin);
        $block = $this->tipBlock($chain, [
            $this->coinbaseFor(self::$bob, 50 * $coin, 2),
            $tx,
        ], 2);
        $this->assertConnectFails($chain, $block, '/exceed inputs/');
    }

    public function testAmountOverflowRejected(): void
    {
        $params = $this->params();
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis($params, self::$alice);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);

        $chain->connectBlock($this->tipBlock($chain, [
            $this->coinbaseFor(self::$alice, 50 * $coin, 1),
        ], 1));

        // (a) A single output larger than MAX_MONEY.
        $tx = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, ChainParams::MAX_MONEY + 1);
        $block = $this->tipBlock($chain, [
            $this->coinbaseFor(self::$bob, 50 * $coin, 2),
            $tx,
        ], 2);
        $this->assertConnectFails($chain, $block, '/out of range/');

        // (b) Two outputs each within the cap whose sum overflows it.
        $prevOutput = $genesisTx->getOutput(0);
        $tx2 = new Transaction(version: 1);
        $tx2->addInput(new Input(OutPoint::fromTransaction($genesisTx, 0)));
        $tx2->addOutput(Output::payToAddress(15_000_000 * $coin, $this->addressFor(self::$bob)));
        $tx2->addOutput(Output::payToAddress(15_000_000 * $coin, $this->addressFor(self::$bob)));
        $this->signer->signInput($tx2, 0, self::$alice, $prevOutput);
        $block2 = $this->tipBlock($chain, [
            $this->coinbaseFor(self::$bob, 50 * $coin, 2),
            $tx2,
        ], 2);
        $this->assertConnectFails($chain, $block2, '/output sum overflow/');
    }

    public function testImmatureCoinbaseRejected(): void
    {
        $params = $this->params(2);
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis($params, self::$alice);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);
        $spend = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 40 * $coin);

        // Height 1 is too early: genesis coinbase needs height >= 0+2.
        $block = $this->tipBlock($chain, [
            $this->coinbaseFor(self::$bob, 50 * $coin, 1),
            $spend,
        ], 1);
        $this->assertConnectFails($chain, $block, '/immature/');

        // Empty height 1 connects, then the same spend works at height 2.
        $chain->connectBlock($this->tipBlock($chain, [
            $this->coinbaseFor(self::$bob, 50 * $coin, 1),
        ], 1));
        $chain->connectBlock($this->tipBlock($chain, [
            $this->coinbaseFor(self::$alice, 50 * $coin, 2),
            $spend,
        ], 2));
        $this->assertSame(40 * $coin, $this->balanceOf($chain, self::$bob) - 50 * $coin);
    }

    public function testCoinbaseOverclaimRejectedExactClaimAccepted(): void
    {
        $params = $this->params();
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis($params, self::$alice);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);

        $chain->connectBlock($this->tipBlock($chain, [
            $this->coinbaseFor(self::$alice, 50 * $coin, 1),
        ], 1));

        // Fee is 10 coins (50 in, 40 out), so Bob may claim at most 60.
        $spend = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 40 * $coin);
        $greedy = $this->tipBlock($chain, [
            $this->coinbaseFor(self::$bob, 61 * $coin, 2),
            $spend,
        ], 2);
        $this->assertConnectFails($chain, $greedy, '/Coinbase claims/');

        $exact = $this->tipBlock($chain, [
            $this->coinbaseFor(self::$bob, 60 * $coin, 2),
            $spend,
        ], 2);
        $chain->connectBlock($exact);
        $this->assertSame(100 * $coin, $this->balanceOf($chain, self::$bob)); // 60 coinbase + 40 spend
        $this->assertSame(50 * $coin, $this->balanceOf($chain, self::$alice));
    }

    public function testSubsidyScheduleDefaults(): void
    {
        $params = ChainParams::regtest(); // defaults: 50 COIN, halving every 210,000
        $coin = ChainParams::COIN;

        $this->assertSame(50 * $coin, $params->subsidyAtHeight(0));
        $this->assertSame(50 * $coin, $params->subsidyAtHeight(209_999));
        $this->assertSame(25 * $coin, $params->subsidyAtHeight(210_000));
        $this->assertSame(12 * $coin + 50_000_000, $params->subsidyAtHeight(420_000)); // 12.5 coins
        $this->assertSame(0, $params->subsidyAtHeight(210_000 * 63));

        $supply = $params->maxSupply();
        $this->assertLessThanOrEqual(ChainParams::MAX_MONEY, $supply);
        $this->assertGreaterThan(20_900_000 * $coin, $supply);

        $this->expectException(InvalidArgumentException::class);
        $params->subsidyAtHeight(-1);
    }

    public function testCoinbaseMaturityIs100OnAllNetworksByDefault(): void
    {
        // The regtest-net *demo* overrides this to 2 for speed
        // (bin/regtest-net.php), but the network parameters themselves
        // — mainnet, testnet and regtest alike — must stay at 100.
        foreach (['mainnet', 'testnet', 'regtest'] as $network) {
            $base = ChainParams::forNetwork($network);
            $this->assertSame(100, $base->getCoinbaseMaturity(), "{$network} maturity");
            $this->assertSame(ChainParams::DEFAULT_COINBASE_MATURITY, $base->getCoinbaseMaturity());
            // Copies made by the with* helpers must preserve it too.
            $this->assertSame(100, $base->withLimits(1_000, 1_000)->getCoinbaseMaturity());
            $this->assertSame(100, $base->withSubsidy(50 * ChainParams::COIN, 210_000)->getCoinbaseMaturity());
        }
        $this->expectException(InvalidArgumentException::class);
        ChainParams::forNetwork('bogusnet');
    }

    public function testNetworksHaveDistinctGenesisPortsAndUnspendableGenesisSubsidy(): void
    {
        $regtest = ChainParams::regtest();
        $testnet = ChainParams::testnet();
        $mainnet = ChainParams::mainnet();

        // Distinct default ports and genesis timestamps.
        $ports = [$regtest->getDefaultPort(), $testnet->getDefaultPort(), $mainnet->getDefaultPort()];
        $this->assertSame($ports, array_values(array_unique($ports)));
        $stamps = [$regtest->getGenesisTimestamp(), $testnet->getGenesisTimestamp(), $mainnet->getGenesisTimestamp()];
        $this->assertSame($stamps, array_values(array_unique($stamps)));

        // Deterministic genesis blocks differ per network...
        $regGenesis = $regtest->genesisBlock();
        $this->assertSame($regGenesis->hash(), $regtest->genesisBlock()->hash(), 'regtest genesis deterministic');
        $this->assertNotSame($regGenesis->hash(), $testnet->genesisBlock()->hash());

        // ...and the genesis subsidy is locked to the published
        // unspendable genesis hash (no premine anyone can move).
        $expectedLock = \BtcQuantumProof\Crypto\Hash::doubleSha256('BQP-GENESIS-V1-regtest');
        $genesisOutput = $regGenesis->getTransaction(0)->getOutput(0);
        $this->assertSame($expectedLock, $genesisOutput->getLockHash());
        $this->assertSame($regtest->subsidyAtHeight(0), $genesisOutput->getAmount());

        // A fresh chain can boot from the network genesis and sync
        // with another identically-booted chain.
        $makeChain = static function (ChainParams $params): Blockchain {
            $chain = new Blockchain($params, self::$provider, ChainStoreFactory::inMemory(), static fn (): int => 1_800_000_000);
            $chain->initNetworkGenesis();
            return $chain;
        };
        $a = $makeChain($regtest);
        $b = $makeChain(ChainParams::regtest());
        $this->assertSame($a->getTipHash(), $b->getTipHash());
        $this->assertSame($expectedLock, $a->getUtxoSet()->balanceForLockHash($expectedLock) === $genesisOutput->getAmount()
            ? $expectedLock
            : '');
    }

    public function testHalvingIntegrationSmallSchedule(): void
    {
        // 10-coin subsidy halving every 3 blocks: 10,10,10,5,5,5,2.5...
        $params = ChainParams::regtest()
            ->withCoinbaseMaturity(2)
            ->withSubsidy(10 * ChainParams::COIN, 3);
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis($params, self::$alice); // height 0 pays 10

        for ($height = 1; $height <= 2; $height++) {
            $chain->connectBlock($this->tipBlock($chain, [
                $this->coinbaseFor(self::$alice, $params->subsidyAtHeight($height), $height),
            ], $height));
        }

        // At height 3 the subsidy halved to 5; claiming 10 must fail.
        $greedy = $this->tipBlock($chain, [
            $this->coinbaseFor(self::$alice, 10 * $coin, 3),
        ], 3);
        $this->assertConnectFails($chain, $greedy, '/Coinbase claims/');

        for ($height = 3; $height <= 6; $height++) {
            $chain->connectBlock($this->tipBlock($chain, [
                $this->coinbaseFor(self::$alice, $params->subsidyAtHeight($height), $height),
            ], $height));
        }

        // 10+10+10 + 5+5+5 + 2.5 = 47.5 coins.
        $this->assertSame(6, $chain->getHeight());
        $this->assertSame(47 * $coin + 50_000_000, $this->balanceOf($chain, self::$alice));
    }

    public function testTwoBlockReorg(): void
    {
        $params = $this->params(2);
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis($params, self::$alice);
        $genesis = $chain->getBlock(0);
        $genesisTx = $genesis->getTransaction(0);

        // Branch A: A1 pays Alice, A2 pays Alice and spends genesis to Bob.
        $chain->connectBlock($this->tipBlock($chain, [
            $this->coinbaseFor(self::$alice, 50 * $coin, 1),
        ], 1));
        $a2 = $this->tipBlock($chain, [
            $this->coinbaseFor(self::$alice, 50 * $coin, 2),
            $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 50 * $coin),
        ], 2);
        $chain->connectBlock($a2);
        $this->assertSame(100 * $coin, $this->balanceOf($chain, self::$alice));
        $this->assertSame(50 * $coin, $this->balanceOf($chain, self::$bob));

        // Undo data for A2 remembers the spent genesis output.
        $undo = $chain->getUndo(2);
        $this->assertNotNull($undo);
        $this->assertCount(1, $undo->getSpent());
        $this->assertSame($genesisTx->txid(), $undo->getSpent()[0]['outPoint']->getTxid());

        // Branch B forks from genesis: B1 pays Bob...
        $b1 = $this->buildMinedBlock(
            $genesis->hash(),
            [$genesis->getHeader()],
            1,
            [$this->coinbaseFor(self::$bob, 50 * $coin, 1)],
            $this->genesisTs + 600,
            $params
        );
        // Chain selection is by cumulative work, not height: at equal
        // difficulty B1 does not displace the height-2 A branch — it is
        // retained as a side-branch candidate instead.
        $this->assertSame(2, $chain->acceptBlock($b1));
        $this->assertSame($a2->hashHex(), $chain->getTip()->hashHex());
        $this->assertTrue($chain->hasSideBlock($b1->hash()));
        $this->assertSame(100 * $coin, $this->balanceOf($chain, self::$alice));
        $this->assertSame(50 * $coin, $this->balanceOf($chain, self::$bob));

        // B2 pays Bob and spends genesis back to Alice.
        $b2 = $this->buildMinedBlock(
            $b1->hash(),
            [$genesis->getHeader(), $b1->getHeader()],
            2,
            [
                $this->coinbaseFor(self::$bob, 50 * $coin, 2),
                $this->spendTx($genesisTx, 0, self::$alice, self::$alice, 50 * $coin),
            ],
            $this->genesisTs + 1200,
            $params
        );
        $this->assertSame(2, $chain->acceptBlock($b2));
        $this->assertSame($a2->hashHex(), $chain->getTip()->hashHex(), 'equal work keeps the current chain');

        // B3 tips the branch over: more cumulative work wins, rolling
        // back A2/A1 via undo (the genesis UTXO becomes Alice's again
        // through B2's spend to herself).
        $b3 = $this->buildMinedBlock(
            $b2->hash(),
            [$genesis->getHeader(), $b1->getHeader(), $b2->getHeader()],
            3,
            [$this->coinbaseFor(self::$bob, 50 * $coin, 3)],
            $this->genesisTs + 1800,
            $params
        );
        $this->assertSame(3, $chain->acceptBlock($b3));
        $this->assertSame($b3->hashHex(), $chain->getTip()->hashHex());
        $this->assertSame(50 * $coin, $this->balanceOf($chain, self::$alice)); // spend output to herself
        $this->assertSame(150 * $coin, $this->balanceOf($chain, self::$bob));  // B1 + B2 + B3 coinbases
        $this->assertFalse($chain->hasSideBlock($b2->hash()), 'winning branch blocks leave the side store');

        // A block with an unknown parent is an orphan, not a reorg.
        $orphan = Block::create(
            str_repeat("\x99", 32),
            [$this->coinbaseFor(self::$bob, 50 * $coin, 3)],
            $this->genesisTs + 1800,
            $params->getGenesisBits()
        );
        try {
            $chain->acceptBlock($orphan);
            $this->fail('Expected orphan rejection');
        } catch (InvalidBlockException $e) {
            $this->assertStringContainsString('Orphan', $e->getMessage());
        }
        $this->assertSame(3, $chain->getHeight());
    }

    public function testPersistenceSurvivesRestart(): void
    {
        $params = $this->params();
        $coin = ChainParams::COIN;
        $dir = $this->makeTempDir();
        $path = $dir . '/chain.sqlite3'; // factory picks SQLite or JSON-file fallback

        $chain = new Blockchain($params, self::$provider, ChainStoreFactory::create($path), $this->clock());
        $chain->initGenesis(
            Output::payToAddress($params->subsidyAtHeight(0), $this->addressFor(self::$alice)),
            $this->genesisTs
        );
        $genesisTx = $chain->getBlock(0)->getTransaction(0);
        $chain->connectBlock($this->tipBlock($chain, [
            $this->coinbaseFor(self::$alice, 50 * $coin, 1),
        ], 1));
        $chain->connectBlock($this->tipBlock($chain, [
            $this->coinbaseFor(self::$bob, 50 * $coin, 2),
            $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 40 * $coin),
        ], 2));
        $tipBefore = $chain->getTipHash();

        // A brand-new Blockchain on the same path replays the store
        // (revalidating blocks) and rebuilds the same UTXO set.
        $reloaded = new Blockchain($params, self::$provider, ChainStoreFactory::create($path), $this->clock());
        $this->assertSame(2, $reloaded->getHeight());
        $this->assertSame($tipBefore, $reloaded->getTipHash());
        $this->assertSame(50 * $coin, $this->balanceOf($reloaded, self::$alice));
        $this->assertSame(90 * $coin, $this->balanceOf($reloaded, self::$bob));

        // And the reloaded chain can keep growing.
        $reloaded->connectBlock($this->tipBlock($reloaded, [
            $this->coinbaseFor(self::$alice, 50 * $coin, 3),
        ], 3));
        $this->assertSame(3, $reloaded->getHeight());
    }

    public function testRegtestRunner(): void
    {
        $dir = $this->makeTempDir() . '/regtest';
        $summary = RegtestRunner::run($dir, $this->clock());

        $this->assertSame(101, $summary['height']);
        $this->assertSame(5050 * ChainParams::COIN, $summary['aliceBalance']);
        $this->assertSame(50 * ChainParams::COIN, $summary['bobBalance']);
        $this->assertNotSame('', $summary['aliceAddress']);
        $this->assertNotSame($summary['aliceAddress'], $summary['bobAddress']);
        $this->assertSame(64, \strlen($summary['tipHash']));
        $this->assertFileExists($dir . '/chain.sqlite3');
        // SQLite writes WAL sidecar files too; the JSON fallback writes just the one file.
    }

    private function makeTempDir(): string
    {
        $dir = \sys_get_temp_dir() . '/bqp-chain-test-' . \bin2hex(\random_bytes(6));
        if (!\mkdir($dir, 0700, true) && !\is_dir($dir)) {
            $this->fail("Could not create temp dir {$dir}");
        }
        $this->tempDirs[] = $dir;
        return $dir;
    }

    private function removeDir(string $dir): void
    {
        if (!\is_dir($dir)) {
            return;
        }
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($iterator as $file) {
            $file->isDir() ? \rmdir($file->getPathname()) : \unlink($file->getPathname());
        }
        \rmdir($dir);
    }
}
