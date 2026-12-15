<?php

declare(strict_types=1);

namespace BtcQuantumProof\Tests;

use BtcQuantumProof\Address\PQAddress;
use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Chain\Blockchain;
use BtcQuantumProof\Chain\ChainParams;
use BtcQuantumProof\Chain\ChainStoreFactory;
use BtcQuantumProof\Chain\ProofOfWork;
use BtcQuantumProof\Crypto\Key;
use BtcQuantumProof\Crypto\OpenSSLSignatureProvider;
use BtcQuantumProof\Crypto\SignatureProvider;
use BtcQuantumProof\Mempool\Mempool;
use BtcQuantumProof\Mempool\MempoolReject;
use BtcQuantumProof\Network\Node;
use BtcQuantumProof\Serializer\TransactionSerializer;
use BtcQuantumProof\Transaction\Input;
use BtcQuantumProof\Transaction\OutPoint;
use BtcQuantumProof\Transaction\Output;
use BtcQuantumProof\Transaction\Signer;
use BtcQuantumProof\Transaction\Transaction;
use BtcQuantumProof\Transaction\Witness;
use PHPUnit\Framework\TestCase;

class MempoolTest extends TestCase
{
    private static OpenSSLSignatureProvider $provider;
    private static Key $alice;
    private static Key $bob;

    private int $genesisTs;
    private Signer $signer;

    public static function setUpBeforeClass(): void
    {
        self::$provider = new OpenSSLSignatureProvider();
        self::$alice = self::makeKey();
        self::$bob = self::makeKey();
    }

    protected function setUp(): void
    {
        $this->genesisTs = 1_700_000_000 - 100_000;
        $this->signer = new Signer(self::$provider, 'regtest');
    }

    private static function makeKey(): Key
    {
        $keys = self::$provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        return new Key($keys['publicKey'], SignatureProvider::ALGO_ML_DSA_65, 'regtest', $keys['privateKey']);
    }

    private function clock(): \Closure
    {
        $now = $this->genesisTs;
        return static fn (): int => $now;
    }

    private function addressFor(Key $key): PQAddress
    {
        return PQAddress::fromPublicKeyRaw($key->getPublicKeyRaw(), PQAddress::VERSION_MAINNET, 'regtest');
    }

    private function coinbaseFor(Key $miner, int $amount, int $height): Transaction
    {
        return Block::coinbaseTx(Output::payToAddress($amount, $this->addressFor($miner)), $height);
    }

    /** Chain whose genesis pays Alice the height-0 subsidy; regtest maturity 2. */
    private function chainWithGenesis(): Blockchain
    {
        $params = ChainParams::regtest()->withCoinbaseMaturity(2);
        $chain = new Blockchain($params, self::$provider, ChainStoreFactory::inMemory(), $this->clock());
        $chain->initGenesis(Output::payToAddress(50 * ChainParams::COIN, $this->addressFor(self::$alice)), $this->genesisTs);
        return $chain;
    }

    /** Build and connect an empty block paying $payTo. */
    private function mineEmptyBlock(Blockchain $chain, Key $payTo, int $height, int $timestamp): void
    {
        $coinbase = $this->coinbaseFor($payTo, 50 * ChainParams::COIN, $height);
        $bits = ProofOfWork::nextRequiredBits($height, $chain->getHeaders(), $chain->getParams());
        $block = Block::create($chain->getTipHash(), [$coinbase], $timestamp, $bits);
        $chain->connectBlock(ProofOfWork::mine($block));
    }

    /** A signed spend of $prevTx output $vout from $from to $to paying $amount. */
    private function spendTx(Transaction $prevTx, int $vout, Key $from, Key $to, int $amount): Transaction
    {
        $prevOutput = $prevTx->getOutput($vout);
        $tx = new Transaction(version: 1);
        $tx->addInput(new Input(OutPoint::fromTransaction($prevTx, $vout)));
        $tx->addOutput(Output::payToAddress($amount, $this->addressFor($to)));
        $this->signer->signInput($tx, 0, $from, $prevOutput);
        return $tx;
    }

    /** A transaction structurally identical to a spend but with a tampered signature. */
    private function tamperedTx(Transaction $prevTx, int $vout, Output $prevOutput, Key $to, int $amount): Transaction
    {
        $tx = new Transaction(version: 1);
        $tx->addInput(new Input(OutPoint::fromTransaction($prevTx, $vout)));
        $tx->addOutput(Output::payToAddress($amount, $this->addressFor($to)));
        // Attach Alice's public key with a corrupt signature — verification fails.
        $tx->setWitness(0, new Witness(self::$alice->getPublicKeyRaw(), str_repeat("\x00", 3309), SignatureProvider::ALGO_ML_DSA_65));
        return $tx;
    }

    /** A brand-new mempool over $chain. */
    private function mempoolFor(Blockchain $chain): Mempool
    {
        return new Mempool($chain, self::$provider);
    }

    // ------------------------------------------------------------ admission

    public function testValidSpendAdmitted(): void
    {
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis();
        $this->mineEmptyBlock($chain, self::$alice, 1, $this->genesisTs + 600);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);
        $tx = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 40 * $coin);

        $pool = $this->mempoolFor($chain);
        $pool->add($tx);

        $this->assertTrue($pool->has($tx->txid()));
        $this->assertSame($tx->txid(), $pool->txids()[0]);
        $this->assertSame(10 * $coin, $pool->getFee($tx->txid()));
    }

    public function testZeroFeeSpendRejectedAsFee(): void
    {
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis();
        $this->mineEmptyBlock($chain, self::$alice, 1, $this->genesisTs + 600);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);
        // Pay out the whole input: zero fee.
        $tx = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 50 * $coin);

        $pool = $this->mempoolFor($chain);
        try {
            $pool->add($tx);
            $this->fail('Zero-fee transaction should be rejected');
        } catch (MempoolReject $e) {
            $this->assertSame(MempoolReject::CATEGORY_FEE, $e->category);
        }
        $this->assertSame(0, $pool->count());
    }

    public function testDoubleSpendInPoolRejectedAsConflict(): void
    {
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis();
        $this->mineEmptyBlock($chain, self::$alice, 1, $this->genesisTs + 600);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);
        $txA = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 30 * $coin);
        $txB = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 31 * $coin);

        $pool = $this->mempoolFor($chain);
        $pool->add($txA);
        try {
            $pool->add($txB);
            $this->fail('Conflicting input should be rejected');
        } catch (MempoolReject $e) {
            $this->assertSame(MempoolReject::CATEGORY_CONFLICT, $e->category);
        }
        $this->assertSame(1, $pool->count());
        $this->assertTrue($pool->has($txA->txid()));
        $this->assertFalse($pool->has($txB->txid()));
    }

    public function testUnknownOutputRejectedAsInvalid(): void
    {
        $prevTx = new Transaction(version: 1);
        $prevTx->addInput(new Input(new OutPoint(str_repeat("\xAA", 32), 0)));
        $prevTx->addOutput(Output::payToAddress(1, $this->addressFor(self::$bob)));
        // Sign with a dummy output: the referenced outpoint does not exist in the chain.
        $tx = $this->tamperedTx($prevTx, 0, new Output(1, str_repeat("\x00", 32), 0), self::$bob, 1);

        $pool = $this->mempoolFor($this->chainWithGenesis());
        try {
            $pool->add($tx);
            $this->fail('Unknown outpoint should be rejected');
        } catch (MempoolReject $e) {
            $this->assertSame(MempoolReject::CATEGORY_INVALID, $e->category);
        }
        $this->assertSame(0, $pool->count());
    }

    public function testInvalidSignatureRejectedAsInvalid(): void
    {
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis();
        $this->mineEmptyBlock($chain, self::$alice, 1, $this->genesisTs + 600);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);
        // Tampered signature: Alice's key, corrupt signature bytes.
        $tx = $this->tamperedTx($genesisTx, 0, $genesisTx->getOutput(0), self::$bob, 40 * $coin);

        $pool = $this->mempoolFor($chain);
        try {
            $pool->add($tx);
            $this->fail('Invalid signature should be rejected');
        } catch (MempoolReject $e) {
            $this->assertSame(MempoolReject::CATEGORY_INVALID, $e->category);
        }
        $this->assertSame(0, $pool->count());
    }

    public function testImmatureCoinbaseRejectedAsInvalid(): void
    {
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis();
        // Genesis coinbase created at height 0; maturity 2, so at height
        // 1 (next height) it is not yet spendable.
        $genesisTx = $chain->getBlock(0)->getTransaction(0);
        $tx = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 40 * $coin);

        $pool = $this->mempoolFor($chain);
        try {
            $pool->add($tx);
            $this->fail('Immature coinbase should be rejected');
        } catch (MempoolReject $e) {
            $this->assertSame(MempoolReject::CATEGORY_INVALID, $e->category);
        }
        $this->assertSame(0, $pool->count());
    }

    public function testOutputsExceedInputsRejectedAsInvalid(): void
    {
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis();
        $this->mineEmptyBlock($chain, self::$alice, 1, $this->genesisTs + 600);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);
        // 51 coin out for 50 coin in: signature valid, funds not.
        $tx = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 51 * $coin);

        $pool = $this->mempoolFor($chain);
        try {
            $pool->add($tx);
            $this->fail('Outputs exceeding inputs should be rejected');
        } catch (MempoolReject $e) {
            $this->assertSame(MempoolReject::CATEGORY_INVALID, $e->category);
        }
        $this->assertSame(0, $pool->count());
    }

    public function testChildBeforeParentThenParentThenChild(): void
    {
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis();
        $this->mineEmptyBlock($chain, self::$alice, 1, $this->genesisTs + 600);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);

        // Child signed against an output created by parent (which is not
        // yet in the pool) → unknown output.
        $parent = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 30 * $coin);
        $child = $this->spendTx($parent, 0, self::$bob, self::$alice, 20 * $coin);

        $pool = $this->mempoolFor($chain);
        try {
            $pool->add($child);
            $this->fail('Child before parent should be rejected');
        } catch (MempoolReject $e) {
            $this->assertSame(MempoolReject::CATEGORY_INVALID, $e->category);
        }
        $this->assertSame(0, $pool->count());

        // Admit parent, then child: both accepted.
        $pool->add($parent);
        $this->assertTrue($pool->has($parent->txid()));
        $pool->add($child);
        $this->assertTrue($pool->has($child->txid()));
        $this->assertSame(2, $pool->count());
    }

    public function testKnownTxRejected(): void
    {
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis();
        $this->mineEmptyBlock($chain, self::$alice, 1, $this->genesisTs + 600);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);
        $tx = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 40 * $coin);

        $pool = $this->mempoolFor($chain);
        $pool->add($tx);
        try {
            $pool->add($tx);
            $this->fail('Already-known tx should be rejected');
        } catch (MempoolReject $e) {
            $this->assertSame(MempoolReject::CATEGORY_KNOWN, $e->category);
        }
        $this->assertSame(1, $pool->count());
    }

    // ------------------------------------------------------------ eviction

    public function testLowFeeTxEvictedUnderByteCap(): void
    {
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis();
        // Maturity 2: genesis matures at height 2, height-1 coinbase at 3.
        $this->mineEmptyBlock($chain, self::$alice, 1, $this->genesisTs + 600);
        $this->mineEmptyBlock($chain, self::$alice, 2, $this->genesisTs + 1200);
        $this->mineEmptyBlock($chain, self::$alice, 3, $this->genesisTs + 1800);

        $genesisTx = $chain->getBlock(0)->getTransaction(0);
        $h1Tx = $chain->getBlock(1)->getTransaction(0);

        $txLow = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 49 * $coin); // fee 1 coin
        $txHigh = $this->spendTx($h1Tx, 0, self::$alice, self::$bob, 49 * $coin);     // fee 1 coin, different UTXO

        // Cap just large enough to hold one of these ~5.4 KB ML-DSA spends.
        $size = \strlen(TransactionSerializer::serialize($txLow));
        $pool = new Mempool($chain, self::$provider, $size + 100);
        $pool->add($txLow);
        $this->assertTrue($pool->has($txLow->txid()));
        $pool->add($txHigh); // forces eviction: totalBytes > cap
        $this->assertFalse($pool->has($txLow->txid()), 'low-fee tx evicted');
        $this->assertTrue($pool->has($txHigh->txid()));
        $this->assertLessThanOrEqual($size + 100, $pool->totalBytes());
    }

    // ------------------------------------------------------------ refresh

    public function testRefreshDropsConfirmedAndReadmitsDisconnected(): void
    {
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis();
        $this->mineEmptyBlock($chain, self::$alice, 1, $this->genesisTs + 600);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);
        $tx = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 40 * $coin);

        $pool = $this->mempoolFor($chain);
        $pool->add($tx);
        $this->assertTrue($pool->has($tx->txid()));

        // Confirm: mine a block containing tx, refresh drops it.
        $this->mineBlockWithTx($chain, self::$alice, $tx, $this->genesisTs + 1200);
        $pool->refresh([]);
        $this->assertFalse($pool->has($tx->txid()), 'confirmed tx removed');

        // Reorg: disconnect the mined block, refresh re-adds tx.
        $disconnected = $chain->disconnectTip();
        $pool->refresh([$disconnected]);
        $this->assertTrue($pool->has($tx->txid()), 'tx re-admitted after reorg');
        $this->assertSame(1, $chain->getHeight());
    }

    public function testRefreshKeepsValidDropsConflictingAfterReorg(): void
    {
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis();
        $this->mineEmptyBlock($chain, self::$alice, 1, $this->genesisTs + 600);
        $this->mineEmptyBlock($chain, self::$alice, 2, $this->genesisTs + 1200);
        $genesisTx = $chain->getBlock(0)->getTransaction(0);

        // Spend genesis→Bob (S) and a competing spend of the same output (S2).
        $spend = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 30 * $coin);
        $conflict = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 31 * $coin);

        $pool = $this->mempoolFor($chain);
        $pool->add($spend);
        try {
            $pool->add($conflict); // conflicts with $spend → rejected at add
            $this->fail('Conflicting tx should be rejected');
        } catch (MempoolReject) {
        }
        $this->assertSame(1, $pool->count());
        $this->assertTrue($pool->has($spend->txid()));

        // Mine a block containing $spend: it gets confirmed.
        $this->mineBlockWithTx($chain, self::$alice, $spend, $this->genesisTs + 1800);
        $pool->refresh([]);
        $this->assertFalse($pool->has($spend->txid()), 'confirmed spend gone');

        // Reorg disconnects it: $spend re-admitted, $conflict still conflicts → dropped.
        $disconnected = $chain->disconnectTip();
        $pool->refresh([$disconnected]);
        $this->assertTrue($pool->has($spend->txid()), '$spend re-admitted');
        $this->assertFalse($pool->has($conflict->txid()), '$conflict never admitted');
        $this->assertSame(1, $pool->count());
    }

    // ------------------------------------------------------------ miner via Node

    public function testMinerPicksHighestFeeRateFirst(): void
    {
        $coin = ChainParams::COIN;
        $chain = $this->chainWithGenesis();
        $this->mineEmptyBlock($chain, self::$alice, 1, $this->genesisTs + 600);
        $this->mineEmptyBlock($chain, self::$alice, 2, $this->genesisTs + 1200);

        $node = new Node(
            $chain,
            new \BtcQuantumProof\Network\NetworkServer('regtest', '127.0.0.1', 0),
            $this->clock(),
            null,
            self::$provider,
        );
        $node->start();

        $genesisTx = $chain->getBlock(0)->getTransaction(0);
        $h1Tx = $chain->getBlock(1)->getTransaction(0);

        // High fee (spends genesis), low fee (spends h1 coinbase), and a
        // child chained on the high-fee tx signed by Bob (its new owner).
        $txHigh = $this->spendTx($genesisTx, 0, self::$alice, self::$bob, 49 * $coin); // fee 1 coin
        $txLow = $this->spendTx($h1Tx, 0, self::$alice, self::$bob, 49 * $coin);       // fee 1 coin
        $child = $this->spendTx($txHigh, 0, self::$bob, self::$alice, 20 * $coin);    // fee ~29 coin

        $node->submitTransaction($txHigh);
        $node->submitTransaction($txLow);
        $node->submitTransaction($child);

        $mined = $node->mineBlock(self::$alice, $this->genesisTs + 2400);
        $txs = $mined->getTransactions();
        $this->assertSame(4, \count($txs), 'coinbase + 3 selected txs');
        $txids = array_map(static fn (Transaction $t): string => $t->txid(), $txs);
        $this->assertContains($txHigh->txid(), $txids);
        $this->assertContains($txLow->txid(), $txids);
        $this->assertContains($child->txid(), $txids);
        // Coinbase = subsidy + sum of fees (1 + 1 + 29 = 31 coin).
        $this->assertSame(50 * $coin + 31 * $coin, $txs[0]->getOutput(0)->getAmount());
        $this->assertSame(0, $node->getMempool()->count());
    }

    // ------------------------------------------------------------ helpers

    /** Mine a block containing $tx plus coinbase, then connect it. */
    private function mineBlockWithTx(Blockchain $chain, Key $miner, Transaction $tx, int $timestamp): Block
    {
        $height = $chain->getHeight() + 1;
        $coinbase = $this->coinbaseFor($miner, 50 * ChainParams::COIN, $height);
        $bits = ProofOfWork::nextRequiredBits($height, $chain->getHeaders(), $chain->getParams());
        $block = Block::create($chain->getTipHash(), [$coinbase, $tx], $timestamp, $bits);
        $mined = ProofOfWork::mine($block);
        $chain->connectBlock($mined);
        return $mined;
    }
}
