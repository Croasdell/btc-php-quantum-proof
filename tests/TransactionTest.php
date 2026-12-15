<?php

declare(strict_types=1);

namespace BtcQuantumProof\Tests;

use BtcQuantumProof\Address\PQAddress;
use BtcQuantumProof\Crypto\Key;
use BtcQuantumProof\Crypto\OpenSSLSignatureProvider;
use BtcQuantumProof\Crypto\SignatureProvider;
use BtcQuantumProof\Serializer\TransactionSerializer;
use BtcQuantumProof\Serializer\Varint;
use BtcQuantumProof\Transaction\Input;
use BtcQuantumProof\Transaction\OutPoint;
use BtcQuantumProof\Transaction\Output;
use BtcQuantumProof\Transaction\Signer;
use BtcQuantumProof\Transaction\Transaction;
use BtcQuantumProof\Transaction\Witness;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

class TransactionTest extends TestCase
{
    private static OpenSSLSignatureProvider $provider;
    private static Key $aliceMl;
    private static Key $bobMl;
    private static ?Key $aliceSlh = null;

    private Signer $signer;

    public static function setUpBeforeClass(): void
    {
        self::$provider = new OpenSSLSignatureProvider();
        self::$aliceMl = self::makeKey(SignatureProvider::ALGO_ML_DSA_65);
        self::$bobMl = self::makeKey(SignatureProvider::ALGO_ML_DSA_65);
    }

    protected function setUp(): void
    {
        $this->signer = new Signer(self::$provider, 'mainnet');
    }

    private static function makeKey(string $algorithm): Key
    {
        $keys = self::$provider->generateKeyPair($algorithm);
        return new Key($keys['publicKey'], $algorithm, 'mainnet', $keys['privateKey']);
    }

    private static function aliceSlh(): Key
    {
        return self::$aliceSlh ??= self::makeKey(SignatureProvider::ALGO_SLH_DSA_SHA2_128S);
    }

    /**
     * Build a funding transaction paying $amount to $owner.
     *
     * @return array{0: Transaction, 1: Output} [funding tx, its output 0]
     */
    private function fundingTx(Key $owner, int $amount = 100_000): array
    {
        $address = PQAddress::fromPublicKeyRaw($owner->getPublicKeyRaw());
        $tx = new Transaction(version: 1);
        $tx->addOutput(Output::payToAddress($amount, $address));
        return [$tx, $tx->getOutput(0)];
    }

    /** Build a spend of $prevOutput (owned by $owner) paying $toAmount to $recipient. */
    private function spendTx(Transaction $funding, Output $prev, Key $recipient, int $toAmount = 90_000): Transaction
    {
        $tx = new Transaction(version: 1);
        $tx->addInput(new Input(OutPoint::fromTransaction($funding, 0)));
        $addr = PQAddress::fromPublicKeyRaw($recipient->getPublicKeyRaw());
        $tx->addOutput(Output::payToAddress($toAmount, $addr));
        return $tx;
    }

    public function testValidSpendMlsa(): void
    {
        [$funding, $prev] = $this->fundingTx(self::$aliceMl);
        $tx = $this->spendTx($funding, $prev, self::$bobMl);

        $this->signer->signInput($tx, 0, self::$aliceMl, $prev);

        $this->assertTrue($this->signer->verifyInput($tx, 0, $prev));
        $witness = $tx->getWitness(0);
        $this->assertNotNull($witness);
        $this->assertSame(3309, \strlen($witness->getSignature()));
    }

    public function testValidSpendSlhDsa(): void
    {
        $alice = self::aliceSlh();
        [$funding, $prev] = $this->fundingTx($alice);
        $tx = $this->spendTx($funding, $prev, self::$bobMl);

        $this->signer->signInput($tx, 0, $alice, $prev);

        $this->assertTrue($this->signer->verifyInput($tx, 0, $prev));
        $this->assertSame(7856, \strlen($tx->getWitness(0)->getSignature()));
    }

    public function testWrongKeyCannotSpend(): void
    {
        [$funding, $prev] = $this->fundingTx(self::$aliceMl);
        $tx = $this->spendTx($funding, $prev, self::$bobMl);

        // Bob's key does not own Alice's output: signing must refuse.
        try {
            $this->signer->signInput($tx, 0, self::$bobMl, $prev);
            $this->fail('Expected signing with a non-owner key to throw');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // Even a hand-forged witness from Bob's key must not verify.
        $forgedSig = self::$bobMl->sign($this->signer->sighash($tx, 0, $prev), self::$provider);
        $tx->setWitness(0, new Witness(self::$bobMl->getPublicKeyRaw(), $forgedSig, self::$bobMl->getAlgorithm()));
        $this->assertFalse($this->signer->verifyInput($tx, 0, $prev));
    }

    public function testTamperedSpentAmountFails(): void
    {
        [$funding, $prev] = $this->fundingTx(self::$aliceMl, 100_000);
        $tx = $this->spendTx($funding, $prev, self::$bobMl);
        $this->signer->signInput($tx, 0, self::$aliceMl, $prev);

        $this->assertTrue($this->signer->verifyInput($tx, 0, $prev));
        // Claiming the spent output was worth a different amount must fail.
        $this->assertFalse($this->signer->verifyInput($tx, 0, $prev->withAmount(100_001)));
        $this->assertFalse($this->signer->verifyInput($tx, 0, $prev->withAmount(0)));
    }

    public function testTamperedOutputAmountFails(): void
    {
        [$funding, $prev] = $this->fundingTx(self::$aliceMl);
        $tx = $this->spendTx($funding, $prev, self::$bobMl);
        $this->signer->signInput($tx, 0, self::$aliceMl, $prev);
        $this->assertTrue($this->signer->verifyInput($tx, 0, $prev));

        $tampered = clone $tx;
        $tampered->setOutput(0, $tampered->getOutput(0)->withAmount(89_999));
        $this->assertFalse($this->signer->verifyInput($tampered, 0, $prev));
    }

    public function testTamperedOutputRecipientFails(): void
    {
        [$funding, $prev] = $this->fundingTx(self::$aliceMl);
        $tx = $this->spendTx($funding, $prev, self::$bobMl);
        $this->signer->signInput($tx, 0, self::$aliceMl, $prev);

        $tampered = clone $tx;
        $otherHash = \hash('sha256', 'someone else', true);
        $tampered->setOutput(0, $tampered->getOutput(0)->withLock($otherHash, PQAddress::VERSION_MAINNET));
        $this->assertFalse($this->signer->verifyInput($tampered, 0, $prev));
    }

    public function testSwappedWitnessFails(): void
    {
        // Funding tx with two outputs to Alice.
        $addr = PQAddress::fromPublicKeyRaw(self::$aliceMl->getPublicKeyRaw());
        $funding = new Transaction(version: 1);
        $funding->addOutput(Output::payToAddress(100_000, $addr));
        $funding->addOutput(Output::payToAddress(200_000, $addr));
        $prev0 = $funding->getOutput(0);
        $prev1 = $funding->getOutput(1);

        $tx = new Transaction(version: 1);
        $tx->addInput(new Input(OutPoint::fromTransaction($funding, 0)));
        $tx->addInput(new Input(OutPoint::fromTransaction($funding, 1)));
        $bobAddr = PQAddress::fromPublicKeyRaw(self::$bobMl->getPublicKeyRaw());
        $tx->addOutput(Output::payToAddress(250_000, $bobAddr));

        $this->signer->signInput($tx, 0, self::$aliceMl, $prev0);
        $this->signer->signInput($tx, 1, self::$aliceMl, $prev1);
        $this->assertTrue($this->signer->verifyInput($tx, 0, $prev0));
        $this->assertTrue($this->signer->verifyInput($tx, 1, $prev1));

        $w0 = $tx->getWitness(0);
        $w1 = $tx->getWitness(1);
        $tx->setWitness(0, $w1);
        $tx->setWitness(1, $w0);
        $this->assertFalse($this->signer->verifyInput($tx, 0, $prev0));
        $this->assertFalse($this->signer->verifyInput($tx, 1, $prev1));
    }

    public function testTxidStableRegardlessOfWitness(): void
    {
        [$funding, $prev] = $this->fundingTx(self::$aliceMl);
        $tx = $this->spendTx($funding, $prev, self::$bobMl);
        $txidBefore = $tx->txid();

        $this->signer->signInput($tx, 0, self::$aliceMl, $prev);
        $this->assertSame($txidBefore, $tx->txid());

        // Tweaking signature bytes must not change the txid (no malleability),
        // but must break verification.
        $w = $tx->getWitness(0);
        $badSig = $w->getSignature();
        $badSig[0] = $badSig[0] === "\x00" ? "\x01" : "\x00";
        $tx->setWitness(0, new Witness($w->getPublicKeyRaw(), $badSig, $w->getAlgorithm()));
        $this->assertSame($txidBefore, $tx->txid());
        $this->assertFalse($this->signer->verifyInput($tx, 0, $prev));
    }

    public function testCrossNetworkReplayFails(): void
    {
        [$funding, $prev] = $this->fundingTx(self::$aliceMl);
        $tx = $this->spendTx($funding, $prev, self::$bobMl);
        $this->signer->signInput($tx, 0, self::$aliceMl, $prev);

        $testnetSigner = new Signer(self::$provider, 'testnet');
        $this->assertFalse($testnetSigner->verifyInput($tx, 0, $prev));
        $this->assertTrue($this->signer->verifyInput($tx, 0, $prev));
    }

    public function testMissingWitnessFailsVerification(): void
    {
        [$funding, $prev] = $this->fundingTx(self::$aliceMl);
        $tx = $this->spendTx($funding, $prev, self::$bobMl);
        $this->assertFalse($this->signer->verifyInput($tx, 0, $prev));
    }

    public function testSerializationRoundTripWithWitness(): void
    {
        [$funding, $prev] = $this->fundingTx(self::$aliceMl);
        $tx = $this->spendTx($funding, $prev, self::$bobMl);
        $this->signer->signInput($tx, 0, self::$aliceMl, $prev);

        $parsed = TransactionSerializer::deserialize(TransactionSerializer::serialize($tx));
        $this->assertSame($tx->txid(), $parsed->txid());
        $this->assertSame(90_000, $parsed->getOutput(0)->getAmount());
        $this->assertSame($funding->txid(), $parsed->getInput(0)->getOutPoint()->getTxid());
        $this->assertSame($tx->getOutput(0)->getLockHash(), $parsed->getOutput(0)->getLockHash());

        $w = $parsed->getWitness(0);
        $this->assertNotNull($w);
        $this->assertSame($tx->getWitness(0)->getSignature(), $w->getSignature());
        $this->assertSame(self::$aliceMl->getPublicKeyRaw(), $w->getPublicKeyRaw());
        $this->assertSame(1952, \strlen($w->getPublicKeyRaw())); // raw ML-DSA-65 key, not PEM
        $this->assertTrue($this->signer->verifyInput($parsed, 0, $prev));
    }

    public function testBaseSerializationExcludesWitness(): void
    {
        [$funding, $prev] = $this->fundingTx(self::$aliceMl);
        $tx = $this->spendTx($funding, $prev, self::$bobMl);
        $this->signer->signInput($tx, 0, self::$aliceMl, $prev);

        $base = TransactionSerializer::serializeBase($tx);
        $parsed = TransactionSerializer::deserialize($base);
        $this->assertSame($tx->txid(), $parsed->txid());
        $this->assertNull($parsed->getWitness(0));
        // Full form is strictly larger (it carries the ~3.3 KB signature etc.).
        $this->assertGreaterThan(\strlen($base), \strlen(TransactionSerializer::serialize($tx)));
    }

    public function testVarintRoundTripAndCanonical(): void
    {
        foreach ([0, 1, 252, 253, 3309, 7856, 0x10000, 0xFFFFFFFF, 0x100000000] as $value) {
            $enc = Varint::encode($value);
            $offset = 0;
            $this->assertSame($value, Varint::decode($enc, $offset));
            $this->assertSame(\strlen($enc), $offset);
        }
        // 252 encoded in the 0xFD short form is non-canonical.
        $offset = 0;
        try {
            Varint::decode("\xFD\xFC\x00", $offset);
            $this->fail('Expected non-canonical varint to throw');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
    }
}
