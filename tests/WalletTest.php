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
use BtcQuantumProof\Transaction\Output;
use BtcQuantumProof\Transaction\Transaction;
use BtcQuantumProof\Wallet\Wallet;
use PHPUnit\Framework\TestCase;

class WalletTest extends TestCase
{
    private static OpenSSLSignatureProvider $provider;
    private static Key $bob;

    /** @var string[] */
    private array $tempDirs = [];

    public static function setUpBeforeClass(): void
    {
        self::$provider = new OpenSSLSignatureProvider();
        $keys = self::$provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        self::$bob = new Key($keys['publicKey'], SignatureProvider::ALGO_ML_DSA_65, 'regtest', $keys['privateKey']);
    }

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            $this->removeDir($dir);
        }
        $this->tempDirs = [];
    }

    private function tempDir(): string
    {
        $dir = \sys_get_temp_dir() . '/bqp-wallet-test-' . \bin2hex(\random_bytes(6));
        \mkdir($dir, 0700, true);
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

    private function bobAddress(): PQAddress
    {
        return PQAddress::fromPublicKeyRaw(self::$bob->getPublicKeyRaw(), PQAddress::VERSION_MAINNET, 'regtest');
    }

    public function testCreateLoadRoundtripWrongPasswordAndPermissions(): void
    {
        $path = $this->tempDir() . '/wallet.dat';
        $wallet = Wallet::create($path, 'correct horse battery', 'regtest', self::$provider);

        $this->assertFileExists($path);
        $this->assertSame(0600, \fileperms($path) & 0777, 'wallet file must be 0600');
        $this->assertCount(1, $wallet->addresses());
        $this->assertSame('regtest', $wallet->getNetworkId());

        // Encrypted at rest: no PEM key material in the file.
        $raw = (string) \file_get_contents($path);
        $this->assertStringNotContainsString('BEGIN PRIVATE KEY', $raw);

        $loaded = Wallet::load($path, 'correct horse battery');
        $this->assertSame(
            $wallet->addresses()[0]->toString(),
            $loaded->addresses()[0]->toString(),
            'same key after decrypt roundtrip'
        );

        try {
            Wallet::load($path, 'wrong password');
            $this->fail('Wrong password must be rejected');
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString('Incorrect wallet password', $e->getMessage());
        }

        // Refuses to overwrite an existing wallet.
        $this->expectException(\RuntimeException::class);
        Wallet::create($path, 'whatever', 'regtest', self::$provider);
    }

    public function testNewAddressPersists(): void
    {
        $path = $this->tempDir() . '/wallet.dat';
        $wallet = Wallet::create($path, 'pw12345', 'testnet', self::$provider);
        $first = $wallet->addresses()[0];
        $second = $wallet->newAddress(self::$provider);
        $this->assertNotSame($first->toString(), $second->toString());

        $reloaded = Wallet::load($path, 'pw12345');
        $this->assertCount(2, $reloaded->addresses());
        $this->assertSame($second->toString(), $reloaded->addresses()[1]->toString());
        // Testnet addresses use the testnet version byte.
        $decoded = PQAddress::fromString($second->toString(), PQAddress::VERSION_TESTNET, 'testnet');
        $this->assertSame(PQAddress::VERSION_TESTNET, $decoded->getVersion());
    }

    public function testParseAmount(): void
    {
        $coin = ChainParams::COIN;
        $this->assertSame(10 * $coin, Wallet::parseAmount('10'));
        $this->assertSame(150_000_000, Wallet::parseAmount('1.5'));
        $this->assertSame(1, Wallet::parseAmount('0.00000001'));
        $this->assertSame(100_000, Wallet::parseAmount('0.001'));
        $this->assertSame(0, Wallet::parseAmount('0'));

        foreach (['-1', '1.000000001', 'abc', '1,5', '.5', ''] as $bad) {
            try {
                Wallet::parseAmount($bad);
                $this->fail("Amount '{$bad}' must be rejected");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    /** @param Transaction[] $extraTxs */
    private function mineBlock(Blockchain $chain, array $extraTxs, int $timestamp, PQAddress $payTo): Block
    {
        $height = $chain->getHeight() + 1;
        $params = $chain->getParams();
        $coinbase = Block::coinbaseTx(
            Output::payToAddress($params->subsidyAtHeight($height), $payTo),
            $height,
        );
        $bits = ProofOfWork::nextRequiredBits($height, $chain->getHeaders(), $params);
        $block = Block::create($chain->getTipHash(), [$coinbase, ...$extraTxs], $timestamp, $bits);
        $block = ProofOfWork::mine($block);
        $chain->connectBlock($block);
        return $block;
    }

    public function testBalanceSpendAndHistory(): void
    {
        $coin = ChainParams::COIN;
        $path = $this->tempDir() . '/wallet.dat';
        $wallet = Wallet::create($path, 'pw12345', 'regtest', self::$provider);
        $walletAddress = $wallet->addresses()[0];

        $params = ChainParams::regtest()->withCoinbaseMaturity(2);
        $now = 1_800_000_000;
        $chain = new Blockchain(
            $params,
            self::$provider,
            ChainStoreFactory::inMemory(),
            static fn (): int => $now,
        );
        $genesisTs = $now - 100_000;
        $chain->initGenesis(Output::payToAddress(50 * $coin, $walletAddress), $genesisTs);
        $this->mineBlock($chain, [], $genesisTs + 600, $walletAddress); // height 1

        // Genesis mature at next height (2); the height-1 coinbase is
        // not (needs height >= 3). Balance still counts both.
        $this->assertSame(100 * $coin, $wallet->balance($chain));
        $this->assertCount(1, $wallet->spendableUtxos($chain));

        $fee = 100_000;
        $tx = $wallet->createSpend($chain, self::$provider, $this->bobAddress()->toString(), 10 * $coin, $fee);
        $this->mineBlock($chain, [$tx], $genesisTs + 1200, $walletAddress); // height 2

        // Wallet: h1 50 + h2 coinbase 50 + change (50 - 10 - fee). Bob: 10.
        $this->assertSame(140 * $coin - $fee, $wallet->balance($chain));
        $this->assertSame(10 * $coin, $chain->getBalanceForLockHash(self::$bob->publicKeyHash()));

        $history = $wallet->scanTransactions($chain);
        $directions = \array_map(static fn (array $e): string => $e['direction'], $history);
        $this->assertContains('in', $directions);
        $this->assertContains('out', $directions);
        $outEntry = $history[\array_search('out', $directions, true)];
        $this->assertSame(50 * $coin, $outEntry['amount'], 'out entry = wallet inputs consumed');
        $this->assertSame(2, $outEntry['height']);

        // Insufficient funds is a clear error, not a broken tx.
        $this->expectException(\RuntimeException::class);
        $wallet->createSpend($chain, self::$provider, $this->bobAddress()->toString(), 1_000_000 * $coin, $fee);
    }

    public function testCreateSpendRejectsAmountPlusFeeAboveMoneyCap(): void
    {
        $coin = ChainParams::COIN;
        $path = $this->tempDir() . '/wallet.dat';
        $wallet = Wallet::create($path, 'pw12345', 'regtest', self::$provider);
        $walletAddress = $wallet->addresses()[0];

        $params = ChainParams::regtest()->withCoinbaseMaturity(2);
        $now = 1_800_000_000;
        $chain = new Blockchain(
            $params,
            self::$provider,
            ChainStoreFactory::inMemory(),
            static fn (): int => $now,
        );
        $genesisTs = $now - 100_000;
        $chain->initGenesis(Output::payToAddress(50 * $coin, $walletAddress), $genesisTs);
        $this->mineBlock($chain, [], $genesisTs + 600, $walletAddress);

        // amount + fee above the 21M cap must be rejected up front,
        // not silently produce a transaction the mempool/block rules
        // would reject (or overflow the running sums).
        try {
            $wallet->createSpend(
                $chain,
                self::$provider,
                $this->bobAddress()->toString(),
                ChainParams::MAX_MONEY,
                1,
            );
            $this->fail('Amount + fee above MAX_MONEY must be rejected');
        } catch (\InvalidArgumentException $e) {
            $this->assertStringContainsString('maximum money supply cap', $e->getMessage());
        }

        // Just under the cap is accepted (funds permitting the error is
        // insufficient funds, not the cap check).
        try {
            $wallet->createSpend(
                $chain,
                self::$provider,
                $this->bobAddress()->toString(),
                ChainParams::MAX_MONEY,
                0,
            );
            $this->fail('MAX_MONEY amount with zero fee should pass the cap check');
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString('Insufficient funds', $e->getMessage());
        }
    }

    public function testSaveCreatesMissingWalletDirectory(): void
    {
        $path = $this->tempDir() . '/nested/wallets/wallet.dat';
        $wallet = Wallet::create($path, 'pw12345', 'regtest', self::$provider);
        $this->assertFileExists($path);
        $this->assertSame(0600, \fileperms($path) & 0777);

        // Reloading works and the created directory is 0700.
        $this->assertSame(0700, \fileperms(\dirname($path)) & 0777);
        $reloaded = Wallet::load($path, 'pw12345');
        $this->assertSame($wallet->addresses()[0]->toString(), $reloaded->addresses()[0]->toString());
    }

    public function testImmatureCoinbaseIsNotSpendable(): void
    {
        $coin = ChainParams::COIN;
        $path = $this->tempDir() . '/wallet.dat';
        $wallet = Wallet::create($path, 'pw12345', 'regtest', self::$provider);
        $address = $wallet->addresses()[0];

        // Default regtest maturity is 100: at height 1 nothing is spendable.
        $params = ChainParams::regtest();
        $now = 1_800_000_000;
        $chain = new Blockchain($params, self::$provider, ChainStoreFactory::inMemory(), static fn (): int => $now);
        $chain->initGenesis(Output::payToAddress(50 * $coin, $address), $now - 100_000);
        $this->mineBlock($chain, [], $now - 100_000 + 600, $address);

        $this->assertSame(100 * $coin, $wallet->balance($chain), 'balance counts immature outputs');
        $this->assertSame([], $wallet->spendableUtxos($chain), 'but none are spendable yet');
    }
}
