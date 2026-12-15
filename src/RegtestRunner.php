<?php

declare(strict_types=1);

namespace BtcQuantumProof;

use BtcQuantumProof\Address\PQAddress;
use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Chain\Blockchain;
use BtcQuantumProof\Chain\ChainParams;
use BtcQuantumProof\Chain\ChainStoreFactory;
use BtcQuantumProof\Chain\ProofOfWork;
use BtcQuantumProof\Crypto\Key;
use BtcQuantumProof\Crypto\OpenSSLSignatureProvider;
use BtcQuantumProof\Crypto\SignatureProvider;
use BtcQuantumProof\Transaction\Input;
use BtcQuantumProof\Transaction\OutPoint;
use BtcQuantumProof\Transaction\Output;
use BtcQuantumProof\Transaction\Signer;
use BtcQuantumProof\Transaction\Transaction;
use Closure;
use RuntimeException;
use function time;

/**
 * Local regtest demo: creates a fresh chain in $dataDir, makes two
 * ML-DSA-65 wallets (Alice and Bob), mines blocks to Alice until the
 * genesis coinbase matures, then Alice spends it to Bob.
 *
 * Scenario (default 100-block coinbase maturity, 50-coin subsidy):
 *  - height 0:        genesis pays Alice 50 coins
 *  - heights 1..99:   coinbase pays Alice 50 coins each
 *  - height 100:      genesis coinbase is mature; Alice spends it to
 *                     Bob (50 coins, no fee); coinbase pays Alice
 *  - height 101:      coinbase pays Alice
 * Final balances: Alice 5050 coins, Bob 50 coins.
 *
 * Timestamps are spaced by the target spacing starting well in the
 * past relative to the clock, so the same code works with a fixed
 * test clock and with the real clock.
 */
final class RegtestRunner
{
    /**
     * @return array{
     *     height: int,
     *     tipHash: string,
     *     aliceAddress: string,
     *     bobAddress: string,
     *     aliceBalance: int,
     *     bobBalance: int,
     *     dataDir: string
     * } balances are in the smallest unit (satoshis)
     */
    public static function run(string $dataDir, ?Closure $clock = null): array
    {
        $provider = new OpenSSLSignatureProvider();
        $params = ChainParams::regtest();
        $clock ??= static fn (): int => time();
        $now = $clock();
        $genesisTs = $now - 200 * $params->getTargetSpacing();

        $alice = self::makeWallet($provider);
        $bob = self::makeWallet($provider);
        $signer = new Signer($provider, $params->getNetworkId());

        $store = ChainStoreFactory::create(rtrim($dataDir, '/') . '/chain.sqlite3');
        $chain = new Blockchain($params, $provider, $store, $clock);
        if ($chain->getHeight() >= 0) {
            throw new RuntimeException(
                "A chain already exists in {$dataDir}; use a fresh data directory for the regtest demo"
            );
        }

        $payAlice = self::addressFor($alice);
        $payBob = self::addressFor($bob);

        // Height 0: genesis pays Alice.
        $genesis = $chain->initGenesis(
            Output::payToAddress($params->subsidyAtHeight(0), $payAlice),
            $genesisTs
        );

        // Heights 1..99: empty blocks to Alice (building maturity).
        for ($height = 1; $height < 100; $height++) {
            self::mineNext($chain, $params, [
                self::coinbaseFor($params->subsidyAtHeight($height), $payAlice, $height),
            ], $genesisTs, $height);
        }

        // Height 100: the genesis coinbase is exactly mature
        // (100 >= 0 + coinbaseMaturity). Alice spends it to Bob.
        $genesisTx = $genesis->getTransaction(0);
        $spend = new Transaction(version: 1);
        $spend->addInput(new Input(OutPoint::fromTransaction($genesisTx, 0)));
        $amount = $genesisTx->getOutput(0)->getAmount();
        $spend->addOutput(Output::payToAddress($amount, $payBob));
        $signer->signInput($spend, 0, $alice, $genesisTx->getOutput(0));

        self::mineNext($chain, $params, [
            self::coinbaseFor($params->subsidyAtHeight(100), $payAlice, 100),
            $spend,
        ], $genesisTs, 100);

        // Height 101: one more empty block to Alice.
        self::mineNext($chain, $params, [
            self::coinbaseFor($params->subsidyAtHeight(101), $payAlice, 101),
        ], $genesisTs, 101);

        return [
            'height' => $chain->getHeight(),
            'tipHash' => $chain->getTip()?->hashHex() ?? '',
            'aliceAddress' => $payAlice->toString(),
            'bobAddress' => $payBob->toString(),
            'aliceBalance' => $chain->getBalanceForLockHash($alice->publicKeyHash()),
            'bobBalance' => $chain->getBalanceForLockHash($bob->publicKeyHash()),
            'dataDir' => $dataDir,
        ];
    }

    private static function makeWallet(SignatureProvider $provider): Key
    {
        $keys = $provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        return new Key(
            $keys['publicKey'],
            SignatureProvider::ALGO_ML_DSA_65,
            ChainParams::regtest()->getNetworkId(),
            $keys['privateKey']
        );
    }

    private static function addressFor(Key $key): PQAddress
    {
        return PQAddress::fromPublicKeyRaw(
            $key->getPublicKeyRaw(),
            PQAddress::VERSION_MAINNET,
            'regtest'
        );
    }

    private static function coinbaseFor(int $amount, PQAddress $payTo, int $height): Transaction
    {
        return Block::coinbaseTx(Output::payToAddress($amount, $payTo), $height);
    }

    /** @param Transaction[] $transactions */
    private static function mineNext(
        Blockchain $chain,
        ChainParams $params,
        array $transactions,
        int $genesisTs,
        int $height,
    ): void {
        $bits = ProofOfWork::nextRequiredBits($height, $chain->getHeaders(), $params);
        $block = Block::create(
            $chain->getTipHash(),
            $transactions,
            $genesisTs + $height * $params->getTargetSpacing(),
            $bits
        );
        $chain->connectBlock(ProofOfWork::mine($block, 1_000_000));
    }
}
