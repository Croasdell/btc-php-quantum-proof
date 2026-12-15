#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Multi-node regtest demo entry point.
 *
 * Usage: php bin/regtest-net.php [base-data-dir]
 *
 * Starts three fully connected nodes on 127.0.0.1 (ephemeral ports,
 * separate data folders under [base-data-dir], default: a folder in
 * the system temp directory), mines on node 1, and shows the other
 * nodes syncing. Alice (wallet created by this script) then spends
 * the matured genesis coinbase to Bob; the transaction is submitted
 * to node 3 and relayed to the others' mempools, node 1 mines it
 * (coinbase collecting the fee), and everyone syncs the new block.
 * Heights, tips, cumulative work and per-node QBTC balances are
 * printed at the end. Use a fresh data directory per run.
 *
 * Coinbase maturity is shortened to 2 blocks for this demo only
 * (regtest default is 100), so the whole scenario needs 3 blocks.
 */

use BtcQuantumProof\Address\PQAddress;
use BtcQuantumProof\Chain\Blockchain;
use BtcQuantumProof\Chain\ChainParams;
use BtcQuantumProof\Chain\ChainStoreFactory;
use BtcQuantumProof\Crypto\Key;
use BtcQuantumProof\Crypto\OpenSSLSignatureProvider;
use BtcQuantumProof\Crypto\SignatureProvider;
use BtcQuantumProof\Network\NetworkServer;
use BtcQuantumProof\Network\Node;
use BtcQuantumProof\Transaction\Input;
use BtcQuantumProof\Transaction\OutPoint;
use BtcQuantumProof\Transaction\Output;
use BtcQuantumProof\Transaction\Signer;
use BtcQuantumProof\Transaction\Transaction;

require \dirname(__DIR__) . '/vendor/autoload.php';

$baseDir = $argv[1] ?? (\sys_get_temp_dir() . '/btc-php-quantum-proof-regtest-net');
$baseDir = \rtrim($baseDir, '/');

/** @var Node[] $nodes */
$nodes = [];

try {
    $provider = new OpenSSLSignatureProvider();
    $params = ChainParams::regtest()->withCoinbaseMaturity(2);
    $ticker = ChainParams::COIN_TICKER;
    $coin = ChainParams::COIN;
    $now = \time();
    $genesisTs = $now - 100_000;
    $spacing = $params->getTargetSpacing();

    $makeKey = static function () use ($provider): Key {
        $keys = $provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        return new Key(
            $keys['publicKey'],
            SignatureProvider::ALGO_ML_DSA_65,
            'regtest',
            $keys['privateKey']
        );
    };
    $alice = $makeKey();
    $bob = $makeKey();
    $addressFor = static fn (Key $key): PQAddress => PQAddress::fromPublicKeyRaw(
        $key->getPublicKeyRaw(),
        PQAddress::VERSION_MAINNET,
        'regtest'
    );
    $payAlice = $addressFor($alice);
    $payBob = $addressFor($bob);

    $formatAmount = static function (int $smallest) use ($coin): string {
        return \sprintf('%d.%08d', \intdiv($smallest, $coin), $smallest % $coin);
    };
    $balanceOf = static function (Blockchain $chain, Key $key): int {
        return $chain->getBalanceForLockHash($key->publicKeyHash());
    };

    // --- Three nodes, own chain store each, loopback ephemeral ports ---
    $clock = static fn (): int => \time();
    for ($i = 1; $i <= 3; $i++) {
        $store = ChainStoreFactory::create("{$baseDir}/node{$i}/chain.sqlite3");
        $chain = new Blockchain($params, $provider, $store, $clock);
        if ($chain->getHeight() >= 0) {
            throw new \RuntimeException(
                "A chain already exists under {$baseDir}; use a fresh data directory for the regtest-net demo"
            );
        }
        $chain->initGenesis(Output::payToAddress($params->subsidyAtHeight(0), $payAlice), $genesisTs);
        $node = new Node($chain, new NetworkServer('regtest', '127.0.0.1', 0), $clock, null, $provider);
        $node->start();
        $nodes[] = $node;
    }
    [$node1, $node2, $node3] = $nodes;

    \printf("Started 3 nodes (Alice mines, Bob receives):\n");
    foreach ($nodes as $index => $node) {
        \printf("  node %d: %s (data: %s/node%d)\n", $index + 1, $node->getAddress(), $baseDir, $index + 1);
    }
    \printf("  Alice: %s\n  Bob:   %s\n", $payAlice->toString(), $payBob->toString());
    \printf("  Shared genesis, coinbase maturity shortened to 2 for the demo.\n\n");

    // Fully connect the three nodes (mesh).
    $node2->connectToPeer($node1->getAddress());
    $node3->connectToPeer($node1->getAddress());
    $node3->connectToPeer($node2->getAddress());

    $pumpAll = static function () use (&$nodes): void {
        foreach ($nodes as $node) {
            $node->poll(5);
        }
    };
    $pumpUntil = static function (callable $cond, string $what) use ($pumpAll): void {
        for ($i = 0; $i < 5000; $i++) {
            if ($cond()) {
                return;
            }
            $pumpAll();
            \usleep(1000);
        }
        throw new \RuntimeException("Timed out waiting for: {$what}");
    };

    $pumpUntil(static function () use (&$nodes): bool {
        foreach ($nodes as $node) {
            if (\count($node->getServer()->getPeers()) < 2) {
                return false;
            }
            foreach ($node->getServer()->getPeers() as $peer) {
                if (!$peer->isHandshakeComplete()) {
                    return false;
                }
            }
        }
        return true;
    }, 'all handshakes complete');
    \printf("Handshakes complete: all nodes connected to each other.\n\n");

    // --- Mine two blocks on node 1; the others sync them ---
    $node1->mineBlock($alice, $genesisTs + $spacing);
    $node1->mineBlock($alice, $genesisTs + 2 * $spacing);

    $pumpUntil(static function () use (&$nodes): bool {
        foreach ($nodes as $node) {
            if ($node->getChain()->getHeight() < 2) {
                return false;
            }
        }
        return true;
    }, 'nodes 2 and 3 syncing heights 1-2');
    \printf("Node 1 mined heights 1-2; nodes 2 and 3 synced to height %d.\n\n", $node3->getChain()->getHeight());

    // --- Alice spends the matured genesis coinbase to Bob (with fee) ---
    $genesisTx = $node1->getChain()->getBlock(0)?->getTransaction(0)
        ?? throw new \RuntimeException('Missing genesis coinbase');
    $fee = 100_000; // 0.001 QBTC
    $tx = new Transaction(version: 1);
    $tx->addInput(new Input(new OutPoint($genesisTx->txid(), 0)));
    $tx->addOutput(Output::payToAddress($genesisTx->getOutput(0)->getAmount() - $fee, $payBob));
    (new Signer($provider, 'regtest'))->signInput($tx, 0, $alice, $genesisTx->getOutput(0));

    $node3->submitTransaction($tx);
    $pumpUntil(static function () use (&$nodes, $tx): bool {
        foreach ($nodes as $node) {
            $mempool = $node->getMempool();
            if ($mempool === null || !$mempool->has($tx->txid())) {
                return false;
            }
        }
        return true;
    }, 'transaction relayed to every mempool');
    \printf("Alice's spend submitted to node 3 and relayed: all mempools hold tx %s…\n\n", \substr($tx->txidHex(), 0, 16));

    // --- Node 1 mines the transaction; everyone syncs the block ---
    $mined = $node1->mineBlock($alice, $genesisTs + 3 * $spacing);
    $coinbaseAmount = $mined->getTransaction(0)->getOutput(0)->getAmount();
    \printf(
        "Node 1 mined height %d including the spend; coinbase pays Alice %s %s (subsidy + %s fee).\n\n",
        $node1->getChain()->getHeight(),
        $formatAmount($coinbaseAmount),
        $ticker,
        $formatAmount($fee)
    );

    $tipHash = $mined->hash();
    $pumpUntil(static function () use (&$nodes, $tipHash): bool {
        foreach ($nodes as $node) {
            if ($node->getChain()->getHeight() !== 3 || $node->getChain()->getTipHash() !== $tipHash) {
                return false;
            }
        }
        return true;
    }, 'all nodes syncing the mined block');

    // --- Final state per node ---
    \printf("Final state (all nodes should agree):\n");
    foreach ($nodes as $index => $node) {
        $chain = $node->getChain();
        $mempool = $node->getMempool();
        \printf(
            "  node %d: height %d, tip %s…, work %s, mempool %d tx\n"
            . "         Alice %s %s, Bob %s %s\n",
            $index + 1,
            $chain->getHeight(),
            \substr($chain->getTip()?->hashHex() ?? '', 0, 16),
            $chain->getCumulativeWork(),
            $mempool?->count() ?? -1,
            $formatAmount($balanceOf($chain, $alice)),
            $ticker,
            $formatAmount($balanceOf($chain, $bob)),
            $ticker
        );
    }
    \printf("\nData folders: %s/node1, %s/node2, %s/node3\n", $baseDir, $baseDir, $baseDir);
} catch (\Throwable $e) {
    \fwrite(\STDERR, 'Regtest-net demo failed: ' . $e->getMessage() . \PHP_EOL);
    exit(1);
} finally {
    foreach ($nodes as $node) {
        $node->stop();
    }
}
