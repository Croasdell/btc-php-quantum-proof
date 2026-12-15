#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Regtest demo entry point.
 *
 * Usage: php bin/regtest.php [data-dir]
 *
 * Creates a fresh local regtest chain (genesis + 101 blocks), makes
 * two ML-DSA-65 wallets, mines to Alice, spends the matured genesis
 * coinbase to Bob, persists the chain under [data-dir] (default:
 * a folder in the system temp directory), and prints balances.
 */

use BtcQuantumProof\Chain\ChainParams;
use BtcQuantumProof\RegtestRunner;

require \dirname(__DIR__) . '/vendor/autoload.php';

$dataDir = $argv[1] ?? (\sys_get_temp_dir() . '/btc-php-quantum-proof-regtest');

try {
    $summary = RegtestRunner::run($dataDir);
} catch (\Throwable $e) {
    \fwrite(\STDERR, 'Regtest demo failed: ' . $e->getMessage() . \PHP_EOL);
    exit(1);
}

$coin = ChainParams::COIN;
$ticker = ChainParams::COIN_TICKER;
\printf("Chain data:   %s\n", $summary['dataDir']);
\printf("Tip height:   %d\n", $summary['height']);
\printf("Tip hash:     %s\n", $summary['tipHash']);
\printf("Alice (%s)\n", $summary['aliceAddress']);
\printf("  balance:    %d %s (%d smallest units)\n", \intdiv($summary['aliceBalance'], $coin), $ticker, $summary['aliceBalance']);
\printf("Bob (%s)\n", $summary['bobAddress']);
\printf("  balance:    %d %s (%d smallest units)\n", \intdiv($summary['bobBalance'], $coin), $ticker, $summary['bobBalance']);
