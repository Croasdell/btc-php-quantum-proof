#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Wallet CLI. Private keys live in an encrypted wallet file
 * (AES-256-GCM, PBKDF2 password, mode 0600) and are NEVER printed.
 *
 * Usage:
 *   php bin/wallet.php create [--wallet=PATH] [--network=regtest|testnet|mainnet]
 *   php bin/wallet.php newaddress [--wallet=PATH]
 *   php bin/wallet.php addresses [--wallet=PATH]
 *   php bin/wallet.php balance [--wallet=PATH] [--datadir=DIR]
 *   php bin/wallet.php listtransactions [--wallet=PATH] [--datadir=DIR]
 *   php bin/wallet.php send <address> <amount> [--fee=QBTC] [--wallet=PATH]
 *                              [--datadir=DIR] [--peer=HOST:PORT]
 *   php bin/wallet.php sendrawtransaction <hex-tx> [--peer=HOST:PORT]
 *
 * Password: taken from $BQP_WALLET_PASSWORD when set (scripts/tests),
 * otherwise prompted on the terminal with echo disabled.
 * Amounts/fees are decimal coin units (max 8 decimals). Defaults:
 * wallet <datadir>/wallet.dat, datadir ~/.bqp/<network>, fee 0.0001,
 * peer 127.0.0.1:<network default port>.
 *
 * BACK UP the wallet file AND remember its password: together they
 * are the only way to recover the keys. Back up before sending funds.
 */

use BtcQuantumProof\Chain\Blockchain;
use BtcQuantumProof\Chain\ChainParams;
use BtcQuantumProof\Chain\ChainStoreFactory;
use BtcQuantumProof\Crypto\OpenSSLSignatureProvider;
use BtcQuantumProof\Network\NodeConfig;
use BtcQuantumProof\Network\PeerConnection;
use BtcQuantumProof\Serializer\TransactionSerializer;
use BtcQuantumProof\Transaction\Transaction;
use BtcQuantumProof\Wallet\Wallet;

require \dirname(__DIR__) . '/vendor/autoload.php';

/**
 * @param string[] $argv
 * @return array{command: string, args: string[], options: array<string,string>}
 */
function parseWalletArgs(array $argv): array
{
    $options = [];
    $positional = [];
    $valueOptions = ['--wallet', '--network', '--datadir', '--peer', '--fee'];
    $count = \count($argv);
    for ($i = 1; $i < $count; $i++) {
        $arg = $argv[$i];
        if (\str_starts_with($arg, '--')) {
            $eq = \strpos($arg, '=');
            $key = $eq === false ? $arg : \substr($arg, 0, $eq);
            if (!\in_array($key, $valueOptions, true)) {
                throw new \InvalidArgumentException("Unknown option '{$key}'");
            }
            if ($eq !== false) {
                $options[$key] = \substr($arg, $eq + 1);
            } else {
                $i++;
                if (!isset($argv[$i])) {
                    throw new \InvalidArgumentException("Option {$key} requires a value");
                }
                $options[$key] = $argv[$i];
            }
        } else {
            $positional[] = $arg;
        }
    }
    $command = $positional[0] ?? throw new \InvalidArgumentException('Missing command (create|newaddress|addresses|balance|listtransactions|send|sendrawtransaction)');
    return [
        'command' => $command,
        'args' => \array_slice($positional, 1),
        'options' => $options,
    ];
}

function walletPassword(bool $confirm): string
{
    $env = \getenv('BQP_WALLET_PASSWORD');
    if ($env !== false && $env !== '') {
        return $env;
    }
    $prompt = static function (string $label): string {
        \fwrite(\STDERR, $label);
        $hideEcho = \function_exists('posix_isatty') && \posix_isatty(\STDIN)
            && \function_exists('exec') && \is_executable((string) \trim((string) \shell_exec('command -v stty 2>/dev/null')));
        if ($hideEcho) {
            \exec('stty -echo 2>/dev/null');
        }
        $line = \fgets(\STDIN);
        if ($hideEcho) {
            \exec('stty echo 2>/dev/null');
            \fwrite(\STDERR, "\n");
        }
        if ($line === false) {
            throw new \RuntimeException('Could not read password');
        }
        return \rtrim($line, "\r\n");
    };
    $password = $prompt('Wallet password: ');
    if ($confirm) {
        $again = $prompt('Repeat wallet password: ');
        if (!\hash_equals($password, $again)) {
            throw new \RuntimeException('Passwords do not match');
        }
    }
    if ($password === '') {
        throw new \RuntimeException('Wallet password must not be empty');
    }
    return $password;
}

try {
    $parsed = parseWalletArgs($argv ?? []);
    $command = $parsed['command'];
    $args = $parsed['args'];
    $options = $parsed['options'];

    $provider = new OpenSSLSignatureProvider();
    $ticker = ChainParams::COIN_TICKER;
    $coin = ChainParams::COIN;
    $format = static fn (int $smallest): string => \sprintf('%d.%08d', \intdiv($smallest, $coin), $smallest % $coin);

    $networkOption = $options['--network'] ?? null;
    $dataDirFor = static function (string $network) use ($options): string {
        return $options['--datadir'] ?? NodeConfig::defaultDataDir($network);
    };
    $walletPathFor = static function (string $network) use ($options, $dataDirFor): string {
        return $options['--wallet'] ?? $dataDirFor($network) . '/wallet.dat';
    };

    $loadChain = static function (string $network) use ($provider, $dataDirFor): Blockchain {
        $params = ChainParams::forNetwork($network);
        $dataDir = $dataDirFor($network);
        $store = ChainStoreFactory::create($dataDir . '/chain.sqlite3');
        $chain = new Blockchain($params, $provider, $store, static fn (): int => \time());
        if ($chain->getHeight() < 0) {
            throw new \RuntimeException("No chain found in {$dataDir}; start the node (bin/node.php) against that data directory first");
        }
        return $chain;
    };

    $loadWallet = static function (string $path) use ($networkOption): Wallet {
        $wallet = Wallet::load($path, walletPassword(false));
        if ($networkOption !== null && $wallet->getNetworkId() !== $networkOption) {
            throw new \RuntimeException("Wallet is for {$wallet->getNetworkId()}, not {$networkOption}");
        }
        return $wallet;
    };

    $broadcast = static function (Transaction $tx, string $network, int $height, string $peer): void {
        $client = PeerConnection::connect($peer, $network, 10.0);
        try {
            $client->handshake($height, 10.0);
            $client->sendMessage('tx', TransactionSerializer::serialize($tx));
        } finally {
            $client->close();
        }
    };

    switch ($command) {
        case 'create':
            $network = $networkOption ?? 'regtest';
            ChainParams::forNetwork($network);
            $path = $walletPathFor($network);
            $password = walletPassword(true);
            $wallet = Wallet::create($path, $password, $network, $provider);
            \printf("Created %s wallet: %s\n", $network, $path);
            \printf("Address: %s\n", $wallet->addresses()[0]->toString());
            echo "BACK UP the wallet file and its password now — that pair is the only recovery path.\n";
            echo "Never share the password or the wallet file with anyone you would give the coins to.\n";
            break;

        case 'newaddress':
        case 'addresses':
            $wallet = $loadWallet($walletPathFor($networkOption ?? 'regtest'));
            if ($command === 'newaddress') {
                $address = $wallet->newAddress($provider);
                \printf("%s\n", $address->toString());
            } else {
                foreach ($wallet->addresses() as $index => $address) {
                    \printf("%d: %s\n", $index, $address->toString());
                }
            }
            break;

        case 'balance':
            $wallet = $loadWallet($walletPathFor($networkOption ?? 'regtest'));
            $chain = $loadChain($wallet->getNetworkId());
            $balance = $wallet->balance($chain);
            \printf("Balance: %s %s (%d smallest units)\n", $format($balance), $ticker, $balance);
            foreach ($wallet->addresses() as $index => $address) {
                $perAddress = $chain->getBalanceForLockHash($wallet->keys()[$index]->publicKeyHash());
                \printf("  %s: %s %s\n", $address->toString(), $format($perAddress), $ticker);
            }
            break;

        case 'listtransactions':
        case 'listtx':
            $wallet = $loadWallet($walletPathFor($networkOption ?? 'regtest'));
            $chain = $loadChain($wallet->getNetworkId());
            $entries = $wallet->scanTransactions($chain);
            if ($entries === []) {
                echo "No transactions found.\n";
            }
            foreach ($entries as $entry) {
                \printf(
                    "height %d  %s  %s %s  tx %s…\n",
                    $entry['height'],
                    $entry['direction'] === 'in' ? 'receive' : 'send   ',
                    $format($entry['amount']),
                    $ticker,
                    \substr($entry['txid'], 0, 16)
                );
            }
            break;

        case 'send':
            if (\count($args) !== 2) {
                throw new \InvalidArgumentException('send requires <address> <amount>');
            }
            [$toAddress, $amountString] = $args;
            $amount = Wallet::parseAmount($amountString);
            $fee = Wallet::parseAmount($options['--fee'] ?? '0.0001');
            $wallet = $loadWallet($walletPathFor($networkOption ?? 'regtest'));
            $chain = $loadChain($wallet->getNetworkId());
            $tx = $wallet->createSpend($chain, $provider, $toAddress, $amount, $fee);
            $peer = $options['--peer'] ?? '127.0.0.1:' . ChainParams::forNetwork($wallet->getNetworkId())->getDefaultPort();
            try {
                $broadcast($tx, $wallet->getNetworkId(), $chain->getHeight(), $peer);
            } catch (\Throwable $e) {
                \fwrite(\STDERR, "Transaction signed (txid {$tx->txidHex()}) but broadcast to {$peer} failed: {$e->getMessage()}\n");
                \fwrite(\STDERR, "Start the node, then rebroadcast with: php bin/wallet.php sendrawtransaction <hex>\n");
                \fwrite(\STDERR, \bin2hex(TransactionSerializer::serialize($tx)) . "\n");
                exit(1);
            }
            \printf("Sent %s %s to %s (fee %s %s)\n", $format($amount), $ticker, $toAddress, $format($fee), $ticker);
            \printf("txid: %s (broadcast to %s)\n", $tx->txidHex(), $peer);
            break;

        case 'sendrawtransaction':
            if (\count($args) !== 1) {
                throw new \InvalidArgumentException('sendrawtransaction requires <hex-tx>');
            }
            $bytes = \hex2bin($args[0]);
            if ($bytes === false) {
                throw new \InvalidArgumentException('Invalid transaction hex');
            }
            $tx = TransactionSerializer::deserialize($bytes);
            $network = $networkOption ?? 'regtest';
            $peer = $options['--peer'] ?? '127.0.0.1:' . ChainParams::forNetwork($network)->getDefaultPort();
            $broadcast($tx, $network, 0, $peer);
            \printf("Broadcast txid: %s (to %s)\n", $tx->txidHex(), $peer);
            break;

        default:
            throw new \InvalidArgumentException("Unknown command '{$command}' (create|newaddress|addresses|balance|listtransactions|send|sendrawtransaction)");
    }
} catch (\Throwable $e) {
    \fwrite(\STDERR, 'wallet: ' . $e->getMessage() . \PHP_EOL);
    exit(1);
}
