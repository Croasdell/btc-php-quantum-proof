#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Long-running node daemon.
 *
 * Usage: php bin/node.php [--config=path] [options]
 *
 * Options (override the config file, see config/node.example.ini):
 *   --datadir=DIR            chain + node data directory
 *   --network=NAME           mainnet|testnet|regtest (default regtest)
 *   --bind=ADDR              P2P bind address (default 127.0.0.1)
 *   --port=NUM               P2P port (default: network default)
 *   --connect=HOST:PORT      outbound peer (repeatable)
 *   --mining[=on|off]        mine in background worker processes
 *   --miningthreads=NUM      mining worker processes (default 1)
 *   --payoutaddress=ADDR     coinbase payout address (required to mine)
 *   --controlport=NUM        loopback control port (default: port+1)
 *   --nocontrol              disable the control interface
 *   --logfile=PATH           log file (default: <datadir>/node.log)
 *   --allowpublicbind        allow a non-loopback P2P bind address
 *
 * The control interface listens on 127.0.0.1 only, authenticated by
 * the cookie file <datadir>/.cookie (mode 0600). Mining runs in
 * separate worker processes so syncing/relaying never block.
 * Ctrl+C (SIGINT/SIGTERM) shuts the node down cleanly.
 *
 * Internal: `--mine-worker <template> <result> <start> <stride>`
 * is the mining worker mode spawned by MiningCoordinator.
 */

use BtcQuantumProof\Chain\Blockchain;
use BtcQuantumProof\Chain\ChainStoreFactory;
use BtcQuantumProof\Chain\ProofOfWork;
use BtcQuantumProof\Crypto\OpenSSLSignatureProvider;
use BtcQuantumProof\Network\ControlServer;
use BtcQuantumProof\Network\MiningCoordinator;
use BtcQuantumProof\Network\NetworkServer;
use BtcQuantumProof\Network\Node;
use BtcQuantumProof\Network\NodeConfig;
use BtcQuantumProof\Serializer\BlockSerializer;

require \dirname(__DIR__) . '/vendor/autoload.php';

// ---------------------------------------------------------------- worker mode

if (($argv[1] ?? '') === '--mine-worker') {
    $templateFile = $argv[2] ?? throw new \RuntimeException('mine-worker: missing template file');
    $resultFile = $argv[3] ?? throw new \RuntimeException('mine-worker: missing result file');
    $startNonce = (int) ($argv[4] ?? '0');
    $stride = (int) ($argv[5] ?? '1');
    $bytes = \hex2bin(\trim((string) \file_get_contents($templateFile)));
    if ($bytes === false) {
        exit(2);
    }
    $template = BlockSerializer::deserialize($bytes);
    $parentPid = \function_exists('posix_getppid') ? (int) \posix_getppid() : 0;
    // Exit quietly if the node process has gone away. mineStrided()
    // advances the nonce range chunk by chunk (the previous inline
    // loop retried the same first chunk forever).
    $found = ProofOfWork::mineStrided(
        $template,
        $startNonce,
        $stride,
        2000,
        static function () use ($parentPid): bool {
            return $parentPid <= 1 || (int) \posix_getppid() === $parentPid;
        },
    );
    if ($found !== null) {
        \file_put_contents($resultFile, \bin2hex(BlockSerializer::serialize($found)), \LOCK_EX);
    }
    exit(0);
}

// -------------------------------------------------------------------- options

/**
 * @param string[] $argv
 * @return array{config: ?string, overrides: array<string, mixed>}
 */
function parseNodeArgs(array $argv): array
{
    $valueOptions = [
        '--datadir' => 'datadir',
        '--network' => 'network',
        '--bind' => 'bind',
        '--port' => 'port',
        '--connect' => 'connect',
        '--miningthreads' => 'miningthreads',
        '--payoutaddress' => 'payoutaddress',
        '--controlport' => 'controlport',
        '--logfile' => 'logfile',
    ];
    $configFile = null;
    $overrides = [];
    $count = \count($argv);
    for ($i = 1; $i < $count; $i++) {
        $arg = $argv[$i];
        $eq = \strpos($arg, '=');
        $key = $eq === false ? $arg : \substr($arg, 0, $eq);
        $inlineValue = $eq === false ? null : \substr($arg, $eq + 1);
        $takeValue = static function () use (&$i, $argv, $inlineValue, $key): string {
            if ($inlineValue !== null && $inlineValue !== '') {
                return $inlineValue;
            }
            $i++;
            if (!isset($argv[$i])) {
                throw new \InvalidArgumentException("Option {$key} requires a value");
            }
            return $argv[$i];
        };

        if ($key === '--help' || $key === '-h') {
            echo "Usage: php bin/node.php [--config=path] [options]\n"
                . "  --datadir=DIR --network=NAME --bind=ADDR --port=NUM\n"
                . "  --connect=HOST:PORT (repeatable) --mining[=on|off] --miningthreads=NUM\n"
                . "  --payoutaddress=ADDR --controlport=NUM --nocontrol\n"
                . "  --logfile=PATH --allowpublicbind\n"
                . "See config/node.example.ini and RUNNING.md.\n";
            exit(0);
        } elseif ($key === '--config') {
            $configFile = $takeValue();
        } elseif ($key === '--mining') {
            $overrides['mining'] = $inlineValue === null ? true : NodeConfig::parseBool($inlineValue, 'mining');
        } elseif ($key === '--nocontrol') {
            $overrides['control'] = false;
        } elseif ($key === '--allowpublicbind') {
            $overrides['allowpublicbind'] = true;
        } elseif (isset($valueOptions[$key])) {
            $name = $valueOptions[$key];
            $value = $takeValue();
            if ($name === 'connect') {
                $overrides['connect'][] = $value;
            } else {
                $overrides[$name] = $value;
            }
        } else {
            throw new \InvalidArgumentException("Unknown option '{$arg}' (try --help)");
        }
    }
    return ['config' => $configFile, 'overrides' => $overrides];
}

try {
    $parsed = parseNodeArgs($argv ?? []);
    $config = NodeConfig::load($parsed['config'], $parsed['overrides']);
} catch (\Throwable $e) {
    \fwrite(\STDERR, 'Node configuration error: ' . $e->getMessage() . \PHP_EOL);
    exit(2);
}

$dataDir = $config->dataDir;
if (!\is_dir($dataDir)) {
    \mkdir($dataDir, 0700, true);
}

// --------------------------------------------------------------------- logger

$logFile = $config->logFile ?? $dataDir . '/node.log';
$logHandle = \fopen($logFile, 'a');
if ($logHandle === false) {
    \fwrite(\STDERR, "Cannot open log file {$logFile}\n");
    exit(1);
}
$log = static function (string $message) use ($logHandle): void {
    $line = '[' . \date('c') . '] ' . $message . PHP_EOL;
    \fwrite($logHandle, $line);
    \fflush($logHandle);
    \fwrite(\STDOUT, $line);
};

// --------------------------------------------------------------------- signals

$shutdown = false;
if (\function_exists('pcntl_async_signals') && \function_exists('pcntl_signal')) {
    \pcntl_async_signals(true);
    $setShutdown = static function () use (&$shutdown): void {
        $shutdown = true;
    };
    \pcntl_signal(\SIGINT, $setShutdown);
    \pcntl_signal(\SIGTERM, $setShutdown);
} else {
    $log('WARNING: pcntl extension not loaded; Ctrl+C will terminate without cleanup');
}

// ------------------------------------------------------------------------ node

$params = $config->params();
$provider = new OpenSSLSignatureProvider();
$clock = static fn (): int => \time();
$store = ChainStoreFactory::create($dataDir . '/chain.sqlite3');
$chain = new Blockchain($params, $provider, $store, $clock);

if ($chain->getHeight() < 0) {
    if ($config->network === 'mainnet') {
        $log('ERROR: mainnet has not launched; refusing to bootstrap a fresh mainnet chain here');
        exit(1);
    }
    $chain->initNetworkGenesis();
    $log("Initialized {$config->network} genesis (unspendable subsidy, no premine)");
} else {
    $log("Loaded existing {$config->network} chain at height {$chain->getHeight()}");
}

if ($config->network === 'mainnet') {
    $log('WARNING: mainnet is unlaunched; params are placeholders — do not rely on this chain');
}

$server = new NetworkServer($config->network, $config->bind, $config->resolvedPort(), $config->allowPublicBind);
$node = new Node($chain, $server, $clock, null, $provider);
$node->start();
$log("Node listening on {$node->getAddress()} (network {$config->network}, data {$dataDir})");

// Outbound peers, retried periodically until connected.
$pendingPeers = [];
foreach ($config->connect as $peer) {
    $pendingPeers[$peer] = 0;
}
$connectPeer = static function (string $peer) use ($node, $log): bool {
    try {
        $node->connectToPeer($peer);
        $log("Connecting to peer {$peer}");
        return true;
    } catch (\Throwable $e) {
        $log("Could not connect to peer {$peer}: {$e->getMessage()} (retrying in 60s)");
        return false;
    }
};

// ---------------------------------------------------------------- mining state

$miningEnabled = $config->mining;
$payoutAddress = $config->payoutAddressObject();
$coordinator = new MiningCoordinator(__FILE__, $dataDir . '/mining');
$currentTemplateTip = null;
$nextMiningAttempt = 0;
$lastWorkerRestart = 0;

$templateTimestamp = static function () use ($chain): int {
    $tipTs = $chain->getTip()?->getHeader()->getTimestamp() ?? 0;
    return \max(\time(), $tipTs + 1);
};

// -------------------------------------------------------------- control server

$controlServer = null;
$startedAt = \time();
if ($config->control) {
    $cookie = ControlServer::loadOrCreateCookie($dataDir . '/.cookie');
    $handler = static function (string $method, string $path) use (
        $node, $config, $startedAt, &$miningEnabled, $payoutAddress
    ): array {
        $knownPaths = ['/', '/status', '/peers', '/height', '/mempool', '/mining/start', '/mining/stop'];
        $route = $method . ' ' . $path;
        $mempool = $node->getMempool();
        try {
            if ($route === 'GET /status') {
                return ['status' => 200, 'body' => [
                    'network' => $config->network,
                    'height' => $node->getChain()->getHeight(),
                    'tip' => $node->getChain()->getTip()?->hashHex(),
                    'cumulativeWork' => $node->getChain()->getCumulativeWork(),
                    'address' => $node->getAddress(),
                    'peers' => \count($node->getServer()->getPeers()),
                    'mempoolTransactions' => $mempool?->count() ?? 0,
                    'mempoolBytes' => $mempool?->totalBytes() ?? 0,
                    'mining' => $miningEnabled,
                    'miningThreads' => $config->miningThreads,
                    'payoutAddress' => $config->payoutAddress,
                    'uptimeSeconds' => \time() - $startedAt,
                    'datadir' => $config->dataDir,
                ]];
            }
            if ($route === 'GET /height') {
                return ['status' => 200, 'body' => ['height' => $node->getChain()->getHeight()]];
            }
            if ($route === 'GET /peers') {
                $peers = [];
                foreach ($node->getServer()->getPeers() as $peer) {
                    $info = $peer->getPeerInfo();
                    $peers[] = [
                        'address' => $peer->getRemoteAddress(),
                        'inbound' => $peer->isInbound(),
                        'handshakeComplete' => $peer->isHandshakeComplete(),
                        'banScore' => $peer->getBanScore(),
                        'peerHeight' => $info['bestHeight'] ?? null,
                    ];
                }
                return ['status' => 200, 'body' => ['peers' => $peers]];
            }
            if ($route === 'GET /mempool') {
                $transactions = [];
                if ($mempool !== null) {
                    foreach ($mempool->getTransactionsByFeeRate() as $tx) {
                        $transactions[] = [
                            'txid' => $tx->txidHex(),
                            'fee' => $mempool->getFee($tx->txid()),
                        ];
                    }
                }
                return ['status' => 200, 'body' => [
                    'count' => $mempool?->count() ?? 0,
                    'totalBytes' => $mempool?->totalBytes() ?? 0,
                    'transactions' => $transactions,
                ]];
            }
            if ($route === 'POST /mining/start') {
                if ($payoutAddress === null) {
                    return ['status' => 400, 'body' => ['error' => 'No payoutaddress configured; cannot mine']];
                }
                $miningEnabled = true;
                return ['status' => 200, 'body' => ['mining' => true]];
            }
            if ($route === 'POST /mining/stop') {
                $miningEnabled = false;
                return ['status' => 200, 'body' => ['mining' => false]];
            }
            if ($route === 'GET /') {
                return ['status' => 200, 'body' => ['service' => 'bqp-node', 'endpoints' => $knownPaths]];
            }
            if (\in_array($path, $knownPaths, true)) {
                return ['status' => 405, 'body' => ['error' => 'Method not allowed']];
            }
            return ['status' => 404, 'body' => ['error' => 'Not found']];
        } catch (\Throwable $e) {
            return ['status' => 500, 'body' => ['error' => $e->getMessage()]];
        }
    };
    $controlServer = new ControlServer('127.0.0.1', $config->resolvedControlPort(), $cookie['user'], $cookie['password'], $handler, $log);
    $controlServer->start();
    $log("Control interface on {$controlServer->getAddress()} (cookie: {$dataDir}/.cookie)");
    unset($handler, $cookie);
} else {
    $log('Control interface disabled');
}

if ($miningEnabled) {
    $log("Mining enabled ({$config->miningThreads} worker(s), payout {$config->payoutAddress})");
}

try {
    while (!$shutdown) {
        try {
            $node->poll(25);
        } catch (\Throwable $e) {
            $log('ERROR in node poll: ' . $e->getMessage());
        }
        $controlServer?->poll();

        // Retry outbound peers that are not connected yet.
        $now = \time();
        foreach ($pendingPeers as $peer => $nextAttempt) {
            if ($now >= $nextAttempt && $connectPeer($peer)) {
                unset($pendingPeers[$peer]);
            } elseif ($now >= $nextAttempt) {
                $pendingPeers[$peer] = $now + 60;
            }
        }

        // Mining: workers run out-of-process; the loop above keeps
        // syncing and relaying regardless of hashing progress.
        if ($miningEnabled && $payoutAddress !== null) {
            $found = $coordinator->poll();
            if ($found !== null) {
                $coordinator->stop();
                $currentTemplateTip = null;
                try {
                    $node->connectLocalBlock($found);
                    $log("Mined block at height {$chain->getHeight()} ({$found->hashHex()})");
                } catch (\Throwable $e) {
                    $log('ERROR: mined block rejected on connect: ' . $e->getMessage());
                    $nextMiningAttempt = \time() + 5;
                }
            } elseif ($currentTemplateTip !== $chain->getTipHash() && $now >= $nextMiningAttempt) {
                $coordinator->stop();
                try {
                    $template = $node->buildMiningBlock($payoutAddress, $templateTimestamp());
                    $coordinator->start($template, $config->miningThreads);
                    $currentTemplateTip = $chain->getTipHash();
                    $lastWorkerRestart = $now;
                    $log("Mining template for height " . ($chain->getHeight() + 1)
                        . " with {$config->miningThreads} worker(s)"
                        . " ({$template->getTransactionCount()} transaction(s))");
                } catch (\Throwable $e) {
                    $log('ERROR: could not build mining template: ' . $e->getMessage());
                    $nextMiningAttempt = $now + 5;
                }
            } elseif ($currentTemplateTip !== null && !$coordinator->isRunning() && $now - $lastWorkerRestart >= 5) {
                // Workers died without a result (e.g. crashed): rebuild next round.
                $log('WARNING: mining workers exited without a solution; rebuilding template');
                $coordinator->stop();
                $currentTemplateTip = null;
            }
        } elseif ($coordinator->isRunning() || $currentTemplateTip !== null) {
            $coordinator->stop();
            $currentTemplateTip = null;
            $log('Mining stopped');
        }
    }
} finally {
    $log('Shutting down…');
    $coordinator->stop();
    $controlServer?->stop();
    $node->stop();
    \fclose($logHandle);
}
