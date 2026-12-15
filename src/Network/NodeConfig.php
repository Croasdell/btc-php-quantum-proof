<?php

declare(strict_types=1);

namespace BtcQuantumProof\Network;

use BtcQuantumProof\Address\PQAddress;
use BtcQuantumProof\Chain\ChainParams;
use InvalidArgumentException;
use RuntimeException;

/**
 * Configuration for the long-running node daemon (bin/node.php).
 *
 * Values come from an INI-style key=value file (see
 * config/node.example.ini), overridden by CLI flags. Repeated
 * `connect=` lines (and repeated --connect flags) accumulate peers.
 * Defaults are per-network: data directory ~/.bqp/<network> (or the
 * system temp dir when HOME is unset), the network's default port,
 * mining OFF, loopback bind, control interface on predicted port
 * (node port + 1).
 */
final class NodeConfig
{
    public string $network = 'regtest';
    public string $dataDir = '';
    public string $bind = '127.0.0.1';
    public ?int $port = null;
    /** @var string[] "host:port" outbound peers */
    public array $connect = [];
    public bool $mining = false;
    public int $miningThreads = 1;
    public ?string $payoutAddress = null;
    public bool $control = true;
    public ?int $controlPort = null;
    public ?string $logFile = null;
    public bool $allowPublicBind = false;

    private ?PQAddress $payoutAddressObject = null;

    public function params(): ChainParams
    {
        return ChainParams::forNetwork($this->network);
    }

    public static function defaultDataDir(string $network): string
    {
        $home = \getenv('HOME');
        if ($home !== false && $home !== '') {
            return $home . '/.bqp/' . $network;
        }
        return \sys_get_temp_dir() . '/bqp-' . $network;
    }

    public function resolvedPort(): int
    {
        return $this->port ?? $this->params()->getDefaultPort();
    }

    /** Control port: configured value, else node port + 1 (0 = ephemeral). */
    public function resolvedControlPort(): int
    {
        if ($this->controlPort !== null) {
            return $this->controlPort;
        }
        $port = $this->resolvedPort();
        return $port > 0 ? $port + 1 : 0;
    }

    public function payoutAddressObject(): ?PQAddress
    {
        return $this->payoutAddressObject;
    }

    /**
     * Load from $configFile (when given and existing) with $overrides
     * on top. Override keys match config keys:
     * network, datadir, bind, port, connect (string|string[]),
     * mining (bool|string), miningthreads, payoutaddress, control,
     * controlport, logfile, allowpublicbind.
     *
     * @param array<string, mixed> $overrides
     */
    public static function load(?string $configFile, array $overrides = []): self
    {
        $config = new self();
        if ($configFile !== null && $configFile !== '') {
            if (!\is_file($configFile)) {
                throw new RuntimeException("Config file not found: {$configFile}");
            }
            $lines = \file($configFile, \FILE_IGNORE_NEW_LINES);
            if ($lines === false) {
                throw new RuntimeException("Could not read config file: {$configFile}");
            }
            foreach ($lines as $lineNo => $line) {
                $line = \trim($line);
                if ($line === '' || $line[0] === ';' || $line[0] === '#') {
                    continue;
                }
                $eq = \strpos($line, '=');
                if ($eq === false) {
                    throw new InvalidArgumentException("{$configFile}:" . ($lineNo + 1) . ": expected key=value, got '{$line}'");
                }
                $key = \strtolower(\trim(\substr($line, 0, $eq)));
                $value = \trim(\substr($line, $eq + 1));
                // Strip a trailing ; comment and surrounding quotes.
                $semi = \strpos($value, ';');
                if ($semi !== false) {
                    $value = \trim(\substr($value, 0, $semi));
                }
                if (\strlen($value) >= 2
                    && (($value[0] === '"' && $value[\strlen($value) - 1] === '"')
                        || ($value[0] === "'" && $value[\strlen($value) - 1] === "'"))
                ) {
                    $value = \substr($value, 1, -1);
                }
                $config->applyValue($key, $value);
            }
        }
        foreach ($overrides as $key => $value) {
            if ($value === null) {
                continue;
            }
            $config->applyValue(\strtolower((string) $key), $value);
        }
        if ($config->dataDir === '') {
            $config->dataDir = self::defaultDataDir($config->network);
        }
        $config->validate();
        return $config;
    }

    public static function parseBool(string $value, string $key = 'value'): bool
    {
        return match (\strtolower(\trim($value))) {
            '1', 'true', 'yes', 'on' => true,
            '0', 'false', 'no', 'off', '' => false,
            default => throw new InvalidArgumentException("Invalid boolean for {$key}: '{$value}' (expected on/off, true/false, 1/0)"),
        };
    }

    /** @throws InvalidArgumentException on any invalid setting */
    public function validate(): void
    {
        $params = $this->params(); // throws on unknown network

        $port = $this->resolvedPort();
        if ($port < 0 || $port > 65535) {
            throw new InvalidArgumentException("Invalid port {$port}");
        }
        if ($this->controlPort !== null && ($this->controlPort < 0 || $this->controlPort > 65535)) {
            throw new InvalidArgumentException("Invalid controlport {$this->controlPort}");
        }
        if ($this->control && $this->resolvedControlPort() > 65535) {
            throw new InvalidArgumentException('Control port (node port + 1) out of range');
        }
        if (!$this->allowPublicBind && !NetworkServer::isLoopbackHost($this->bind)) {
            throw new InvalidArgumentException(
                "Refusing to bind non-loopback address '{$this->bind}' without allowpublicbind=1"
            );
        }
        if ($this->miningThreads < 1 || $this->miningThreads > 64) {
            throw new InvalidArgumentException("miningthreads must be between 1 and 64, got {$this->miningThreads}");
        }
        foreach ($this->connect as $peer) {
            try {
                NetworkServer::parsePeerAddress($peer);
            } catch (InvalidArgumentException $e) {
                throw new InvalidArgumentException("Invalid connect peer '{$peer}': {$e->getMessage()}", 0, $e);
            }
        }
        $this->payoutAddressObject = null;
        if ($this->payoutAddress !== null && $this->payoutAddress !== '') {
            try {
                $this->payoutAddressObject = PQAddress::fromString(
                    $this->payoutAddress,
                    $params->getAddressVersion(),
                    $this->network,
                );
            } catch (\Throwable $e) {
                throw new InvalidArgumentException("Invalid payoutaddress '{$this->payoutAddress}' for {$this->network}: {$e->getMessage()}", 0, $e);
            }
        } elseif ($this->mining) {
            throw new InvalidArgumentException(
                'Mining is enabled but no payoutaddress is configured; '
                . 'create a wallet (bin/wallet.php create + newaddress) and set payoutaddress in the config'
            );
        }
    }

    private function applyValue(string $key, mixed $value): void
    {
        switch ($key) {
            case 'network':
                $this->network = $this->asString($key, $value);
                break;
            case 'datadir':
            case 'data-dir':
            case 'data_dir':
                $this->dataDir = $this->asString($key, $value);
                break;
            case 'bind':
                $this->bind = $this->asString($key, $value);
                break;
            case 'port':
                $this->port = $this->asInt($key, $value);
                break;
            case 'connect':
                if (\is_array($value)) {
                    foreach ($value as $peer) {
                        $this->connect[] = $this->asString($key, $peer);
                    }
                } else {
                    $this->connect[] = $this->asString($key, $value);
                }
                break;
            case 'mining':
                $this->mining = \is_bool($value) ? $value : self::parseBool($this->asString($key, $value), $key);
                break;
            case 'miningthreads':
            case 'mining-threads':
            case 'threads':
                $this->miningThreads = $this->asInt($key, $value);
                break;
            case 'payoutaddress':
            case 'payout-address':
                $this->payoutAddress = $this->asString($key, $value);
                break;
            case 'control':
                $this->control = \is_bool($value) ? $value : self::parseBool($this->asString($key, $value), $key);
                break;
            case 'controlport':
                $this->controlPort = $this->asInt($key, $value);
                break;
            case 'logfile':
                $this->logFile = $this->asString($key, $value);
                break;
            case 'allowpublicbind':
                $this->allowPublicBind = \is_bool($value) ? $value : self::parseBool($this->asString($key, $value), $key);
                break;
            default:
                throw new InvalidArgumentException("Unknown config key '{$key}'");
        }
    }

    private function asString(string $key, mixed $value): string
    {
        if (\is_string($value)) {
            return $value;
        }
        if (\is_int($value) || \is_bool($value)) {
            return (string) $value;
        }
        throw new InvalidArgumentException("Config key {$key} expects a string value");
    }

    private function asInt(string $key, mixed $value): int
    {
        if (\is_int($value)) {
            return $value;
        }
        if (\is_string($value) && \preg_match('/^-?\d+$/', \trim($value)) === 1) {
            return (int) $value;
        }
        throw new InvalidArgumentException("Config key {$key} expects an integer value");
    }
}
