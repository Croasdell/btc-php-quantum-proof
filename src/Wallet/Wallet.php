<?php

declare(strict_types=1);

namespace BtcQuantumProof\Wallet;

use BtcQuantumProof\Address\PQAddress;
use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Chain\Blockchain;
use BtcQuantumProof\Chain\ChainParams;
use BtcQuantumProof\Crypto\Key;
use BtcQuantumProof\Crypto\SignatureProvider;
use BtcQuantumProof\Transaction\Input;
use BtcQuantumProof\Transaction\OutPoint;
use BtcQuantumProof\Transaction\Output;
use BtcQuantumProof\Transaction\Signer;
use BtcQuantumProof\Transaction\Transaction;
use InvalidArgumentException;
use RuntimeException;

/**
 * An encrypted wallet file: one or more ML-DSA-65 keys, encrypted at
 * rest with AES-256-GCM under a key derived from the wallet password
 * via PBKDF2-HMAC-SHA256 (200,000 iterations, random 32-byte salt).
 * The file is JSON (magic "BQP-WALLET-V1") with mode 0600. Private
 * keys are never printed by the CLI; this class only hands them to
 * the signer in-process.
 *
 * Each key is one address. `newAddress()` appends a fresh key.
 * There is no seed phrase / HD derivation in this version — backing
 * up the wallet file (encrypted) plus its password is the backup.
 */
final class Wallet
{
    private const FORMAT = 'BQP-WALLET-V1';
    private const KDF_ITERATIONS = 200_000;
    private const CIPHER = 'aes-256-gcm';

    /** @var Key[] */
    private array $keys;

    /**
     * @param Key[] $keys
     */
    private function __construct(
        private readonly string $path,
        private string $networkId,
        array $keys,
        private readonly string $password,
    ) {
        $this->keys = array_values($keys);
    }

    /**
     * Create a new wallet file at $path (must not exist) with one key.
     */
    public static function create(string $path, string $password, string $networkId, SignatureProvider $provider): self
    {
        if ($password === '') {
            throw new InvalidArgumentException('Wallet password must not be empty');
        }
        if (\is_file($path)) {
            throw new RuntimeException("Wallet file already exists: {$path}");
        }
        ChainParams::forNetwork($networkId); // validate network
        $wallet = new self($path, $networkId, [self::generateKey($provider, $networkId)], $password);
        $wallet->save();
        return $wallet;
    }

    /**
     * Load and decrypt a wallet file.
     *
     * @throws RuntimeException on wrong password or malformed file
     */
    public static function load(string $path, string $password): self
    {
        if (!\is_file($path)) {
            throw new RuntimeException("Wallet file not found: {$path}");
        }
        $raw = \file_get_contents($path);
        if ($raw === false) {
            throw new RuntimeException("Could not read wallet file {$path}");
        }
        $data = \json_decode($raw, true);
        if (!\is_array($data) || ($data['format'] ?? null) !== self::FORMAT) {
            throw new RuntimeException("{$path} is not a BQP wallet file");
        }
        $networkId = (string) ($data['network'] ?? throw new RuntimeException('Wallet file missing network'));
        ChainParams::forNetwork($networkId);
        $iterations = (int) ($data['iterations'] ?? 0);
        $salt = self::b64decode((string) ($data['salt'] ?? ''), 'salt');
        $iv = self::b64decode((string) ($data['iv'] ?? ''), 'iv');
        $tag = self::b64decode((string) ($data['tag'] ?? ''), 'tag');
        $ciphertext = self::b64decode((string) ($data['data'] ?? ''), 'data');
        if ($iterations < 1 || $iterations > 5_000_000) {
            throw new RuntimeException('Wallet file has invalid KDF iterations');
        }
        $key = \hash_pbkdf2('sha256', $password, $salt, $iterations, 32, true);
        $plaintext = \openssl_decrypt($ciphertext, self::CIPHER, $key, \OPENSSL_RAW_DATA, $iv, $tag);
        if ($plaintext === false) {
            throw new RuntimeException('Incorrect wallet password (decryption failed)');
        }
        $payload = \json_decode($plaintext, true);
        if (!\is_array($payload) || !isset($payload['keys']) || !\is_array($payload['keys']) || $payload['keys'] === []) {
            throw new RuntimeException('Wallet file payload is malformed');
        }
        $keys = [];
        foreach ($payload['keys'] as $serialized) {
            if (!\is_string($serialized)) {
                throw new RuntimeException('Wallet file payload is malformed');
            }
            $keys[] = Key::deserialize($serialized);
        }
        return new self($path, $networkId, $keys, $password);
    }

    /** Encrypt and write the wallet file (mode 0600). */
    public function save(): void
    {
        $payload = \json_encode([
            'keys' => \array_map(static fn (Key $k): string => $k->serialize(), $this->keys),
        ]);
        if ($payload === false) {
            throw new RuntimeException('Failed to serialize wallet keys');
        }
        $salt = \random_bytes(32);
        $iv = \random_bytes(12);
        $key = \hash_pbkdf2('sha256', $this->password, $salt, self::KDF_ITERATIONS, 32, true);
        $tag = '';
        $ciphertext = \openssl_encrypt($payload, self::CIPHER, $key, \OPENSSL_RAW_DATA, $iv, $tag);
        if ($ciphertext === false) {
            throw new RuntimeException('Wallet encryption failed');
        }
        $dir = \dirname($this->path);
        if (!\is_dir($dir) && !\mkdir($dir, 0700, true) && !\is_dir($dir)) {
            throw new RuntimeException("Could not create wallet directory {$dir}");
        }
        $data = \json_encode([
            'format' => self::FORMAT,
            'network' => $this->networkId,
            'kdf' => 'pbkdf2-sha256',
            'iterations' => self::KDF_ITERATIONS,
            'salt' => \base64_encode($salt),
            'iv' => \base64_encode($iv),
            'tag' => \base64_encode($tag),
            'data' => \base64_encode($ciphertext),
        ]);
        if ($data === false) {
            throw new RuntimeException('Failed to serialize wallet file');
        }
        if (\file_put_contents($this->path, $data . "\n", \LOCK_EX) === false) {
            throw new RuntimeException("Could not write wallet file {$this->path}");
        }
        \chmod($this->path, 0600);
        if (\function_exists('sodium_memzero')) {
            \sodium_memzero($key);
        }
    }

    public function getPath(): string
    {
        return $this->path;
    }

    public function getNetworkId(): string
    {
        return $this->networkId;
    }

    /** @return Key[] keys in this wallet (in-process only; never print these) */
    public function keys(): array
    {
        return $this->keys;
    }

    /** @return PQAddress[] one address per key */
    public function addresses(): array
    {
        $version = ChainParams::forNetwork($this->networkId)->getAddressVersion();
        return \array_map(
            fn (Key $key): PQAddress => PQAddress::fromPublicKeyRaw($key->getPublicKeyRaw(), $version, $this->networkId),
            $this->keys,
        );
    }

    /** Generate a new key/address in this wallet and persist it. */
    public function newAddress(SignatureProvider $provider): PQAddress
    {
        $this->keys[] = self::generateKey($provider, $this->networkId);
        $this->save();
        $addresses = $this->addresses();
        return $addresses[\count($addresses) - 1];
    }

    /** Total spendable-locked balance across all wallet addresses (smallest units). */
    public function balance(Blockchain $chain): int
    {
        $total = 0;
        foreach ($this->keys as $key) {
            $total += $chain->getBalanceForLockHash($key->publicKeyHash());
        }
        return $total;
    }

    /**
     * Spendable UTXOs owned by this wallet: unspent, locked to a
     * wallet key, and mature at the next block height.
     *
     * @return list<array{key: Key, outpoint: OutPoint, output: Output, height: int, coinbase: bool}>
     */
    public function spendableUtxos(Blockchain $chain): array
    {
        $params = $chain->getParams();
        $nextHeight = $chain->getHeight() + 1;
        $byLockHash = [];
        foreach ($this->keys as $key) {
            $byLockHash[$key->publicKeyHash()] = $key;
        }
        $result = [];
        foreach ($chain->getUtxoSet()->all() as $outpointKey => $utxo) {
            $key = $byLockHash[$utxo->getLockHash()] ?? null;
            if ($key === null) {
                continue;
            }
            if ($utxo->isCoinbase() && $nextHeight < $utxo->getHeight() + $params->getCoinbaseMaturity()) {
                continue; // immature coinbase: not spendable yet
            }
            [$txidHex, $vout] = \explode(':', $outpointKey, 2);
            $txid = \hex2bin($txidHex);
            if ($txid === false) {
                throw new RuntimeException('Corrupt UTXO key');
            }
            $result[] = [
                'key' => $key,
                'outpoint' => new OutPoint($txid, (int) $vout),
                'output' => $utxo->getOutput(),
                'height' => $utxo->getHeight(),
                'coinbase' => $utxo->isCoinbase(),
            ];
        }
        // Largest first: fewer inputs (PQ signatures are huge).
        \usort($result, static fn (array $a, array $b): int => $b['output']->getAmount() <=> $a['output']->getAmount());
        return $result;
    }

    /**
     * Build and sign a spend of $amount (+ $fee) to $toAddress.
     * Change (if any) returns to the first wallet address.
     *
     * @throws RuntimeException when funds are insufficient
     */
    public function createSpend(
        Blockchain $chain,
        SignatureProvider $provider,
        string $toAddress,
        int $amount,
        int $fee,
    ): Transaction {
        if ($amount < 1) {
            throw new InvalidArgumentException('Send amount must be positive');
        }
        if ($fee < 0) {
            throw new InvalidArgumentException('Fee must not be negative');
        }
        $params = $chain->getParams();
        $recipient = PQAddress::fromString($toAddress, $params->getAddressVersion(), $params->getNetworkId());

        if ($amount > ChainParams::MAX_MONEY - $fee) {
            // Overflow-safe: amount + fee must fit the money cap.
            throw new InvalidArgumentException(
                'Amount + fee exceeds the maximum money supply cap'
            );
        }
        $target = $amount + $fee;
        $selected = [];
        $sum = 0;
        foreach ($this->spendableUtxos($chain) as $utxo) {
            if ($sum >= $target) {
                break;
            }
            $selected[] = $utxo;
            $sum += $utxo['output']->getAmount();
        }
        if ($sum < $target) {
            throw new RuntimeException(
                "Insufficient funds: spendable {$sum} < needed {$target} (amount + fee, mature UTXOs only)"
            );
        }

        $tx = new Transaction(version: 1);
        foreach ($selected as $entry) {
            $tx->addInput(new Input($entry['outpoint']));
        }
        $tx->addOutput(Output::payToAddress($amount, $recipient));
        $change = $sum - $target;
        if ($change > 0) {
            $tx->addOutput(Output::payToAddress($change, $this->addresses()[0]));
        }
        $signer = new Signer($provider, $params->getNetworkId());
        foreach ($selected as $i => $entry) {
            $signer->signInput($tx, $i, $entry['key'], $entry['output']);
        }
        return $tx;
    }

    /**
     * Wallet-relevant transaction history, oldest first. Each entry:
     * {height, txid (hex), direction: 'in'|'out', amount, timestamp}.
     * 'in' = coinbase or transfer paying a wallet address without
     * spending wallet inputs; 'out' = spends wallet inputs (amount =
     * sum of wallet inputs consumed, i.e. payment + fee + change).
     *
     * @return list<array{height: int, txid: string, direction: string, amount: int, timestamp: int}>
     */
    public function scanTransactions(Blockchain $chain): array
    {
        $lockHashes = [];
        foreach ($this->keys as $key) {
            $lockHashes[$key->publicKeyHash()] = true;
        }
        /** @var array<string, Output> $knownOutputs */
        $knownOutputs = [];
        $entries = [];
        for ($height = 0; $height <= $chain->getHeight(); $height++) {
            $block = $chain->getBlock($height);
            if ($block === null) {
                continue;
            }
            foreach ($block->getTransactions() as $tx) {
                $walletIn = 0;
                if (!Block::isCoinbaseTx($tx)) {
                    foreach ($tx->getInputs() as $input) {
                        $prev = $knownOutputs[$input->getOutPoint()->key()] ?? null;
                        if ($prev !== null && isset($lockHashes[$prev->getLockHash()])) {
                            $walletIn += $prev->getAmount();
                        }
                    }
                }
                $walletOut = 0;
                foreach ($tx->getOutputs() as $output) {
                    if (isset($lockHashes[$output->getLockHash()])) {
                        $walletOut += $output->getAmount();
                    }
                }
                if ($walletIn > 0) {
                    $entries[] = [
                        'height' => $height,
                        'txid' => $tx->txidHex(),
                        'direction' => 'out',
                        'amount' => $walletIn,
                        'timestamp' => $block->getHeader()->getTimestamp(),
                    ];
                } elseif ($walletOut > 0) {
                    $entries[] = [
                        'height' => $height,
                        'txid' => $tx->txidHex(),
                        'direction' => 'in',
                        'amount' => $walletOut,
                        'timestamp' => $block->getHeader()->getTimestamp(),
                    ];
                }
                foreach ($tx->getOutputs() as $vout => $output) {
                    $knownOutputs[(new OutPoint($tx->txid(), $vout))->key()] = $output;
                }
            }
        }
        return $entries;
    }

    /**
     * Parse a decimal coin amount ("1.5", "10", "0.0001") into
     * smallest units without floats. Up to 8 decimal places.
     */
    public static function parseAmount(string $amount): int
    {
        $amount = \trim($amount);
        if (\preg_match('/^(\d+)(?:\.(\d{1,8}))?$/', $amount, $m) !== 1) {
            throw new InvalidArgumentException("Invalid amount '{$amount}' (expected e.g. 10, 1.5 or 0.0001, max 8 decimals)");
        }
        $whole = (int) $m[1];
        $frac = (int) \str_pad($m[2] ?? '', 8, '0');
        if ($whole > intdiv(\PHP_INT_MAX, ChainParams::COIN)) {
            throw new InvalidArgumentException("Amount '{$amount}' is too large");
        }
        return $whole * ChainParams::COIN + $frac;
    }

    private static function generateKey(SignatureProvider $provider, string $networkId): Key
    {
        $keys = $provider->generateKeyPair(SignatureProvider::ALGO_ML_DSA_65);
        return new Key(
            $keys['publicKey'],
            SignatureProvider::ALGO_ML_DSA_65,
            $networkId,
            $keys['privateKey']
        );
    }

    private static function b64decode(string $value, string $field): string
    {
        $decoded = \base64_decode($value, true);
        if ($decoded === false) {
            throw new RuntimeException("Wallet file is malformed (bad {$field})");
        }
        return $decoded;
    }
}
