<?php

declare(strict_types=1);

namespace BtcQuantumProof\Crypto;

use RuntimeException;
use function proc_open;
use function proc_close;
use function stream_get_contents;
use function fclose;
use function is_resource;
use function file_put_contents;
use function file_get_contents;
use function unlink;
use function chmod;
use function sys_get_temp_dir;
use function random_bytes;
use function bin2hex;
use function str_contains;
use function trim;

class OpenSSLSignatureProvider implements SignatureProvider
{
    private const OPENSSL_BIN = 'openssl';

    /** Approximate sizes for documentation / validation (raw key/sig bytes) */
    public const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
    public const ML_DSA_65_PRIVATE_KEY_BYTES = 4032;
    public const ML_DSA_65_SIGNATURE_BYTES = 3309;
    public const SLH_DSA_SHA2_128S_SIGNATURE_BYTES = 7856;

    /** @var array<string, array{publicKeyBytes: int, privateKeyBytes: int, signatureBytes: int}> */
    private array $supportedAlgorithms = [
        self::ALGO_ML_DSA_65 => [
            'publicKeyBytes' => self::ML_DSA_65_PUBLIC_KEY_BYTES,
            'privateKeyBytes' => self::ML_DSA_65_PRIVATE_KEY_BYTES,
            'signatureBytes' => self::ML_DSA_65_SIGNATURE_BYTES,
        ],
        self::ALGO_SLH_DSA_SHA2_128S => [
            'publicKeyBytes' => 32,
            'privateKeyBytes' => 64,
            'signatureBytes' => self::SLH_DSA_SHA2_128S_SIGNATURE_BYTES,
        ],
    ];

    public function generateKeyPair(string $algorithm): array
    {
        $this->assertSupported($algorithm);

        $tmpDir = sys_get_temp_dir();
        $rand = bin2hex(random_bytes(8));
        $privPath = $tmpDir . "/btc_qp_priv_{$rand}.pem";
        $pubPath = $tmpDir . "/btc_qp_pub_{$rand}.pem";

        try {
            // Generate private key (no shell, array form avoids escaping issues)
            $this->exec([
                self::OPENSSL_BIN, 'genpkey', '-algorithm', $algorithm, '-out', $privPath,
            ]);

            // Extract public key
            $this->exec([
                self::OPENSSL_BIN, 'pkey', '-in', $privPath, '-pubout', '-out', $pubPath,
            ]);

            $privateKeyPem = file_get_contents($privPath);
            $publicKeyPem = file_get_contents($pubPath);

            if ($privateKeyPem === false || $publicKeyPem === false) {
                throw new RuntimeException('Failed to read generated key files');
            }

            return [
                'privateKey' => $privateKeyPem,
                'publicKey' => $publicKeyPem,
            ];
        } finally {
            $this->safeDelete($privPath);
            $this->safeDelete($pubPath);
        }
    }

    public function sign(string $message, string $privateKeyPem, string $algorithm): string
    {
        $this->assertSupported($algorithm);

        $tmpDir = sys_get_temp_dir();
        $rand = bin2hex(random_bytes(8));
        $privPath = $tmpDir . "/btc_qp_priv_{$rand}.pem";
        $msgPath = $tmpDir . "/btc_qp_msg_{$rand}.bin";
        $sigPath = $tmpDir . "/btc_qp_sig_{$rand}.bin";

        try {
            // Write private key with strict permissions (0600)
            file_put_contents($privPath, $privateKeyPem);
            chmod($privPath, 0600);

            // Write message
            file_put_contents($msgPath, $message);

            // Sign (no shell)
            $this->exec([
                self::OPENSSL_BIN, 'pkeyutl', '-sign', '-inkey', $privPath, '-in', $msgPath, '-out', $sigPath,
            ]);

            $signature = file_get_contents($sigPath);
            if ($signature === false) {
                throw new RuntimeException('Failed to read signature output');
            }

            return $signature;
        } finally {
            $this->safeDelete($privPath);
            $this->safeDelete($msgPath);
            $this->safeDelete($sigPath);
        }
    }

    public function verify(string $message, string $signature, string $publicKeyPem, string $algorithm): bool
    {
        // Tested against OpenSSL 4.1.1 (php83, Ubuntu). The check below is
        // strict: any non-zero exit from `openssl pkeyutl -verify` is a
        // false signature. Do not loosen it.
        $this->assertSupported($algorithm);

        $tmpDir = sys_get_temp_dir();
        $rand = bin2hex(random_bytes(8));
        $pubPath = $tmpDir . "/btc_qp_pub_{$rand}.pem";
        $msgPath = $tmpDir . "/btc_qp_msg_{$rand}.bin";
        $sigPath = $tmpDir . "/btc_qp_sig_{$rand}.bin";

        try {
            // Write public key
            file_put_contents($pubPath, $publicKeyPem);

            // Write message and signature
            file_put_contents($msgPath, $message);
            file_put_contents($sigPath, $signature);

            // Verify (no shell). A bad signature makes openssl exit 1 and
            // print a failure to stderr — that is a normal "false", not an error.
            [$exitCode, $stdout] = $this->execCapture([
                self::OPENSSL_BIN, 'pkeyutl', '-verify', '-pubin', '-inkey', $pubPath, '-sigfile', $sigPath, '-in', $msgPath,
            ]);

            return $exitCode === 0 && str_contains($stdout, 'Signature Verified Successfully');
        } finally {
            $this->safeDelete($pubPath);
            $this->safeDelete($msgPath);
            $this->safeDelete($sigPath);
        }
    }

    public function extractRawPublicKey(string $publicKeyPem, string $algorithm): string
    {
        return PublicKeyEncoding::pemToRaw($publicKeyPem, $algorithm);
    }

    public function publicKeyPemFromRaw(string $rawPublicKey, string $algorithm): string
    {
        return PublicKeyEncoding::rawToPem($rawPublicKey, $algorithm);
    }

    public function publicKeyLength(string $algorithm): int
    {
        return $this->supportedAlgorithms[$algorithm]['publicKeyBytes'] ?? 0;
    }

    public function privateKeyLength(string $algorithm): int
    {
        return $this->supportedAlgorithms[$algorithm]['privateKeyBytes'] ?? 0;
    }

    public function signatureLength(string $algorithm): int
    {
        return $this->supportedAlgorithms[$algorithm]['signatureBytes'] ?? 0;
    }

    private function assertSupported(string $algorithm): void
    {
        if (!isset($this->supportedAlgorithms[$algorithm])) {
            throw new RuntimeException("Unsupported algorithm: {$algorithm}");
        }
    }

    /**
     * Execute a command via proc_open using argument array (no shell),
     * return stdout. Throws RuntimeException on non-zero exit.
     *
     * @param string[] $cmd
     */
    private function exec(array $cmd): string
    {
        [$exitCode, $stdout, $stderr] = $this->execCapture($cmd);
        if ($exitCode !== 0) {
            throw new RuntimeException("Command failed (exit {$exitCode}): {$stderr}");
        }
        return trim($stdout);
    }

    /**
     * Execute a command without throwing on non-zero exit.
     *
     * @param string[] $cmd
     *
     * @return array{0: int, 1: string, 2: string} [exit code, stdout, stderr]
     */
    private function execCapture(array $cmd): array
    {
        $desc = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $proc = proc_open($cmd, $desc, $pipes);
        if (!is_resource($proc)) {
            throw new RuntimeException("Failed to execute: " . implode(' ', $cmd));
        }
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($proc);

        return [$exitCode, (string)$stdout, (string)$stderr];
    }

    private function safeDelete(string $path): void
    {
        if (file_exists($path)) {
            @unlink($path);
        }
    }
}