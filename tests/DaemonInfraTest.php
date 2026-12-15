<?php

declare(strict_types=1);

namespace BtcQuantumProof\Tests;

use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Chain\ChainParams;
use BtcQuantumProof\Chain\ProofOfWork;
use BtcQuantumProof\Crypto\Hash;
use BtcQuantumProof\Network\ControlServer;
use BtcQuantumProof\Network\MiningCoordinator;
use BtcQuantumProof\Network\NodeConfig;
use BtcQuantumProof\Transaction\Output;
use PHPUnit\Framework\TestCase;

class DaemonInfraTest extends TestCase
{
    /** @var string[] */
    private array $tempDirs = [];

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            $this->removeDir($dir);
        }
        $this->tempDirs = [];
    }

    private function tempDir(): string
    {
        $dir = \sys_get_temp_dir() . '/bqp-daemon-test-' . \bin2hex(\random_bytes(6));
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

    // ------------------------------------------------------------ NodeConfig

    public function testConfigFileAndOverrides(): void
    {
        $dir = $this->tempDir();
        $file = $dir . '/node.ini';
        \file_put_contents($file, implode("\n", [
            '; a comment',
            'network=testnet',
            'datadir=' . $dir . '/data',
            'port=29999',
            'connect=127.0.0.1:1111',
            'connect=127.0.0.1:2222 ; trailing comment',
            'mining=off',
            'miningthreads=2',
            '',
        ]));

        $config = NodeConfig::load($file, ['port' => 30000]);
        $this->assertSame('testnet', $config->network);
        $this->assertSame(ChainParams::testnet()->getPowLimitBits(), $config->params()->getPowLimitBits());
        $this->assertSame(30000, $config->resolvedPort(), 'CLI override wins over file');
        $this->assertSame(30001, $config->resolvedControlPort());
        $this->assertSame(['127.0.0.1:1111', '127.0.0.1:2222'], $config->connect);
        $this->assertFalse($config->mining);
        $this->assertSame(2, $config->miningThreads);
        $this->assertSame('127.0.0.1', $config->bind);
        $this->assertTrue($config->control);
    }

    public function testConfigDefaultsPerNetwork(): void
    {
        foreach (['mainnet' => 28741, 'testnet' => 28742, 'regtest' => 28743] as $network => $port) {
            $config = NodeConfig::load(null, ['network' => $network, 'datadir' => $this->tempDir()]);
            $this->assertSame($port, $config->resolvedPort(), $network);
            $this->assertSame($port + 1, $config->resolvedControlPort(), $network);
            $this->assertFalse($config->mining, 'mining off by default');
        }
    }

    public function testConfigValidation(): void
    {
        // Mining without a payout address is a hard error.
        try {
            NodeConfig::load(null, ['datadir' => $this->tempDir(), 'mining' => true]);
            $this->fail('Mining without payoutaddress must be rejected');
        } catch (\InvalidArgumentException $e) {
            $this->assertStringContainsString('payoutaddress', $e->getMessage());
        }

        // Non-loopback bind without the explicit flag is refused.
        $this->expectException(\InvalidArgumentException::class);
        NodeConfig::load(null, ['datadir' => $this->tempDir(), 'bind' => '0.0.0.0']);
    }

    public function testConfigRejectsGarbage(): void
    {
        $dir = $this->tempDir();
        $file = $dir . '/bad.ini';
        \file_put_contents($file, "nosuchey=1\n");
        try {
            NodeConfig::load($file);
            $this->fail('Unknown config key must be rejected');
        } catch (\InvalidArgumentException $e) {
            $this->assertStringContainsString('Unknown config key', $e->getMessage());
        }

        $this->expectException(\InvalidArgumentException::class);
        NodeConfig::parseBool('maybe');
    }

    // --------------------------------------------------------- ControlServer

    /**
     * @return array{status: int, body: array<string, mixed>}
     */
    private function rawHttp(ControlServer $server, string $request): array
    {
        $client = \stream_socket_client('tcp://' . $server->getAddress(), $errno, $errstr, 5.0);
        $this->assertNotFalse($client, "connect: {$errstr}");
        \stream_set_blocking($client, false);
        \fwrite($client, $request);
        $buffer = '';
        for ($i = 0; $i < 3000; $i++) {
            $server->poll();
            $chunk = \fread($client, 8192);
            if ($chunk !== false && $chunk !== '') {
                $buffer .= $chunk;
                $headerEnd = \strpos($buffer, "\r\n\r\n");
                if ($headerEnd !== false) {
                    $headers = \substr($buffer, 0, $headerEnd);
                    if (\preg_match('/Content-Length: (\d+)/i', $headers, $m) === 1
                        && \strlen($buffer) >= $headerEnd + 4 + (int) $m[1]
                    ) {
                        break;
                    }
                }
            }
            \usleep(1000);
        }
        \fclose($client);
        $this->assertNotSame('', $buffer, 'expected an HTTP response');
        $headerEnd = \strpos($buffer, "\r\n\r\n");
        $statusLine = \substr($buffer, 0, \strpos($buffer, "\r\n"));
        $status = (int) (\explode(' ', $statusLine)[1] ?? 0);
        $body = \json_decode(\substr($buffer, $headerEnd + 4), true);
        $this->assertIsArray($body);
        return ['status' => $status, 'body' => $body];
    }

    public function testControlServerAuthAndRoutes(): void
    {
        $dir = $this->tempDir();
        $cookieFile = $dir . '/.cookie';
        $cookie = ControlServer::loadOrCreateCookie($cookieFile);
        $this->assertSame(0600, \fileperms($cookieFile) & 0777, 'cookie file must be 0600');
        // Second load reuses the same credentials.
        $again = ControlServer::loadOrCreateCookie($cookieFile);
        $this->assertSame($cookie, $again);

        $mining = false;
        $handler = static function (string $method, string $path) use (&$mining): array {
            if ($method === 'GET' && $path === '/height') {
                return ['status' => 200, 'body' => ['height' => 7]];
            }
            if ($method === 'POST' && $path === '/mining/start') {
                $mining = true;
                return ['status' => 200, 'body' => ['mining' => true]];
            }
            if ($method === 'POST' && $path === '/mining/stop') {
                $mining = false;
                return ['status' => 200, 'body' => ['mining' => false]];
            }
            return ['status' => 404, 'body' => ['error' => 'Not found']];
        };
        $server = new ControlServer('127.0.0.1', 0, $cookie['user'], $cookie['password'], $handler);
        $server->start();
        try {
            $addr = $server->getAddress();
            $this->assertStringStartsWith('127.0.0.1:', $addr);

            $noAuth = $this->rawHttp($server, "GET /height HTTP/1.1\r\nHost: x\r\n\r\n");
            $this->assertSame(401, $noAuth['status']);

            $wrong = \base64_encode($cookie['user'] . ':wrong');
            $badAuth = $this->rawHttp($server, "GET /height HTTP/1.1\r\nAuthorization: Basic {$wrong}\r\n\r\n");
            $this->assertSame(401, $badAuth['status']);

            $good = \base64_encode($cookie['user'] . ':' . $cookie['password']);
            $height = $this->rawHttp($server, "GET /height HTTP/1.1\r\nAuthorization: Basic {$good}\r\n\r\n");
            $this->assertSame(200, $height['status']);
            $this->assertSame(7, $height['body']['height']);

            $start = $this->rawHttp($server, "POST /mining/start HTTP/1.1\r\nAuthorization: Basic {$good}\r\nContent-Length: 0\r\n\r\n");
            $this->assertSame(200, $start['status']);
            $this->assertTrue($mining, 'handler toggled mining on');

            $missing = $this->rawHttp($server, "GET /nope HTTP/1.1\r\nAuthorization: Basic {$good}\r\n\r\n");
            $this->assertSame(404, $missing['status']);
        } finally {
            $server->stop();
        }
    }

    public function testControlServerRefusesNonLoopbackBind(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new ControlServer('0.0.0.0', 0, 'bqp', 'secret', static fn (string $m, string $p): array => ['status' => 200, 'body' => []]);
    }

    // ------------------------------------------------------- MiningCoordinator

    public function testTryMineRangeFindsSolutionAndValidatesParams(): void
    {
        $params = ChainParams::regtest();
        $template = Block::create(
            \str_repeat("\x00", 32),
            [Block::coinbaseTx(new Output(50 * ChainParams::COIN, Hash::doubleSha256('x'), 0), 0)],
            1_800_000_000,
            $params->getGenesisBits(),
        );
        $found = ProofOfWork::tryMineRange($template, 0, 1, 1_000_000);
        $this->assertNotNull($found);
        $this->assertTrue(ProofOfWork::isValid($found->getHeader()));

        // Strided workers cover their residue classes.
        $strided = ProofOfWork::tryMineRange($template, 3, 7, 1_000_000);
        $this->assertNotNull($strided);
        $this->assertSame(0, $strided->getHeader()->getNonce() % 7 === 3 || (3 + 7 * 0) <= $strided->getHeader()->getNonce()
            ? ($strided->getHeader()->getNonce() - 3) % 7
            : -1);

        $this->expectException(\InvalidArgumentException::class);
        ProofOfWork::tryMineRange($template, 0, 0, 10);
    }

    public function testMineStridedAdvancesBeyondFirstChunk(): void
    {
        // Regression from the M7 live smoke test: the mining worker loop
        // retried the same first 2,000-nonce chunk forever, so a template
        // whose solution lay beyond the first chunk never mined. Build a
        // template (~8,192 expected tries) with no solution in the first
        // chunk and require the strided search to advance past it.
        $coinbase = [Block::coinbaseTx(new Output(50 * ChainParams::COIN, Hash::doubleSha256('x'), 0), 0)];
        $template = null;
        for ($t = 1_800_000_100; $t < 1_800_000_120; $t++) {
            $candidate = Block::create(\str_repeat("\x00", 32), $coinbase, $t, 0x1F07FFFF);
            if (ProofOfWork::tryMineRange($candidate, 0, 1, 2000) === null) {
                $template = $candidate;
                break;
            }
        }
        $this->assertNotNull($template, 'test setup: need a template with no solution in the first chunk');

        $found = ProofOfWork::mineStrided($template, 0, 1, 2000);
        $this->assertNotNull($found);
        $this->assertGreaterThanOrEqual(2000, $found->getHeader()->getNonce());
        $this->assertTrue(ProofOfWork::isValid($found->getHeader()));

        // A continuation callback that says stop ends the search.
        $this->assertNull(ProofOfWork::mineStrided(
            $template,
            0,
            1,
            2000,
            static fn (): bool => false,
        ));

        $this->expectException(\InvalidArgumentException::class);
        ProofOfWork::mineStrided($template, 0, 0);
    }

    public function testMiningCoordinatorSpawnsWorkersThatFindBlock(): void
    {
        $params = ChainParams::regtest();
        $template = Block::create(
            \str_repeat("\x00", 32),
            [Block::coinbaseTx(new Output(50 * ChainParams::COIN, Hash::doubleSha256('y'), 0), 0)],
            1_800_000_000,
            $params->getGenesisBits(),
        );
        $workDir = $this->tempDir() . '/mining';
        $binDir = \dirname(__DIR__) . '/bin';
        $coordinator = new MiningCoordinator($binDir . '/node.php', $workDir);
        try {
            $coordinator->start($template, 2);
            $this->assertTrue($coordinator->isRunning());
            $found = null;
            for ($i = 0; $i < 10_000 && $found === null; $i++) {
                $found = $coordinator->poll();
                if ($found === null) {
                    \usleep(1000);
                }
            }
            $this->assertNotNull($found, 'a worker should solve a regtest template quickly');
            $this->assertTrue(ProofOfWork::isValid($found->getHeader()));
            // Same transactions as the template (only the nonce differs).
            $this->assertSame(
                $template->getTransaction(0)->txid(),
                $found->getTransaction(0)->txid()
            );
        } finally {
            $coordinator->stop();
        }
        $this->assertFalse($coordinator->isRunning());
        $this->assertSame([], \glob($workDir . '/*.hex') ?: [], 'template/result files cleaned up');
    }
}
