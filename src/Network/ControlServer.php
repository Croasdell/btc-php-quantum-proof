<?php

declare(strict_types=1);

namespace BtcQuantumProof\Network;

use Closure;
use InvalidArgumentException;
use RuntimeException;

/**
 * Local control interface: a minimal non-blocking HTTP/1.1 JSON API
 * bound to 127.0.0.1 ONLY (enforced here, whatever the node bind
 * address is), authenticated with the cookie file credentials
 * ("user:password", one line, mode 0600 — see loadOrCreateCookie()).
 *
 * Routes are delegated to the handler closure:
 *   fn(string $method, string $path): array{status: int, body: array}
 *
 * One request per connection; request bodies are ignored (the
 * control endpoints need none). Headers are capped at 16 KB.
 */
final class ControlServer
{
    private const MAX_HEADER_BYTES = 16384;

    private const STATUS_TEXT = [
        200 => 'OK',
        401 => 'Unauthorized',
        404 => 'Not Found',
        405 => 'Method Not Allowed',
        500 => 'Internal Server Error',
    ];

    /** @var resource|null */
    private $listenSocket = null;

    /** @var array<int, array{stream: resource, buffer: string}> */
    private array $clients = [];

    /**
     * @param Closure(string, string): array{status: int, body: array<string, mixed>} $handler
     * @param null|Closure(string): void $logger
     */
    public function __construct(
        private readonly string $bindAddress,
        private readonly int $port,
        private readonly string $user,
        private readonly string $password,
        private readonly Closure $handler,
        private readonly ?Closure $logger = null,
    ) {
        if (!NetworkServer::isLoopbackHost($bindAddress)) {
            throw new InvalidArgumentException(
                "Control interface must bind a loopback address, got '{$bindAddress}'"
            );
        }
        if ($port < 0 || $port > 65535) {
            throw new InvalidArgumentException("Invalid control port {$port}");
        }
    }

    /**
     * Read (or create with mode 0600) the cookie file holding
     * "user:password". The password is random on first creation and
     * reused afterwards, like Bitcoin Core's .cookie file.
     *
     * @return array{user: string, password: string}
     */
    public static function loadOrCreateCookie(string $cookieFile): array
    {
        if (\is_file($cookieFile)) {
            $contents = \file_get_contents($cookieFile);
            if ($contents === false) {
                throw new RuntimeException("Could not read cookie file {$cookieFile}");
            }
            $parts = \explode(':', \trim($contents), 2);
            if (\count($parts) !== 2 || $parts[0] === '' || $parts[1] === '') {
                throw new RuntimeException("Malformed cookie file {$cookieFile} (expected user:password)");
            }
            return ['user' => $parts[0], 'password' => $parts[1]];
        }
        $dir = \dirname($cookieFile);
        if (!\is_dir($dir)) {
            \mkdir($dir, 0700, true);
        }
        $user = 'bqp';
        $password = \bin2hex(\random_bytes(24));
        if (\file_put_contents($cookieFile, "{$user}:{$password}\n", \LOCK_EX) === false) {
            throw new RuntimeException("Could not create cookie file {$cookieFile}");
        }
        \chmod($cookieFile, 0600);
        return ['user' => $user, 'password' => $password];
    }

    public function start(): void
    {
        if ($this->listenSocket !== null) {
            throw new RuntimeException('Control server already started');
        }
        $socket = \stream_socket_server(
            "tcp://{$this->bindAddress}:{$this->port}",
            $errno,
            $errstr,
            \STREAM_SERVER_BIND | \STREAM_SERVER_LISTEN
        );
        if ($socket === false) {
            throw new RuntimeException("Failed to start control server on {$this->bindAddress}:{$this->port}: [{$errno}] {$errstr}");
        }
        \stream_set_blocking($socket, false);
        $this->listenSocket = $socket;
    }

    public function getAddress(): string
    {
        if ($this->listenSocket === null) {
            throw new RuntimeException('Control server not started');
        }
        $name = \stream_socket_get_name($this->listenSocket, false);
        if ($name === false) {
            throw new RuntimeException('Could not determine control address');
        }
        return $name;
    }

    public function getPort(): int
    {
        $address = $this->getAddress();
        $colon = \strrpos($address, ':');
        return $colon === false ? 0 : (int) \substr($address, $colon + 1);
    }

    /** Pump once (non-blocking): accept, read, answer, drop dead clients. */
    public function poll(): void
    {
        if ($this->listenSocket === null) {
            return;
        }
        $read = [$this->listenSocket];
        foreach ($this->clients as $client) {
            $read[] = $client['stream'];
        }
        $write = null;
        $except = null;
        if (@\stream_select($read, $write, $except, 0, 0) === false) {
            return;
        }

        if (\in_array($this->listenSocket, $read, true)) {
            $accepted = @\stream_socket_accept($this->listenSocket, 0);
            if ($accepted !== false) {
                \stream_set_blocking($accepted, false);
                $this->clients[(int) $accepted] = ['stream' => $accepted, 'buffer' => ''];
            }
        }

        foreach ($this->clients as $id => $client) {
            if (!\in_array($client['stream'], $read, true)) {
                continue;
            }
            $chunk = \fread($client['stream'], 8192);
            if ($chunk === false || $chunk === '') {
                if (\feof($client['stream'])) {
                    $this->dropClient($id);
                }
                continue;
            }
            $this->clients[$id]['buffer'] .= $chunk;
            $buffer = $this->clients[$id]['buffer'];
            $headerEnd = \strpos($buffer, "\r\n\r\n");
            if ($headerEnd === false) {
                if (\strlen($buffer) > self::MAX_HEADER_BYTES) {
                    $this->respond($client['stream'], 400, ['error' => 'Request headers too large']);
                    $this->dropClient($id);
                }
                continue;
            }
            $this->handleRequest($client['stream'], \substr($buffer, 0, $headerEnd));
            $this->dropClient($id);
        }
    }

    public function stop(): void
    {
        foreach (\array_keys($this->clients) as $id) {
            $this->dropClient($id);
        }
        if ($this->listenSocket !== null) {
            \fclose($this->listenSocket);
            $this->listenSocket = null;
        }
    }

    private function dropClient(int $id): void
    {
        if (isset($this->clients[$id])) {
            \fclose($this->clients[$id]['stream']);
            unset($this->clients[$id]);
        }
    }

    /** @param resource $stream */
    private function handleRequest($stream, string $headerBlock): void
    {
        $lines = \explode("\r\n", $headerBlock);
        $requestLine = $lines[0];
        $parts = \explode(' ', $requestLine);
        if (\count($parts) < 2) {
            $this->respond($stream, 400, ['error' => 'Malformed request line']);
            return;
        }
        [$method, $path] = [$parts[0], $parts[1]];

        if (!$this->isAuthorized($lines)) {
            $this->respond($stream, 401, ['error' => 'unauthorized']);
            return;
        }

        try {
            $result = ($this->handler)($method, $path);
        } catch (\Throwable $e) {
            $this->log('Control handler error: ' . $e->getMessage());
            $this->respond($stream, 500, ['error' => 'internal server error']);
            return;
        }
        $this->respond($stream, $result['status'], $result['body']);
    }

    /** @param string[] $lines */
    private function isAuthorized(array $lines): bool
    {
        foreach ($lines as $line) {
            if (\stripos($line, 'Authorization:') === 0) {
                $value = \trim(\substr($line, \strlen('Authorization:')));
                if (\stripos($value, 'Basic ') !== 0) {
                    return false;
                }
                $decoded = \base64_decode(\substr($value, 6), true);
                if ($decoded === false) {
                    return false;
                }
                $creds = \explode(':', $decoded, 2);
                if (\count($creds) !== 2) {
                    return false;
                }
                return \hash_equals($this->user, $creds[0]) && \hash_equals($this->password, $creds[1]);
            }
        }
        return false;
    }

    /**
     * @param resource $stream
     * @param array<string, mixed> $body
     */
    private function respond($stream, int $status, array $body): void
    {
        $json = \json_encode($body);
        if ($json === false) {
            $json = '{"error":"encoding failed"}';
            $status = 500;
        }
        $text = self::STATUS_TEXT[$status] ?? 'Unknown';
        $response = "HTTP/1.1 {$status} {$text}\r\n"
            . "Content-Type: application/json\r\n"
            . 'Content-Length: ' . \strlen($json) . "\r\n"
            . "Connection: close\r\n"
            . ($status === 401 ? "WWW-Authenticate: Basic realm=\"bqp\"\r\n" : '')
            . "\r\n"
            . $json;
        // Small responses; write fully even if the socket buffer is tight.
        \stream_set_blocking($stream, true);
        $offset = 0;
        $length = \strlen($response);
        while ($offset < $length) {
            $written = \fwrite($stream, \substr($response, $offset));
            if ($written === false || $written === 0) {
                break;
            }
            $offset += $written;
        }
    }

    private function log(string $message): void
    {
        if ($this->logger !== null) {
            ($this->logger)($message);
        }
    }
}
