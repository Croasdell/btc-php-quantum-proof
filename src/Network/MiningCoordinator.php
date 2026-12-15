<?php

declare(strict_types=1);

namespace BtcQuantumProof\Network;

use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Serializer\BlockSerializer;
use RuntimeException;

/**
 * Out-of-process mining: the node builds a block template and spawns
 * `$threads` worker processes (`bin/node.php --mine-worker ...`),
 * each searching a strided subset of the nonce space. The node
 * process itself never hashes, so syncing and relaying continue
 * while mining runs. A worker that finds a valid header writes the
 * solved block (hex) to the result file and exits; poll() surfaces
 * it to the caller, which stops the coordinator and starts fresh
 * workers for the next tip.
 *
 * Template/result files live in a private work directory and are
 * removed on stop(). Workers whose template goes stale are
 * terminated by stop() (and also exit on their own if their parent
 * process disappears).
 */
final class MiningCoordinator
{
    /** @var resource[] proc_open handles */
    private array $processes = [];

    private ?string $templateFile = null;
    private ?string $resultFile = null;
    private ?string $templateId = null;

    public function __construct(
        private readonly string $workerScript,
        private readonly string $workDir,
    ) {
    }

    public function start(Block $template, int $threads): void
    {
        if ($threads < 1) {
            throw new \InvalidArgumentException('Mining threads must be at least 1');
        }
        $this->stop();
        if (!\is_dir($this->workDir)) {
            \mkdir($this->workDir, 0700, true);
        }
        $this->templateId = $template->hashHex();
        $this->templateFile = $this->workDir . "/template-{$this->templateId}.hex";
        $this->resultFile = $this->workDir . "/result-{$this->templateId}.hex";
        \file_put_contents($this->templateFile, \bin2hex(BlockSerializer::serialize($template)), \LOCK_EX);
        \chmod($this->templateFile, 0600);

        $descriptors = [
            0 => ['file', '/dev/null', 'r'],
            1 => ['file', '/dev/null', 'w'],
            2 => ['file', '/dev/null', 'w'],
        ];
        for ($worker = 0; $worker < $threads; $worker++) {
            $process = \proc_open(
                [\PHP_BINARY, $this->workerScript, '--mine-worker', $this->templateFile, $this->resultFile, (string) $worker, (string) $threads],
                $descriptors,
                $pipes,
            );
            if ($process === false) {
                $this->stop();
                throw new RuntimeException("Failed to spawn mining worker {$worker}");
            }
            $this->processes[] = $process;
        }
    }

    /** Template id (hash hex) of the current round, or null when idle. */
    public function templateId(): ?string
    {
        return $this->templateId;
    }

    public function isRunning(): bool
    {
        return $this->processes !== [];
    }

    /**
     * Return the solved block when a worker has finished one,
     * otherwise null. Dead workers are reaped along the way.
     */
    public function poll(): ?Block
    {
        if ($this->resultFile !== null && \is_file($this->resultFile)) {
            $hex = \trim((string) \file_get_contents($this->resultFile));
            if ($hex !== '') {
                $bytes = \hex2bin($hex);
                if ($bytes !== false) {
                    try {
                        return BlockSerializer::deserialize($bytes);
                    } catch (\Throwable) {
                        return null; // partial/corrupt write: keep waiting briefly
                    }
                }
            }
        }
        $this->reapDead();
        return null;
    }

    public function stop(): void
    {
        foreach ($this->processes as $process) {
            \proc_terminate($process);
        }
        foreach ($this->processes as $process) {
            \proc_close($process);
        }
        $this->processes = [];
        foreach ([$this->templateFile, $this->resultFile] as $file) {
            if ($file !== null && \is_file($file)) {
                \unlink($file);
            }
        }
        $this->templateFile = null;
        $this->resultFile = null;
        $this->templateId = null;
    }

    private function reapDead(): void
    {
        $alive = [];
        foreach ($this->processes as $process) {
            $status = \proc_get_status($process);
            if ($status['running']) {
                $alive[] = $process;
            } else {
                \proc_close($process);
            }
        }
        $this->processes = $alive;
    }
}
