<?php

declare(strict_types=1);

namespace BtcQuantumProof\Transaction;

use BtcQuantumProof\Crypto\Hash;
use BtcQuantumProof\Serializer\TransactionSerializer;
use InvalidArgumentException;
use OutOfBoundsException;

/**
 * A transaction: version, inputs, outputs, locktime — plus a separate
 * witness list (one entry per input, null until signed).
 *
 * The txid is SHA256d of the base serialization only (no witnesses),
 * so txids are stable and cannot be malleated by altering a signature.
 *
 * @phpstan-type InputList array<int, Input>
 */
final class Transaction
{
    /** @var Input[] */
    private array $inputs = [];

    /** @var Output[] */
    private array $outputs = [];

    /** @var array<int, Witness|null> aligned with $inputs */
    private array $witnesses = [];

    /**
     * @param Input[] $inputs
     * @param Output[] $outputs
     * @param array<int, Witness|null> $witnesses
     */
    public function __construct(
        private readonly int $version = 1,
        array $inputs = [],
        array $outputs = [],
        array $witnesses = [],
        private readonly int $locktime = 0,
    ) {
        foreach ($inputs as $input) {
            $this->inputs[] = $input;
        }
        foreach ($outputs as $output) {
            $this->outputs[] = $output;
        }
        foreach ($this->inputs as $i => $ignored) {
            $this->witnesses[$i] = $witnesses[$i] ?? null;
        }
        if ($this->version < 0 || $this->version > 0xFFFFFFFF) {
            throw new InvalidArgumentException('Transaction version out of range');
        }
        if ($this->locktime < 0 || $this->locktime > 0xFFFFFFFF) {
            throw new InvalidArgumentException('Transaction locktime out of range');
        }
    }

    public function getVersion(): int
    {
        return $this->version;
    }

    public function getLocktime(): int
    {
        return $this->locktime;
    }

    /** @return Input[] */
    public function getInputs(): array
    {
        return $this->inputs;
    }

    /** @return Output[] */
    public function getOutputs(): array
    {
        return $this->outputs;
    }

    public function getInput(int $index): Input
    {
        return $this->inputs[$index] ?? throw new OutOfBoundsException("No input at index {$index}");
    }

    public function getOutput(int $index): Output
    {
        return $this->outputs[$index] ?? throw new OutOfBoundsException("No output at index {$index}");
    }

    public function getOutputCount(): int
    {
        return \count($this->outputs);
    }

    public function getInputCount(): int
    {
        return \count($this->inputs);
    }

    public function addInput(Input $input): int
    {
        $this->inputs[] = $input;
        $this->witnesses[] = null;
        return \count($this->inputs) - 1;
    }

    public function addOutput(Output $output): int
    {
        $this->outputs[] = $output;
        return \count($this->outputs) - 1;
    }

    public function setOutput(int $index, Output $output): void
    {
        if (!isset($this->outputs[$index])) {
            throw new OutOfBoundsException("No output at index {$index}");
        }
        $this->outputs[$index] = $output;
    }

    public function setWitness(int $index, ?Witness $witness): void
    {
        if (!isset($this->inputs[$index])) {
            throw new OutOfBoundsException("No input at index {$index}");
        }
        $this->witnesses[$index] = $witness;
    }

    public function getWitness(int $index): ?Witness
    {
        return $this->witnesses[$index] ?? null;
    }

    /** @return array<int, Witness|null> */
    public function getWitnesses(): array
    {
        return $this->witnesses;
    }

    /** Raw 32-byte txid: SHA256d of the base (witness-free) serialization. */
    public function txid(): string
    {
        return Hash::doubleSha256(TransactionSerializer::serializeBase($this));
    }

    public function txidHex(): string
    {
        return \bin2hex($this->txid());
    }

    public function totalOutputAmount(): int
    {
        $total = 0;
        foreach ($this->outputs as $output) {
            $total += $output->getAmount();
        }
        return $total;
    }
}
