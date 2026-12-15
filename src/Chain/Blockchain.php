<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Block\BlockHeader;
use BtcQuantumProof\Block\InvalidBlockException;
use BtcQuantumProof\Crypto\SignatureProvider;
use BtcQuantumProof\Transaction\OutPoint;
use BtcQuantumProof\Transaction\Output;
use BtcQuantumProof\Transaction\Signer;
use BtcQuantumProof\Transaction\Transaction;
use Closure;
use RuntimeException;
use function count;
use function hash_equals;
use function str_repeat;

/**
 * A single-node blockchain: genesis, block connection against a UTXO
 * set, best-chain tracking with undo-based reorgs, and persistence
 * through a ChainStore.
 *
 * Consensus rules enforced here (on top of BlockValidator):
 *  - inputs must exist in the UTXO set and be mature (coinbase outputs
 *    need coinbaseMaturity confirmations);
 *  - no double spends, within a block or against the UTXO set;
 *  - every input's PQ signature must verify for the spent output;
 *  - outputs may not exceed inputs (per transaction);
 *  - amounts are capped at MAX_MONEY and running sums checked for
 *    overflow against it;
 *  - the coinbase may claim at most subsidy(height) + fees.
 */
final class Blockchain
{
    /** @var Block[] ascending by height, index == height */
    private array $blocks = [];
    /** @var array<string, int> block hash (raw) => height */
    private array $heightByHash = [];
    /** @var array<int, UndoData> */
    private array $undos = [];
    private UtxoSet $utxoSet;
    private BlockValidator $validator;
    private Signer $signer;

    public function __construct(
        private readonly ChainParams $params,
        SignatureProvider $provider,
        private readonly ChainStore $store,
        ?Closure $clock = null,
    ) {
        $this->utxoSet = new UtxoSet();
        $this->validator = new BlockValidator($params, $clock);
        $this->signer = new Signer($provider, $params->getNetworkId());
        $this->loadFromStore();
    }

    public function getParams(): ChainParams
    {
        return $this->params;
    }

    public function getUtxoSet(): UtxoSet
    {
        return $this->utxoSet;
    }

    /** Current tip height (number of blocks - 1); -1 when empty. */
    public function getHeight(): int
    {
        return \count($this->blocks) - 1;
    }

    public function getTip(): ?Block
    {
        return $this->blocks === [] ? null : $this->blocks[\count($this->blocks) - 1];
    }

    public function getTipHash(): string
    {
        $tip = $this->getTip();
        return $tip === null ? str_repeat("\x00", 32) : $tip->hash();
    }

    public function getBlock(int $height): ?Block
    {
        return $this->blocks[$height] ?? null;
    }

    public function getBlockByHash(string $hash): ?Block
    {
        $height = $this->heightByHash[$hash] ?? null;
        return $height === null ? null : $this->blocks[$height];
    }

    public function getHeightOfHash(string $hash): ?int
    {
        return $this->heightByHash[$hash] ?? null;
    }

    /** @return BlockHeader[] ascending by height */
    public function getHeaders(): array
    {
        return array_map(static fn (Block $b) => $b->getHeader(), $this->blocks);
    }

    public function getUndo(int $height): ?UndoData
    {
        return $this->undos[$height] ?? null;
    }

    /** Balance (smallest units) locked to a 32-byte public-key hash. */
    public function getBalanceForLockHash(string $lockHash): int
    {
        return $this->utxoSet->balanceForLockHash($lockHash);
    }

    /**
     * Create and connect the genesis block. The chain must be empty.
     * Mining is left to the caller-friendly ProofOfWork::mine() — this
     * helper mines immediately (regtest-trivial or slow on mainnet
     * params, by design of the caller's params).
     */
    public function initGenesis(Output $genesisReward, int $timestamp): Block
    {
        if ($this->blocks !== []) {
            throw new RuntimeException('Chain already initialized');
        }
        $coinbase = Block::coinbaseTx($genesisReward, 0);
        $genesis = Block::create(
            str_repeat("\x00", 32),
            [$coinbase],
            $timestamp,
            $this->params->getGenesisBits()
        );
        $genesis = ProofOfWork::mine($genesis);
        $this->connectBlock($genesis);
        return $genesis;
    }

    /**
     * Validate and connect the next block on top of the tip.
     *
     * @throws InvalidBlockException on any consensus failure
     */
    public function connectBlock(Block $block): void
    {
        $height = $this->getHeight() + 1;
        $header = $block->getHeader();

        if ($height === 0) {
            if ($header->getPrevHash() !== str_repeat("\x00", 32)) {
                throw new InvalidBlockException('Genesis block prevHash must be zero');
            }
        } elseif (!hash_equals($header->getPrevHash(), $this->getTipHash())) {
            throw new InvalidBlockException('Block does not extend the current tip');
        }

        $this->validator->validate($block, $this->getHeaders(), $height);

        [$fees, $undo, $newUtxos] = $this->validateAndApplyTransactions($block, $height);

        // Coinbase must claim no more than subsidy + fees.
        $coinbase = $block->getTransaction(0);
        $claimed = $coinbase->getOutput(0)->getAmount();
        $allowed = $this->params->subsidyAtHeight($height) + $fees;
        if ($claimed > $allowed) {
            throw new InvalidBlockException(
                "Coinbase claims {$claimed}, exceeds subsidy+fees {$allowed} at height {$height}"
            );
        }

        // Commit.
        $this->utxoSet->replaceWith($newUtxos);
        $this->blocks[] = $block;
        $this->heightByHash[$block->hash()] = $height;
        $this->undos[$height] = $undo;
        $this->store->saveBlock($height, $block, $undo);
    }

    /**
     * Accept a block that may extend the tip or fork from an ancestor.
     * On a fork the intervening blocks are disconnected via undo data
     * (a reorg) before the new block connects.
     *
     * @return int height at which the block connected
     *
     * @throws InvalidBlockException if the parent is unknown
     */
    public function acceptBlock(Block $block): int
    {
        $hash = $block->hash();
        if (isset($this->heightByHash[$hash])) {
            return $this->heightByHash[$hash];
        }
        $prevHash = $block->getHeader()->getPrevHash();

        if ($prevHash === $this->getTipHash()) {
            $this->connectBlock($block);
            return $this->getHeight();
        }

        $forkHeight = $this->heightByHash[$prevHash] ?? null;
        if ($forkHeight === null) {
            throw new InvalidBlockException('Orphan block: parent not in chain');
        }
        while ($this->getHeight() > $forkHeight) {
            $this->disconnectTip();
        }
        $this->connectBlock($block);
        return $this->getHeight();
    }

    /** Disconnect the tip block, rolling the UTXO set back via its undo record. */
    public function disconnectTip(): Block
    {
        $height = $this->getHeight();
        if ($height < 0) {
            throw new RuntimeException('No blocks to disconnect');
        }
        $undo = $this->undos[$height] ?? throw new RuntimeException("Missing undo data for height {$height}");
        $block = $this->blocks[$height];

        foreach ($undo->getCreated() as $key) {
            $this->utxoSet->removeByKey($key);
        }
        foreach ($undo->getSpent() as $entry) {
            $this->utxoSet->add($entry['outPoint'], $entry['utxo']);
        }

        unset($this->blocks[$height], $this->heightByHash[$block->hash()], $this->undos[$height]);
        $this->blocks = array_values($this->blocks);
        $this->store->deleteBlock($height);
        return $block;
    }

    /**
     * Validate all transactions of $block against a speculative copy of
     * the UTXO set; returns [total fees, undo data, resulting UTXO set].
     * Nothing in $this is mutated.
     *
     * @return array{0: int, 1: UndoData, 2: UtxoSet}
     */
    private function validateAndApplyTransactions(Block $block, int $height): array
    {
        $working = $this->utxoSet->copy();
        $spentInBlock = [];
        $spentUndo = [];
        $createdKeys = [];
        $fees = 0;

        foreach ($block->getTransactions() as $txIndex => $tx) {
            $isCoinbase = Block::isCoinbaseTx($tx);

            // Output amounts: individual and running-sum overflow guards.
            $outputSum = 0;
            foreach ($tx->getOutputs() as $output) {
                $amount = $output->getAmount();
                if ($amount < 0 || $amount > ChainParams::MAX_MONEY) {
                    throw new InvalidBlockException("Output amount {$amount} out of range");
                }
                $outputSum += $amount;
                if ($outputSum > ChainParams::MAX_MONEY || $outputSum < 0) {
                    throw new InvalidBlockException('Transaction output sum overflow');
                }
            }

            if (!$isCoinbase) {
                $inputSum = 0;
                foreach ($tx->getInputs() as $inputIndex => $input) {
                    $outPoint = $input->getOutPoint();
                    $key = $outPoint->key();

                    if (isset($spentInBlock[$key])) {
                        throw new InvalidBlockException("Double spend within block of {$key}");
                    }
                    $utxo = $working->get($outPoint);
                    if ($utxo === null) {
                        throw new InvalidBlockException("Input {$key} spends a non-existent or already spent output");
                    }
                    if ($utxo->isCoinbase() && $height < $utxo->getHeight() + $this->params->getCoinbaseMaturity()) {
                        throw new InvalidBlockException(
                            "Coinbase output {$key} is immature at height {$height} (created {$utxo->getHeight()})"
                        );
                    }
                    if (!$this->signer->verifyInput($tx, $inputIndex, $utxo->getOutput())) {
                        throw new InvalidBlockException("Invalid signature for input {$key}");
                    }

                    $inputSum += $utxo->getAmount();
                    if ($inputSum > ChainParams::MAX_MONEY || $inputSum < 0) {
                        throw new InvalidBlockException('Transaction input sum overflow');
                    }
                    $spentInBlock[$key] = true;
                    $spentUndo[] = ['outPoint' => $outPoint, 'utxo' => $utxo];
                    $working->remove($outPoint);
                }

                if ($outputSum > $inputSum) {
                    throw new InvalidBlockException(
                        "Transaction outputs ({$outputSum}) exceed inputs ({$inputSum})"
                    );
                }
                $fees += $inputSum - $outputSum;
            }

            // Apply created outputs (coinbase flag for maturity tracking).
            foreach ($tx->getOutputs() as $vout => $output) {
                $outPoint = new OutPoint($tx->txid(), $vout);
                if ($working->has($outPoint)) {
                    // Defence in depth: the height-committed coinbase makes
                    // txid collisions across blocks impossible in practice.
                    throw new InvalidBlockException("Output {$outPoint->key()} already exists");
                }
                $working->add($outPoint, new Utxo($output, $isCoinbase, $height));
                $createdKeys[] = $outPoint->key();
            }
        }

        return [$fees, new UndoData($spentUndo, $createdKeys), $working];
    }

    /** Replay persisted blocks (validating as we go) to rebuild state after restart. */
    private function loadFromStore(): void
    {
        $stored = $this->store->loadBlocks();
        foreach ($stored as $block) {
            $this->connectBlock($block);
        }
    }
}
