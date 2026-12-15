<?php

declare(strict_types=1);

namespace BtcQuantumProof\Network;

use BtcQuantumProof\Block\Block;
use BtcQuantumProof\Block\BlockHeader;
use BtcQuantumProof\Block\InvalidBlockException;
use BtcQuantumProof\Chain\BlockValidator;
use BtcQuantumProof\Chain\Blockchain;
use BtcQuantumProof\Chain\ChainParams;
use BtcQuantumProof\Chain\ProofOfWork;
use BtcQuantumProof\Crypto\Key;
use BtcQuantumProof\Crypto\SignatureProvider;
use BtcQuantumProof\Mempool\Mempool;
use BtcQuantumProof\Mempool\MempoolReject;
use BtcQuantumProof\Serializer\TransactionSerializer;
use BtcQuantumProof\Transaction\OutPoint;
use BtcQuantumProof\Transaction\Output;
use BtcQuantumProof\Transaction\Transaction;
use BtcQuantumProof\Address\PQAddress;
use Closure;
use Throwable;

/**
 * A syncing node: a Blockchain plus a NetworkServer, speaking the M6b
 * headers-first block-sync protocol with its peers.
 *
 * Trust model: nothing from a peer is ever stored (in memory chain or
 * on disk) until it has passed full validation — headers are checked
 * for parent linkage, proof-of-work, required difficulty bits and
 * timestamp rules before their bodies are even requested, and bodies
 * go through BlockValidator + Blockchain::acceptBlock (UTXO, signature,
 * maturity and supply rules; reorgs via the existing undo logic). The
 * ChainStore is only written inside Blockchain after validation, so a
 * peer can never make us persist unvalidated data. Orphan blocks wait
 * in a bounded in-memory pool only.
 *
 * Misbehaviour is charged ban score on the offending peer and the peer
 * is disconnected at the threshold: invalid headers/blocks and junk
 * floods +100, unsolicited blocks +20, `notfound` for advertised blocks
 * +10, and a per-peer message rate limit (+100 beyond it).
 */
final class Node
{
    /** Max block bodies requested-but-undelivered per peer at any moment. */
    public const MAX_BLOCKS_IN_FLIGHT_PER_PEER = 16;

    /** Max inbound application messages per peer per second. */
    public const RATE_LIMIT_MESSAGES_PER_SECOND = 50;

    public const PENALTY_UNREQUESTED_BLOCK = 20;
    public const PENALTY_NOTFOUND = 10;
    public const PENALTY_INVALID = 100;
    public const BAN_THRESHOLD = 100;

    /** @var array<int, PeerSyncState> keyed by spl_object_id(peer) */
    private array $states = [];

    /** @var Closure(): int */
    private Closure $clockFn;

    private readonly ChainParams $params;
    private readonly BlockValidator $validator;
    private readonly OrphanPool $orphans;
    private readonly ?Mempool $mempool;

    public function __construct(
        private readonly Blockchain $chain,
        private readonly NetworkServer $server,
        ?Closure $clock = null,
        ?OrphanPool $orphans = null,
        ?SignatureProvider $provider = null,
        ?Mempool $mempool = null,
    ) {
        $this->clockFn = $clock ?? static fn (): int => time();
        $this->params = $this->chain->getParams();
        $this->validator = new BlockValidator($this->params, $this->clockFn);
        $this->orphans = $orphans ?? new OrphanPool();
        $this->mempool = $mempool ?? ($provider !== null ? new Mempool($chain, $provider) : null);
        $this->server->setBestHeight($this->chain->getHeight());
    }

    // -------------------------------------------------------------- lifecycle

    public function start(): void
    {
        $this->server->start();
        $this->server->setBestHeight($this->chain->getHeight());
    }

    public function stop(): void
    {
        $this->server->stop();
    }

    public function getAddress(): string
    {
        return $this->server->getAddress();
    }

    public function getChain(): Blockchain
    {
        return $this->chain;
    }

    public function getServer(): NetworkServer
    {
        return $this->server;
    }

    public function getOrphanPool(): OrphanPool
    {
        return $this->orphans;
    }

    /** The mempool, when one was configured (provider or explicit instance). */
    public function getMempool(): ?Mempool
    {
        return $this->mempool;
    }

    /**
     * Reconcile the mempool after the best chain changed outside the
     * sync path (e.g. a locally mined/connected block). Sync-driven
     * changes call this internally with the disconnected blocks.
     *
     * @param Block[] $disconnectedBlocks
     */
    public function onChainChanged(array $disconnectedBlocks = []): void
    {
        $this->mempool?->refresh($disconnectedBlocks);
    }

    /**
     * Admit a locally created transaction to the mempool and relay its
     * announcement to all established peers.
     *
     * @throws MempoolReject when the transaction is not admissible
     */
    public function submitTransaction(Transaction $tx): void
    {
        if ($this->mempool === null) {
            throw new \RuntimeException('No mempool configured on this node');
        }
        $this->mempool->add($tx);
        if ($this->mempool->has($tx->txid())) {
            $this->relayTxInv($tx, null);
        }
    }

    /**
     * Mine one block on top of the tip: pooled transactions are pulled
     * in fee-rate order (dependencies first), bounded by the block
     * size/weight limits, and the coinbase collects subsidy + fees.
     * The block is connected, the mempool refreshed, and the block
     * announced to peers.
     */
    public function mineBlock(Key $minerKey, int $timestamp): Block
    {
        $minerAddress = PQAddress::fromPublicKeyRaw(
            $minerKey->getPublicKeyRaw(),
            PQAddress::VERSION_MAINNET,
            $minerKey->getNetworkId(),
        );
        $block = $this->buildMiningBlock($minerAddress, $timestamp);
        $mined = ProofOfWork::mine($block);
        $this->connectLocalBlock($mined);
        return $mined;
    }

    /**
     * Connect a locally produced (mined) block: join the best chain,
     * refresh the mempool, and announce it to peers. Used both by
     * mineBlock() above and by the daemon when a mining worker
     * process returns a solved template.
     */
    public function connectLocalBlock(Block $block): void
    {
        $this->chain->connectBlock($block);
        $this->mempool?->refresh();
        $this->announceBlock($block);
    }

    /**
     * Build (but do not mine) the next block template: pooled
     * transactions in fee-rate order within the size/weight limits,
     * coinbase paying $payoutAddress subsidy + fees. The daemon
     * hands this template to mining worker processes.
     */
    public function buildMiningBlock(PQAddress $payoutAddress, int $timestamp): Block
    {
        if ($this->mempool === null) {
            throw new \RuntimeException('No mempool configured on this node');
        }
        $nextHeight = $this->chain->getHeight() + 1;
        $requiredBits = ProofOfWork::nextRequiredBits($nextHeight, $this->chain->getHeaders(), $this->params);

        /** @var array<string, Output> outpoint key => output, spendable now */
        $available = [];
        foreach ($this->chain->getUtxoSet()->all() as $key => $utxo) {
            $available[$key] = $utxo->getOutput();
        }

        $makeCoinbase = static fn (int $amount): Transaction => Block::coinbaseTx(
            Output::payToAddress($amount, $payoutAddress),
            $nextHeight,
        );

        /** @var Transaction[] $selected */
        $selected = [];
        $fees = 0;
        $remaining = [];
        foreach ($this->mempool->getTransactionsByFeeRate() as $tx) {
            $remaining[$tx->txid()] = $tx;
        }

        // Greedy passes in fee-rate order: a transaction joins when all
        // its inputs are available (chain UTXOs not yet spent by a
        // selected tx, or outputs of already-selected txs) and the
        // block stays within size/weight limits.
        $progress = true;
        while ($progress && $remaining !== []) {
            $progress = false;
            foreach ($remaining as $txid => $tx) {
                $spendable = true;
                foreach ($tx->getInputs() as $input) {
                    if (!isset($available[$input->getOutPoint()->key()])) {
                        $spendable = false;
                        break;
                    }
                }
                if (!$spendable) {
                    continue;
                }
                $trial = Block::create(
                    $this->chain->getTipHash(),
                    [$makeCoinbase(0), ...$selected, $tx],
                    $timestamp,
                    $requiredBits,
                );
                if ($this->validator->serializedSize($trial) > $this->params->getMaxBlockSize()
                    || $this->validator->blockWeight($trial) > $this->params->getMaxBlockWeight()
                ) {
                    continue;
                }
                $selected[] = $tx;
                $fees += $this->mempool->getFee($txid) ?? 0;
                unset($remaining[$txid]);
                foreach ($tx->getInputs() as $input) {
                    unset($available[$input->getOutPoint()->key()]);
                }
                foreach ($tx->getOutputs() as $vout => $output) {
                    $available[(new OutPoint($tx->txid(), $vout))->key()] = $output;
                }
                $progress = true;
            }
        }

        $coinbaseAmount = $this->params->subsidyAtHeight($nextHeight) + $fees;
        return Block::create(
            $this->chain->getTipHash(),
            [$makeCoinbase($coinbaseAmount), ...$selected],
            $timestamp,
            $requiredBits,
        );
    }

    /** Manually connect to one peer ("host:port") and start its handshake. */
    public function connectToPeer(string $hostPort): PeerConnection
    {
        $peer = $this->server->connectTo($hostPort);
        $this->ensureState($peer);
        $peer->beginHandshake($this->chain->getHeight());
        return $peer;
    }

    /**
     * Announce a locally connected block to every established peer
     * (except $exceptPeer, used when relaying a block that just arrived
     * from that peer — it plainly already has it).
     */
    public function announceBlock(Block $block, ?PeerConnection $exceptPeer = null): void
    {
        $this->sendInvToPeers($block->hash(), $exceptPeer);
    }

    // -------------------------------------------------------------------- poll

    /**
     * Pump the network once: advance handshakes, route sync messages,
     * enforce rate limits, and drive ongoing syncs. Returns the raw
     * server events for observability (tests).
     *
     * @return array{
     *     newPeers: PeerConnection[],
     *     messages: list<array{peer: PeerConnection, command: string, payload: string}>,
     *     errors: list<array{peer: string, error: string}>
     * }
     */
    public function poll(int $waitMs = 0): array
    {
        $events = $this->server->poll($waitMs);
        $this->server->setBestHeight($this->chain->getHeight());

        foreach ($events['newPeers'] as $peer) {
            $this->ensureState($peer);
        }

        foreach ($events['messages'] as $message) {
            $peer = $message['peer'];
            if (!\in_array($peer, $this->server->getPeers(), true)) {
                continue; // disconnected while handling an earlier message
            }
            $state = $this->ensureState($peer);
            if (!$this->recordMessage($state)) {
                continue; // rate-limited and disconnected
            }
            $this->routeMessage($state, $message['command'], $message['payload']);
        }

        $this->pruneStates();

        foreach ($this->states as $state) {
            $this->driveSync($state);
        }

        return $events;
    }

    // ------------------------------------------------------------- peer state

    /** Charge ban score; disconnect at the threshold. */
    public function penalize(PeerConnection $peer, int $points): void
    {
        if ($peer->isClosed()) {
            return;
        }
        $peer->addBanScore($points);
        if ($peer->getBanScore() >= self::BAN_THRESHOLD) {
            $this->disconnectPeer($peer);
        }
    }

    private function disconnectPeer(PeerConnection $peer): void
    {
        unset($this->states[spl_object_id($peer)]);
        $this->server->removePeer($peer);
    }

    private function ensureState(PeerConnection $peer): PeerSyncState
    {
        $id = spl_object_id($peer);
        if (!isset($this->states[$id])) {
            $this->states[$id] = new PeerSyncState($peer);
        }
        return $this->states[$id];
    }

    private function pruneStates(): void
    {
        $peers = $this->server->getPeers();
        foreach ($this->states as $id => $state) {
            if ($state->peer->isClosed() || !\in_array($state->peer, $peers, true)) {
                unset($this->states[$id]);
            }
        }
    }

    /** @return bool false when the peer was rate-limited and disconnected */
    private function recordMessage(PeerSyncState $state): bool
    {
        $now = microtime(true);
        $cutoff = $now - 1.0;
        $state->messageTimes = array_values(array_filter(
            $state->messageTimes,
            static fn (float $t): bool => $t > $cutoff,
        ));
        $state->messageTimes[] = $now;
        if (\count($state->messageTimes) > self::RATE_LIMIT_MESSAGES_PER_SECOND) {
            $this->penalize($state->peer, self::PENALTY_INVALID);
            return false;
        }
        return true;
    }

    // ----------------------------------------------------------------- routing

    private function routeMessage(PeerSyncState $state, string $command, string $payload): void
    {
        try {
            match ($command) {
                'inv' => $this->handleInv($state, $payload),
                'getdata' => $this->handleGetData($state, $payload),
                'notfound' => $this->handleNotFound($state, $payload),
                'getheaders' => $this->handleGetHeaders($state, $payload),
                'headers' => $this->handleHeaders($state, $payload),
                'block' => $this->handleBlock($state, $payload),
                'tx' => $this->handleTxMessage($state, $payload),
                default => throw new ProtocolException("Unexpected command '{$command}' after handshake"),
            };
        } catch (ProtocolException | InvalidBlockException | \InvalidArgumentException) {
            // Codec junk, invalid headers, invalid blocks: full penalty.
            $this->penalize($state->peer, self::PENALTY_INVALID);
        }
    }

    // ---------------------------------------------------------------- handlers

    /**
     * Block announcements: request anything new we don't already have
     * (in chain, in the orphan pool, or already in flight). Transaction
     * entries are ignored until M6c; the entries were still counted by
     * the rate limiter and capped by the codec, so floods cost the
     * sender its connection.
     */
    private function handleInv(PeerSyncState $state, string $payload): void
    {
        $entries = SyncMessages::decodeEntries($payload);
        $toRequest = [];
        foreach ($entries as $entry) {
            $hash = $entry['hash'];
            if (isset($state->unavailable[$hash]) || $this->isInFlightAnywhere($hash)) {
                continue;
            }
            if ($entry['type'] === SyncMessages::TYPE_TX) {
                // Request only transactions we do not already know.
                if ($this->mempool === null || $this->mempool->has($hash)) {
                    continue;
                }
                $toRequest[] = $entry;
                continue;
            }
            if ($this->chain->knowsBlock($hash)
                || $this->chain->isBlockInvalid($hash)
                || $this->orphans->has($hash)
            ) {
                continue;
            }
            $toRequest[] = $entry;
        }
        $this->requestEntries($state, $toRequest);
    }

    /**
     * Serve requested blocks from our connected chain only — never
     * orphans (unvalidated) — and answer `notfound` for the rest.
     * Transaction requests get `notfound` until the M6c mempool exists.
     */
    private function handleGetData(PeerSyncState $state, string $payload): void
    {
        $entries = SyncMessages::decodeEntries($payload);
        $notfound = [];
        foreach ($entries as $entry) {
            if ($entry['type'] === SyncMessages::TYPE_TX) {
                $tx = $this->mempool?->get($entry['hash']);
                if ($tx === null) {
                    $notfound[] = $entry;
                    continue;
                }
                $state->peer->sendMessage('tx', TransactionSerializer::serialize($tx));
                continue;
            }
            $block = $this->chain->getBlockByHash($entry['hash']);
            if ($block === null) {
                $notfound[] = $entry;
                continue;
            }
            $state->peer->sendMessage('block', SyncMessages::encodeBlock($block));
        }
        if ($notfound !== []) {
            $state->peer->sendMessage('notfound', SyncMessages::encodeEntries($notfound));
        }
    }

    private function handleNotFound(PeerSyncState $state, string $payload): void
    {
        $entries = SyncMessages::decodeEntries($payload);
        foreach ($entries as $entry) {
            unset($state->inFlight[$entry['hash']]);
            $state->unavailable[$entry['hash']] = true;
            // Advertising a block then failing to produce it is chargeable.
            $this->penalize($state->peer, self::PENALTY_NOTFOUND);
            if ($state->peer->isClosed()) {
                return;
            }
        }
    }

    /**
     * Answer a locator: headers after our fork point with the locator,
     * up to the per-message cap and stopping before the stop hash.
     */
    /**
     * A relayed transaction: admit it through full mempool validation
     * and relay the announcement onwards (never re-relaying what we
     * already know). Invalid or conflicting transactions are charged
     * the full penalty; fee-policy refusals are dropped silently.
     */
    private function handleTxMessage(PeerSyncState $state, string $payload): void
    {
        if ($this->mempool === null) {
            throw new ProtocolException('Transaction relay to a node without a mempool');
        }
        try {
            $tx = TransactionSerializer::deserialize($payload);
        } catch (Throwable $e) {
            throw new ProtocolException('Malformed tx payload: ' . $e->getMessage(), 0, $e);
        }
        unset($state->inFlight[$tx->txid()]);
        if ($this->mempool->has($tx->txid())) {
            return; // already known: never re-relay
        }
        try {
            $this->mempool->add($tx);
        } catch (MempoolReject $e) {
            if ($e->category === MempoolReject::CATEGORY_INVALID
                || $e->category === MempoolReject::CATEGORY_CONFLICT
            ) {
                $this->penalize($state->peer, self::PENALTY_INVALID);
            }
            return;
        }
        if ($this->mempool->has($tx->txid())) {
            $this->relayTxInv($tx, $state->peer);
        }
    }

    /** Announce a newly admitted transaction to established peers. */
    private function relayTxInv(Transaction $tx, ?PeerConnection $exceptPeer): void
    {
        $payload = SyncMessages::encodeEntries([['type' => SyncMessages::TYPE_TX, 'hash' => $tx->txid()]]);
        foreach ($this->states as $state) {
            $peer = $state->peer;
            if ($peer === $exceptPeer || $peer->isClosed() || !$peer->isHandshakeComplete()) {
                continue;
            }
            try {
                $peer->sendMessage('inv', $payload);
            } catch (Throwable) {
                $this->disconnectPeer($peer);
            }
        }
    }

    private function handleGetHeaders(PeerSyncState $state, string $payload): void
    {
        $decoded = SyncMessages::decodeGetHeaders($payload);
        $headers = $this->chain->getHeaders();
        $heightByHash = [];
        foreach ($headers as $height => $header) {
            $heightByHash[$header->hash()] = $height;
        }

        if (isset($decoded['locator'][0]) && isset($heightByHash[$decoded['locator'][0]])) {
            $state->peerHeight = max($state->peerHeight, $heightByHash[$decoded['locator'][0]]);
        }

        $forkHeight = BlockLocator::findForkHeight($decoded['locator'], $heightByHash) ?? -1;
        $start = $forkHeight + 1;
        $end = min($start + SyncMessages::MAX_HEADERS_PER_MESSAGE, $this->chain->getHeight() + 1);
        $stopHash = $decoded['stopHash'];
        if ($stopHash !== str_repeat("\x00", 32) && isset($heightByHash[$stopHash])) {
            $end = min($end, $heightByHash[$stopHash]);
        }

        $slice = $start < $end ? \array_slice($headers, $start, $end - $start) : [];
        $state->peer->sendMessage('headers', SyncMessages::encodeHeaders($slice));
    }

    /**
     * Headers-first intake. Every header is validated — parent linkage,
     * proof-of-work, required difficulty bits, and both timestamp rules —
     * against the branch it extends, and only then queued as pending and
     * its body requested (subject to the in-flight cap). Any failure
     * throws InvalidBlockException, which the router turns into a full
     * ban-score disconnection.
     */
    private function handleHeaders(PeerSyncState $state, string $payload): void
    {
        $headers = SyncMessages::decodeHeaders($payload);
        $state->headersRequested = false;

        if ($headers === []) {
            // Peer has nothing beyond our fork point at its known height.
            $state->syncDoneForHeight = $state->peerHeight;
            return;
        }

        $chainHeaders = $this->chain->getHeaders();

        if ($state->pendingHeaders !== []) {
            $anchorHash = $state->pendingHeaders[\count($state->pendingHeaders) - 1]->hash();
            $anchorHeight = $state->pendingAnchorHeight + \count($state->pendingHeaders);
            $history = array_merge(
                $state->pendingAnchorHeight >= 0
                    ? \array_slice($chainHeaders, 0, $state->pendingAnchorHeight + 1)
                    : [],
                $state->pendingHeaders,
            );
        } else {
            $firstPrev = $headers[0]->getPrevHash();
            if ($firstPrev === str_repeat("\x00", 32)) {
                $anchorHeight = -1;
            } else {
                $anchorHeight = $this->chain->getHeightOfHash($firstPrev)
                    ?? throw new InvalidBlockException('Headers do not extend a known block');
            }
            $anchorHash = $firstPrev;
            $history = $anchorHeight >= 0 ? \array_slice($chainHeaders, 0, $anchorHeight + 1) : [];
        }

        // Validate the whole batch before queueing any of it.
        $now = ($this->clockFn)();
        $prevHash = $anchorHash;
        foreach ($headers as $i => $header) {
            $height = $anchorHeight + 1 + $i;
            if ($header->getPrevHash() !== $prevHash) {
                throw new InvalidBlockException("Header at height {$height} does not link to its parent");
            }
            if (!ProofOfWork::isValid($header)) {
                throw new InvalidBlockException("Header at height {$height} fails proof-of-work");
            }
            $expectedBits = $height === 0
                ? $this->params->getGenesisBits()
                : ProofOfWork::nextRequiredBits($height, $history, $this->params);
            if ($header->getBits() !== $expectedBits) {
                throw new InvalidBlockException("Header at height {$height} has unexpected difficulty bits");
            }
            if ($header->getTimestamp() > $now + ChainParams::MAX_FUTURE_BLOCK_TIME) {
                throw new InvalidBlockException("Header at height {$height} is too far in the future");
            }
            if ($history !== [] && $header->getTimestamp() <= BlockValidator::medianTimestamp($history)) {
                throw new InvalidBlockException("Header at height {$height} is not later than the median timestamp");
            }
            $history[] = $header;
            $prevHash = $header->hash();
        }

        if ($state->pendingHeaders === []) {
            $state->pendingAnchorHeight = $anchorHeight;
        }
        foreach ($headers as $header) {
            $state->pendingHeaders[] = $header;
        }
        $state->peerHeight = max($state->peerHeight, $anchorHeight + \count($headers));

        // A full batch while the peer is still ahead: ask for the next one.
        if (\count($headers) === SyncMessages::MAX_HEADERS_PER_MESSAGE
            && $anchorHeight + \count($headers) < $state->peerHeight
        ) {
            $hashesAsc = array_map(static fn (BlockHeader $h): string => $h->hash(), $history);
            $this->sendGetHeaders($state, $hashesAsc);
        }

        $this->requestMissingBodies($state);
    }

    private function handleBlock(PeerSyncState $state, string $payload): void
    {
        try {
            $block = SyncMessages::decodeBlock($payload);
        } catch (Throwable $e) {
            throw new ProtocolException('Malformed block payload: ' . $e->getMessage(), 0, $e);
        }

        $hash = $block->hash();
        if ($this->chain->isBlockInvalid($hash)) {
            $state->removePendingHeader($hash);
            unset($state->inFlight[$hash]);
            return; // known-invalid: drop silently, never retry
        }
        if ($this->chain->knowsBlock($hash) || $this->orphans->has($hash)) {
            $state->removePendingHeader($hash);
            unset($state->inFlight[$hash]);
            return; // duplicate: harmless, no penalty
        }

        $requested = isset($state->inFlight[$hash]) || $state->hasPendingHeader($hash);
        unset($state->inFlight[$hash]);
        if (!$requested) {
            // Unsolicited blocks are how junk floods arrive; charge for
            // them and drop the block unvalidated, unstored.
            $this->penalize($state->peer, self::PENALTY_UNREQUESTED_BLOCK);
            return;
        }

        $this->connectOrOrphan($block, $state->peer, $state);
        $this->requestMissingBodies($state);
    }

    /**
     * Connect a requested block whose parent is known (full structural
     * pre-validation, then Blockchain::acceptBlock — UTXO/signature/
     * supply rules, undo-based reorgs, persistence only after success),
     * or pool it as an orphan when its parent is not yet connected.
     * After a successful connect, orphan children are processed
     * recursively; an orphan that turns out invalid is charged to the
     * peer that sent it.
     *
     * @throws InvalidBlockException when the block is invalid (router bans the sender)
     */
    private function connectOrOrphan(Block $block, PeerConnection $from, ?PeerSyncState $state): void
    {
        $header = $block->getHeader();
        $prevHash = $header->getPrevHash();
        $isGenesis = $prevHash === str_repeat("\x00", 32);
        $parentHeight = $isGenesis ? -1 : $this->chain->getHeightOfHash($prevHash);
        // Parent may be a retained side-branch block (work-based chain
        // selection): acceptBlock resolves branch work through it.
        // ($parentHeight === null already implies !isGenesis: the
        // ternary above maps the genesis case to -1, never null.)
        $parentIsSide = $parentHeight === null && $this->chain->hasSideBlock($prevHash);

        if ($parentHeight === null && !$parentIsSide) {
            if (!ProofOfWork::isValid($header)) {
                throw new InvalidBlockException('Orphan block fails proof-of-work');
            }
            $this->orphans->add($block, $from);
            return;
        }

        try {
            if ($parentHeight !== null) {
                // Structural validation first: on a fork, acceptBlock
                // disconnects tips via undo before connecting, so reject
                // merkle/bits/PoW/size failures here, before any chain
                // state is touched. (For a side-branch parent acceptBlock
                // validates as it connects — and rolls the original best
                // chain back if the switch fails. See Blockchain.)
                $previousHeaders = $parentHeight >= 0
                    ? \array_slice($this->chain->getHeaders(), 0, $parentHeight + 1)
                    : [];
                $this->validator->validate($block, $previousHeaders, $parentHeight + 1);
            }
            $this->chain->acceptBlock($block);
        } catch (InvalidBlockException $e) {
            // Remember the failure for good (plus pooled descendants that
            // can now never connect), then let the router ban the sender.
            $this->chain->markBlockInvalid($block->hash());
            $this->purgeOrphanDescendants($block->hash());
            throw $e;
        }

        $hash = $block->hash();
        $this->orphans->remove($hash);
        $state?->removePendingHeader($hash);
        $this->afterBestChainChanged();
        if ($this->chain->getBlockByHash($hash) !== null) {
            // Only relay blocks that actually joined the best chain;
            // side-branch candidates stay local until they win.
            $this->announceBlock($block, $from);
        }

        while (($child = $this->orphans->findByParent($hash)) !== null) {
            $childHash = $child->hash();
            $source = $this->orphans->getSource($childHash) ?? $from;
            $this->orphans->remove($childHash);
            try {
                $this->connectOrOrphan($child, $source, $this->states[spl_object_id($source)] ?? null);
            } catch (InvalidBlockException) {
                $this->penalize($source, self::PENALTY_INVALID);
            }
            if ($source->isClosed()) {
                break;
            }
        }
    }

    /**
     * The best chain just changed through sync: reconcile the mempool
     * (drop confirmed/conflicting, re-admit still-valid transactions
     * from blocks this switch disconnected).
     */
    private function afterBestChainChanged(): void
    {
        $this->mempool?->refresh($this->chain->getLastDisconnectedBlocks());
    }

    /** Drop pooled orphans descending from a block that can never connect. */
    private function purgeOrphanDescendants(string $invalidHash): void
    {
        while (($child = $this->orphans->findByParent($invalidHash)) !== null) {
            $childHash = $child->hash();
            $this->orphans->remove($childHash);
            $this->chain->markBlockInvalid($childHash);
            $this->purgeOrphanDescendants($childHash);
        }
    }

    // ------------------------------------------------------------------- sync

    /**
     * Per-poll sync driving for one peer: fill empty in-flight slots
     * from pending headers, and start a headers exchange when the peer
     * is ahead of us and nothing is outstanding.
     */
    private function driveSync(PeerSyncState $state): void
    {
        $peer = $state->peer;
        if (!$peer->isHandshakeComplete() || $peer->isClosed()) {
            return;
        }
        $info = $peer->getPeerInfo();
        if ($info !== null) {
            $state->peerHeight = max($state->peerHeight, $info['bestHeight']);
        }

        if ($state->pendingHeaders !== []) {
            $this->requestMissingBodies($state);
        }

        // Ask every established peer for headers once (flags suppress
        // repeats): chain selection is by cumulative work, so a peer at
        // a lower height may still carry the heavier chain.
        if ($state->pendingHeaders === []
            && $state->inFlight === []
            && !$state->headersRequested
            && $state->syncDoneForHeight !== $state->peerHeight
        ) {
            $hashesAsc = array_map(
                static fn (BlockHeader $h): string => $h->hash(),
                $this->chain->getHeaders(),
            );
            $this->sendGetHeaders($state, $hashesAsc);
        }
    }

    /** @param list<string>|null $hashesAsc a branch beyond our tip (continuation) */
    private function sendGetHeaders(PeerSyncState $state, ?array $hashesAsc): void
    {
        $locator = BlockLocator::build($hashesAsc ?? []);
        $state->headersRequested = true;
        $state->peer->sendMessage(
            'getheaders',
            SyncMessages::encodeGetHeaders($locator, str_repeat("\x00", 32)),
        );
    }

    private function requestMissingBodies(PeerSyncState $state): void
    {
        $entries = [];
        foreach ($state->pendingHeaders as $header) {
            $hash = $header->hash();
            if ($this->chain->knowsBlock($hash)
                || $this->chain->isBlockInvalid($hash)
                || $this->orphans->has($hash)
                || isset($state->inFlight[$hash])
                || isset($state->unavailable[$hash])
            ) {
                continue;
            }
            $entries[] = ['type' => SyncMessages::TYPE_BLOCK, 'hash' => $hash];
        }
        $this->requestEntries($state, $entries);
    }

    /**
     * Ask $state's peer for entries, respecting the per-peer in-flight
     * cap. Excess entries simply wait for later polls.
     *
     * @param list<array{type: int, hash: string}> $entries
     */
    private function requestEntries(PeerSyncState $state, array $entries): void
    {
        $room = self::MAX_BLOCKS_IN_FLIGHT_PER_PEER - \count($state->inFlight);
        if ($room <= 0 || $entries === []) {
            return;
        }
        $slice = \array_slice($entries, 0, $room);
        foreach ($slice as $entry) {
            $state->inFlight[$entry['hash']] = true;
        }
        $state->peer->sendMessage('getdata', SyncMessages::encodeEntries($slice));
    }

    private function isInFlightAnywhere(string $hash): bool
    {
        foreach ($this->states as $state) {
            if (isset($state->inFlight[$hash])) {
                return true;
            }
        }
        return false;
    }

    private function sendInvToPeers(string $hash, ?PeerConnection $exceptPeer): void
    {
        $payload = SyncMessages::encodeEntries([['type' => SyncMessages::TYPE_BLOCK, 'hash' => $hash]]);
        foreach ($this->states as $state) {
            $peer = $state->peer;
            if ($peer === $exceptPeer || $peer->isClosed() || !$peer->isHandshakeComplete()) {
                continue;
            }
            try {
                $peer->sendMessage('inv', $payload);
            } catch (Throwable) {
                $this->disconnectPeer($peer);
            }
        }
    }
}
