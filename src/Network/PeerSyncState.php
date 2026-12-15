<?php

declare(strict_types=1);

namespace BtcQuantumProof\Network;

use BtcQuantumProof\Block\BlockHeader;

/**
 * Per-peer sync bookkeeping held by Node. Pure in-flight state —
 * validated headers awaiting bodies, requested-but-not-delivered block
 * hashes, rate-limit timestamps — never written to disk.
 */
final class PeerSyncState
{
    /** Validated headers whose bodies we have not connected yet, ascending. */
    /** @var list<BlockHeader> */
    public array $pendingHeaders = [];

    /**
     * Height of the last header before pendingHeaders[0] (the common
     * ancestor the pending branch forks from); -1 when the branch
     * starts at genesis.
     */
    public int $pendingAnchorHeight = -1;

    /** @var array<string, true> block hashes requested from this peer, awaiting delivery */
    public array $inFlight = [];

    /** @var array<string, true> hashes this peer answered `notfound` for */
    public array $unavailable = [];

    /** @var list<float> recent inbound message timestamps (microtime seconds) */
    public array $messageTimes = [];

    /** A getheaders is outstanding; suppresses duplicate requests. */
    public bool $headersRequested = false;

    /**
     * The peer height at which an empty `headers` reply last told us
     * this peer has nothing beyond our fork point; -1 = never. Stops us
     * re-asking the same question every poll.
     */
    public int $syncDoneForHeight = -1;

    public function __construct(
        public readonly PeerConnection $peer,
    ) {
    }

    /** Highest block height this peer is believed to have. */
    public int $peerHeight = 0;

    public function hasPendingHeader(string $hash): bool
    {
        foreach ($this->pendingHeaders as $header) {
            if ($header->hash() === $hash) {
                return true;
            }
        }
        return false;
    }

    public function removePendingHeader(string $hash): void
    {
        foreach ($this->pendingHeaders as $index => $header) {
            if ($header->hash() === $hash) {
                unset($this->pendingHeaders[$index]);
            }
        }
        $this->pendingHeaders = array_values($this->pendingHeaders);
    }
}
