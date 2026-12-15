<?php

declare(strict_types=1);

namespace BtcQuantumProof\Network;

use RuntimeException;

/**
 * A peer sent malformed, oversized, or otherwise invalid wire data.
 * Callers should treat this as peer misbehaviour: disconnect the peer
 * and score it (see NetworkServer ban scores).
 */
final class ProtocolException extends RuntimeException
{
}
