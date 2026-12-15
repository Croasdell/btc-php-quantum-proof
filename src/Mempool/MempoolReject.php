<?php

declare(strict_types=1);

namespace BtcQuantumProof\Mempool;

use RuntimeException;

/**
 * A transaction was refused by the mempool. The category distinguishes
 * peer misbehaviour (invalid/conflict — ban-worthy when the transaction
 * arrived from a peer) from policy (fee — merely not relay-worthy yet).
 */
final class MempoolReject extends RuntimeException
{
    public const CATEGORY_INVALID = 'invalid';
    public const CATEGORY_CONFLICT = 'conflict';
    public const CATEGORY_FEE = 'fee';
    public const CATEGORY_KNOWN = 'known';

    public function __construct(
        string $message,
        public readonly string $category,
    ) {
        parent::__construct($message);
    }

    public static function invalid(string $message): self
    {
        return new self($message, self::CATEGORY_INVALID);
    }

    public static function conflict(string $message): self
    {
        return new self($message, self::CATEGORY_CONFLICT);
    }

    public static function fee(string $message): self
    {
        return new self($message, self::CATEGORY_FEE);
    }

    public static function known(string $message): self
    {
        return new self($message, self::CATEGORY_KNOWN);
    }
}
