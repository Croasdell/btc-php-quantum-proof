<?php

declare(strict_types=1);

namespace BtcQuantumProof\Chain;

use BtcQuantumProof\Transaction\OutPoint;
use BtcQuantumProof\Transaction\Output;
use RuntimeException;

/**
 * Undo record for one connected block: everything needed to roll the
 * UTXO set back to the previous height during a reorg.
 *
 *  - spent:   outpoints consumed by this block (with their full Utxo)
 *  - created: outpoint keys created by this block (to be removed)
 *
 * Serialized as JSON (hex-encoded binary fields) for persistence.
 */
final class UndoData
{
    /**
     * @param array<int, array{outPoint: OutPoint, utxo: Utxo}> $spent
     * @param string[] $created outpoint keys ("<txidHex>:<vout>")
     */
    public function __construct(
        private readonly array $spent = [],
        private readonly array $created = [],
    ) {
    }

    /** @return array<int, array{outPoint: OutPoint, utxo: Utxo}> */
    public function getSpent(): array
    {
        return $this->spent;
    }

    /** @return string[] */
    public function getCreated(): array
    {
        return $this->created;
    }

    public function toBytes(): string
    {
        $spent = [];
        foreach ($this->spent as $entry) {
            $utxo = $entry['utxo'];
            $outPoint = $entry['outPoint'];
            $spent[] = [
                'txid' => \bin2hex($outPoint->getTxid()),
                'vout' => $outPoint->getVout(),
                'amount' => $utxo->getAmount(),
                'lockHash' => \bin2hex($utxo->getLockHash()),
                'lockVersion' => $utxo->getLockVersion(),
                'coinbase' => $utxo->isCoinbase(),
                'height' => $utxo->getHeight(),
            ];
        }
        return \json_encode(['spent' => $spent, 'created' => $this->created]);
    }

    public static function fromBytes(string $bytes): self
    {
        $data = \json_decode($bytes, true);
        if (!\is_array($data) || !isset($data['spent'], $data['created'])) {
            throw new RuntimeException('Invalid undo data');
        }
        $spent = [];
        foreach ($data['spent'] as $entry) {
            $spent[] = [
                'outPoint' => new OutPoint(\hex2bin($entry['txid']), (int)$entry['vout']),
                'utxo' => new Utxo(
                    new Output((int)$entry['amount'], \hex2bin($entry['lockHash']), (int)$entry['lockVersion']),
                    (bool)$entry['coinbase'],
                    (int)$entry['height']
                ),
            ];
        }
        return new self($spent, array_values($data['created']));
    }
}
