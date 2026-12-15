<?php

declare(strict_types=1);

namespace BtcQuantumProof\Serializer;

use BtcQuantumProof\Transaction\Input;
use BtcQuantumProof\Transaction\OutPoint;
use BtcQuantumProof\Transaction\Output;
use BtcQuantumProof\Transaction\Transaction;
use BtcQuantumProof\Transaction\Witness;
use RuntimeException;
use function chr;
use function pack;
use function substr;
use function unpack;

/**
 * Transaction serialization in two forms:
 *
 *  - Base form (hashed for the txid, and for sighashes):
 *      version(4 LE) | varint(nIn) | inputs | varint(nOut) | outputs | locktime(4 LE)
 *      input  = txid(32) | vout(4 LE) | sequence(4 LE)
 *      output = amount(8 LE) | lockVersion(1) | lockHash(32)
 *
 *  - Full form (SegWit-style, base + witness section):
 *      version(4 LE) | 0x00 0x01 | inputs... | outputs... |
 *      varint(nWitnessStacks) | witness stacks | locktime(4 LE)
 *      witness stack = varint(len)|pubkeyPem | varint(len)|signature | varint(len)|algorithm
 *      (an unsigned input has an empty stack: a single 0x00 byte)
 *
 * All lengths are varints because PQ keys/signatures are kilobytes long.
 */
final class TransactionSerializer
{
    private const WITNESS_MARKER = "\x00\x01";

    public static function serializeBase(Transaction $tx): string
    {
        $bytes = pack('V', $tx->getVersion());
        $bytes .= Varint::encode($tx->getInputCount());
        foreach ($tx->getInputs() as $input) {
            $outPoint = $input->getOutPoint();
            $bytes .= $outPoint->getTxid();
            $bytes .= pack('V', $outPoint->getVout());
            $bytes .= pack('V', $input->getSequence());
        }
        $bytes .= Varint::encode($tx->getOutputCount());
        foreach ($tx->getOutputs() as $output) {
            $bytes .= pack('P', $output->getAmount());
            $bytes .= chr($output->getLockVersion());
            $bytes .= $output->getLockHash();
        }
        $bytes .= pack('V', $tx->getLocktime());
        return $bytes;
    }

    /** Full serialization. Without witnesses identical to serializeBase(). */
    public static function serialize(Transaction $tx, bool $withWitness = true): string
    {
        if (!$withWitness) {
            return self::serializeBase($tx);
        }
        $hasWitness = false;
        foreach ($tx->getWitnesses() as $witness) {
            if ($witness !== null) {
                $hasWitness = true;
                break;
            }
        }
        if (!$hasWitness) {
            return self::serializeBase($tx);
        }

        $bytes = pack('V', $tx->getVersion()) . self::WITNESS_MARKER;
        $bytes .= Varint::encode($tx->getInputCount());
        foreach ($tx->getInputs() as $input) {
            $outPoint = $input->getOutPoint();
            $bytes .= $outPoint->getTxid();
            $bytes .= pack('V', $outPoint->getVout());
            $bytes .= pack('V', $input->getSequence());
        }
        $bytes .= Varint::encode($tx->getOutputCount());
        foreach ($tx->getOutputs() as $output) {
            $bytes .= pack('P', $output->getAmount());
            $bytes .= chr($output->getLockVersion());
            $bytes .= $output->getLockHash();
        }
        $bytes .= Varint::encode($tx->getInputCount());
        foreach ($tx->getWitnesses() as $witness) {
            if ($witness === null) {
                $bytes .= "\x00"; // empty stack marker
                continue;
            }
            $bytes .= self::encodeBytes($witness->getPublicKeyRaw());
            $bytes .= self::encodeBytes($witness->getSignature());
            $bytes .= self::encodeBytes($witness->getAlgorithm());
        }
        $bytes .= pack('V', $tx->getLocktime());
        return $bytes;
    }

    /** Parse either form; trailing bytes are rejected. */
    public static function deserialize(string $bytes): Transaction
    {
        $offset = 0;
        $tx = self::deserializeFrom($bytes, $offset);
        if ($offset !== \strlen($bytes)) {
            throw new RuntimeException('Trailing bytes after transaction');
        }
        return $tx;
    }

    /** Parse one transaction starting at $offset; advances $offset past it. */
    public static function deserializeFrom(string $bytes, int &$offset): Transaction
    {
        $version = self::readUint32($bytes, $offset);

        $withWitness = false;
        if (substr($bytes, $offset, 2) === self::WITNESS_MARKER) {
            $withWitness = true;
            $offset += 2;
        }

        $nIn = Varint::decode($bytes, $offset);
        $inputs = [];
        for ($i = 0; $i < $nIn; $i++) {
            $txid = self::readBytes($bytes, $offset, 32);
            $vout = self::readUint32($bytes, $offset);
            $sequence = self::readUint32($bytes, $offset);
            $inputs[] = new Input(new OutPoint($txid, $vout), $sequence);
        }

        $nOut = Varint::decode($bytes, $offset);
        $outputs = [];
        for ($i = 0; $i < $nOut; $i++) {
            $amount = self::readUint64($bytes, $offset);
            $lockVersion = \ord(self::readBytes($bytes, $offset, 1));
            $lockHash = self::readBytes($bytes, $offset, 32);
            $outputs[] = new Output($amount, $lockHash, $lockVersion);
        }

        $witnesses = [];
        if ($withWitness) {
            $nStacks = Varint::decode($bytes, $offset);
            if ($nStacks !== $nIn) {
                throw new RuntimeException('Witness stack count does not match input count');
            }
            for ($i = 0; $i < $nStacks; $i++) {
                $pubLen = Varint::decode($bytes, $offset);
                if ($pubLen === 0) {
                    $witnesses[$i] = null;
                    continue;
                }
                $pub = self::readBytes($bytes, $offset, $pubLen);
                $sig = self::readBytes($bytes, $offset, Varint::decode($bytes, $offset));
                $algo = self::readBytes($bytes, $offset, Varint::decode($bytes, $offset));
                $witnesses[$i] = new Witness($pub, $sig, $algo);
            }
        }

        $locktime = self::readUint32($bytes, $offset);

        return new Transaction($version, $inputs, $outputs, $witnesses, $locktime);
    }

    private static function encodeBytes(string $data): string
    {
        return Varint::encode(\strlen($data)) . $data;
    }

    private static function readBytes(string $data, int &$offset, int $length): string
    {
        if ($length < 0 || $offset + $length > \strlen($data)) {
            throw new RuntimeException('Truncated transaction data');
        }
        $chunk = substr($data, $offset, $length);
        $offset += $length;
        return $chunk;
    }

    private static function readUint32(string $data, int &$offset): int
    {
        return unpack('V', self::readBytes($data, $offset, 4))[1];
    }

    private static function readUint64(string $data, int &$offset): int
    {
        return unpack('P', self::readBytes($data, $offset, 8))[1];
    }
}
