<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet;

use OpenPGP\Contracts\Packet\PacketInterface;
use OpenPGP\Contracts\Packet\PacketListInterface;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Enum\KeyVersion;
use OpenPGP\Enum\PacketTag;

/**
 * Packet list class
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class PacketList implements PacketListInterface
{
    /**
     * Depth of the packet lists being decoded right now
     */
    private static int $decoding = 0;

    /**
     * Packet list
     *
     * @var array $packets
     */
    private readonly array $packets;

    /**
     * Constructor
     *
     * @param array $packets
     * @return self
     */
    public function __construct(array $packets = [])
    {
        $this->packets = array_values(
            array_filter(
                $packets,
                static fn($packet) => $packet instanceof PacketInterface,
            ),
        );
    }

    /**
     * Decode packets from bytes
     *
     * @param string $bytes
     * @return self
     */
    public static function decode(#[\SensitiveParameter] string $bytes): self
    {
        if (self::$decoding === 0) {
            CompressedData::startDecompression();
        }
        self::$decoding++;
        try {
            return self::decodePackets($bytes);
        } catch (\TypeError | \ValueError $e) {
            // Malformed input must surface as an exception of the
            // library, not as a PHP error from deep inside a parser
            // (a short read, a value no enum defines).
            throw new \UnexpectedValueException(
                "Malformed packet data.",
                0,
                $e,
            );
        } finally {
            self::$decoding--;
        }
    }

    /**
     * Whether an outermost packet list is being decoded right now
     *
     * @return bool
     */
    public static function isDecoding(): bool
    {
        return self::$decoding > 0;
    }

    private static function decodePackets(#[\SensitiveParameter] string $bytes): self
    {
        $packets = [];
        $offset = 0;
        $length = strlen($bytes);
        $skipSignatures = false;
        while ($offset < $length) {
            $reader = PacketReader::read($bytes, $offset);
            $offset += $reader->getLength();
            if ($reader->getTag() === null) {
                // RFC 9580, section 4.3: an unknown non-critical packet is ignored.
                continue;
            }
            if ($skipSignatures && $reader->getTag() === PacketTag::Signature) {
                // Binding and revocation signatures of an ignored subkey.
                continue;
            }
            $skipSignatures = false;
            if (self::isSubkeyOfUnknownAlgorithm($reader)) {
                $skipSignatures = true;
                continue;
            }
            if (self::isUnknownPart($reader)) {
                // Ignored, so that the rest of the certificate or message
                // stays readable. A subkey takes its binding signatures with it.
                $skipSignatures =
                    $reader->getTag() === PacketTag::PublicSubkey ||
                    $reader->getTag() === PacketTag::SecretSubkey;
                continue;
            }
            $packets[] = match ($reader->getTag()) {
                PacketTag::PublicKeyEncryptedSessionKey
                    => PublicKeyEncryptedSessionKey::fromBytes(
                    $reader->getData(),
                ),
                PacketTag::Signature => Signature::fromBytes(
                    $reader->getData(),
                ),
                PacketTag::SymmetricKeyEncryptedSessionKey
                    => SymmetricKeyEncryptedSessionKey::fromBytes(
                    $reader->getData(),
                ),
                PacketTag::OnePassSignature => OnePassSignature::fromBytes(
                    $reader->getData(),
                ),
                PacketTag::SecretKey => SecretKey::fromBytes(
                    $reader->getData(),
                ),
                PacketTag::PublicKey => PublicKey::fromBytes(
                    $reader->getData(),
                ),
                PacketTag::SecretSubkey => SecretSubkey::fromBytes(
                    $reader->getData(),
                ),
                PacketTag::CompressedData => CompressedData::fromBytes(
                    $reader->getData(),
                ),
                PacketTag::SymEncryptedData => SymEncryptedData::fromBytes(
                    $reader->getData(),
                ),
                PacketTag::Marker => new Marker(),
                PacketTag::LiteralData => LiteralData::fromBytes(
                    $reader->getData(),
                ),
                PacketTag::Trust => Trust::fromBytes($reader->getData()),
                PacketTag::UserID => UserID::fromBytes($reader->getData()),
                PacketTag::PublicSubkey => PublicSubkey::fromBytes(
                    $reader->getData(),
                ),
                PacketTag::UserAttribute => UserAttribute::fromBytes(
                    $reader->getData(),
                ),
                PacketTag::SymEncryptedIntegrityProtectedData
                    => SymEncryptedIntegrityProtectedData::fromBytes(
                    $reader->getData(),
                ),
                PacketTag::AeadEncryptedData => AeadEncryptedData::fromBytes(
                    $reader->getData(),
                ),
                PacketTag::Padding => Padding::fromBytes($reader->getData()),
                // RFC 9580, section 5.14: the modification detection code
                // is part of the encrypted data and never a packet on its own.
                PacketTag::ModificationDetectionCode
                    => throw new \RuntimeException(
                    "Modification detection code packet is out of place.",
                ),
                default => null,
            };
        }
        return new PacketList($packets);
    }

    /**
     * A subkey whose public-key algorithm is unknown cannot be used,
     * but it does not make the rest of the key unusable.
     *
     * @param PacketReader $reader
     * @return bool
     */
    /**
     * Whether a packet is a part the implementation does not know and
     * ignores: a subkey, a signature, a one-pass signature or an encrypted
     * session key of an unknown version (RFC 9580, sections 5.1, 5.2, 5.3,
     * 5.4 and 5.5.2), or with
     * an algorithm or a parameter it does not know (an unknown curve, KDF
     * form, hash or S2K type). The primary key is never ignored.
     *
     * @param PacketReader $reader
     * @return bool
     */
    private static function isUnknownPart(PacketReader $reader): bool
    {
        $data = $reader->getData();
        [$known, $read] = match ($reader->getTag()) {
            PacketTag::PublicSubkey
                => [[4, 6], static fn() => PublicSubkey::fromBytes($data)],
            PacketTag::SecretSubkey
                => [[4, 6], static fn() => SecretSubkey::fromBytes($data)],
            PacketTag::PublicKeyEncryptedSessionKey => [
                [3, 6],
                static fn() => PublicKeyEncryptedSessionKey::fromBytes($data),
            ],
            PacketTag::SymmetricKeyEncryptedSessionKey => [
                [4, 5, 6],
                static fn() => SymmetricKeyEncryptedSessionKey::fromBytes(
                    $data,
                ),
            ],
            PacketTag::Signature
                => [[3, 4, 6], static fn() => Signature::fromBytes($data)],
            PacketTag::OnePassSignature => [
                [3, 6],
                static fn() => OnePassSignature::fromBytes($data),
            ],
            default => [null, null],
        };
        if ($known === null || $data === "") {
            return false;
        }
        if (!in_array(ord($data[0]), $known, true)) {
            return true;
        }
        try {
            $read();
            return false;
        } catch (\ValueError | \UnexpectedValueException) {
            return true;
        }
    }

    private static function isSubkeyOfUnknownAlgorithm(
        PacketReader $reader,
    ): bool {
        if (
            $reader->getTag() !== PacketTag::PublicSubkey &&
            $reader->getTag() !== PacketTag::SecretSubkey
        ) {
            return false;
        }
        $data = $reader->getData();
        // One-octet version, four-octet creation time, one-octet algorithm.
        return strlen($data) > 5 &&
            KeyVersion::tryFrom(ord($data[0])) !== null &&
            KeyAlgorithm::tryFrom($data[5]) === null;
    }

    /**
     * {@inheritdoc}
     */
    public function getPackets(): array
    {
        return $this->packets;
    }

    /**
     * {@inheritdoc}
     */
    public function encode(): string
    {
        return implode(
            array_map(static fn($packet) => $packet->encode(), $this->packets),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getIterator(): \Iterator
    {
        return new \ArrayIterator($this->packets);
    }

    /**
     * {@inheritdoc}
     */
    public function count(): int
    {
        return count($this->packets);
    }

    /**
     * {@inheritdoc}
     */
    public function whereTag(PacketTag $tag): self
    {
        $packets = array_values(
            array_filter(
                $this->packets,
                static fn($packet) => $packet->getTag() === $tag,
            ),
        );
        return new self($packets);
    }

    /**
     * {@inheritdoc}
     */
    public function whereType(string $type): self
    {
        $packets = array_values(
            array_filter(
                $this->packets,
                static fn($packet) => $packet instanceof $type,
            ),
        );
        return new self($packets);
    }

    /**
     * {@inheritdoc}
     */
    public function slice(int $offset, ?int $length = null): self
    {
        return new self(array_slice($this->packets, $offset, $length));
    }

    /**
     * {@inheritdoc}
     */
    public function indexOfTags(...$tags): array
    {
        $indexes = [];
        foreach ($this->packets as $index => $packet) {
            if (in_array($packet->getTag(), $tags, true)) {
                $indexes[] = $index;
            }
        }
        return $indexes;
    }

    /**
     * {@inheritdoc}
     */
    public function offsetExists(mixed $offset): bool
    {
        return isset($this->packets[(int) $offset]);
    }

    /**
     * {@inheritdoc}
     */
    public function offsetGet(mixed $offset): mixed
    {
        return $this->packets[(int) $offset];
    }

    /**
     * {@inheritdoc}
     */
    public function offsetSet(mixed $offset, mixed $value): void {}

    /**
     * {@inheritdoc}
     */
    public function offsetUnset(mixed $offset): void {}
}
