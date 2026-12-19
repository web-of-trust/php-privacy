<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Key;

use OpenPGP\Common\Armor;
use OpenPGP\Contracts\Key\KeyInterface;
use OpenPGP\Contracts\Key\PublicKeyInterface;
use OpenPGP\Contracts\Packet\PacketListInterface;
use OpenPGP\Contracts\Packet\PublicKeyPacketInterface;
use OpenPGP\Enum\ArmorType;
use OpenPGP\Enum\KeyVersion;
use OpenPGP\Enum\PacketTag;
use OpenPGP\Packet\PacketList;
use OpenPGP\Packet\PacketReader;

/**
 * OpenPGP public key class
 *
 * @package  OpenPGP
 * @category Key
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class PublicKey extends AbstractKey implements PublicKeyInterface
{
    /**
     * Public key packet
     *
     * @var PublicKeyPacketInterface
     */
    private readonly PublicKeyPacketInterface $publicKeyPacket;

    /**
     * Constructor
     *
     * @param PacketListInterface $packetList
     * @return self
     */
    public function __construct(PacketListInterface $packetList)
    {
        parent::__construct($packetList);
        if ($this->getKeyPacket() instanceof PublicKeyPacketInterface) {
            $this->publicKeyPacket = $this->getKeyPacket();
        } else {
            throw new \RuntimeException("Key packet is not public key type.");
        }
    }

    /**
     * Read public keys from armored/binary string
     * Return one or multiple key objects
     *
     * @param string $data
     * @param bool $armored
     * @return array
     */
    public static function readPublicKeys(
        string $data,
        bool $armored = true,
    ): array {
        if ($armored) {
            $armor = Armor::decode($data)->assert(ArmorType::PublicKey);
            $data = $armor->getData();
        }

        $publicKeys = [];
        $packetList = PacketList::decode(self::withoutUnknownCertificates($data));
        $indexes = $packetList->indexOfTags(PacketTag::PublicKey);
        for ($i = 0, $count = count($indexes); $i < $count; $i++) {
            if (!empty($indexes[$i + 1])) {
                $length = $indexes[$i + 1] - $indexes[$i];
                $publicKeys[] = new self(
                    $packetList->slice($indexes[$i], $length),
                );
            } else {
                $publicKeys[] = new self($packetList->slice($indexes[$i]));
            }
        }
        return $publicKeys;
    }

    /**
     * Leave out every certificate whose primary key cannot be read (an
     * unknown version or public-key algorithm), so that the other
     * certificates of a bundle stay usable. The version is checked before
     * anything behind it is read. A bundle of only such certificates is
     * not changed, and reading it fails as before.
     *
     * @param string $data
     * @return string
     */
    private static function withoutUnknownCertificates(string $data): string
    {
        $certificates = [];
        $offset = 0;
        $length = strlen($data);
        while ($offset < $length) {
            $reader = PacketReader::read($data, $offset);
            $packet = substr($data, $offset, $reader->getLength());
            $offset += $reader->getLength();
            if ($reader->getTag() === PacketTag::PublicKey || empty($certificates)) {
                $certificates[] = [
                    $reader->getTag(),
                    $packet,
                    "",
                    ord($reader->getData()[0] ?? "\x00"),
                ];
            } else {
                $certificates[array_key_last($certificates)][2] .= $packet;
            }
        }
        $known = array_filter(
            $certificates,
            static function (array $certificate): bool {
                [$tag, $primary, , $version] = $certificate;
                if ($tag !== PacketTag::PublicKey) {
                    return true;
                }
                if (KeyVersion::tryFrom($version) === null) {
                    return false;
                }
                try {
                    PacketList::decode($primary);
                    return true;
                } catch (\Throwable) {
                    return false;
                }
            },
        );
        if (empty($known)) {
            return $data;
        }
        return implode(
            array_map(
                static fn(array $certificate) => $certificate[1] . $certificate[2],
                $known,
            ),
        );
    }

    /**
     * Armor multiple public key.
     *
     * @param array $keys
     * @return string
     */
    public static function armorPublicKeys(array $keys): string
    {
        $keyData = implode(
            array_map(
                static fn($key) => $key->toPublic()->getPacketList()->encode(),
                array_filter(
                    $keys,
                    static fn($key) => $key instanceof KeyInterface,
                ),
            ),
        );
        return empty($keyData)
            ? ""
            : Armor::encode(ArmorType::PublicKey, $keyData);
    }

    /**
     * Read public key from armored string
     *
     * @param string $armored
     * @return self
     */
    public static function fromArmored(string $armored): self
    {
        return self::fromBytes(
            Armor::decode($armored)->assert(ArmorType::PublicKey)->getData(),
        );
    }

    /**
     * Read public key from binary string
     *
     * @param string $bytes
     * @return self
     */
    public static function fromBytes(string $bytes): self
    {
        return new self(PacketList::decode($bytes));
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicKeyPacket(): PublicKeyPacketInterface
    {
        return $this->publicKeyPacket;
    }

    /**
     * {@inheritdoc}
     */
    public function armor(): string
    {
        return Armor::encode(
            ArmorType::PublicKey,
            $this->getPacketList()->encode(),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function toPublic(): KeyInterface
    {
        return $this;
    }
}
