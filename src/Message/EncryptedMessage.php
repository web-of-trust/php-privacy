<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Message;

use OpenPGP\Common\Armor;
use OpenPGP\Common\Config;
use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Contracts\Message\EncryptedMessageInterface;
use OpenPGP\Contracts\Message\LiteralMessageInterface;
use OpenPGP\Contracts\Packet\EncryptedDataPacketInterface;
use OpenPGP\Contracts\Packet\PacketListInterface;
use OpenPGP\Contracts\SessionKey\EncryptedSessionKeyInterface;
use OpenPGP\Contracts\SessionKey\SessionKeyInterface;
use OpenPGP\Enum\ArmorType;
use OpenPGP\Packet\Marker;
use OpenPGP\Packet\PacketList;
use OpenPGP\Packet\Padding;
use OpenPGP\Packet\PublicKeyEncryptedSessionKey;
use OpenPGP\Packet\SymEncryptedIntegrityProtectedData;
use OpenPGP\Packet\SymmetricKeyEncryptedSessionKey;

/**
 * OpenPGP encrypted message class
 *
 * @package  OpenPGP
 * @category Message
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class EncryptedMessage extends AbstractMessage implements
    EncryptedMessageInterface
{
    private ?SessionKeyInterface $sessionKey = null;

    /**
     * Read message from armored string
     *
     * @param string $armored
     * @return self
     */
    public static function fromArmored(string $armored): self
    {
        return self::fromBytes(
            Armor::decode($armored)->assert(ArmorType::Message)->getData(),
        );
    }

    /**
     * Read message from binary string
     *
     * @param string $bytes
     * @return self
     */
    public static function fromBytes(string $bytes): self
    {
        $packetList = PacketList::decode($bytes);
        if (Config::checkMessageGrammar()) {
            self::assertGrammar($packetList);
        }
        self::assertEncryptedPacket($packetList);
        return new self($packetList);
    }

    /**
     * Decrypt encrypted session keys.
     * Using private keys or passwords (not both).
     *
     * @param PacketListInterface $packetList
     * @param array $decryptionKeys
     * @param array $passwords
     * @return SessionKeyInterface
     */
    public static function decryptSessionKey(
        PacketListInterface $packetList,
        array $decryptionKeys,
        #[\SensitiveParameter] array $passwords,
    ): SessionKeyInterface {
        $eskPackets = $packetList->whereType(
            EncryptedSessionKeyInterface::class,
        );
        $encryptedPackets = $packetList
            ->whereType(SymEncryptedIntegrityProtectedData::class)
            ->getPackets();
        if (!empty($encryptedPackets)) {
            // RFC 9580, sections 5.1 and 5.3: a version 3 PKESK or a
            // version 4 SKESK precedes a version 1 SEIPD packet, a version 6
            // PKESK or SKESK a version 2 SEIPD packet. Other combinations
            // are not used, except a version 3 PKESK with a version 2
            // SEIPD packet if Config::allowV3PkeskWithV2Seipd() is set:
            // php-privacy 2.1.0 to 2.2.14 wrote that combination.
            $v2 =
                array_pop($encryptedPackets)->getVersion() ===
                SymEncryptedIntegrityProtectedData::VERSION_2;
            $eskPackets = new PacketList(
                array_filter(
                    $eskPackets->getPackets(),
                    static fn($esk) => $v2
                        ? $esk->getVersion() === 6 ||
                            (Config::allowV3PkeskWithV2Seipd() &&
                                $esk instanceof PublicKeyEncryptedSessionKey &&
                                $esk->getVersion() === 3)
                        : in_array(
                            [$esk::class, $esk->getVersion()],
                            [
                                [PublicKeyEncryptedSessionKey::class, 3],
                                [SymmetricKeyEncryptedSessionKey::class, 4],
                            ],
                        ),
                ),
            );
        }
        if (count($eskPackets) == 0) {
            throw new \RuntimeException(
                "No encrypted session key in packet list.",
            );
        }

        $errors = [];
        $sessionKeys = [];
        if (!empty($passwords)) {
            $skeskPackets = $eskPackets->whereType(
                SymmetricKeyEncryptedSessionKey::class,
            );
            foreach ($skeskPackets as $skesk) {
                foreach ($passwords as $password) {
                    try {
                        $sessionKeys[] = $skesk
                            ->decrypt($password)
                            ->getSessionKey();
                        break;
                    } catch (\Throwable $e) {
                        $errors[] = $e->getMessage();
                    }
                }
            }
        }
        if (empty($sessionKeys) && !empty($decryptionKeys)) {
            $pkeskPackets = $eskPackets->whereType(
                PublicKeyEncryptedSessionKey::class,
            );
            foreach ($pkeskPackets as $pkesk) {
                // A key ID of zeros names no recipient (RFC 9580, section
                // 5.1.8); each decryption key of the right algorithm is tried.
                $anyRecipient =
                    $pkesk->getKeyId() ===
                    str_repeat("\x00", strlen($pkesk->getKeyId()));
                foreach ($decryptionKeys as $key) {
                    foreach (
                        $key->getDecryptionKeyPackets(
                            $anyRecipient ? "" : $pkesk->getKeyId(),
                        )
                        as $keyPacket
                    ) {
                        if (
                            $pkesk->getKeyAlgorithm() ===
                                $keyPacket->getKeyAlgorithm() &&
                            ($anyRecipient ||
                                hash_equals(
                                    $pkesk->getKeyId(),
                                    $keyPacket->getKeyId(),
                                ))
                        ) {
                            try {
                                $sessionKeys[] = $pkesk
                                    ->decrypt($keyPacket)
                                    ->getSessionKey();
                                break 2;
                            } catch (\Throwable) {
                                // RFC 9580, section 13.5: the cause of a
                                // failed PKESK is not passed on, so that a
                                // padding, cipher, length or checksum
                                // failure cannot be told apart.
                            }
                        }
                    }
                }
            }
        }

        if (empty($sessionKeys)) {
            throw new \RuntimeException(
                implode(PHP_EOL, [
                    "Session key decryption failed.",
                    ...$errors,
                ]),
            );
        }

        return array_pop($sessionKeys);
    }

    /**
     * {@inheritdoc}
     */
    public function getEncryptedPacket(): EncryptedDataPacketInterface
    {
        return self::assertEncryptedPacket($this->getPacketList());
    }

    /**
     * {@inheritdoc}
     */
    public function getSessionKey(): ?SessionKeyInterface
    {
        return $this->sessionKey;
    }

    /**
     * {@inheritdoc}
     */
    public function decrypt(
        array $decryptionKeys = [],
        #[\SensitiveParameter] array $passwords = [],
    ): LiteralMessageInterface {
        $decryptionKeys = array_filter(
            $decryptionKeys,
            static fn($key) => $key instanceof PrivateKeyInterface,
        );
        if (empty($decryptionKeys) && empty($passwords)) {
            throw new \InvalidArgumentException(
                "No decryption keys or passwords provided.",
            );
        }

        try {
            $packetList = $this->getEncryptedPacket()
                ->decryptWithSessionKey(
                    $this->sessionKey = self::decryptSessionKey(
                        $this->getPacketList(),
                        $decryptionKeys,
                        $passwords,
                    ),
                )
                ->getPacketList();
            if (Config::checkMessageGrammar()) {
                // RFC 9580, section 10.3: the decrypted content is one
                // OpenPGP message, with nothing before or after it.
                MessageGrammar::assert($packetList);
            }
        } catch (\Throwable $e) {
            if (empty($decryptionKeys)) {
                throw $e;
            }
            // RFC 9580, section 13.5: with a private key involved, give
            // one error for every failure of the encrypted session key and
            // of the integrity check, so that they cannot be told apart.
            throw new \RuntimeException("Decryption failed.");
        }
        return new LiteralMessage($packetList);
    }

    /**
     * Assert packet list contain encrypted data packet
     *
     * @param PacketListInterface $packetList
     * @return EncryptedDataPacketInterface
     */
    private static function assertEncryptedPacket(
        PacketListInterface $packetList,
    ): EncryptedDataPacketInterface {
        $encryptedPackets = $packetList
            ->whereType(EncryptedDataPacketInterface::class)
            ->getPackets();
        if (empty($encryptedPackets)) {
            throw new \RuntimeException(
                "No encrypted data packet in packet list.",
            );
        }
        return array_pop($encryptedPackets);
    }

    /**
     * Assert packet list follows the grammar of an encrypted message
     * (RFC 9580, section 10.3): encrypted session key packets, then one
     * encrypted data packet, then nothing else. Marker and padding
     * packets are skipped.
     *
     * @param PacketListInterface $packetList
     */
    private static function assertGrammar(
        PacketListInterface $packetList,
    ): void {
        $encryptedPacket = null;
        foreach ($packetList as $packet) {
            if ($packet instanceof Marker || $packet instanceof Padding) {
                continue;
            }
            if ($encryptedPacket === null) {
                if ($packet instanceof EncryptedSessionKeyInterface) {
                    continue;
                }
                if ($packet instanceof EncryptedDataPacketInterface) {
                    $encryptedPacket = $packet;
                    continue;
                }
            }
            throw new \RuntimeException(
                "Packet {$packet->getTag()->name} is out of place " .
                    "in an encrypted message (RFC 9580, section 10.3).",
            );
        }
    }
}
