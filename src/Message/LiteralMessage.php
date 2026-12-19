<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Message;

use DateTimeInterface;
use OpenPGP\Common\Armor;
use OpenPGP\Common\Config;
use OpenPGP\Common\Helper;
use OpenPGP\Contracts\Common\NotationDataInterface;
use OpenPGP\Contracts\Key\KeyInterface;
use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Contracts\Message\EncryptedMessageInterface;
use OpenPGP\Contracts\Message\LiteralMessageInterface;
use OpenPGP\Contracts\Message\SignatureInterface;
use OpenPGP\Contracts\Message\SignedMessageInterface;
use OpenPGP\Contracts\Packet\LiteralDataInterface;
use OpenPGP\Contracts\Packet\PacketListInterface;
use OpenPGP\Contracts\Packet\SignaturePacketInterface;
use OpenPGP\Contracts\SessionKey\SessionKeyInterface;
use OpenPGP\Enum\AeadAlgorithm;
use OpenPGP\Enum\ArmorType;
use OpenPGP\Enum\CompressionAlgorithm;
use OpenPGP\Enum\EncryptionKeySelection;
use OpenPGP\Enum\LiteralFormat;
use OpenPGP\Enum\SymmetricAlgorithm;
use OpenPGP\Key\AbstractKey;
use OpenPGP\Packet\CompressedData;
use OpenPGP\Packet\OnePassSignature;
use OpenPGP\Packet\LiteralData;
use OpenPGP\Packet\PacketList;
use OpenPGP\Packet\Padding;
use OpenPGP\Packet\PublicKeyEncryptedSessionKey;
use OpenPGP\Packet\Signature as SignaturePacket;
use OpenPGP\Packet\SymEncryptedIntegrityProtectedData;
use OpenPGP\Packet\SymmetricKeyEncryptedSessionKey;
use OpenPGP\SessionKey\SessionKey;

/**
 * OpenPGP literal message class
 *
 * @package  OpenPGP
 * @category Message
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class LiteralMessage extends AbstractMessage implements
    LiteralMessageInterface,
    SignedMessageInterface
{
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
            // RFC 9580, section 10.3: one OpenPGP message, with nothing
            // before or after it.
            MessageGrammar::assert($packetList);
        }
        return new self($packetList);
    }

    /**
     * Create new literal message object from literal data.
     *
     * @param string $literalData
     * @param string $filename
     * @param DateTimeInterface $time
     * @return self
     */
    public static function fromLiteralData(
        string $literalData,
        string $filename = "",
        ?DateTimeInterface $time = null,
    ): self {
        return new self(
            new PacketList([
                new LiteralData(
                    $literalData,
                    LiteralFormat::Binary,
                    $filename,
                    $time,
                ),
            ]),
        );
    }

    /**
     * Generate a new session key object.
     * Taking the algorithm preferences of the passed encryption keys, if any.
     *
     * @param array $encryptionKeys
     * @param defaultSymmetric $defaultSymmetric
     * @return SessionKeyInterface
     */
    public static function generateSessionKey(
        array $encryptionKeys,
        SymmetricAlgorithm $defaultSymmetric = SymmetricAlgorithm::Aes256,
    ): SessionKeyInterface {
        $preferredSymmetrics = [];
        foreach ($encryptionKeys as $key) {
            if (empty($preferredSymmetrics)) {
                $preferredSymmetrics = $key->getPreferredSymmetrics();
            } else {
                $preferredSymmetrics = array_filter(
                    $preferredSymmetrics,
                    static fn($symmetric) => in_array(
                        $symmetric,
                        $key->getPreferredSymmetrics(),
                        true,
                    ),
                );
            }
        }
        // A cipher that must not be used for encryption (RFC 9580, section
        // 9.3) is passed over. AES-128 is tacitly at the end of every
        // preference list (RFC 9580, section 12.2), so it is taken if no
        // listed cipher is left.
        $usableSymmetrics = array_filter(
            $preferredSymmetrics,
            static function (SymmetricAlgorithm $symmetric): bool {
                try {
                    Helper::assertSymmetric($symmetric);
                } catch (\RuntimeException) {
                    return false;
                }
                return true;
            },
        );
        $symmetric = match (true) {
            empty($preferredSymmetrics) => $defaultSymmetric,
            empty($usableSymmetrics) => SymmetricAlgorithm::Aes128,
            default => reset($usableSymmetrics),
        };
        if (
            Config::getEncryptionKeySelection() ===
            EncryptionKeySelection::PostQuantum
        ) {
            // AES-256 with post-quantum keys (RFC 9980, section 7.1).
            $symmetric = SymmetricAlgorithm::Aes256;
        }

        // With version 2 SEIPD, the pair of symmetric and AEAD algorithm
        // is chosen from the preferred pairs that every key lists
        // (RFC 9580, section 5.2.3.15).
        $aeadKeys = array_filter(
            $encryptionKeys,
            static fn($key) => $key->aeadSupported(),
        );
        if (
            !empty($encryptionKeys) &&
            count($aeadKeys) === count($encryptionKeys) &&
            Config::getEncryptionKeySelection() !==
                EncryptionKeySelection::PostQuantum
        ) {
            // Pairs this library cannot encrypt with (a cipher that is
            // not supported for encryption, or not 16 octets per block)
            // are left out before the choice.
            $canEncrypt = static function (array $pair): bool {
                try {
                    Helper::assertSymmetric($pair[0]);
                } catch (\RuntimeException) {
                    return false;
                }
                return $pair[0]->blockSize() === 16;
            };
            $pairs = null;
            foreach ($encryptionKeys as $key) {
                $keyPairs = array_values(
                    array_filter(
                        method_exists($key, "getPreferredAeadCiphers")
                            ? $key->getPreferredAeadCiphers()
                            : [],
                        $canEncrypt,
                    ),
                );
                $pairs = $pairs === null
                    ? $keyPairs
                    : array_values(
                        array_filter(
                            $pairs,
                            static fn($pair) => in_array($pair, $keyPairs, true),
                        ),
                    );
            }
            if (!empty($pairs)) {
                [$pairSymmetric, $pairAead] = $pairs[0];
                return SessionKey::produceKey($pairSymmetric, $pairAead);
            }
        }

        $preferredAeads = [
            AeadAlgorithm::Ocb,
            AeadAlgorithm::Gcm,
            AeadAlgorithm::Eax,
        ];
        $aeadProtect = Config::aeadProtect();
        foreach ($encryptionKeys as $key) {
            if ($key->aeadSupported()) {
                $preferredAeads = array_filter(
                    $preferredAeads,
                    static fn($aead) => in_array(
                        $aead,
                        $key->getPreferredAeads($symmetric),
                        true,
                    ),
                );
                $aeadProtect = true;
            } else {
                $aeadProtect = false;
                break;
            }
        }
        $aead = empty($preferredAeads)
            ? Config::getPreferredAead()
            : reset($preferredAeads);

        return SessionKey::produceKey($symmetric, $aeadProtect ? $aead : null);
    }

    /**
     * Encrypt a session key to the encryption keys chosen by
     * Config::getEncryptionKeySelection(), one PKESK packet per key.
     *
     * @param SessionKeyInterface $sessionKey
     * @param array $encryptionKeys
     * @return array
     */
    private static function encryptSessionKeyToKeys(
        SessionKeyInterface $sessionKey,
        array $encryptionKeys,
    ): array {
        if (
            Config::getEncryptionKeySelection() ===
                EncryptionKeySelection::PostQuantum &&
            $sessionKey->getSymmetric() !== SymmetricAlgorithm::Aes256
        ) {
            throw new \InvalidArgumentException(
                "Post-quantum encryption requires AES-256.",
            );
        }
        // The PKESK version follows the SEIPD version,
        // not the key version (RFC 9580, section 10.3.2.1).
        $version = $sessionKey->getAead() instanceof AeadAlgorithm
            ? PublicKeyEncryptedSessionKey::VERSION_6
            : PublicKeyEncryptedSessionKey::VERSION_3;
        $packets = [];
        foreach ($encryptionKeys as $key) {
            foreach ($key->toPublic()->getEncryptionKeyPackets() as $keyPacket) {
                $packets[] = PublicKeyEncryptedSessionKey::encryptSessionKey(
                    $keyPacket,
                    $sessionKey,
                    $version,
                );
            }
        }
        return $packets;
    }

    /**
     * Encrypt a session key either with public keys, passwords, or both at once.
     *
     * @param SessionKeyInterface $sessionKey
     * @param array $encryptionKeys
     * @param array $passwords
     * @return PacketListInterface
     */
    public static function encryptSessionKey(
        SessionKeyInterface $sessionKey,
        array $encryptionKeys = [],
        #[\SensitiveParameter] array $passwords = [],
    ): PacketListInterface {
        if (empty($encryptionKeys) && empty($passwords)) {
            throw new \InvalidArgumentException(
                "No encryption keys or passwords provided.",
            );
        }
        return new PacketList([
            ...self::encryptSessionKeyToKeys($sessionKey, $encryptionKeys), // pkesk packets
            ...array_map(
                static fn(
                    $password,
                ) => SymmetricKeyEncryptedSessionKey::encryptSessionKey(
                    $password,
                    $sessionKey,
                    $sessionKey->getSymmetric(),
                    $sessionKey->getAead(),
                ),
                $passwords,
            ), // skesk packets
        ]);
    }

    /**
     * {@inheritdoc}
     */
    public function getLiteralData(): LiteralDataInterface
    {
        $packets = array_filter(
            self::unwrapCompressed($this->getPackets()),
            static fn($packet) => $packet instanceof LiteralDataInterface,
        );
        if (empty($packets)) {
            throw new \RuntimeException("No literal data in packet list.");
        }
        return array_pop($packets);
    }

    /**
     * {@inheritdoc}
     */
    public function getSignature(): SignatureInterface
    {
        return new Signature(
            new PacketList(
                array_filter(
                    self::unwrapCompressed($this->getPackets()),
                    static fn($packet) => $packet instanceof
                        SignaturePacketInterface,
                ),
            ),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function sign(
        array $signingKeys,
        array $recipients = [],
        ?NotationDataInterface $notationData = null,
        ?DateTimeInterface $time = null,
    ): self {
        $signaturePackets = [
            ...array_filter(
                self::unwrapCompressed($this->getPackets()),
                static fn($packet) => $packet instanceof
                    SignaturePacketInterface,
            ),
            ...$this->signDetached(
                $signingKeys,
                $recipients,
                $notationData,
                $time,
            )->getPackets(),
        ];

        $opsPackets = array_reverse(
            array_map(
                static fn($index, $packet) => OnePassSignature::fromSignature(
                    $packet,
                    $index == 0 ? 1 : 0,
                ),
                array_keys($signaturePackets),
                $signaturePackets,
            ),
        );
        // innermost OPS refers to the first signature packet

        return new self(
            new PacketList([
                ...$opsPackets,
                $this->getLiteralData(),
                ...$signaturePackets,
            ]),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function signDetached(
        array $signingKeys,
        array $recipients = [],
        ?NotationDataInterface $notationData = null,
        ?DateTimeInterface $time = null,
    ): SignatureInterface {
        $signingKeys = array_filter(
            $signingKeys,
            static fn($key) => $key instanceof PrivateKeyInterface,
        );
        if (empty($signingKeys)) {
            throw new \InvalidArgumentException("No signing keys provided.");
        }
        foreach ($signingKeys as $key) {
            // A revoked or expired key is not to be used (RFC 9580,
            // sections 5.2.3.31 and 5.2.3.13): a signature made with it
            // would not verify.
            if ($key->toPublic()->isRevoked(time: $time)) {
                throw new \InvalidArgumentException(
                    "Signing key {$key->getKeyId(true)} is revoked.",
                );
            }
            if (
                AbstractKey::isExpiredAt(
                    $key->toPublic()->getExpirationTime(),
                    $time,
                )
            ) {
                throw new \InvalidArgumentException(
                    "Signing key {$key->getKeyId(true)} is expired.",
                );
            }
        }
        return new Signature(
            new PacketList(
                array_map(
                    fn($key) => SignaturePacket::createLiteralData(
                        $key->getSigningKeyPacket(time: $time),
                        $this->getLiteralData(),
                        $recipients,
                        $notationData,
                        $time,
                    ),
                    $signingKeys,
                ),
            ),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function verify(
        array $verificationKeys,
        ?DateTimeInterface $time = null,
    ): array {
        return $this->getSignature()->verify(
            $verificationKeys,
            $this->getLiteralData(),
            $time,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function verifyDetached(
        array $verificationKeys,
        SignatureInterface $signature,
        ?DateTimeInterface $time = null,
    ): array {
        return $signature->verify(
            $verificationKeys,
            $this->getLiteralData(),
            $time,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function encrypt(
        array $encryptionKeys = [],
        #[\SensitiveParameter] array $passwords = [],
        SymmetricAlgorithm $symmetric = SymmetricAlgorithm::Aes256,
    ): EncryptedMessageInterface {
        $encryptionKeys = array_filter(
            $encryptionKeys,
            static fn($key) => $key instanceof KeyInterface,
        );
        foreach ($encryptionKeys as $key) {
            // A revoked key is not to be used
            // (RFC 9580, section 5.2.3.31).
            if ($key->toPublic()->isRevoked()) {
                throw new \InvalidArgumentException(
                    "Encryption key {$key->getKeyId(true)} is revoked.",
                );
            }
            // An expired key is not to be used
            // (RFC 9580, section 5.2.3.13).
            if (
                AbstractKey::isExpiredAt(
                    $key->toPublic()->getExpirationTime(),
                )
            ) {
                throw new \InvalidArgumentException(
                    "Encryption key {$key->getKeyId(true)} is expired.",
                );
            }
        }
        $sessionKey = self::generateSessionKey($encryptionKeys, $symmetric);
        $addPadding = $sessionKey->getAead() instanceof AeadAlgorithm;
        foreach ($encryptionKeys as $key) {
            if ($key->getVersion() !== 6) {
                $addPadding = false;
                break;
            }
        }
        $packetList = $addPadding
            ? new PacketList([
                ...$this->getPackets(),
                Padding::createPadding(
                    random_int(Padding::PADDING_MIN, Padding::PADDING_MAX),
                ),
            ])
            : $this->getPacketList();

        return new EncryptedMessage(
            new PacketList([
                ...self::encryptSessionKey(
                    $sessionKey,
                    $encryptionKeys,
                    $passwords,
                )->getPackets(),
                SymEncryptedIntegrityProtectedData::encryptPacketsWithSessionKey(
                    $sessionKey,
                    $packetList,
                    $sessionKey->getAead(),
                ), // seipd packet
            ]),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function compress(
        CompressionAlgorithm $algorithm = CompressionAlgorithm::Uncompressed,
    ): self {
        if ($algorithm !== CompressionAlgorithm::Uncompressed) {
            return new self(
                new PacketList([
                    CompressedData::fromPackets(
                        self::unwrapCompressed($this->getPackets()),
                        $algorithm,
                    ),
                ]),
            );
        }
        return $this;
    }

    /**
     * Unwrap compressed packet list.
     *
     * @param array $packets
     * @return array
     */
    private static function unwrapCompressed(array $packets): array
    {
        $compressedPackets = array_filter(
            $packets,
            static fn($packet) => $packet instanceof CompressedData,
        );
        $compressed = array_pop($compressedPackets);
        // A compressed data packet may contain another one; the depth is
        // limited when the packets are read (Config::getMaxCompressionNesting()).
        return $compressed instanceof CompressedData
            ? self::unwrapCompressed($compressed->getPacketList()->getPackets())
            : $packets;
    }
}
