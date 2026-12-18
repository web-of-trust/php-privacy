<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Key;

use DateTimeInterface;
use OpenPGP\Common\Armor;
use OpenPGP\Common\Config;
use OpenPGP\Contracts\Key\Key as KeyInterface;
use OpenPGP\Contracts\Key\PrivateKey as PrivateKeyInterface;
use OpenPGP\Contracts\Packet\KeyPacket;
use OpenPGP\Contracts\Packet\PacketList as PacketListInterface;
use OpenPGP\Contracts\Packet\SecretKeyPacket;
use OpenPGP\Contracts\Packet\SubkeyPacket;
use OpenPGP\Contracts\Packet\UserIdPacket;
use OpenPGP\Enum\AeadAlgorithm;
use OpenPGP\Enum\ArmorType;
use OpenPGP\Enum\EcAlgorithm;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Enum\KeyType;
use OpenPGP\Enum\RevocationReasonTag;
use OpenPGP\Enum\RsaKeySize;
use OpenPGP\Enum\SymmetricAlgorithm;
use OpenPGP\Packet\PacketList;
use OpenPGP\Packet\SecretKey;
use OpenPGP\Packet\SecretSubkey;
use OpenPGP\Packet\Signature;
use OpenPGP\Packet\UserId;

/**
 * OpenPGP private key class
 *
 * @package  OpenPGP
 * @category Key
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class PrivateKey extends AbstractKey implements PrivateKeyInterface
{
    /**
     * Secret key packet of the primary key; null if the primary key is
     * public and only subkeys hold secret key material (RFC 9580, section
     * 10.2: a transferable secret key may mix public and secret packets).
     *
     * @var SecretKeyPacket|null
     */
    private readonly ?SecretKeyPacket $secretKeyPacket;

    /**
     * Constructor
     *
     * @param PacketListInterface $packetList
     * @return self
     */
    public function __construct(PacketListInterface $packetList)
    {
        parent::__construct($packetList);
        if ($this->getKeyPacket() instanceof SecretKeyPacket) {
            $this->secretKeyPacket = $this->getKeyPacket();
        } elseif ($this->secretSubkeyPackets() !== []) {
            $this->secretKeyPacket = null;
        } else {
            throw new \RuntimeException("Key packet is not secret key type.");
        }
    }

    /**
     * Read private key from armored string
     *
     * @param string $armored
     * @return self
     */
    public static function fromArmored(#[\SensitiveParameter] string $armored): self
    {
        return self::fromBytes(
            Armor::decode($armored)->assert(ArmorType::PrivateKey)->getData(),
        );
    }

    /**
     * Read private key from binary string
     *
     * @param string $bytes
     * @return self
     */
    public static function fromBytes(#[\SensitiveParameter] string $bytes): self
    {
        return new self(PacketList::decode($bytes));
    }

    /**
     * Generate a new OpenPGP key pair.
     * Support Rsa, Ecc, Curve25519. Curve448, MlDsa65Ed25519, MlDsa87Ed448,
     * SlhDsaShake128s, SlhDsaShake128f & SlhDsaShake256s key types.
     * The generated primary key will have signing capabilities.
     * One subkey with encryption capabilities is also generated if `signOnly` is false.
     *
     * @param array<string> $userIds
     * @param string $passphrase
     * @param KeyType $type
     * @param RsaKeySize $rsaKeySize
     * @param EcAlgorithm $curve
     * @param int $keyExpiry
     * @param bool $signOnly
     * @param DateTimeInterface $time
     * @return self
     */
    public static function generate(
        array $userIds,
        #[\SensitiveParameter] string $passphrase,
        KeyType $type = KeyType::Curve25519,
        RsaKeySize $rsaKeySize = RsaKeySize::Normal,
        EcAlgorithm $curve = EcAlgorithm::Secp521r1,
        int $keyExpiry = 0,
        bool $signOnly = false,
        ?DateTimeInterface $time = null,
    ): self {
        if (empty($userIds) || empty($passphrase)) {
            throw new \InvalidArgumentException(
                "UserIds and passphrase are required for key generation.",
            );
        }
        $subkeyCurve = $curve;
        switch ($type) {
            case KeyType::Rsa:
                $keyAlgorithm = KeyAlgorithm::RsaEncryptSign;
                $subkeyAlgorithm = KeyAlgorithm::RsaEncryptSign;
                break;
            case KeyType::EcAlgorithm:
                if ($curve === EcAlgorithm::Ed25519 || $curve === EcAlgorithm::Curve25519) {
                    $keyAlgorithm = KeyAlgorithm::EdDsaLegacy;
                    $curve = EcAlgorithm::Ed25519;
                    $subkeyCurve = EcAlgorithm::Curve25519;
                } else {
                    $keyAlgorithm = KeyAlgorithm::EcDsa;
                }
                $subkeyAlgorithm = KeyAlgorithm::Ecdh;
                break;
            case KeyType::Curve25519:
                $keyAlgorithm = KeyAlgorithm::Ed25519;
                $subkeyAlgorithm = KeyAlgorithm::X25519;
                break;
            case KeyType::Curve448:
                $keyAlgorithm = KeyAlgorithm::Ed448;
                $subkeyAlgorithm = KeyAlgorithm::X448;
                break;
            case KeyType::MlDsa65Ed25519:
                $keyAlgorithm = KeyAlgorithm::MlDsa65Ed25519;
                $subkeyAlgorithm = KeyAlgorithm::MlKem768X25519;
                break;
            case KeyType::MlDsa87Ed448:
                $keyAlgorithm = KeyAlgorithm::MlDsa87Ed448;
                $subkeyAlgorithm = KeyAlgorithm::MlKem1024X448;
                break;
            case KeyType::SlhDsaShake128s:
                $keyAlgorithm = KeyAlgorithm::SlhDsaShake128s;
                $subkeyAlgorithm = KeyAlgorithm::MlKem768X25519;
                break;
            case KeyType::SlhDsaShake128f:
                $keyAlgorithm = KeyAlgorithm::SlhDsaShake128f;
                $subkeyAlgorithm = KeyAlgorithm::MlKem768X25519;
                break;
            case KeyType::SlhDsaShake256s:
                $keyAlgorithm = KeyAlgorithm::SlhDsaShake256s;
                $subkeyAlgorithm = KeyAlgorithm::MlKem1024X448;
                break;
            default:
                $keyAlgorithm = KeyAlgorithm::Ed25519;
                $subkeyAlgorithm = KeyAlgorithm::X25519;
                break;
        }

        $secretKey = SecretKey::generate(
            $keyAlgorithm,
            $rsaKeySize,
            $curve,
            $time,
        );

        $v6Key = $secretKey->getVersion() === 6;
        $aead =
            $v6Key && Config::aeadProtect() ? Config::getPreferredAead() : null;
        $secretKey = $secretKey->encrypt(
            $passphrase,
            Config::getPreferredSymmetric(),
            $aead,
        );

        $packets = [$secretKey];
        if ($v6Key) {
            // Wrap secret key with direct key signature
            $packets[] = Signature::createDirectKeySignature(
                $secretKey,
                $keyExpiry,
                $time,
            );
        }

        // Wrap user id with certificate signature
        $index = 0;
        foreach ($userIds as $userID) {
            $packet = new UserId($userID);
            $packets[] = $packet;
            $packets[] = Signature::createSelfCertificate(
                $secretKey,
                $packet,
                $index === 0,
                $keyExpiry,
                $time,
            );
            $index++;
        }

        if (!$signOnly) {
            $secretSubkey = SecretSubkey::generate(
                $subkeyAlgorithm,
                $rsaKeySize,
                $subkeyCurve,
                $time,
            )->encrypt($passphrase, Config::getPreferredSymmetric(), $aead);
            // Wrap secret subkey with binding signature
            $packets[] = $secretSubkey;
            $packets[] = Signature::createSubkeyBinding(
                $secretKey,
                $secretSubkey,
                $keyExpiry,
                false,
                $time,
            );
        }

        return new self(new PacketList($packets));
    }

    /**
     * {@inheritdoc}
     */
    public function armor(): string
    {
        return Armor::encode(
            ArmorType::PrivateKey,
            $this->getPacketList()->encode(),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function toPublic(): KeyInterface
    {
        $packets = [];
        foreach ($this->getPackets() as $packet) {
            if ($packet instanceof SecretKeyPacket) {
                $packets[] = $packet->getPublicKey();
            } else {
                $packets[] = $packet;
            }
        }
        return new PublicKey(new PacketList($packets));
    }

    /**
     * {@inheritdoc}
     */
    public function isEncrypted(): bool
    {
        if ($this->secretKeyPacket === null) {
            foreach ($this->secretSubkeyPackets() as $packet) {
                if ($packet->isEncrypted()) {
                    return true;
                }
            }
            return false;
        }
        return $this->secretKeyPacket->isEncrypted();
    }

    /**
     * {@inheritdoc}
     */
    public function isDecrypted(): bool
    {
        if ($this->secretKeyPacket === null) {
            foreach ($this->secretSubkeyPackets() as $packet) {
                if (!$packet->isDecrypted()) {
                    return false;
                }
            }
            return true;
        }
        return $this->secretKeyPacket->isDecrypted();
    }

    /**
     * {@inheritdoc}
     */
    public function aeadProtected(): bool
    {
        $packet =
            $this->secretKeyPacket ?? $this->secretSubkeyPackets()[0];
        return $packet->getAead() instanceof AeadAlgorithm;
    }

    /**
     * {@inheritdoc}
     */
    public function getSecretKeyPacket(): SecretKeyPacket
    {
        if ($this->secretKeyPacket === null) {
            throw new \RuntimeException(
                "The primary key holds no secret key material.",
            );
        }
        return $this->secretKeyPacket;
    }

    /**
     * Secret key packets of the subkeys.
     *
     * @return array<SecretKeyPacket>
     */
    private function secretSubkeyPackets(): array
    {
        return array_values(
            array_filter(
                array_map(
                    static fn($subkey) => $subkey->getKeyPacket(),
                    $this->getSubkeys(),
                ),
                static fn($packet) => $packet instanceof
                    SecretKeyPacket,
            ),
        );
    }

    /**
     * {@inheritdoc}
     *
     * A signing subkey is used only if its secret key material is
     * available and its primary key binding signature is present and
     * verifies; otherwise the primary key is used if it may sign.
     */
    public function getSigningKeyPacket(
        string $keyID = "",
        ?DateTimeInterface $time = null,
    ): KeyPacket {
        return $this->findSigningKeyPacket($keyID, $time, true);
    }

    /**
     * {@inheritdoc}
     */
    public function getDecryptionKeyPackets(
        string $keyID = "",
        ?DateTimeInterface $time = null,
    ): array {
        $subkeys = $this->getSubkeys();
        usort(
            $subkeys,
            static fn($a, $b) => (int) $b->getCreationTime()?->getTimestamp() -
                (int) $a->getCreationTime()?->getTimestamp(),
        );

        $keyPackets = [];
        foreach ($subkeys as $subkey) {
            if (empty($keyID) || hash_equals($keyID, $subkey->getKeyID())) {
                if (
                    !$subkey->isEncryptionKey() ||
                    $subkey->isRevoked(time: $time)
                ) {
                    continue;
                }
                $keyPackets[] = $subkey->getKeyPacket();
            }
        }

        if ($this->isEncryptionKey() && $this->secretKeyPacket !== null) {
            $keyPackets[] = $this->secretKeyPacket;
        }

        return $keyPackets;
    }

    /**
     * {@inheritdoc}
     */
    public function encrypt(
        #[\SensitiveParameter] string $passphrase,
        #[\SensitiveParameter] array $subkeyPassphrases = [],
        SymmetricAlgorithm $symmetric = SymmetricAlgorithm::Aes256,
    ): self {
        if (empty($passphrase)) {
            throw new \InvalidArgumentException(
                "Passphrase is required for key encryption.",
            );
        }
        if (!$this->isDecrypted()) {
            throw new \RuntimeException(
                "Private key must be decrypted before encrypting.",
            );
        }

        $aead = null;
        if ($this->getVersion() === 6 && Config::aeadProtect()) {
            $aead = Config::getPreferredAead();
        }
        $subkeyPackets = $this->getSubkeyPackets();
        foreach ($subkeyPackets as $key => $packet) {
            if ($packet instanceof SecretKeyPacket) {
                $subkeyPassphrase = $subkeyPassphrases[$key] ?? $passphrase;
                $subkeyPackets[$key] = $packet->encrypt(
                    $subkeyPassphrase,
                    $symmetric,
                    $aead,
                );
            }
        }

        return new self(
            new PacketList([
                $this->secretKeyPacket?->encrypt($passphrase, $symmetric, $aead) ??
                    $this->getKeyPacket(),
                ...$this->getRevocationSignatures(),
                ...$this->getDirectSignatures(),
                ...$this->getUserPackets(),
                ...$subkeyPackets,
            ]),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function decrypt(
        #[\SensitiveParameter] string $passphrase,
        #[\SensitiveParameter] array $subkeyPassphrases = [],
    ): self {
        if (empty($passphrase)) {
            throw new \InvalidArgumentException(
                "Passphrase is required for key decryption.",
            );
        }
        $subkeyPackets = $this->getSubkeyPackets();
        foreach ($subkeyPackets as $key => $packet) {
            if ($packet instanceof SecretKeyPacket) {
                $subkeyPassphrase = $subkeyPassphrases[$key] ?? $passphrase;
                $subkeyPackets[$key] = $packet->decrypt($subkeyPassphrase);
            }
        }

        return new self(
            new PacketList([
                $this->secretKeyPacket?->decrypt($passphrase) ??
                    $this->getKeyPacket(),
                ...$this->getRevocationSignatures(),
                ...$this->getDirectSignatures(),
                ...$this->getUserPackets(),
                ...$subkeyPackets,
            ]),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function addUsers(array $userIds): self
    {
        if (empty($userIds)) {
            throw new \InvalidArgumentException("User IDs are required.");
        }

        $userPackets = $this->getUserPackets();
        foreach ($userIds as $userID) {
            $packet = new UserId($userID);
            $userPackets = [
                ...[
                    $packet,
                    Signature::createSelfCertificate(
                        $this->getSecretKeyPacket(),
                        $packet,
                    ),
                ],
                ...$userPackets,
            ];
        }

        return new self(
            new PacketList([
                $this->getSecretKeyPacket(),
                ...$this->getRevocationSignatures(),
                ...$this->getDirectSignatures(),
                ...$userPackets,
                ...$this->getSubkeyPackets(),
            ]),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function addSubkey(
        #[\SensitiveParameter] string $passphrase,
        KeyAlgorithm $keyAlgorithm = KeyAlgorithm::RsaEncryptSign,
        RsaKeySize $rsaKeySize = RsaKeySize::Normal,
        EcAlgorithm $curve = EcAlgorithm::Secp521r1,
        int $keyExpiry = 0,
        bool $forSigning = false,
        ?DateTimeInterface $time = null,
    ): self {
        if (empty($passphrase)) {
            throw new \InvalidArgumentException(
                "Passphrase is required for key generation.",
            );
        }

        $aead = null;
        if ($this->getVersion() === 6 && Config::aeadProtect()) {
            $aead = Config::getPreferredAead();
        }

        $secretSubkey = SecretSubkey::generate(
            $keyAlgorithm,
            $rsaKeySize,
            $curve,
            $time,
        )->encrypt($passphrase, Config::getPreferredSymmetric(), $aead);
        $subkeyPackets = [
            ...[
                $secretSubkey,
                Signature::createSubkeyBinding(
                    $this->getSecretKeyPacket(),
                    $secretSubkey,
                    $keyExpiry,
                    $forSigning,
                    $time,
                ),
            ],
            ...$this->getSubkeyPackets(),
        ];

        return new self(
            new PacketList([
                $this->getSecretKeyPacket(),
                ...$this->getRevocationSignatures(),
                ...$this->getDirectSignatures(),
                ...$this->getUserPackets(),
                ...$subkeyPackets,
            ]),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function certifyKey(
        KeyInterface $key,
        ?DateTimeInterface $time = null,
    ): KeyInterface {
        return $key->certifyBy($this, $time);
    }

    /**
     * {@inheritdoc}
     */
    public function revokeKey(
        KeyInterface $key,
        string $revocationReason = "",
        ?RevocationReasonTag $reasonTag = null,
        ?DateTimeInterface $time = null,
    ): KeyInterface {
        return $key->revokeBy($this, $revocationReason, $reasonTag, $time);
    }

    /**
     * {@inheritdoc}
     */
    public function revokeUser(
        string $userID,
        string $revocationReason = "",
        ?RevocationReasonTag $reasonTag = null,
        ?DateTimeInterface $time = null,
    ): self {
        $users = $this->getUsers();
        foreach ($users as $key => $user) {
            if (hash_equals($user->getUserId(), $userID)) {
                $users[$key] = $user->revokeBy(
                    $this,
                    $revocationReason,
                    $reasonTag,
                    $time,
                );
            }
        }

        $userPackets = [];
        foreach ($users as $user) {
            $userPackets = [
                ...$userPackets,
                ...$user->getPacketList()->getPackets(),
            ];
        }

        return new self(
            new PacketList([
                $this->getSecretKeyPacket(),
                ...$this->getRevocationSignatures(),
                ...$this->getDirectSignatures(),
                ...$userPackets,
                ...$this->getSubkeyPackets(),
            ]),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function revokeSubkey(
        string $keyID,
        string $revocationReason = "",
        ?RevocationReasonTag $reasonTag = null,
        ?DateTimeInterface $time = null,
    ): self {
        $subkeys = $this->getSubkeys();
        foreach ($subkeys as $key => $subkey) {
            if (hash_equals($subkey->getKeyID(), $keyID)) {
                $subkeys[$key] = $subkey->revokeBy(
                    $this,
                    $revocationReason,
                    $reasonTag,
                    $time,
                );
            }
        }
        $subkeyPackets = [];
        foreach ($subkeys as $subkey) {
            $subkeyPackets = [
                ...$subkeyPackets,
                ...$subkey->getPacketList()->getPackets(),
            ];
        }

        return new self(
            new PacketList([
                $this->getSecretKeyPacket(),
                ...$this->getRevocationSignatures(),
                ...$this->getDirectSignatures(),
                ...$this->getUserPackets(),
                ...$subkeyPackets,
            ]),
        );
    }
}
