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
use OpenPGP\Contracts\Key\KeyInterface;
use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Contracts\Packet\KeyPacketInterface;
use OpenPGP\Contracts\Packet\PacketListInterface;
use OpenPGP\Contracts\Packet\SecretKeyPacketInterface;
use OpenPGP\Contracts\Packet\SubkeyPacketInterface;
use OpenPGP\Contracts\Packet\UserIdPacketInterface;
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
     * @var SecretKeyPacketInterface|null
     */
    private readonly ?SecretKeyPacketInterface $secretKeyPacketInterface;

    /**
     * Constructor
     *
     * @param PacketListInterface $packetList
     * @return self
     */
    public function __construct(PacketListInterface $packetList)
    {
        parent::__construct($packetList);
        if ($this->getKeyPacketInterface() instanceof SecretKeyPacketInterface) {
            $this->secretKeyPacketInterface = $this->getKeyPacketInterface();
        } elseif ($this->secretSubkeyPacketInterfaces() !== []) {
            $this->secretKeyPacketInterface = null;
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
     * A version 6 key may be generated without User IDs (RFC 9580, section 10.1.1).
     *
     * @param array<string> $userIds
     * @param string $passphrase
     * @param KeyType $type
     * @param RsaKeySize $rsaKeySize
     * @param EcAlgorithm $ecAlgorithm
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
        EcAlgorithm $ecAlgorithm = EcAlgorithm::Secp521r1,
        int $keyExpiry = 0,
        bool $signOnly = false,
        ?DateTimeInterface $time = null,
    ): self {
        if (empty($passphrase)) {
            throw new \InvalidArgumentException(
                "Passphrase is required for key generation.",
            );
        }
        $subkeyEcAlgorithm = $ecAlgorithm;
        switch ($type) {
            case KeyType::Rsa:
                $keyAlgorithm = KeyAlgorithm::RsaEncryptSign;
                $subkeyAlgorithm = KeyAlgorithm::RsaEncryptSign;
                break;
            case KeyType::EcAlgorithm:
                if ($ecAlgorithm === EcAlgorithm::Ed25519 || $ecAlgorithm === EcAlgorithm::Curve25519) {
                    $keyAlgorithm = KeyAlgorithm::EdDsaLegacy;
                    $ecAlgorithm = EcAlgorithm::Ed25519;
                    $subkeyEcAlgorithm = EcAlgorithm::Curve25519;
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
        // RFC 9580, section 10.1.1: a version 6 key may have no User ID,
        // its Direct Key signature carries the key metadata.
        // A version 4 key needs a User ID self-signature for that.
        if (
            empty($userIds) &&
            $keyAlgorithm->keyVersion() === KeyVersion::V4->value
        ) {
            throw new \InvalidArgumentException(
                "UserIds are required for version 4 key generation.",
            );
        }

        $generator = new KeyGenerator();
        $generator->withPassphrase($passphrase)
            ->withKeyAlgorithm($keyAlgorithm)
            ->withRsaKeySize($rsaKeySize)
            ->withEcAlgorithm($ecAlgorithm)
            ->withKeyExpiry($keyExpiry);
        foreach ($userIds as $userId) {
            $generator->addUserId($userId);
        }
        $generator->withSubkeyKeyAlgorithm($subkeyAlgorithm)
            ->withSubkeyRsaKeySize($rsaKeySize)
            ->withSubkeyEcAlgorithm($subkeyEcAlgorithm);
        return $generator->generate($signOnly, $time);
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
            if ($packet instanceof SecretKeyPacketInterface) {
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
        if ($this->secretKeyPacketInterface === null) {
            foreach ($this->secretSubkeyPacketInterfaces() as $packet) {
                if ($packet->isEncrypted()) {
                    return true;
                }
            }
            return false;
        }
        return $this->secretKeyPacketInterface->isEncrypted();
    }

    /**
     * {@inheritdoc}
     */
    public function isDecrypted(): bool
    {
        if ($this->secretKeyPacketInterface === null) {
            foreach ($this->secretSubkeyPacketInterfaces() as $packet) {
                if (!$packet->isDecrypted()) {
                    return false;
                }
            }
            return true;
        }
        return $this->secretKeyPacketInterface->isDecrypted();
    }

    /**
     * {@inheritdoc}
     */
    public function aeadProtected(): bool
    {
        $packet =
            $this->secretKeyPacketInterface ?? $this->secretSubkeyPacketInterfaces()[0];
        return $packet->getAead() instanceof AeadAlgorithm;
    }

    /**
     * {@inheritdoc}
     */
    public function getSecretKeyPacketInterface(): SecretKeyPacketInterface
    {
        if ($this->secretKeyPacketInterface === null) {
            throw new \RuntimeException(
                "The primary key holds no secret key material.",
            );
        }
        return $this->secretKeyPacketInterface;
    }

    /**
     * Secret key packets of the subkeys.
     *
     * @return array<SecretKeyPacketInterface>
     */
    private function secretSubkeyPacketInterfaces(): array
    {
        return array_values(
            array_filter(
                array_map(
                    static fn($subkey) => $subkey->getKeyPacketInterface(),
                    $this->getSubkeys(),
                ),
                static fn($packet) => $packet instanceof
                    SecretKeyPacketInterface,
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
    public function getSigningKeyPacketInterface(
        string $keyId = "",
        ?DateTimeInterface $time = null,
    ): KeyPacketInterface {
        return $this->findSigningKeyPacketInterface($keyId, $time, true);
    }

    /**
     * {@inheritdoc}
     */
    public function getDecryptionKeyPacketInterfaces(
        string $keyId = "",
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
            if (empty($keyId) || hash_equals($keyId, $subkey->getKeyId())) {
                if (
                    !$subkey->isEncryptionKey() ||
                    $subkey->isRevoked(time: $time)
                ) {
                    continue;
                }
                $keyPackets[] = $subkey->getKeyPacketInterface();
            }
        }

        if ($this->isEncryptionKey() && $this->secretKeyPacketInterface !== null) {
            $keyPackets[] = $this->secretKeyPacketInterface;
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
        $subkeyPackets = $this->getSubkeyPacketInterfaces();
        foreach ($subkeyPackets as $key => $packet) {
            if ($packet instanceof SecretKeyPacketInterface) {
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
                $this->secretKeyPacketInterface?->encrypt($passphrase, $symmetric, $aead) ??
                    $this->getKeyPacketInterface(),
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
        $subkeyPackets = $this->getSubkeyPacketInterfaces();
        foreach ($subkeyPackets as $key => $packet) {
            if ($packet instanceof SecretKeyPacketInterface) {
                $subkeyPassphrase = $subkeyPassphrases[$key] ?? $passphrase;
                $subkeyPackets[$key] = $packet->decrypt($subkeyPassphrase);
            }
        }

        return new self(
            new PacketList([
                $this->secretKeyPacketInterface?->decrypt($passphrase) ??
                    $this->getKeyPacketInterface(),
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
            throw new \InvalidArgumentException("User Ids are required.");
        }

        $userPackets = $this->getUserPackets();
        foreach ($userIds as $userId) {
            $packet = new UserId($userId);
            $userPackets = [
                ...[
                    $packet,
                    Signature::createSelfCertificate(
                        $this->getSecretKeyPacketInterface(),
                        $packet,
                    ),
                ],
                ...$userPackets,
            ];
        }

        return new self(
            new PacketList([
                $this->getSecretKeyPacketInterface(),
                ...$this->getRevocationSignatures(),
                ...$this->getDirectSignatures(),
                ...$userPackets,
                ...$this->getSubkeyPacketInterfaces(),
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
                    $this->getSecretKeyPacketInterface(),
                    $secretSubkey,
                    $keyExpiry,
                    $forSigning,
                    $time,
                ),
            ],
            ...$this->getSubkeyPacketInterfaces(),
        ];

        return new self(
            new PacketList([
                $this->getSecretKeyPacketInterface(),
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
        string $userId,
        string $revocationReason = "",
        ?RevocationReasonTag $reasonTag = null,
        ?DateTimeInterface $time = null,
    ): self {
        $users = $this->getUsers();
        foreach ($users as $key => $user) {
            if (hash_equals($user->getUserId(), $userId)) {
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
                $this->getSecretKeyPacketInterface(),
                ...$this->getRevocationSignatures(),
                ...$this->getDirectSignatures(),
                ...$userPackets,
                ...$this->getSubkeyPacketInterfaces(),
            ]),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function revokeSubkey(
        string $keyId,
        string $revocationReason = "",
        ?RevocationReasonTag $reasonTag = null,
        ?DateTimeInterface $time = null,
    ): self {
        $subkeys = $this->getSubkeys();
        foreach ($subkeys as $key => $subkey) {
            if (hash_equals($subkey->getKeyId(), $keyId)) {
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
                $this->getSecretKeyPacketInterface(),
                ...$this->getRevocationSignatures(),
                ...$this->getDirectSignatures(),
                ...$this->getUserPackets(),
                ...$subkeyPackets,
            ]),
        );
    }
}
