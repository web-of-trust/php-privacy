<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Key;

use DateTimeInterface;
use OpenPGP\Common\Config;
use OpenPGP\Contracts\Key\KeyInterface;
use OpenPGP\Contracts\Key\UserInterface;
use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Contracts\KeyMaterial\SigningKeyMaterialInterface;
use OpenPGP\Contracts\Packet\KeyPacketInterface;
use OpenPGP\Contracts\Packet\PacketListInterface;
use OpenPGP\Contracts\Packet\SecretKeyPacketInterface;
use OpenPGP\Contracts\Packet\SignaturePacketInterface;
use OpenPGP\Enum\AeadAlgorithm;
use OpenPGP\Enum\EncryptionKeySelection;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Enum\PacketTag;
use OpenPGP\Enum\RevocationReasonTag;
use OpenPGP\Enum\SignatureType;
use OpenPGP\Enum\SymmetricAlgorithm;
use OpenPGP\Packet\PacketList;
use OpenPGP\Packet\Padding;
use OpenPGP\Packet\Signature;
use OpenPGP\Packet\Signature\EmbeddedSignature;
use OpenPGP\Packet\Signature\Features;
use OpenPGP\Packet\Signature\KeyExpirationTime;
use OpenPGP\Packet\Signature\KeyFlags;
use OpenPGP\Packet\Signature\PreferredAeadCiphers;

/**
 * Abstract OpenPGP key class
 *
 * @package  OpenPGP
 * @category Key
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
abstract class AbstractKey implements KeyInterface
{
    /**
     * Key packet
     *
     * @var KeyPacketInterface
     */
    private readonly KeyPacketInterface $keyPacket;

    /**
     * Revocation signature packets
     *
     * @var array
     */
    private readonly array $revocationSignatures;

    /**
     * Direct signature packets
     *
     * @var array
     */
    private readonly array $directSignatures;

    /**
     * Users of the key
     *
     * @var array
     */
    private readonly array $users;

    /**
     * Subkeys of the key
     *
     * @var array
     */
    private readonly array $subkeys;

    /**
     * Constructor
     *
     * @param PacketListInterface $packetList
     * @return self
     */
    protected function __construct(PacketListInterface $packetList)
    {
        [
            $keyPacket,
            $revocationSignatures,
            $directSignatures,
            $users,
            $subkeys,
        ] = self::keyStructure($packetList);

        $this->keyPacket = $keyPacket;
        $this->revocationSignatures = $revocationSignatures;
        $this->directSignatures = $directSignatures;

        $this->users = array_map(
            fn($user) => new User(
                $this,
                $user["userIDPacket"],
                $user["revocationSignatures"],
                $user["selfCertifications"],
                $user["otherCertifications"],
                $user["expiredSelfCertifications"] ?? [],
            ),
            $users,
        );

        $this->subkeys = array_map(
            fn($subkey) => new Subkey(
                $this,
                $subkey["keyPacket"],
                $subkey["revocationSignatures"],
                $subkey["bindingSignatures"],
            ),
            $subkeys,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getPacketList(): PacketListInterface
    {
        $packets = [
            $this->keyPacket,
            ...$this->revocationSignatures,
            ...$this->directSignatures,
            ...$this->getUserPackets(),
            ...$this->getSubkeyPackets(),
        ];
        if ($this->getVersion() === 6) {
            $packets[] = Padding::createPadding(
                random_int(Padding::PADDING_MIN, Padding::PADDING_MAX),
            );
        }

        return new PacketList($packets);
    }

    /**
     * {@inheritdoc}
     */
    public function getPackets(): array
    {
        return $this->getPacketList()->getPackets();
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyPacket(): KeyPacketInterface
    {
        return $this->keyPacket;
    }

    /**
     * {@inheritdoc}
     */
    public function __toString(): string
    {
        return $this->armor();
    }

    /**
     * {@inheritdoc}
     */
    public function getRevocationSignatures(): array
    {
        return $this->revocationSignatures;
    }

    /**
     * {@inheritdoc}
     */
    public function getDirectSignatures(): array
    {
        return $this->directSignatures;
    }

    /**
     * {@inheritdoc}
     */
    public function getLatestDirectSignature(): ?SignaturePacketInterface
    {
        if (!empty($this->directSignatures)) {
            $signatures = $this->directSignatures;
            usort($signatures, static function ($a, $b) {
                $aTime = $a->getCreationTime() ?? new \DateTime();
                $bTime = $b->getCreationTime() ?? new \DateTime();
                return $aTime->getTimestamp() - $bTime->getTimestamp();
            });
            return array_pop($signatures);
        }
        return null;
    }

    /**
     * {@inheritdoc}
     */
    public function getUsers(): array
    {
        return $this->users;
    }

    /**
     * {@inheritdoc}
     */
    public function getSubkeys(): array
    {
        return $this->subkeys;
    }

    /**
     * {@inheritdoc}
     */
    public function getSigningKeyPacketInterface(
        string $keyID = "",
        ?DateTimeInterface $time = null,
    ): KeyPacketInterface {
        return $this->findSigningKeyPacketInterface($keyID, $time, false);
    }

    /**
     * Find the key packet to sign with or to verify a signature with.
     * For signing, a subkey is used only if its secret key material is
     * available and its primary key binding signature is present and
     * verifies; any other subkey is passed over, as an expired one is.
     *
     * @param string $keyID
     * @param DateTimeInterface $time
     * @param bool $forSigning
     * @return KeyPacketInterface
     */
    protected function findSigningKeyPacketInterface(
        string $keyID,
        ?DateTimeInterface $time,
        bool $forSigning,
    ): KeyPacketInterface {
        $subkeys = $this->subkeys;
        usort(
            $subkeys,
            static fn($a, $b) => (int) $b->getCreationTime()?->getTimestamp() -
                (int) $a->getCreationTime()?->getTimestamp(),
        );
        foreach ($subkeys as $subkey) {
            if (empty($keyID) || hash_equals($keyID, $subkey->getKeyID())) {
                if (
                    !$subkey->isSigningKey() ||
                    $subkey->isRevoked(time: $time) ||
                    self::isExpiredAt($subkey->getExpirationTime(), $time) ||
                    ($forSigning && !self::canSign($subkey->getKeyPacket()))
                ) {
                    continue;
                }
                $binding = $subkey->getLatestBindingSignature();
                // A binding signature may carry more than one embedded
                // signature; one primary key binding signature by the
                // subkey is enough.
                $embeddedSignatures = $binding instanceof Signature
                    ? $binding->getEmbeddedSignatures()
                    : array_filter([$binding?->getEmbeddedSignature()]);
                if (empty($embeddedSignatures)) {
                    if ($forSigning) {
                        continue;
                    }
                    throw new \RuntimeException("Missing embedded signature.");
                }
                // The signature is verified with the public part of the
                // subkey, also when it is read from a secret key.
                $verifyKey = $subkey->getKeyPacket();
                if ($verifyKey instanceof SecretKeyPacketInterface) {
                    $verifyKey = $verifyKey->getPublicKey();
                }
                foreach ($embeddedSignatures as $signature) {
                    if (!($signature instanceof EmbeddedSignature)) {
                        continue;
                    }
                    // verify embedded signature, which must be a primary key binding signature
                    $embedded = $signature->getSignature();
                    try {
                        if (
                            $embedded->getSignatureType() ===
                                SignatureType::KeyBinding &&
                            $embedded->verify(
                                $verifyKey,
                                implode([
                                    $this->getKeyPacket()->getSignBytes(),
                                    $subkey->getKeyPacket()->getSignBytes(),
                                ]),
                                $time,
                            )
                        ) {
                            return $subkey->getKeyPacket();
                        }
                    } catch (\Throwable) {
                        // Not a valid primary key binding signature; try the next.
                    }
                }
            }
        }

        if (
            !$this->isSigningKey() ||
            (!empty($keyID) && !hash_equals($keyID, $this->getKeyID())) ||
            // A secret key whose primary key is public signs with a subkey only.
            ($forSigning && !$this->keyPacket instanceof SecretKeyPacketInterface)
        ) {
            throw new \RuntimeException(
                "Could not find valid signing key packet.",
            );
        }

        return $this->keyPacket;
    }

    /**
     * Whether the key packet holds secret key material to sign with.
     *
     * @param KeyPacketInterface $keyPacket
     * @return bool
     */
    private static function canSign(KeyPacketInterface $keyPacket): bool
    {
        return $keyPacket instanceof SecretKeyPacketInterface &&
            $keyPacket->getKeyMaterial() instanceof
                SigningKeyMaterialInterface;
    }

    /**
     * {@inheritdoc}
     */
    public function getEncryptionKeyPacketInterface(
        string $keyID = "",
        ?DateTimeInterface $time = null,
    ): KeyPacketInterface {
        $subkeys = $this->subkeys;
        usort(
            $subkeys,
            static fn($a, $b) => (int) $b->getCreationTime()?->getTimestamp() -
                (int) $a->getCreationTime()?->getTimestamp(),
        );
        foreach ($subkeys as $subkey) {
            if (empty($keyID) || hash_equals($keyID, $subkey->getKeyID())) {
                if (
                    !$subkey->isEncryptionKey() ||
                    $subkey->isRevoked(time: $time) ||
                    self::isExpiredAt($subkey->getExpirationTime(), $time)
                ) {
                    continue;
                }
                return $subkey->getKeyPacket();
            }
        }

        if (
            !$this->isEncryptionKey() ||
            (!empty($keyID) && !hash_equals($keyID, $this->getKeyID()))
        ) {
            throw new \RuntimeException(
                "Could not find valid encryption key packet.",
            );
        }

        return $this->keyPacket;
    }

    /**
     * Get the encryption key packets to encrypt to, as chosen by
     * Config::getEncryptionKeySelection().
     *
     * @param DateTimeInterface $time
     * @return array<KeyPacketInterface>
     */
    public function getEncryptionKeyPacketInterfaces(
        ?DateTimeInterface $time = null,
    ): array {
        $selection = Config::getEncryptionKeySelection();
        if ($selection === EncryptionKeySelection::Newest) {
            return [$this->getEncryptionKeyPacketInterface(time: $time)];
        }

        $subkeys = $this->subkeys;
        usort(
            $subkeys,
            static fn($a, $b) => (int) $b->getCreationTime()?->getTimestamp() -
                (int) $a->getCreationTime()?->getTimestamp(),
        );
        $packets = [];
        foreach ($subkeys as $subkey) {
            if (
                !$subkey->isEncryptionKey() ||
                $subkey->isRevoked(time: $time) ||
                self::isExpiredAt($subkey->getExpirationTime(), $time)
            ) {
                continue;
            }
            $packet = $subkey->getKeyPacket();
            if ($selection === EncryptionKeySelection::PostQuantum) {
                if ($packet->getKeyAlgorithm()->isPostQuantum()) {
                    return [$packet];
                }
                continue;
            }
            $packets[] = $packet;
        }

        if ($selection === EncryptionKeySelection::PostQuantum) {
            throw new \RuntimeException(
                "Could not find valid post-quantum encryption key packet.",
            );
        }
        if (empty($packets)) {
            return [$this->getEncryptionKeyPacketInterface(time: $time)];
        }
        return $packets;
    }

    /**
     * {@inheritdoc}
     */
    public function getExpirationTime(): ?DateTimeInterface
    {
        $expirationTime = self::getKeyExpiration(
            $this->directSignatures,
            $this->getCreationTime(),
        );
        if (empty($expirationTime)) {
            $selfCertifications = [];
            foreach ($this->users as $user) {
                $selfCertifications = [
                    ...$selfCertifications,
                    ...$user->getSelfCertifications(),
                ];
            }
            if (!empty($selfCertifications)) {
                $expirationTime = self::getKeyExpiration(
                    $selfCertifications,
                    $this->getCreationTime(),
                );
            }
        }
        return $expirationTime;
    }

    /**
     * {@inheritdoc}
     */
    public function getVersion(): int
    {
        return $this->keyPacket->getVersion();
    }

    /**
     * {@inheritdoc}
     */
    public function getCreationTime(): ?DateTimeInterface
    {
        return $this->keyPacket->getCreationTime();
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyAlgorithm(): KeyAlgorithm
    {
        return $this->keyPacket->getKeyAlgorithm();
    }

    /**
     * {@inheritdoc}
     */
    public function getFingerprint(bool $toHex = false): string
    {
        return $this->keyPacket->getFingerprint($toHex);
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyID(bool $toHex = false): string
    {
        return $this->keyPacket->getKeyID($toHex);
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyStrength(): int
    {
        return $this->keyPacket->getKeyStrength();
    }

    /**
     * {@inheritdoc}
     */
    public function isPrivate(): bool
    {
        return $this->keyPacket->getTag() === PacketTag::SecretKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getPreferredSymmetrics(): array
    {
        $preferred = $this->getLatestDirectSignature()?->getPreferredSymmetricAlgorithms();
        if (empty($preferred)) {
            $user = $this->getPrimaryUser();
            $preferred = $user
                ?->getLatestSelfCertification()
                ?->getPreferredSymmetricAlgorithms();
        }
        return $preferred?->getPreferences() ?? [];
    }

    /**
     * {@inheritdoc}
     */
    public function getPreferredAeads(SymmetricAlgorithm $symmetric): array
    {
        return array_values(
            array_map(
                static fn(array $pair) => $pair[1],
                array_filter(
                    $this->getPreferredAeadCiphers(),
                    static fn(array $pair) => $pair[0] === $symmetric,
                ),
            ),
        );
    }

    /**
     * Get the preferred pairs of symmetric and AEAD algorithm
     * (RFC 9580, section 5.2.3.15), from the direct key signature or else
     * the self-signature of the primary user.
     *
     * @return array
     */
    public function getPreferredAeadCiphers(): array
    {
        $preferred =
            $this->getLatestDirectSignature()?->getPreferredAeadCiphers() ??
            $this->getPrimaryUser()
                ?->getLatestSelfCertification()
                ?->getPreferredAeadCiphers();
        if (!($preferred instanceof PreferredAeadCiphers)) {
            return [];
        }
        // RFC 9580, section 5.2.3.15: AES-128 with OCB is implicitly
        // listed at the end if it is not found in the subpacket.
        $ciphers = $preferred->getPreferredCiphers();
        $mandatory = [SymmetricAlgorithm::Aes128, AeadAlgorithm::Ocb];
        if (!in_array($mandatory, $ciphers, true)) {
            $ciphers[] = $mandatory;
        }
        return $ciphers;
    }

    /**
     * {@inheritdoc}
     */
    public function aeadSupported(): bool
    {
        $features = $this->getLatestDirectSignature()?->getFeatures();
        if (empty($features)) {
            $user = $this->getPrimaryUser();
            $features = $user?->getLatestSelfCertification()?->getFeatures();
        }
        return $features instanceof Features
            ? $features->supportV2SEIPD()
            : false;
    }

    /**
     * {@inheritdoc}
     */
    public function isRevoked(
        ?KeyInterface $verifyKey = null,
        ?SignaturePacketInterface $certificate = null,
        ?DateTimeInterface $time = null,
    ): bool {
        if (!empty($this->revocationSignatures)) {
            $keyID = $certificate?->getIssuerKeyID();
            $keyPacket =
                $verifyKey?->toPublic()->getKeyPacket() ??
                $this->toPublic()->getKeyPacket();
            foreach ($this->revocationSignatures as $signature) {
                if (
                    empty($keyID) ||
                    hash_equals($keyID, $signature->getIssuerKeyID())
                ) {
                    try {
                        if (
                            $signature->verify(
                                $keyPacket,
                                $this->keyPacket->getSignBytes(),
                                $time,
                            )
                        ) {
                            return true;
                        }
                    } catch (\Throwable) {
                        // Not a valid revocation by this key (RFC 9580, section 10.1.5).
                    }
                }
            }
            return false;
        }
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function isCertified(
        ?KeyInterface $verifyKey = null,
        ?SignaturePacketInterface $certificate = null,
        ?DateTimeInterface $time = null,
    ): bool {
        $primaryUser = $this->getPrimaryUser();
        if ($primaryUser instanceof UserInterface) {
            return $primaryUser->isCertified($verifyKey, $certificate, $time);
        }
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function verify(
        string $userID = "",
        ?DateTimeInterface $time = null,
    ): bool {
        foreach ($this->directSignatures as $signature) {
            if (
                $signature->verify(
                    $this->toPublic()->getKeyPacket(),
                    $this->keyPacket->getSignBytes(),
                    $time,
                )
            ) {
                return true;
            }
        }
        foreach ($this->users as $user) {
            if (empty($userID) || hash_equals($user->getUserID(), $userID)) {
                if ($user->verify($time)) {
                    return true;
                }
            }
        }
        $expirationTime = $this->getExpirationTime();
        if (
            $expirationTime instanceof DateTimeInterface &&
            $expirationTime->getTimestamp() < time()
        ) {
            throw new \RuntimeException("Primary key is expired.");
        }
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function getPrimaryUser(
        ?DateTimeInterface $time = null,
    ): ?UserInterface {
        $users = array_filter(
            $this->getSortedPrimaryUsers(),
            static fn($user) => !$user->isRevoked(time: $time),
        );
        return array_pop($users);
    }

    /**
     * {@inheritdoc}
     */
    public function certifyBy(
        PrivateKeyInterface $signKey,
        ?DateTimeInterface $time = null,
    ): self {
        $users = [];
        $certifedUserID = "";
        $primaryUser = $this->getPrimaryUser();
        if ($primaryUser instanceof UserInterface) {
            $certifedUser = $primaryUser->certifyBy($signKey, $time);
            $certifedUserID = $certifedUser->getUserID();
            $users[] = $certifedUser;
        }
        foreach ($this->getUsers() as $user) {
            if (!hash_equals($user->getUserID(), $certifedUserID)) {
                $users[] = $user;
            }
        }

        $userPackets = [];
        foreach ($users as $user) {
            $userPackets = [
                ...$userPackets,
                ...$user->getPacketList()->getPackets(),
            ];
        }

        return new static(
            new PacketList([
                $this->getKeyPacket(),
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
    public function revokeBy(
        PrivateKeyInterface $signKey,
        string $revocationReason = "",
        ?RevocationReasonTag $reasonTag = null,
        ?DateTimeInterface $time = null,
    ): self {
        return new static(
            new PacketList([
                $this->getKeyPacket(),
                ...[
                    Signature::createKeyRevocation(
                        $signKey->getSecretKeyPacketInterface(),
                        $this->getKeyPacket(),
                        $revocationReason,
                        $reasonTag,
                        $time,
                    ),
                    ...$this->getRevocationSignatures(),
                ],
                ...$this->getDirectSignatures(),
                ...$this->getUserPackets(),
                ...$this->getSubkeyPackets(),
            ]),
        );
    }

    /**
     * Whether an expiration time lies before the given time (now by default).
     *
     * @param DateTimeInterface $expirationTime
     * @param DateTimeInterface $time
     * @return bool
     */
    public static function isExpiredAt(
        ?DateTimeInterface $expirationTime,
        ?DateTimeInterface $time = null,
    ): bool {
        return $expirationTime instanceof DateTimeInterface &&
            $expirationTime->getTimestamp() <
                ($time ?? new \DateTime())->getTimestamp();
    }

    /**
     * Get key expiration from signatures.
     *
     * The key expiration time is the number of seconds after the key
     * creation time (RFC 9580, section 5.2.3.13). Without a key creation
     * time the creation time of the signature is used.
     *
     * @param array $signatures
     * @param DateTimeInterface $keyCreationTime
     * @return DateTimeInterface
     */
    public static function getKeyExpiration(
        array $signatures,
        ?DateTimeInterface $keyCreationTime = null,
    ): ?DateTimeInterface {
        usort($signatures, static function ($a, $b) {
            $aTime = $a->getCreationTime() ?? new \DateTime();
            $bTime = $b->getCreationTime() ?? new \DateTime();
            return $bTime->getTimestamp() - $aTime->getTimestamp();
        });
        foreach ($signatures as $signature) {
            $keyExpirationTime = $signature->getKeyExpirationTime();
            if (
                $keyExpirationTime instanceof KeyExpirationTime &&
                $keyExpirationTime->getExpirationTime() > 0
            ) {
                $expirationTime = $keyExpirationTime->getExpirationTime();
                $creationTime =
                    $keyCreationTime ??
                    $signature->getCreationTime() ??
                    new \DateTime();
                $keyExpiry = (new \DateTime())->setTimestamp(
                    $creationTime->getTimestamp() + $expirationTime,
                );
                $signatureExpiry = $signature->getExpirationTime();
                if (empty($signatureExpiry)) {
                    return $keyExpiry;
                } else {
                    return $keyExpiry < $signatureExpiry
                        ? $keyExpiry
                        : $signatureExpiry;
                }
            } else {
                return $signature->getExpirationTime();
            }
        }
        return null;
    }

    /**
     * {@inheritdoc}
     */
    abstract public function toPublic(): KeyInterface;

    /**
     * {@inheritdoc}
     */
    abstract public function armor(): string;

    /**
     * Get user packets
     *
     * @return array
     */
    protected function getUserPackets(): array
    {
        $packets = [];
        foreach ($this->users as $user) {
            $packets = [...$packets, ...$user->getPacketList()->getPackets()];
        }
        return $packets;
    }

    /**
     * Get subkey packets
     *
     * @return array
     */
    protected function getSubkeyPackets(): array
    {
        $packets = [];
        foreach ($this->subkeys as $subkey) {
            $packets = [...$packets, ...$subkey->getPacketList()->getPackets()];
        }
        return $packets;
    }

    /**
     * Return the key is signing or verification key
     *
     * @return bool
     */
    protected function isSigningKey(): bool
    {
        if (!$this->keyPacket->isSigningKey()) {
            return false;
        }
        $keyFlags = $this->getLatestDirectSignature()?->getKeyFlags();
        if (empty($keyFlags)) {
            $users = $this->getSortedPrimaryUsers();
            $user = array_pop($users);
            $keyFlags = $user?->getLatestSelfCertification()?->getKeyFlags();
        }
        if ($keyFlags instanceof KeyFlags && !$keyFlags->isSignData()) {
            return false;
        }
        return true;
    }

    /**
     * Return the key is encryption or decryption key
     *
     * @return bool
     */
    protected function isEncryptionKey(): bool
    {
        if (!$this->keyPacket->isEncryptionKey()) {
            return false;
        }
        $keyFlags = $this->getLatestDirectSignature()?->getKeyFlags();
        if (empty($keyFlags)) {
            $users = $this->getSortedPrimaryUsers();
            $user = array_pop($users);
            $keyFlags = $user?->getLatestSelfCertification()?->getKeyFlags();
        }
        if (
            $keyFlags instanceof KeyFlags &&
            !(
                $keyFlags->isEncryptCommunication() ||
                $keyFlags->isEncryptStorage()
            )
        ) {
            return false;
        }
        return true;
    }

    /**
     * Get sorted primary users.
     *
     * @return array
     */
    protected function getSortedPrimaryUsers(): array
    {
        $users = $this->users;
        usort($users, static function ($a, $b) {
            $aPrimary = (int) $a->isPrimary();
            $bPrimary = (int) $b->isPrimary();
            if ($aPrimary === $bPrimary) {
                $aTime =
                    $a->getLatestSelfCertification()?->getCreationTime() ??
                    new \DateTime();
                $bTime =
                    $b->getLatestSelfCertification()?->getCreationTime() ??
                    new \DateTime();
                return $aTime->getTimestamp() - $bTime->getTimestamp();
            } else {
                return $aPrimary - $bPrimary;
            }
        });
        return $users;
    }

    /**
     * Build key structure from packet list.
     *
     * @param PacketListInterface $packetList
     * @return array
     */
    private static function keyStructure(PacketListInterface $packetList): array
    {
        $revocationSignatures = $directSignatures = $users = $subkeys = [];
        $keyPacket = $primaryKeyID = null;

        foreach ($packetList->getPackets() as $packet) {
            switch ($packet->getTag()) {
                case PacketTag::PublicKey:
                case PacketTag::SecretKey:
                    if (!empty($keyPacket)) {
                        throw new \RuntimeException(
                            "Key block contains multiple keys.",
                        );
                    }
                    $keyPacket = $packet;
                    $primaryKeyID = $packet->getKeyID();
                    break;
                case PacketTag::PublicSubkey:
                case PacketTag::SecretSubkey:
                    $subkeys[] = [
                        "keyPacket" => $packet,
                        "revocationSignatures" => [],
                        "bindingSignatures" => [],
                    ];
                    break;
                case PacketTag::UserID:
                case PacketTag::UserAttribute:
                    $users[] = [
                        "userIDPacket" => $packet,
                        "revocationSignatures" => [],
                        "selfCertifications" => [],
                        "otherCertifications" => [],
                    ];
                    break;
                case PacketTag::Signature:
                    if ($packet instanceof SignaturePacketInterface) {
                        if ($packet->isKeyRevocation()) {
                            $revocationSignatures[] = $packet;
                        }
                        if ($packet->isDirectKey()) {
                            $directSignatures[] = $packet;
                        }
                        if ($packet->isCertification()) {
                            $user = array_pop($users);
                            if (!empty($user)) {
                                if (
                                    hash_equals(
                                        $packet->getIssuerKeyID(),
                                        $primaryKeyID,
                                    )
                                ) {
                                    $user["selfCertifications"][] = $packet;
                                } else {
                                    $user["otherCertifications"][] = $packet;
                                }
                                $users[] = $user;
                            }
                        }
                        if ($packet->isCertRevocation()) {
                            $user = array_pop($users);
                            if (!empty($user)) {
                                $user["revocationSignatures"][] = $packet;
                                $users[] = $user;
                            }
                        }
                        if ($packet->isSubkeyRevocation()) {
                            $subkey = array_pop($subkeys);
                            if (!empty($subkey)) {
                                $subkey["revocationSignatures"][] = $packet;
                                $subkeys[] = $subkey;
                            }
                        }
                        if ($packet->isSubkeyBinding()) {
                            $subkey = array_pop($subkeys);
                            if (!empty($subkey)) {
                                $subkey["bindingSignatures"][] = $packet;
                                $subkeys[] = $subkey;
                            }
                        }
                    }
                    break;
            }
        }

        if (empty($keyPacket)) {
            throw new \RuntimeException("Key packet not found in packet list.");
        }

        $verifyKey =
            $keyPacket instanceof SecretKeyPacketInterface
                ? $keyPacket->getPublicKey()
                : $keyPacket;

        // Only self-signatures that verify under the primary key define
        // preferences, flags and expiration (RFC 9580, section 5.2.3.10).
        // A signature that does not verify is dropped on its own; it does
        // not reject the certificate.
        $verified = static function (array $signatures, string $data) use (
            $verifyKey,
        ): array {
            return array_values(
                array_filter($signatures, static function ($signature) use (
                    $verifyKey,
                    $data,
                ) {
                    try {
                        return $signature->verify($verifyKey, $data);
                    } catch (\Throwable) {
                        return false;
                    }
                }),
            );
        };
        foreach ($users as $i => $user) {
            $data = implode([
                $verifyKey->getSignBytes(),
                $user["userIDPacket"]->getSignBytes(),
            ]);
            $current = $verified($user["selfCertifications"], $data);
            $users[$i]["selfCertifications"] = $current;
            // Self-certifications that verify at the time they were made
            // but have expired since are kept apart, to tell whether the
            // user ID was bound when a signature was made.
            $users[$i]["expiredSelfCertifications"] = array_values(
                array_filter(
                    $user["selfCertifications"],
                    static function ($signature) use ($verifyKey, $data, $current) {
                        if (in_array($signature, $current, true)) {
                            return false;
                        }
                        try {
                            return $signature->verify(
                                $verifyKey,
                                $data,
                                $signature->getCreationTime(),
                            );
                        } catch (\Throwable) {
                            return false;
                        }
                    },
                ),
            );
        }
        foreach ($subkeys as $i => $subkey) {
            $subkeys[$i]["bindingSignatures"] = $verified(
                $subkey["bindingSignatures"],
                implode([
                    $verifyKey->getSignBytes(),
                    $subkey["keyPacket"]->getSignBytes(),
                ]),
            );
        }

        return [
            $keyPacket,
            $revocationSignatures,
            $verified($directSignatures, $verifyKey->getSignBytes()),
            array_filter(
                $users,
                static fn($user) => !empty($user["selfCertifications"]),
            ),
            array_filter(
                $subkeys,
                static fn($subkey) => !empty($subkey["bindingSignatures"]),
            ),
        ];
    }
}
