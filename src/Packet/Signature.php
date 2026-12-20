<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet;

use DateTimeInterface;
use OpenPGP\Common\Config;
use OpenPGP\Common\Helper;
use OpenPGP\Contracts\Common\NotationDataInterface;
use OpenPGP\Contracts\Key\KeyInterface;
use OpenPGP\Contracts\KeyMaterial\VerificationKeyMaterialInterface;
use OpenPGP\Contracts\KeyMaterial\SigningKeyMaterialInterface;
use OpenPGP\Contracts\Packet\LiteralDataInterface;
use OpenPGP\Contracts\Packet\KeyPacketInterface;
use OpenPGP\Contracts\Packet\SignaturePacketInterface;
use OpenPGP\Contracts\Packet\SecretKeyPacketInterface;
use OpenPGP\Contracts\Packet\SubkeyPacketInterface;
use OpenPGP\Contracts\Packet\SubpacketInterface;
use OpenPGP\Contracts\Packet\UserIdPacketInterface;
use OpenPGP\Enum\AeadAlgorithm;
use OpenPGP\Enum\CompressionAlgorithm;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Enum\KeyFlag;
use OpenPGP\Enum\KeyVersion;
use OpenPGP\Enum\LiteralFormat;
use OpenPGP\Enum\PacketTag;
use OpenPGP\Enum\RevocationReasonTag;
use OpenPGP\Enum\SignatureSubpacketType;
use OpenPGP\Enum\SignatureType;
use OpenPGP\Enum\SupportFeature;
use OpenPGP\Enum\SymmetricAlgorithm;
use phpseclib4\Common\Functions\Strings;

/**
 * Implementation an OpenPGP signature packet (Tag 2).
 *
 * See RFC 9580, section 5.2.
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class Signature extends AbstractPacket implements SignaturePacketInterface
{
    /**
     * Cutoff dates for hash algorithms with known weaknesses, as Unix
     * timestamps. They are those of the standard policy of Sequoia PGP
     * (sequoia-openpgp 2.5.1, src/policy.rs, lines 671-708; the dates are
     * defined in src/types/timestamp.rs, lines 496-522). A signature is
     * not valid when the time of verification is at or after the cutoff.
     *
     * The keys are the values of HashAlgorithm (1 MD5, 2 SHA-1,
     * 3 RIPEMD-160): an enum case cannot be used in a constant expression
     * before PHP 8.2.
     *
     * Signatures over data that a third party can influence (documents,
     * certifications, direct key signatures) need a collision resistant
     * hash: MD5 until 1997-02-01, SHA-1 and RIPEMD-160 until 2013-02-01.
     */
    private const array COLLISION_RESISTANCE_CUTOFFS = [
        1 => 854755200, // MD5
        2 => 1359676800, // SHA-1
        3 => 1359676800, // RIPEMD-160
    ];

    /**
     * Signatures over data that only the key owner chooses (subkey and
     * primary key binding signatures, revocations by the key owner) need a
     * hash with second pre-image resistance: MD5 until 2004-02-01, SHA-1
     * until 2023-02-01, RIPEMD-160 until 2013-02-01. verify() cannot tell
     * a revocation by the key owner from one by a third party, so all
     * revocations are checked like the owner's: a revocation stays valid
     * rather than being dropped.
     */
    private const array SECOND_PRE_IMAGE_RESISTANCE_CUTOFFS = [
        1 => 1075593600, // MD5
        2 => 1675209600, // SHA-1
        3 => 1359676800, // RIPEMD-160
    ];

    /**
     * Revocation signatures are accepted for seven years and two days
     * after the cutoff (src/policy.rs, lines 987-988, and the check in
     * StandardPolicy::signature(), lines 1717-1759).
     */
    private const int REVOCATION_TOLERANCE = (7 * 365 + 2) * 24 * 60 * 60;

    private readonly array $hashedSubpackets;

    private readonly array $unhashedSubpackets;

    private readonly string $signatureData;

    /**
     * Constructor
     *
     * @param int $version
     * @param SignatureType $signatureType
     * @param KeyAlgorithm $keyAlgorithm
     * @param HashAlgorithm $hashAlgorithm
     * @param string $signedHashValue
     * @param string $salt
     * @param string $signature
     * @param array $hashedSubpackets
     * @param array $unhashedSubpackets
     * @return self
     */
    public function __construct(
        private readonly int $version,
        private readonly SignatureType $signatureType,
        private readonly KeyAlgorithm $keyAlgorithm,
        private readonly HashAlgorithm $hashAlgorithm,
        private readonly string $signedHashValue,
        private readonly string $salt,
        private readonly string $signature,
        array $hashedSubpackets = [],
        array $unhashedSubpackets = [],
        ?string $hashedArea = null,
    ) {
        parent::__construct(PacketTag::Signature);
        if (
            $version != KeyVersion::V4->value &&
            $version != KeyVersion::V6->value
        ) {
            throw new \InvalidArgumentException(
                "Version $version of the signature packet is unsupported.",
            );
        }
        if ($version === KeyVersion::V6->value) {
            Helper::assertHash($hashAlgorithm);
            if ($keyAlgorithm === KeyAlgorithm::Dsa) {
                throw new \InvalidArgumentException(
                    "Public key {$keyAlgorithm->name} cannot be used with v{$version} signature packet.",
                );
            }
            if (strlen($salt) !== $hashAlgorithm->saltSize()) {
                throw new \LengthException(
                    "Salt size must be {$hashAlgorithm->saltSize()} bytes.",
                );
            }
        }

        $this->hashedSubpackets = array_filter(
            $hashedSubpackets,
            static fn($subpacket) => $subpacket instanceof SignatureSubpacket,
        );
        $this->unhashedSubpackets = array_filter(
            $unhashedSubpackets,
            static fn($subpacket) => $subpacket instanceof SignatureSubpacket,
        );
        $this->signatureData = implode([
            chr($this->version),
            $this->signatureType->value,
            $this->keyAlgorithm->value,
            $this->hashAlgorithm->value,
            $hashedArea !== null
                ? pack(
                        $this->version === KeyVersion::V6->value ? "N" : "n",
                        strlen($hashedArea),
                    ) . $hashedArea
                : self::subpacketsToBytes(
                    $this->hashedSubpackets,
                    $this->version === KeyVersion::V6->value,
                ),
        ]);
    }

    /**
     * {@inheritdoc}
     */
    public static function fromBytes(string $bytes): self
    {
        $offset = 0;

        // A one-octet version number.
        $version = ord($bytes[$offset++]);
        $isV6 = $version === KeyVersion::V6->value;

        // One-octet signature type.
        $signatureType = SignatureType::from($bytes[$offset++]);

        // One-octet public-key algorithm.
        $keyAlgorithm = KeyAlgorithm::from($bytes[$offset++]);

        // One-octet hash algorithm.
        $hashAlgorithm = HashAlgorithm::from($bytes[$offset++]);

        // Read hashed subpackets
        $hashedLength = $isV6
            ? Helper::bytesToLong($bytes, $offset)
            : Helper::bytesToShort($bytes, $offset);
        $offset += $isV6 ? 4 : 2;
        $hashedArea = substr($bytes, $offset, $hashedLength);
        $hashedSubpackets = self::readSubpackets($hashedArea);
        $offset += $hashedLength;

        // read unhashed subpackets
        $unhashedLength = $isV6
            ? Helper::bytesToLong($bytes, $offset)
            : Helper::bytesToShort($bytes, $offset);
        $offset += $isV6 ? 4 : 2;
        $unhashedSubpackets = self::readSubpackets(
            substr($bytes, $offset, $unhashedLength),
        );
        $offset += $unhashedLength;

        // Two-octet field holding left 16 bits of signed hash value.
        $signedHashValue = substr($bytes, $offset, 2);
        $offset += 2;

        $salt = "";
        if ($isV6) {
            $saltLength = ord($bytes[$offset++]);
            $salt = substr($bytes, $offset, $saltLength);
            $offset += $saltLength;
        }

        $signature = substr($bytes, $offset);
        if ($isV6) {
            Helper::assertWellFormedMPIs(
                $signature,
                match ($keyAlgorithm) {
                    KeyAlgorithm::RsaEncryptSign, KeyAlgorithm::RsaSign => 1,
                    KeyAlgorithm::Dsa,
                    KeyAlgorithm::EcDsa,
                    KeyAlgorithm::EdDsaLegacy
                        => 2,
                    default => 0,
                },
                "signature",
            );
        }

        return new self(
            $version,
            $signatureType,
            $keyAlgorithm,
            $hashAlgorithm,
            $signedHashValue,
            $salt,
            $signature,
            $hashedSubpackets,
            $unhashedSubpackets,
            $hashedArea,
        );
    }

    /**
     * Create signature
     *
     * @param SecretKeyPacketInterface $signKey
     * @param SignatureType $signatureType
     * @param string $dataToSign
     * @param HashAlgorithm $hashAlgorithm
     * @param array $subpackets
     * @param DateTimeInterface $time
     * @return self
     */
    public static function createSignature(
        SecretKeyPacketInterface $signKey,
        SignatureType $signatureType,
        string $dataToSign,
        HashAlgorithm $hashAlgorithm = HashAlgorithm::Sha256,
        array $subpackets = [],
        ?DateTimeInterface $time = null,
    ): self {
        $version = $signKey->getVersion();
        $keyAlgorithm = $signKey->getKeyAlgorithm();
        $hashAlgorithm = $signKey->getPreferredHash($hashAlgorithm);
        Helper::assertHash($hashAlgorithm);

        // RFC 9580, section 5.2.3.12: the issuer key Id subpacket
        // MUST NOT be included for a key of a version greater than 4.
        $hashedSubpackets = [
            Signature\SignatureCreationTime::fromTime($time ?? new \DateTime()),
            Signature\IssuerFingerprint::fromKeyPacketInterface($signKey),
            ...($version > KeyVersion::V4->value
                ? []
                : [Signature\IssuerKeyId::fromKeyId($signKey->getKeyId())]),
            ...$subpackets,
        ];

        $salt = "";
        $isV6 = $version === KeyVersion::V6->value;
        if ($isV6) {
            $salt = random_bytes($hashAlgorithm->saltSize());
        } else {
            $hashedSubpackets[] = Signature\NotationDataInterface::fromNotation(
                Signature\NotationDataInterface::SALT_NOTATION,
                random_bytes($hashAlgorithm->saltSize()),
            );
        }

        $signatureData = implode([
            chr($version),
            $signatureType->value,
            $keyAlgorithm->value,
            $hashAlgorithm->value,
            self::subpacketsToBytes($hashedSubpackets, $isV6),
        ]);
        $message = implode([
            $salt,
            $dataToSign,
            $signatureData,
            self::calculateTrailer($version, strlen($signatureData)),
        ]);

        return new self(
            $version,
            $signatureType,
            $keyAlgorithm,
            $hashAlgorithm,
            substr($hashAlgorithm->hash($message), 0, 2),
            $salt,
            self::signMessage($signKey, $hashAlgorithm, $message),
            $hashedSubpackets,
        );
    }

    /**
     * Create direct key signature
     *
     * @param SecretKeyPacketInterface $signKey
     * @param int $keyExpiry
     * @param DateTimeInterface $time
     * @return self
     */
    public static function createDirectKeySignature(
        SecretKeyPacketInterface $signKey,
        int $keyExpiry = 0,
        ?DateTimeInterface $time = null,
    ): self {
        $props = self::keySignatureProperties($signKey->getVersion());
        if ($keyExpiry > 0) {
            $props[] = Signature\KeyExpirationTime::fromTime($keyExpiry);
        }
        return self::createSignature(
            $signKey,
            SignatureType::DirectKey,
            $signKey->getSignBytes(),
            Config::getPreferredHash(),
            $props,
            $time,
        );
    }

    /**
     * Create self signature
     *
     * @param SecretKeyPacketInterface $signKey
     * @param UserIdPacketInterface $userId
     * @param bool $isPrimaryUser
     * @param int $keyExpiry
     * @param DateTimeInterface $time
     * @return self
     */
    public static function createSelfCertificate(
        SecretKeyPacketInterface $signKey,
        UserIdPacketInterface $userId,
        bool $isPrimaryUser = false,
        int $keyExpiry = 0,
        ?DateTimeInterface $time = null,
    ): self {
        $props =
            $signKey->getVersion() === KeyVersion::V4->value
                ? self::keySignatureProperties($signKey->getVersion())
                : [];
        if ($isPrimaryUser) {
            $props[] = new Signature\PrimaryUserId("\x01");
        }
        if ($keyExpiry > 0) {
            $props[] = Signature\KeyExpirationTime::fromTime($keyExpiry);
        }
        return self::createSignature(
            $signKey,
            SignatureType::CertGeneric,
            implode([$signKey->getSignBytes(), $userId->getSignBytes()]),
            Config::getPreferredHash(),
            $props,
            $time,
        );
    }

    /**
     * Create cert generic signature
     *
     * @param SecretKeyPacketInterface $signKey
     * @param KeyPacketInterface $userKey
     * @param UserIdPacketInterface $userId
     * @param DateTimeInterface $time
     * @return self
     */
    public static function createCertGeneric(
        SecretKeyPacketInterface $signKey,
        KeyPacketInterface $userKey,
        UserIdPacketInterface $userId,
        ?DateTimeInterface $time = null,
    ): self {
        return self::createSignature(
            $signKey,
            SignatureType::CertGeneric,
            implode([$userKey->getSignBytes(), $userId->getSignBytes()]),
            Config::getPreferredHash(),
            [
                Signature\KeyFlags::fromFlags(
                    KeyFlag::CertifyKeys->value | KeyFlag::SignData->value,
                ),
            ],
            $time,
        );
    }

    /**
     * Create cert revocation signature
     *
     * @param SecretKeyPacketInterface $signKey
     * @param KeyPacketInterface $userKey
     * @param UserIdPacketInterface $userId
     * @param string $revocationReason
     * @param RevocationReasonTag $reasonTag
     * @param DateTimeInterface $time
     * @return self
     */
    public static function createCertRevocation(
        SecretKeyPacketInterface $signKey,
        KeyPacketInterface $userKey,
        UserIdPacketInterface $userId,
        string $revocationReason = "",
        ?RevocationReasonTag $reasonTag = null,
        ?DateTimeInterface $time = null,
    ): self {
        return self::createSignature(
            $signKey,
            SignatureType::CertRevocation,
            implode([$userKey->getSignBytes(), $userId->getSignBytes()]),
            Config::getPreferredHash(),
            [
                Signature\RevocationReason::fromRevocation(
                    $reasonTag ?? RevocationReasonTag::NoReason,
                    $revocationReason,
                ),
            ],
            $time,
        );
    }

    /**
     * Create key revocation signature
     *
     * @param SecretKeyPacketInterface $signKey
     * @param KeyPacketInterface $keyPacket
     * @param string $revocationReason
     * @param RevocationReasonTag $reasonTag
     * @param DateTimeInterface $time
     * @return self
     */
    public static function createKeyRevocation(
        SecretKeyPacketInterface $signKey,
        KeyPacketInterface $keyPacket,
        string $revocationReason = "",
        ?RevocationReasonTag $reasonTag = null,
        ?DateTimeInterface $time = null,
    ): self {
        return self::createSignature(
            $signKey,
            SignatureType::KeyRevocation,
            $keyPacket->getSignBytes(),
            Config::getPreferredHash(),
            [
                Signature\RevocationReason::fromRevocation(
                    $reasonTag ?? RevocationReasonTag::NoReason,
                    $revocationReason,
                ),
            ],
            $time,
        );
    }

    /**
     * Create subkey binding signature
     *
     * @param SecretKeyPacketInterface $signKey
     * @param SubkeyPacketInterface $subkey
     * @param int $keyExpiry
     * @param bool $forSigning
     * @param DateTimeInterface $time
     * @return self
     */
    public static function createSubkeyBinding(
        SecretKeyPacketInterface $signKey,
        SubkeyPacketInterface $subkey,
        int $keyExpiry = 0,
        bool $forSigning = false,
        ?DateTimeInterface $time = null,
    ): self {
        $subpackets = [];
        if ($keyExpiry > 0) {
            $subpackets[] = Signature\KeyExpirationTime::fromTime($keyExpiry);
        }
        if ($forSigning) {
            $subpackets[] = Signature\KeyFlags::fromFlags(
                KeyFlag::SignData->value,
            );
            if ($subkey instanceof SecretKeyPacketInterface) {
                $subpackets[] = Signature\EmbeddedSignature::fromSignature(
                    self::createSignature(
                        $subkey,
                        SignatureType::KeyBinding,
                        implode([
                            $signKey->getSignBytes(),
                            $subkey->getSignBytes(),
                        ]),
                        Config::getPreferredHash(),
                        [],
                        $time,
                    ),
                );
            }
        } else {
            $subpackets[] = Signature\KeyFlags::fromFlags(
                KeyFlag::EncryptCommunication->value |
                    KeyFlag::EncryptStorage->value,
            );
        }
        return self::createSignature(
            $signKey,
            SignatureType::SubkeyBinding,
            implode([$signKey->getSignBytes(), $subkey->getSignBytes()]),
            Config::getPreferredHash(),
            $subpackets,
            $time,
        );
    }

    /**
     * Create subkey revocation signature
     *
     * @param SecretKeyPacketInterface $signKey
     * @param KeyPacketInterface $primaryKey
     * @param SubkeyPacketInterface $subkey
     * @param string $revocationReason
     * @param RevocationReasonTag $reasonTag
     * @param DateTimeInterface $time
     * @return self
     */
    public static function createSubkeyRevocation(
        SecretKeyPacketInterface $signKey,
        KeyPacketInterface $primaryKey,
        SubkeyPacketInterface $subkey,
        string $revocationReason = "",
        ?RevocationReasonTag $reasonTag = null,
        ?DateTimeInterface $time = null,
    ): self {
        return self::createSignature(
            $signKey,
            SignatureType::SubkeyRevocation,
            implode([$primaryKey->getSignBytes(), $subkey->getSignBytes()]),
            Config::getPreferredHash(),
            [
                Signature\RevocationReason::fromRevocation(
                    $reasonTag ?? RevocationReasonTag::NoReason,
                    $revocationReason,
                ),
            ],
            $time,
        );
    }

    /**
     * Create literal data signature
     *
     * @param SecretKeyPacketInterface $signKey
     * @param LiteralDataInterface $literalData
     * @param array $recipients
     * @param NotationDataInterface $notationData
     * @param DateTimeInterface $time
     * @param HashAlgorithm $hashAlgorithm
     * @return self
     */
    public static function createLiteralDataInterface(
        SecretKeyPacketInterface $signKey,
        LiteralDataInterface $literalData,
        array $recipients = [],
        ?NotationDataInterface $notationData = null,
        ?DateTimeInterface $time = null,
        ?HashAlgorithm $hashAlgorithm = null,
    ): self {
        $signatureType = match ($literalData->getFormat()) {
            LiteralFormat::Text, LiteralFormat::Utf8 => SignatureType::Text,
            default => SignatureType::Binary,
        };
        $subpackets = [];
        if ($signKey->getVersion() === KeyVersion::V6->value) {
            foreach ($recipients as $recipient) {
                if ($recipient instanceof Key) {
                    $recipient = $recipient->getKeyPacketInterface();
                }
                if ($recipient instanceof KeyPacketInterface) {
                    $subpackets[] = Signature\IntendedRecipientFingerprint::fromKeyPacketInterface(
                        $recipient,
                    );
                } elseif (is_string($recipient)) {
                    $subpackets[] = new Signature\IntendedRecipientFingerprint(
                        $recipient,
                    );
                }
            }
        }
        if ($notationData instanceof NotationDataInterface) {
            $subpackets[] = Signature\NotationDataInterface::fromNotation(
                $notationData->getNotationName(),
                $notationData->getNotationValue(),
                $notationData->isHumanReadable(),
            );
        }

        return self::createSignature(
            $signKey,
            $signatureType,
            $literalData->getSignBytes(),
            $hashAlgorithm ??
                self::hashPreferredBy($recipients) ??
                Config::getPreferredHash(),
            $subpackets,
            $time,
        );
    }

    /**
     * The first hash algorithm that every recipient key prefers (RFC 9580,
     * section 5.2.3.16: the algorithms the key holder prefers to receive),
     * leaving out the ones that are not used for signing; null if the
     * recipients are not keys or have no such algorithm in common.
     *
     * @param array $recipients
     * @return HashAlgorithm
     */
    private static function hashPreferredBy(array $recipients): ?HashAlgorithm
    {
        $common = null;
        foreach ($recipients as $recipient) {
            if (!($recipient instanceof KeyInterface)) {
                continue;
            }
            $preferences = (
                $recipient->getLatestDirectSignature()?->getPreferredHashAlgorithms() ??
                $recipient->getPrimaryUser()?->getLatestSelfCertification()?->getPreferredHashAlgorithms()
            )?->getPreferences() ?? [];
            $common = $common === null
                ? $preferences
                : array_values(
                    array_filter(
                        $common,
                        static fn($hash) => in_array($hash, $preferences, true),
                    ),
                );
        }
        foreach ($common ?? [] as $hash) {
            try {
                Helper::assertHash($hash);
                return $hash;
            } catch (\RuntimeException) {
                // not used for signing
            }
        }
        return null;
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        $data = [
            $this->signatureData,
            self::subpacketsToBytes(
                $this->unhashedSubpackets,
                $this->version === KeyVersion::V6->value,
            ),
            $this->signedHashValue,
        ];
        if ($this->version === KeyVersion::V6->value) {
            $data[] = chr(strlen($this->salt));
            $data[] = $this->salt;
        }
        $data[] = $this->signature;
        return implode($data);
    }

    /**
     * {@inheritdoc}
     */
    public function verify(
        KeyPacketInterface $verifyKey,
        string $dataToVerify,
        ?DateTimeInterface $time = null,
    ): bool {
        // A primary key binding signature is made by the subkey it is
        // embedded for (RFC 9580, section 5.2.1), so its issuer subpackets
        // are not needed to find the key and are not checked.
        if (
            $this->signatureType !== SignatureType::KeyBinding &&
            !$this->isIssuedBy($verifyKey)
        ) {
            throw new \RuntimeException(
                "Signature was not issued by the given public key.",
            );
        }
        if ($this->keyAlgorithm !== $verifyKey->getKeyAlgorithm()) {
            throw new \RuntimeException(
                "Public key algorithm used to sign signature does not match issuer key algorithm.",
            );
        }
        // RFC 9580, section 5.2.3.7: a critical subpacket the evaluator
        // does not understand puts the signature in error.
        foreach ($this->hashedSubpackets as $subpacket) {
            if (
                $subpacket instanceof SignatureSubpacket &&
                $subpacket->isCritical() &&
                !self::isUnderstood($subpacket)
            ) {
                throw new \RuntimeException(
                    "Signature has a critical subpacket of type {$subpacket->getType()} that is not understood.",
                );
            }
        }

        // RFC 9580, section 5.2.3.35: the version octet of an issuer
        // fingerprint must match the version of the signature, otherwise
        // the signature is malformed. Only the hashed area counts: the
        // unhashed area is not covered by the signature, and anyone may
        // add to it.
        foreach ($this->hashedSubpackets as $subpacket) {
            if (
                $subpacket instanceof Signature\IssuerFingerprint &&
                $subpacket->getKeyVersion() !== $this->version
            ) {
                throw new \RuntimeException(
                    "Signature is malformed: the issuer fingerprint is of version {$subpacket->getKeyVersion()}, the signature of version {$this->version}.",
                );
            }
        }

        $this->assertHashAlgorithmAt($time ?? new \DateTime());

        $expirationTime = $this->getExpirationTime();
        if ($expirationTime instanceof DateTimeInterface) {
            $time = $time ?? new \DateTime();
            if ($expirationTime < $time) {
                throw new \RuntimeException(
                    "Signature is expired at {$expirationTime->format(
                        DateTimeInterface::RFC3339_EXTENDED,
                    )}.",
                );
            }
        }

        $message = implode([
            $this->salt,
            $dataToVerify,
            $this->signatureData,
            self::calculateTrailer(
                $this->version,
                strlen($this->signatureData),
            ),
        ]);

        $hash = $this->hashAlgorithm->hash($message);
        if (!hash_equals($this->signedHashValue, substr($hash, 0, 2))) {
            throw new \RuntimeException("Signed digest mismatch!");
        }

        $keyMaterial = $verifyKey->getKeyMaterial();
        if ($keyMaterial instanceof VerificationKeyMaterialInterface) {
            return $keyMaterial->verify(
                $this->hashAlgorithm,
                $message,
                $this->signature,
            );
        } else {
            throw new \RuntimeException("Key material is not verifiable.");
        }
    }

    /**
     * {@inheritdoc}
     */
    public function getVersion(): int
    {
        return $this->version;
    }

    /**
     * {@inheritdoc}
     */
    public function getSignatureType(): SignatureType
    {
        return $this->signatureType;
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyAlgorithm(): KeyAlgorithm
    {
        return $this->keyAlgorithm;
    }

    /**
     * {@inheritdoc}
     */
    public function getHashAlgorithm(): HashAlgorithm
    {
        return $this->hashAlgorithm;
    }

    /**
     * {@inheritdoc}
     */
    public function getHashedSubpackets(): array
    {
        return $this->hashedSubpackets;
    }

    /**
     * {@inheritdoc}
     */
    public function getUnhashedSubpackets(): array
    {
        return $this->unhashedSubpackets;
    }

    /**
     * {@inheritdoc}
     */
    public function getSignatureData(): string
    {
        return $this->signatureData;
    }

    /**
     * {@inheritdoc}
     */
    public function getSignedHashValue(): string
    {
        return $this->signedHashValue;
    }

    /**
     * {@inheritdoc}
     */
    public function getSalt(bool $toHex = false): string
    {
        return $toHex ? Strings::bin2hex($this->salt) : $this->salt;
    }

    /**
     * {@inheritdoc}
     */
    public function getSignature(bool $toHex = false): string
    {
        return $toHex ? Strings::bin2hex($this->signature) : $this->signature;
    }

    /**
     * {@inheritdoc}
     */
    public function isExpired(?DateTimeInterface $time = null): bool
    {
        $timestamp = $time?->getTimestamp() ?? time();
        $creationTime = $this->getCreationTime()?->getTimestamp() ?? 0;
        $expirationTime =
            $this->getExpirationTime()?->getTimestamp() ?? PHP_INT_MAX;
        return !($creationTime <= $timestamp && $timestamp <= $expirationTime);
    }

    /**
     * {@inheritdoc}
     */
    public function getCreationTime(): ?DateTimeInterface
    {
        $subpacket = self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::SignatureCreationTime,
        );
        return $subpacket instanceof Signature\SignatureCreationTime
            ? $subpacket->getCreationTime()
            : null;
    }

    /**
     * {@inheritdoc}
     */
    public function getExpirationTime(): ?DateTimeInterface
    {
        $subpacket = self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::SignatureExpirationTime,
        );
        $creationTime = $this->getCreationTime();
        if (
            !($subpacket instanceof Signature\SignatureExpirationTime) ||
            !($creationTime instanceof DateTimeInterface)
        ) {
            return null;
        }
        $expirationTime = $subpacket->getExpirationTime();
        if ($expirationTime === 0) {
            return null;
        }
        return (new \DateTime())->setTimestamp(
            $creationTime->getTimestamp() + $expirationTime,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getExportableCertification(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::ExportableCertification,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getTrustSignature(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::TrustSignature,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getRegularExpression(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::RegularExpression,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getRevocable(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::Revocable,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyExpirationTime(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::KeyExpirationTime,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getPreferredSymmetricAlgorithms(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::PreferredSymmetricAlgorithms,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getRevocationKey(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::RevocationKey,
        );
    }

    /**
     * Get the key Ids this signature names as its issuer: from every issuer
     * key Id subpacket and every issuer fingerprint subpacket, in either
     * area (RFC 9580, sections 5.2.3.12 and 5.2.3.35). They are hints; a
     * signature may name more than one key, and not all of them need to
     * be right.
     *
     * @param bool $toHex
     * @return array
     */
    public function getIssuerKeyIds(bool $toHex = false): array
    {
        $keyIds = [];
        foreach ([...$this->hashedSubpackets, ...$this->unhashedSubpackets] as $subpacket) {
            if ($subpacket instanceof Signature\IssuerKeyId) {
                $keyIds[] = $subpacket->getKeyId();
            } elseif ($subpacket instanceof Signature\IssuerFingerprint) {
                $fingerprint = $subpacket->getKeyFingerprint();
                $keyIds[] = match (strlen($fingerprint)) {
                    32 => substr($fingerprint, 0, PublicKey::KEY_ID_SIZE),
                    20 => substr($fingerprint, 12, PublicKey::KEY_ID_SIZE),
                    default => "",
                };
            }
        }
        $keyIds = array_values(
            array_unique(array_filter($keyIds, static fn($keyId) => $keyId !== "")),
        );
        return $toHex ? array_map(Strings::bin2hex(...), $keyIds) : $keyIds;
    }

    /**
     * Whether this signature may have been issued by the given key: one of
     * its issuer subpackets names the key, or it has none.
     *
     * @param KeyPacketInterface $keyPacket
     * @return bool
     */
    public function isIssuedBy(KeyPacketInterface $keyPacket): bool
    {
        $keyIds = $this->getIssuerKeyIds();
        return empty($keyIds) ||
            in_array($keyPacket->getKeyId(), $keyIds, true);
    }

    /**
     * Get every embedded signature subpacket, from either area.
     *
     * @return array
     */
    public function getEmbeddedSignatures(): array
    {
        return array_values(
            array_filter(
                [...$this->hashedSubpackets, ...$this->unhashedSubpackets],
                static fn($subpacket) => $subpacket instanceof
                    Signature\EmbeddedSignature,
            ),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getIssuerKeyId(bool $toHex = false): string
    {
        $type = SignatureSubpacketType::IssuerKeyId;
        $issuerKeyId =
            self::getSubpacket($this->hashedSubpackets, $type) ??
            self::getSubpacket($this->unhashedSubpackets, $type);
        if (!($issuerKeyId instanceof Signature\IssuerKeyId)) {
            $issuerFingerprint = $this->getIssuerFingerprint();
            $keyId =
                $this->version === KeyVersion::V6->value
                    ? substr($issuerFingerprint, 0, PublicKey::KEY_ID_SIZE)
                    : substr($issuerFingerprint, 12, PublicKey::KEY_ID_SIZE);
            $issuerKeyId = new Signature\IssuerKeyId($keyId);
        }
        return $issuerKeyId->getKeyId($toHex);
    }

    /**
     * {@inheritdoc}
     */
    public function getNotations(): array
    {
        return array_filter(
            $this->hashedSubpackets,
            static fn($subpacket) => $subpacket->getType() ===
                SignatureSubpacketType::NotationDataInterface->value,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getPreferredHashAlgorithms(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::PreferredHashAlgorithms,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getPreferredAeadCiphers(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::PreferredAeadCiphers,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getPreferredCompressionAlgorithms(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::PreferredCompressionAlgorithms,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyServerPreferences(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::KeyServerPreferences,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getPreferredKeyServer(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::PreferredKeyServer,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function isPrimaryUserId(): bool
    {
        $subpacket = self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::PrimaryUserId,
        );
        return $subpacket instanceof Signature\PrimaryUserId
            ? $subpacket->isPrimaryUserId()
            : false;
    }

    /**
     * {@inheritdoc}
     */
    public function getPolicyUri(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::PolicyUri,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyFlags(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::KeyFlags,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getSignerUserId(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::SignerUserId,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getRevocationReason(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::RevocationReason,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getFeatures(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::Features,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getSignatureTarget(): ?SubpacketInterface
    {
        return self::getSubpacket(
            $this->hashedSubpackets,
            SignatureSubpacketType::SignatureTarget,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getEmbeddedSignature(): ?SubpacketInterface
    {
        // RFC 9580, section 5.2.3.8: a subpacket may be found in either
        // area. The embedded signature is a signature by the subkey and is
        // verified itself, so it may stand in the unhashed area, as GnuPG
        // writes it.
        $type = SignatureSubpacketType::EmbeddedSignature;
        return self::getSubpacket($this->hashedSubpackets, $type) ??
            self::getSubpacket($this->unhashedSubpackets, $type);
    }

    /**
     * {@inheritdoc}
     */
    public function getIssuerFingerprint(bool $toHex = false): string
    {
        $type = SignatureSubpacketType::IssuerFingerprint;
        $subpacket =
            self::getSubpacket($this->hashedSubpackets, $type) ??
            self::getSubpacket($this->unhashedSubpackets, $type);
        if ($subpacket instanceof Signature\IssuerFingerprint) {
            return $subpacket->getKeyFingerprint($toHex);
        }
        return Signature\IssuerFingerprint::wildcard(
            $this->version === KeyVersion::V6->value,
        )->getKeyFingerprint($toHex);
    }

    /**
     * {@inheritdoc}
     */
    public function getIntendedRecipients(): array
    {
        return array_filter(
            $this->hashedSubpackets,
            static fn($subpacket) => $subpacket->getType() ===
                SignatureSubpacketType::IntendedRecipientFingerprint->value,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function isCertification(): bool
    {
        return match ($this->signatureType) {
            SignatureType::CertGeneric,
            SignatureType::CertPersona,
            SignatureType::CertCasual,
            SignatureType::CertPositive
                => true,
            default => false,
        };
    }

    /**
     * {@inheritdoc}
     */
    public function isDirectKey(): bool
    {
        return $this->signatureType === SignatureType::DirectKey;
    }

    /**
     * {@inheritdoc}
     */
    public function isKeyRevocation(): bool
    {
        return $this->signatureType === SignatureType::KeyRevocation;
    }

    /**
     * {@inheritdoc}
     */
    public function isCertRevocation(): bool
    {
        return $this->signatureType === SignatureType::CertRevocation;
    }

    /**
     * {@inheritdoc}
     */
    public function isSubkeyBinding(): bool
    {
        return $this->signatureType === SignatureType::SubkeyBinding;
    }

    /**
     * {@inheritdoc}
     */
    public function isSubkeyRevocation(): bool
    {
        return $this->signatureType === SignatureType::SubkeyRevocation;
    }

    /**
     * Create key signature subpackets
     *
     * @param int $version
     * @return array
     */
    private static function keySignatureProperties(int $version): array
    {
        $props = [
            Signature\KeyFlags::fromFlags(
                KeyFlag::CertifyKeys->value | KeyFlag::SignData->value,
            ),
            new Signature\PreferredSymmetricAlgorithms(
                implode(array_map(
                    fn ($algo): string => $algo->value,
                    SymmetricAlgorithm::preferredSymmetrics()
                ))
            ),
            new Signature\PreferredAeadAlgorithms(
                implode(array_map(
                    fn ($algo): string => $algo->value,
                    AeadAlgorithm::preferredAead()
                ))
            ),
            new Signature\PreferredHashAlgorithms(
                implode([
                    HashAlgorithm::Sha256->value,
                    HashAlgorithm::Sha3_256->value,
                    HashAlgorithm::Sha512->value,
                    HashAlgorithm::Sha3_512->value,
                ]),
            ),
            new Signature\PreferredCompressionAlgorithms(
                implode([
                    CompressionAlgorithm::Uncompressed->value,
                    CompressionAlgorithm::Zip->value,
                    CompressionAlgorithm::Zlib->value,
                    CompressionAlgorithm::BZip2->value,
                ]),
            ),
            Signature\Features::fromFeatures(
                SupportFeature::Version1SEIPD->value |
                    SupportFeature::AeadEncrypted->value |
                    SupportFeature::Version2SEIPD->value,
            ),
        ];
        if ($version === KeyVersion::V6->value) {
            $props[] = new Signature\PreferredAeadCiphers(
                implode([
                    SymmetricAlgorithm::Aes256->value,
                    AeadAlgorithm::Ocb->value,
                    SymmetricAlgorithm::Aes256->value,
                    AeadAlgorithm::Gcm->value,
                    SymmetricAlgorithm::Aes128->value,
                    AeadAlgorithm::Ocb->value,
                    SymmetricAlgorithm::Aes128->value,
                    AeadAlgorithm::Gcm->value,
                    SymmetricAlgorithm::Aes128->value,
                    AeadAlgorithm::Eax->value,
                ]),
            );
        }
        return $props;
    }

    /**
     * Read subpackets
     *
     * @param string $bytes
     * @return array
     */
    private static function readSubpackets(string $bytes): array
    {
        return SubpacketReader::readSignatureSubpackets($bytes);
    }

    private static function signMessage(
        SecretKeyPacketInterface $signKey,
        HashAlgorithm $hash,
        string $message,
    ): string {
        $keyMaterial = $signKey->getKeyMaterial();
        if (
            $keyMaterial instanceof SigningKeyMaterialInterface
        ) {
            return match ($signKey->getKeyAlgorithm()) {
                KeyAlgorithm::RsaEncryptSign,
                KeyAlgorithm::RsaSign,
                KeyAlgorithm::EcDsa,
                KeyAlgorithm::EdDsaLegacy,
                KeyAlgorithm::Ed25519,
                KeyAlgorithm::Ed448,
                KeyAlgorithm::MlDsa65Ed25519,
                KeyAlgorithm::MlDsa87Ed448,
                KeyAlgorithm::SlhDsaShake128s,
                KeyAlgorithm::SlhDsaShake128f,
                KeyAlgorithm::SlhDsaShake256s
                    => $keyMaterial->sign($hash, $message),
                default => throw new \RuntimeException(
                    "Key algorithm {$signKey->getKeyAlgorithm()->name} is unsupported for signing.",
                ),
            };
        } else {
            throw new \RuntimeException("Invalid key material for signing.");
        }
    }

    private static function calculateTrailer(
        int $version,
        int $dataLength,
    ): string {
        return implode([chr($version), "\xFF", pack("N", $dataLength)]);
    }

    /**
     * Serialize subpackets to bytes
     *
     * @param array $subpackets
     * @param bool $isV6
     * @return string
     */
    private static function subpacketsToBytes(
        array $subpackets,
        bool $isV6 = false,
    ): string {
        $bytes = implode(
            array_map(
                static fn($subpacket) => $subpacket->toBytes(),
                $subpackets,
            ),
        );
        return pack($isV6 ? "N" : "n", strlen($bytes)) . $bytes;
    }

    /**
     * Reject a hash algorithm with known weaknesses at the given time
     * (RFC 9580, sections 5.2.5 and 9.5), with the cutoff dates of the
     * standard policy of Sequoia PGP.
     *
     * @param DateTimeInterface $time
     * @return void
     */
    private function assertHashAlgorithmAt(DateTimeInterface $time): void
    {
        $cutoffs = match ($this->signatureType) {
            SignatureType::SubkeyBinding,
            SignatureType::KeyBinding,
            SignatureType::KeyRevocation,
            SignatureType::SubkeyRevocation,
            SignatureType::CertRevocation
                => self::SECOND_PRE_IMAGE_RESISTANCE_CUTOFFS,
            default => self::COLLISION_RESISTANCE_CUTOFFS,
        };
        $cutoff = $cutoffs[$this->hashAlgorithm->value] ?? null;
        if ($cutoff === null) {
            return;
        }
        $revocation = match ($this->signatureType) {
            SignatureType::KeyRevocation,
            SignatureType::SubkeyRevocation,
            SignatureType::CertRevocation
                => true,
            default => false,
        };
        if ($revocation) {
            $cutoff += self::REVOCATION_TOLERANCE;
        }
        if ($time->getTimestamp() >= $cutoff) {
            throw new \RuntimeException(
                "Hash algorithm {$this->hashAlgorithm->name} is not accepted " .
                    "for this signature since " .
                    gmdate("Y-m-d", $cutoff) .
                    ".",
            );
        }
    }

    /**
     * Is a critical subpacket understood by this implementation?
     * A notation is never understood, because the library does not
     * interpret any notation (RFC 9580, section 5.2.3.24). The reserved
     * type 10 has no meaning.
     *
     * @param SubpacketInterface $subpacket
     * @return bool
     */
    private static function isUnderstood(SubpacketInterface $subpacket): bool
    {
        if ($subpacket instanceof Signature\NotationDataInterface) {
            return false;
        }
        $type = SignatureSubpacketType::tryFrom($subpacket->getType());
        return $type !== null &&
            $type !== SignatureSubpacketType::PlaceholderBackwardCompatibility;
    }

    /**
     * Get subpacket by type
     *
     * @param array $subpackets
     * @param SignatureSubpacketType $type
     * @return SubpacketInterface
     */
    private static function getSubpacket(
        array $subpackets,
        SignatureSubpacketType $type,
    ): ?SubpacketInterface {
        $subpackets = array_filter(
            $subpackets,
            static fn($subpacket) => $subpacket->getType() === $type->value,
        );
        return array_pop($subpackets);
    }
}
