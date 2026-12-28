<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet;

use DateTimeInterface;
use OpenPGP\Common\Argon2S2k;
use OpenPGP\Common\Config;
use OpenPGP\Common\GenericS2k;
use OpenPGP\Common\Helper;
use OpenPGP\Contracts\Common\S2kInterface;
use OpenPGP\Contracts\KeyMaterial\KeyMaterialInterface;
use OpenPGP\Contracts\KeyMaterial\SecretKeyMaterialInterface;
use OpenPGP\Contracts\Packet\KeyPacketInterface;
use OpenPGP\Contracts\Packet\PublicKeyPacketInterface;
use OpenPGP\Contracts\Packet\SecretKeyPacketInterface;
use OpenPGP\Contracts\Packet\SubkeyPacketInterface;
use OpenPGP\Enum\AeadAlgorithm;
use OpenPGP\Enum\EcAlgorithm;
use OpenPGP\Enum\EdDsaCurve;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Enum\KeyVersion;
use OpenPGP\Enum\MontgomeryCurve;
use OpenPGP\Enum\PacketTag;
use OpenPGP\Enum\RsaKeySize;
use OpenPGP\Enum\S2kType;
use OpenPGP\Enum\S2kUsage;
use OpenPGP\Enum\SlhDsaAlgorithm;
use OpenPGP\Enum\SymmetricAlgorithm;
use OpenPGP\KeyMaterial;
use phpseclib4\Exception\NoKeyLoadedException;

/**
 * Implementation a possibly encrypted private key (Tag 5).
 *
 * See RFC 9580, section 5.5.3.
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class SecretKey extends AbstractPacket implements SecretKeyPacketInterface
{
    private const string HASH_ALGO = "sha1";

    /**
     * Constructor
     *
     * @param PublicKeyPacketInterface $publicKey
     * @param S2kUsage $s2kUsage
     * @param string $keyData
     * @param KeyMaterialInterface $keyMaterial
     * @param SymmetricAlgorithm $symmetric
     * @param S2kInterface $s2k
     * @param string $iv
     * @return self
     */
    public function __construct(
        private readonly PublicKeyPacketInterface $publicKey,
        #[\SensitiveParameter] private readonly string $keyData = "",
        private readonly ?KeyMaterialInterface $keyMaterial = null,
        private readonly S2kUsage $s2kUsage = S2kUsage::None,
        private readonly SymmetricAlgorithm $symmetric = SymmetricAlgorithm::Plaintext,
        private readonly ?S2kInterface $s2k = null,
        private readonly ?AeadAlgorithm $aead = null,
        private readonly string $iv = "",
    ) {
        parent::__construct(
            $this instanceof SubkeyPacketInterface
                ? PacketTag::SecretSubkey
                : PacketTag::SecretKey,
        );

        if (
            $publicKey->getVersion() === KeyVersion::V6->value &&
            $s2kUsage === S2kUsage::MalleableCfb
        ) {
            throw new \InvalidArgumentException(
                "S2k usage {$s2kUsage->name} cannot be used with v{$publicKey->getVersion()} key packet.",
            );
        }
    }

    /**
     * {@inheritdoc}
     */
    public static function fromBytes(#[\SensitiveParameter] string $bytes): self
    {
        $publicKey = PublicKey::fromLeadingBytes($bytes);
        [
            $s2kUsage,
            $symmetric,
            $aead,
            $s2k,
            $iv,
            $keyData,
            $keyMaterial,
        ] = self::decode($bytes, $publicKey);
        return new self(
            $publicKey,
            $keyData,
            $keyMaterial,
            $s2kUsage,
            $symmetric,
            $s2k,
            $aead,
            $iv,
        );
    }

    /**
     * Generate secret key packet
     *
     * @param KeyAlgorithm $keyAlgorithm
     * @param RsaKeySize $rsaKeySize
     * @param EcAlgorithm $curve
     * @param DateTimeInterface $time
     * @return self
     */
    public static function generate(
        KeyAlgorithm $keyAlgorithm = KeyAlgorithm::RsaEncryptSign,
        RsaKeySize $rsaKeySize = RsaKeySize::Normal,
        EcAlgorithm $curve = EcAlgorithm::Secp521r1,
        ?DateTimeInterface $time = null,
    ): self {
        $keyMaterial = self::generateKeyMaterial(
            $keyAlgorithm,
            $rsaKeySize,
            $curve,
        );
        return new self(
            new PublicKey(
                $keyAlgorithm->keyVersion(),
                $time ?? new \DateTime(),
                $keyAlgorithm,
                $keyMaterial->getPublicMaterial(),
            ),
            $keyMaterial->toBytes(),
            $keyMaterial,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        $isV6 = $this->getVersion() === KeyVersion::V6->value;
        if ($this->isEncrypted()) {
            $optBytes = implode([
                $this->symmetric->value,
                !empty($this->aead) ? $this->aead->value : "",
                $isV6 ? chr($this->s2k->getLength()) : "",
                $this->s2k->toBytes(),
                $this->iv,
            ]);
            return implode([
                $this->publicKey->toBytes(),
                $this->s2kUsage->value,
                $isV6 ? chr(strlen($optBytes)) : "",
                $optBytes,
                $this->keyData,
            ]);
        } else {
            return implode([
                $this->publicKey->toBytes(),
                S2kUsage::None->value,
                $this->keyData,
                $isV6 ? "" : Helper::computeChecksum($this->keyData),
            ]);
        }
    }

    /**
     * {@inheritdoc}
     */
    public function getVersion(): int
    {
        return $this->publicKey->getVersion();
    }

    /**
     * {@inheritdoc}
     */
    public function getCreationTime(): DateTimeInterface
    {
        return $this->publicKey->getCreationTime();
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyAlgorithm(): KeyAlgorithm
    {
        return $this->publicKey->getKeyAlgorithm();
    }

    /**
     * {@inheritdoc}
     */
    public function isSigningKey(): bool
    {
        return $this->publicKey->isSigningKey();
    }

    /**
     * {@inheritdoc}
     */
    public function isEncryptionKey(): bool
    {
        return $this->publicKey->isEncryptionKey();
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyMaterial(): ?KeyMaterialInterface
    {
        return $this->keyMaterial;
    }

    /**
     * {@inheritdoc}
     */
    public function getFingerprint(bool $toHex = false): string
    {
        return $this->publicKey->getFingerprint($toHex);
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyId(bool $toHex = false): string
    {
        return $this->publicKey->getKeyId($toHex);
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyStrength(): int
    {
        return $this->publicKey->getKeyStrength();
    }

    /**
     * {@inheritdoc}
     */
    public function isSubkey(): bool
    {
        return $this instanceof SubkeyPacketInterface;
    }

    /**
     * {@inheritdoc}
     */
    public function getPreferredHash(
        ?HashAlgorithm $preferredHash = null,
    ): HashAlgorithm {
        return $this->publicKey->getPreferredHash($preferredHash);
    }

    /**
     * {@inheritdoc}
     */
    public function getSignBytes(): string
    {
        return $this->publicKey->getSignBytes();
    }

    /**
     * {@inheritdoc}
     */
    public function getSecretKeyMaterialInterface(): ?SecretKeyMaterialInterface
    {
        return $this->keyMaterial instanceof SecretKeyMaterialInterface
            ? $this->keyMaterial
            : null;
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicKey(): KeyPacketInterface
    {
        return $this->publicKey;
    }

    /**
     * {@inheritdoc}
     */
    public function isEncrypted(): bool
    {
        return $this->s2k instanceof S2kInterface &&
            $this->s2kUsage !== S2kUsage::None;
    }

    /**
     * {@inheritdoc}
     */
    public function isDecrypted(): bool
    {
        return $this->keyMaterial instanceof KeyMaterialInterface;
    }

    /**
     * {@inheritdoc}
     */
    public function encrypt(
        #[\SensitiveParameter] string $passphrase,
        SymmetricAlgorithm $symmetric = SymmetricAlgorithm::Aes256,
        ?AeadAlgorithm $aead = null,
    ): self {
        if ($this->isDecrypted()) {
            [$encrypted, $iv, $s2k] = $this->encryptKeyMaterial(
                $passphrase,
                $symmetric,
                $aead,
            );
            return new self(
                $this->getPublicKey(),
                $encrypted,
                $this->getKeyMaterial(),
                $aead instanceof AeadAlgorithm
                    ? S2kUsage::AeadProtect
                    : S2kUsage::Cfb,
                $symmetric,
                $s2k,
                $aead,
                $iv,
            );
        } else {
            return $this;
        }
    }

    /**
     * {@inheritdoc}
     */
    public function decrypt(#[\SensitiveParameter] string $passphrase): self
    {
        if ($this->isDecrypted()) {
            return $this;
        } else {
            // RFC 9580, section 9.5: a secret in a version 6 packet is not
            // decrypted with an S2K KDF over MD5, SHA-1 or RIPEMD-160.
            if (
                $this->getVersion() === KeyVersion::V6->value &&
                $this->s2k instanceof GenericS2k
            ) {
                Helper::assertHash($this->s2k->getHashAlgorithm());
                // RFC 9580, section 3.7.2: Simple S2K is not generated; a
                // version 6 key never needs it for backward compatibility.
                if ($this->s2k->getType() === S2kType::Simple) {
                    throw new \RuntimeException(
                        "A secret in a version 6 packet is not decrypted with Simple S2K.",
                    );
                }
            }
            Helper::assertSymmetric($this->symmetric);
            return new self(
                $this->getPublicKey(),
                $this->getKeyData(),
                $this->decryptKeyData($passphrase),
                $this->getS2kUsage(),
                $this->getSymmetric(),
                $this->getS2k(),
                $this->getAead(),
                $this->getIv(),
            );
        }
    }

    /**
     * Get S2k usage
     *
     * @return S2kUsage
     */
    public function getS2kUsage(): S2kUsage
    {
        return $this->s2kUsage;
    }

    /**
     * Get symmetric algorithm
     *
     * @return SymmetricAlgorithm
     */
    public function getSymmetric(): SymmetricAlgorithm
    {
        return $this->symmetric;
    }

    /**
     * Get string 2 key
     *
     * @return S2kInterface
     */
    public function getS2k(): ?S2kInterface
    {
        return $this->s2k;
    }

    /**
     * {@inheritdoc}
     */
    public function getAead(): ?AeadAlgorithm
    {
        return $this->aead;
    }

    /**
     * Get initialization vector
     *
     * @return string
     */
    public function getIv(): string
    {
        return $this->iv;
    }

    /**
     * Get key data
     *
     * @return string
     */
    public function getKeyData(): string
    {
        return $this->keyData;
    }

    /**
     * Decode secret key packet
     *
     * @param string $bytes
     * @param PublicKeyPacketInterface $publicKey
     * @return array
     */
    protected static function decode(
        #[\SensitiveParameter] string $bytes,
        PublicKeyPacketInterface $publicKey,
    ): array {
        $offset = strlen($publicKey->toBytes());
        $isV6 = $publicKey->getVersion() === KeyVersion::V6->value;
        $s2kUsage = S2kUsage::from($bytes[$offset++]);

        // Only for a version 6 packet where the secret key material encrypted
        if ($isV6 && $s2kUsage !== S2kUsage::None) {
            $offset++;
        }

        $s2k = null;
        $aead = null;
        switch ($s2kUsage) {
            case S2kUsage::MalleableCfb:
            case S2kUsage::Cfb:
            case S2kUsage::AeadProtect:
                // one-octet symmetric encryption algorithm.
                $symmetric = SymmetricAlgorithm::from($bytes[$offset++]);

                // If s2k usage octet was 253, a one-octet AEAD algorithm.
                if ($s2kUsage === S2kUsage::AeadProtect) {
                    $aead = AeadAlgorithm::from($bytes[$offset++]);
                }

                // Only for a version 6 packet, and if string-to-key usage
                // octet was 253 or 254, an one-octet count of the following field.
                if (
                    $isV6 &&
                    ($s2kUsage === S2kUsage::AeadProtect ||
                        $s2kUsage === S2kUsage::Cfb)
                ) {
                    $offset++;
                }

                $s2kType = S2kType::from($bytes[$offset]);
                $s2k =
                    $s2kType === S2kType::Argon2
                        ? Argon2S2k::fromBytes(substr($bytes, $offset))
                        : GenericS2k::fromBytes(substr($bytes, $offset));
                $offset += $s2kType->dataLength();
                break;
            default:
                $symmetric = SymmetricAlgorithm::Plaintext;
                break;
        }

        $iv = "";
        if ($aead instanceof AeadAlgorithm) {
            $iv = substr($bytes, $offset, $aead->ivLength());
        } else {
            $iv = substr($bytes, $offset, $symmetric->blockSize());
        }
        $offset += strlen($iv);

        $keyMaterial = null;
        $keyData = substr($bytes, $offset);
        if ($s2kUsage === S2kUsage::None) {
            if (!$isV6) {
                $checksum = substr($keyData, strlen($keyData) - 2);
                $keyData = substr($keyData, 0, strlen($keyData) - 2);
                if (
                    !hash_equals(Helper::computeChecksum($keyData), $checksum)
                ) {
                    throw new \RuntimeException("Key checksum mismatch!");
                }
            }
            $keyMaterial = self::readKeyMaterial($keyData, $publicKey);
        }
        return [
            $s2kUsage,
            $symmetric,
            $aead,
            $s2k,
            $iv,
            $keyData,
            $keyMaterial,
        ];
    }

    /**
     * Generate secret key material
     *
     * @param KeyAlgorithm $keyAlgorithm
     * @param RsaKeySize $rsaKeySize
     * @param EcAlgorithm $curve
     * @return KeyMaterialInterface
     */
    protected static function generateKeyMaterial(
        KeyAlgorithm $keyAlgorithm = KeyAlgorithm::RsaEncryptSign,
        RsaKeySize $rsaKeySize = RsaKeySize::Normal,
        EcAlgorithm $curve = EcAlgorithm::Secp521r1,
    ): KeyMaterialInterface {
        return match ($keyAlgorithm) {
            KeyAlgorithm::RsaEncryptSign,
            KeyAlgorithm::RsaEncrypt,
            KeyAlgorithm::RsaSign
                => KeyMaterial\RsaSecretKeyMaterialInterface::generate($rsaKeySize),
            KeyAlgorithm::Ecdh => KeyMaterial\EcDhSecretKeyMaterialInterface::generate($curve),
            KeyAlgorithm::EcDsa => KeyMaterial\EcDsaSecretKeyMaterialInterface::generate($curve),
            KeyAlgorithm::EdDsaLegacy
                => KeyMaterial\EdDsaLegacySecretKeyMaterialInterface::generate(),
            KeyAlgorithm::X25519 => KeyMaterial\MontgomerySecretKeyMaterialInterface::generate(
                MontgomeryCurve::Curve25519
            ),
            KeyAlgorithm::X448 => KeyMaterial\MontgomerySecretKeyMaterialInterface::generate(
                MontgomeryCurve::Curve448
            ),
            KeyAlgorithm::Ed25519 => KeyMaterial\EdDsaSecretKeyMaterialInterface::generate(
                EdDsaCurve::Ed25519
            ),
            KeyAlgorithm::Ed448 => KeyMaterial\EdDsaSecretKeyMaterialInterface::generate(
                EdDsaCurve::Ed448
            ),
            KeyAlgorithm::MlDsa65Ed25519 => KeyMaterial\MlDsaSecretKeyMaterialInterface::generate(
                EdDsaCurve::Ed25519
            ),
            KeyAlgorithm::MlDsa87Ed448 => KeyMaterial\MlDsaSecretKeyMaterialInterface::generate(
                EdDsaCurve::Ed448
            ),
            KeyAlgorithm::SlhDsaShake128s => KeyMaterial\SlhDsaSecretKeyMaterialInterface::generate(
                SlhDsaAlgorithm::SlhDsaShake128s
            ),
            KeyAlgorithm::SlhDsaShake128f => KeyMaterial\SlhDsaSecretKeyMaterialInterface::generate(
                SlhDsaAlgorithm::SlhDsaShake128f
            ),
            KeyAlgorithm::SlhDsaShake256s => KeyMaterial\SlhDsaSecretKeyMaterialInterface::generate(
                SlhDsaAlgorithm::SlhDsaShake256s
            ),
            KeyAlgorithm::MlKem768X25519 => KeyMaterial\MlKemSecretKeyMaterialInterface::generate(
                MontgomeryCurve::Curve25519
            ),
            KeyAlgorithm::MlKem1024X448 => KeyMaterial\MlKemSecretKeyMaterialInterface::generate(
                MontgomeryCurve::Curve448
            ),
            default => throw new \RuntimeException(
                "Key algorithm {$keyAlgorithm->name} is unsupported.",
            ),
        };
    }

    /**
     * Encrypt secret key material
     *
     * @param string $passphrase
     * @param SymmetricAlgorithm $symmetric
     * @param AeadAlgorithm $aead
     * @return array
     */
    protected function encryptKeyMaterial(
        #[\SensitiveParameter] string $passphrase,
        SymmetricAlgorithm $symmetric = SymmetricAlgorithm::Aes256,
        ?AeadAlgorithm $aead = null,
    ): array {
        Helper::assertSymmetric($symmetric);

        $aeadProtect = $aead instanceof AeadAlgorithm;
        if ($aeadProtect && $this->getVersion() !== KeyVersion::V6->value) {
            throw new \InvalidArgumentException(
                "Using AEAD with version {$this->getVersion()} of the key packet is not allowed.",
            );
        }

        $s2k =
            $aeadProtect && Argon2S2k::argon2Supported()
                ? Helper::stringToKey(S2kType::Argon2)
                : Helper::stringToKey(S2kType::Iterated);

        $iv = $aeadProtect
            ? random_bytes($aead->ivLength())
            : random_bytes($symmetric->blockSize());

        $packetTag = $this->getTagByte();
        $kek = self::produceEncryptionKey(
            $passphrase,
            $symmetric,
            $s2k,
            $aead,
            $packetTag,
            $this->publicKey->getVersion(),
        );
        $clearText = $this->keyMaterial?->toBytes() ?? "";

        if ($aeadProtect) {
            $cipher = $aead->cipherEngine($kek, $symmetric);
            $encrypted = $cipher->encrypt(
                $clearText,
                $iv,
                implode([$packetTag, $this->publicKey->toBytes()]),
            );
        } else {
            $cipher = $symmetric->cipherEngine(S2kUsage::Cfb->name);
            $cipher->disablePadding();
            $cipher->setIV($iv);
            $cipher->setKey($kek);

            $encrypted = $cipher->encrypt(
                implode([$clearText, hash(self::HASH_ALGO, $clearText, true)]),
            );
        }
        return [$encrypted, $iv, $s2k];
    }

    /**
     * Decrypt encrypted key data
     *
     * @param string $passphrase
     * @return KeyMaterialInterface
     */
    protected function decryptKeyData(#[\SensitiveParameter] string $passphrase): KeyMaterialInterface
    {
        $keyData = $this->keyData;
        if ($this->isEncrypted()) {
            $packetTag = $this->getTagByte();
            $kek = self::produceEncryptionKey(
                $passphrase,
                $this->symmetric,
                $this->s2k,
                $this->aead,
                $packetTag,
                $this->publicKey->getVersion(),
            );

            if ($this->aead instanceof AeadAlgorithm) {
                $cipher = $this->aead->cipherEngine($kek, $this->symmetric);
                $keyData = $cipher->decrypt(
                    $this->keyData,
                    $this->iv,
                    implode([$packetTag, $this->publicKey->toBytes()]),
                );
            } else {
                $cipher = $this->symmetric->cipherEngine(S2kUsage::Cfb->name);
                $cipher->disablePadding();
                $cipher->setIV($this->iv);
                $cipher->setKey($kek);
                $decrypted = $cipher->decrypt($this->keyData);
                $length =
                    strlen($decrypted) - HashAlgorithm::Sha1->digestSize();
                $keyData = substr($decrypted, 0, $length);
                $hashText = substr($decrypted, $length);
                $hashed = hash(self::HASH_ALGO, $keyData, true);
                if (!hash_equals($hashed, $hashText)) {
                    throw new \RuntimeException("Incorrect key passphrase.");
                }
            }
        }

        return self::readKeyMaterial($keyData, $this->publicKey);
    }

    /**
     * Derive encryption key
     *
     * @param string $passphrase
     * @param SymmetricAlgorithm $symmetric
     * @param S2kInterface $s2k
     * @param AeadAlgorithm $aead
     * @param string $packetTag
     * @param int $version
     * @return string
     */
    private static function produceEncryptionKey(
        #[\SensitiveParameter] string $passphrase,
        SymmetricAlgorithm $symmetric,
        ?S2kInterface $s2k = null,
        ?AeadAlgorithm $aead = null,
        string $packetTag = "",
        int $version = 6,
    ): string {
        if ($s2k?->getType() === S2kType::Argon2 && empty($aead)) {
            throw new \InvalidArgumentException(
                "Using Argon2 S2K without AEAD is not allowed.",
            );
        }
        $derivedKey =
            $s2k?->produceKey($passphrase, $symmetric->keySizeInByte()) ??
            str_repeat(Helper::ZERO_CHAR, $symmetric->keySizeInByte());
        if ($aead instanceof AeadAlgorithm) {
            return hash_hkdf(
                Config::HKDF_ALGO,
                $derivedKey,
                $symmetric->keySizeInByte(),
                implode([
                    $packetTag,
                    chr($version),
                    $symmetric->value,
                    $aead->value,
                ]),
            );
        }
        return $derivedKey;
    }

    private static function readKeyMaterial(
        #[\SensitiveParameter] string $bytes,
        PublicKey $publicKey,
    ): KeyMaterialInterface {
        try {
            $keyMaterial = match ($publicKey->getKeyAlgorithm()) {
                KeyAlgorithm::RsaEncryptSign,
                KeyAlgorithm::RsaEncrypt,
                KeyAlgorithm::RsaSign
                    => KeyMaterial\RsaSecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    $publicKey->getKeyMaterial(),
                ),
                KeyAlgorithm::Dsa => KeyMaterial\DsaSecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    $publicKey->getKeyMaterial(),
                ),
                KeyAlgorithm::Ecdh => KeyMaterial\EcDHSecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    $publicKey->getKeyMaterial(),
                ),
                KeyAlgorithm::EcDsa => KeyMaterial\EcDsaSecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    $publicKey->getKeyMaterial(),
                ),
                KeyAlgorithm::EdDsaLegacy
                    => KeyMaterial\EdDsaLegacySecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    $publicKey->getKeyMaterial(),
                ),
                KeyAlgorithm::X25519 => KeyMaterial\MontgomerySecretKeyMaterialInterface::fromBytes(
                    substr($bytes, 0, MontgomeryCurve::Curve25519->payloadSize()),
                    $publicKey->getKeyMaterial(),
                ),
                KeyAlgorithm::X448 => KeyMaterial\MontgomerySecretKeyMaterialInterface::fromBytes(
                    substr($bytes, 0, MontgomeryCurve::Curve448->payloadSize()),
                    $publicKey->getKeyMaterial(),
                ),
                KeyAlgorithm::Ed25519 => KeyMaterial\EdDsaSecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    $publicKey->getKeyMaterial(),
                    EdDsaCurve::Ed25519,
                ),
                KeyAlgorithm::MlKem768X25519
                    => KeyMaterial\MlKem768X25519SecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    $publicKey->getKeyMaterial(),
                ),
                KeyAlgorithm::Ed448 => KeyMaterial\EdDsaSecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    $publicKey->getKeyMaterial(),
                    EdDsaCurve::Ed448,
                ),
                KeyAlgorithm::MlDsa65Ed25519 => KeyMaterial\MlDsaSecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    $publicKey->getKeyMaterial(),
                ),
                KeyAlgorithm::MlDsa87Ed448 => KeyMaterial\MlDsaSecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    $publicKey->getKeyMaterial(),
                ),
                KeyAlgorithm::SlhDsaShake128s => KeyMaterial\SlhDsaSecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    SlhDsaAlgorithm::SlhDsaShake128s,
                    $publicKey->getKeyMaterial(),
                ),
                KeyAlgorithm::SlhDsaShake128f => KeyMaterial\SlhDsaSecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    SlhDsaAlgorithm::SlhDsaShake128f,
                    $publicKey->getKeyMaterial(),
                ),
                KeyAlgorithm::SlhDsaShake256s => KeyMaterial\SlhDsaSecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    SlhDsaAlgorithm::SlhDsaShake256s,
                    $publicKey->getKeyMaterial(),
                ),
                KeyAlgorithm::MlKem768X25519 => KeyMaterial\MlKemSecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    $publicKey->getKeyMaterial(),
                ),
                KeyAlgorithm::MlKem1024X448 => KeyMaterial\MlKemSecretKeyMaterialInterface::fromBytes(
                    $bytes,
                    $publicKey->getKeyMaterial(),
                ),
                default => throw new \RuntimeException(
                    "Key algorithm {$publicKey->getKeyAlgorithm()->name} is unsupported.",
                ),
            };
            if (!$keyMaterial->isValid()) {
                throw new \RuntimeException("Key material is not consistent.");
            }
        } catch (NoKeyLoadedException) {
            // phpseclib refuses parameters that do not form a key of the
            // algorithm; the key packet is rejected as malformed.
            throw new \UnexpectedValueException(
                "Key material does not form a {$publicKey->getKeyAlgorithm()->name} key.",
            );
        } catch (\Throwable $e) {
            // The key material can stand in the arguments of the trace of
            // an exception from below, also from a library that does not
            // mark them. Give its class and message without that trace.
            throw self::withoutTrace($e);
        }
        return $keyMaterial;
    }

    /**
     * An exception of the same class and message, without the trace and the
     * previous exception of the given one.
     *
     * @param \Throwable $e
     * @return \Throwable
     */
    private static function withoutTrace(
        #[\SensitiveParameter] \Throwable $e,
    ): \Throwable
    {
        try {
            return new ($e::class)($e->getMessage());
        } catch (\Throwable) {
            return new \RuntimeException($e->getMessage());
        }
    }
}
