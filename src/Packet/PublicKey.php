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
use OpenPGP\Contracts\KeyMaterial\HasEcPublicKey;
use OpenPGP\Contracts\KeyMaterial\KeyMaterial as KeyMaterialInterface;
use OpenPGP\Contracts\Packet\KeyPacket;
use OpenPGP\Contracts\Packet\PublicKeyPacket;
use OpenPGP\Contracts\Packet\SubkeyPacket;
use OpenPGP\Enum\EcAlgorithm;
use OpenPGP\Enum\EdDsaCurve;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Enum\KeyVersion;
use OpenPGP\Enum\MontgomeryCurve;
use OpenPGP\Enum\PacketTag;
use OpenPGP\Enum\SlhDsaAlgorithm;
use OpenPGP\KeyMaterial;
use phpseclib4\Common\Functions\Strings;

/**
 * Implementation an OpenPGP public key packet (Tag 6).
 *
 * See RFC 9580, section 5.5.2.
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class PublicKey extends AbstractPacket implements PublicKeyPacket
{
    public const int KEY_ID_SIZE = 8;

    /**
     * Fingerprint bytes
     */
    private readonly string $fingerprint;

    /**
     * Key ID bytes
     */
    private readonly string $keyID;

    /**
     * Constructor
     *
     * @param int $version
     * @param DateTimeInterface $creationTime
     * @param KeyAlgorithm $keyAlgorithm
     * @param KeyMaterialInterface $keyMaterial
     * @return self
     */
    public function __construct(
        private readonly int $version,
        private readonly DateTimeInterface $creationTime,
        private readonly KeyAlgorithm $keyAlgorithm,
        private readonly KeyMaterialInterface $keyMaterial,
    ) {
        parent::__construct(
            $this instanceof SubkeyPacket
                ? PacketTag::PublicSubkey
                : PacketTag::PublicKey,
        );
        if (
            $version !== KeyVersion::V4->value &&
            $version !== KeyVersion::V6->value
        ) {
            throw new \InvalidArgumentException(
                "Version {$version} of the key packet is unsupported.",
            );
        }
        $isV6 = $version === KeyVersion::V6->value;

        if ($isV6) {
            if ($keyMaterial instanceof HasEcPublicKey) {
                $curve = $keyMaterial->getEcAlgorithm();
                if ($curve === EcAlgorithm::Ed25519 || $curve === EcAlgorithm::Curve25519) {
                    throw new \InvalidArgumentException(
                        "Legacy curve {$curve->name} cannot be used with v{$version} key packet.",
                    );
                }
            }
            if (
                $keyAlgorithm === KeyAlgorithm::Dsa ||
                $keyAlgorithm === KeyAlgorithm::ElGamal
            ) {
                throw new \InvalidArgumentException(
                    "Key algorithm {$keyAlgorithm->name} cannot be used with v{$version} key packet.",
                );
            }
        }

        if (!extension_loaded('pqcrypto') &&
            ($keyAlgorithm === KeyAlgorithm::SlhDsaShake128s ||
            $keyAlgorithm === KeyAlgorithm::SlhDsaShake128f ||
            $keyAlgorithm === KeyAlgorithm::SlhDsaShake256s)) {
            throw new \InvalidArgumentException(
                "SLH-DSA key algorithms require pqcrypto extension!",
            );
        }

        $this->fingerprint = $isV6
            ? hash(KeyVersion::V6->hashAlgo(), $this->getSignBytes(), true)
            : hash(KeyVersion::V4->hashAlgo(), $this->getSignBytes(), true);
        $this->keyID = $isV6
            ? substr($this->fingerprint, 0, self::KEY_ID_SIZE)
            : substr($this->fingerprint, 12, self::KEY_ID_SIZE);
    }

    /**
     * {@inheritdoc}
     */
    public static function fromBytes(#[\SensitiveParameter] string $bytes): self
    {
        $key = static::fromLeadingBytes($bytes);
        if (strlen($key->toBytes()) !== strlen($bytes)) {
            throw new \UnexpectedValueException(
                "Key packet has octets after the key material.",
            );
        }
        return $key;
    }

    /**
     * Read a key from the start of the given bytes; a secret key packet
     * continues after it. The fingerprint is computed over the octets as
     * received (RFC 9580, section 5.5.4), so key material that this
     * library would write differently is rejected.
     *
     * @param string $bytes
     * @return static
     */
    public static function fromLeadingBytes(
        #[\SensitiveParameter] string $bytes,
    ): static
    {
        [$version, $creationTime, $keyAlgorithm, $keyMaterial] = self::decode(
            $bytes,
        );
        $key = new static(
            $version,
            $creationTime,
            $keyAlgorithm,
            $keyMaterial,
        );
        $received = substr($bytes, 0, strlen($key->toBytes()));
        if ($received !== $key->toBytes()) {
            throw new \UnexpectedValueException(
                "Key material is not encoded as received.",
            );
        }
        return $key;
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        $kmBytes = $this->keyMaterial->toBytes();
        return implode([
            chr($this->version),
            pack("N", $this->creationTime->getTimestamp()),
            $this->keyAlgorithm->value,
            $this->version === KeyVersion::V6->value
                ? pack("N", strlen($kmBytes))
                : "",
            $kmBytes,
        ]);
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
    public function getCreationTime(): DateTimeInterface
    {
        return $this->creationTime;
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
    public function getPublicKey(): KeyPacket
    {
        return $this;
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
        return $toHex
            ? Strings::bin2hex($this->fingerprint)
            : $this->fingerprint;
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyID(bool $toHex = false): string
    {
        return $toHex ? Strings::bin2hex($this->keyID) : $this->keyID;
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyStrength(): int
    {
        return $this->keyMaterial->getKeyLength();
    }

    /**
     * {@inheritdoc}
     */
    public function isSubkey(): bool
    {
        return $this instanceof SubkeyPacket;
    }

    /**
     * {@inheritdoc}
     */
    public function isSigningKey(): bool
    {
        return $this->keyAlgorithm->forSigning();
    }

    /**
     * {@inheritdoc}
     */
    public function isEncryptionKey(): bool
    {
        return $this->keyAlgorithm->forEncryption();
    }

    /**
     * {@inheritdoc}
     */
    public function getPreferredHash(
        ?HashAlgorithm $preferredHash = null,
    ): HashAlgorithm {
        return match (true) {
            $this->keyMaterial instanceof HasEcPublicKey
                => $this->keyMaterial->getEcAlgorithm()->hashAlgorithm(),
            $this->keyAlgorithm === KeyAlgorithm::Ed25519
                => EdDsaCurve::Ed25519->hashAlgorithm(),
            $this->keyAlgorithm === KeyAlgorithm::Ed448
                => EdDsaCurve::Ed448->hashAlgorithm(),
            default => $preferredHash ?? Config::getPreferredHash(),
        };
    }

    /**
     * {@inheritdoc}
     */
    public function getSignBytes(): string
    {
        $bytes = $this->toBytes();
        $format = $this->version === KeyVersion::V6->value ? "N" : "n";
        return implode([
            chr(0x95 + $this->version),
            pack($format, strlen($bytes)),
            $bytes,
        ]);
    }

    /**
     * Decode public key packet
     *
     * @param string $bytes
     * @return array
     */
    protected static function decode(#[\SensitiveParameter] string $bytes): array
    {
        $offset = 0;

        // A one-octet version number.
        $version = ord($bytes[$offset++]);

        // A four-octet number denoting the time that the key was created.
        $creationTime = (new \DateTime)->setTimestamp(
            Helper::bytesToLong($bytes, $offset),
        );
        $offset += 4;

        // A one-octet number denoting the public-key algorithm of this key.
        $keyAlgorithm = KeyAlgorithm::from($bytes[$offset++]);

        if ($version === KeyVersion::V6->value) {
            // - A four-octet scalar octet count for the following key material.
            $offset += 4;
        }

        // A series of values comprising the key material.
        $keyMaterial = self::readKeyMaterial(
            substr($bytes, $offset),
            $keyAlgorithm,
        );

        return [$version, $creationTime, $keyAlgorithm, $keyMaterial];
    }

    private static function readKeyMaterial(
        string $bytes,
        KeyAlgorithm $keyAlgorithm,
    ): KeyMaterialInterface {
        return match ($keyAlgorithm) {
            KeyAlgorithm::RsaEncryptSign,
            KeyAlgorithm::RsaEncrypt,
            KeyAlgorithm::RsaSign
                => KeyMaterial\RsaPublicKeyMaterial::fromBytes($bytes),
            KeyAlgorithm::Ecdh => KeyMaterial\EcDhPublicKeyMaterial::fromBytes($bytes),
            KeyAlgorithm::EcDsa => KeyMaterial\EcDsaPublicKeyMaterial::fromBytes(
                $bytes,
            ),
            KeyAlgorithm::EdDsaLegacy
                => KeyMaterial\EdDSALegacyPublicKeyMaterial::fromBytes($bytes),
            KeyAlgorithm::X25519 => KeyMaterial\MontgomeryPublicKeyMaterial::fromBytes(
                substr($bytes, 0, MontgomeryCurve::Curve25519->payloadSize()),
            ),
            KeyAlgorithm::X448 => KeyMaterial\MontgomeryPublicKeyMaterial::fromBytes(
                substr($bytes, 0, MontgomeryCurve::Curve448->payloadSize()),
            ),
            KeyAlgorithm::Ed25519 => KeyMaterial\EdDsaPublicKeyMaterial::fromEd25519Bytes(
                $bytes,
            ),
            KeyAlgorithm::Ed448 => KeyMaterial\EdDsaPublicKeyMaterial::fromEd448Bytes(
                $bytes,
            ),
            KeyAlgorithm::MlDsa65Ed25519 => KeyMaterial\MlDsaPublicKeyMaterial::fromBytes(
                $bytes, EdDsaCurve::Ed25519
            ),
            KeyAlgorithm::MlDsa87Ed448 => KeyMaterial\MlDsaPublicKeyMaterial::fromBytes(
                $bytes, EdDsaCurve::Ed448
            ),
            KeyAlgorithm::SlhDsaShake128s => Key\SlhDsaPublicKeyMaterial::fromBytes(
                $bytes, SlhDsaAlgorithm::SlhDsaShake128s
            ),
            KeyAlgorithm::SlhDsaShake128f => Key\SlhDsaPublicKeyMaterial::fromBytes(
                $bytes, SlhDsaAlgorithm::SlhDsaShake128f
            ),
            KeyAlgorithm::SlhDsaShake256s => Key\SlhDsaPublicKeyMaterial::fromBytes(
                $bytes, SlhDsaAlgorithm::SlhDsaShake256s
            ),
            KeyAlgorithm::MlKem768X25519 => Key\MlKemPublicKeyMaterial::fromBytes(
                $bytes, MontgomeryCurve::Curve25519
            ),
            KeyAlgorithm::MlKem1024X448 => Key\MlKemPublicKeyMaterial::fromBytes(
                $bytes, MontgomeryCurve::Curve448
            ),
            default => throw new \RuntimeException(
                "Key algorithm {$keyAlgorithm->name} is unsupported.",
            ),
        };
    }
}
