<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet;

use OpenPGP\Common\Helper;
use OpenPGP\Contracts\Packet\KeyPacket;
use OpenPGP\Contracts\Packet\SecretKeyPacket;
use OpenPGP\Contracts\SessionKey\EncryptedSessionKey;
use OpenPGP\Contracts\SessionKey\SessionKeyCryptor;
use OpenPGP\Contracts\SessionKey\SessionKey as SessionKeyInterfaice;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Enum\KeyVersion;
use OpenPGP\Enum\MontgomeryCurve;
use OpenPGP\Enum\PacketTag;
use OpenPGP\Enum\SymmetricAlgorithm;
use OpenPGP\SessionKey;
use phpseclib4\Common\Functions\Strings;

/**
 * Implementation Public-Key Encrypted Session Key (PKESK) packet (Tag 1).
 *
 * See RFC 9580, section 5.1.
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class PublicKeyEncryptedSessionKey extends AbstractPacket implements
    EncryptedSessionKey
{
    public const int VERSION_3 = 3;
    public const int VERSION_6 = 6;

    /**
     * Constructor
     *
     * @param string $keyID
     * @param int $keyVersion
     * @param string $keyFingerprint
     * @param KeyAlgorithm $keyAlgorithm
     * @param SessionKeyCryptor $sessionKeyCryptor
     * @param SessionKeyInterfaice $sessionKey
     * @return self
     */
    public function __construct(
        private readonly int $version,
        private readonly string $keyID,
        private readonly int $keyVersion,
        private readonly string $keyFingerprint,
        private readonly KeyAlgorithm $keyAlgorithm,
        private readonly SessionKeyCryptor $sessionKeyCryptor,
        private readonly ?SessionKeyInterfaice $sessionKey = null,
    ) {
        parent::__construct(PacketTag::PublicKeyEncryptedSessionKey);
        if ($version !== self::VERSION_3 && $version !== self::VERSION_6) {
            throw new \InvalidArgumentException(
                "Version {$version} of the PKESK packet is unsupported.",
            );
        }
        if ($keyAlgorithm === KeyAlgorithm::ElGamal) {
            throw new \InvalidArgumentException(
                "Key algorithm {$keyAlgorithm->name} cannot be used with v{$version} PKESK packet.",
            );
        }
    }

    /**
     * {@inheritdoc}
     */
    public static function fromBytes(string $bytes): self
    {
        $offset = 0;
        $version = ord($bytes[$offset++]);

        if ($version === self::VERSION_6) {
            $length = ord($bytes[$offset++]);
            if ($length === 0) {
                // An anonymous recipient (RFC 9580, section 5.1.2): no key
                // version and no fingerprint follow.
                $keyVersion = 0;
                $keyFingerprint = "";
                $keyID = str_repeat("\x00", PublicKey::KEY_ID_SIZE);
            } else {
                $keyVersion = ord($bytes[$offset++]);
                $keyFingerprint = substr($bytes, $offset, $length - 1);
                $offset += $length - 1;
                $keyID =
                    $keyVersion === KeyVersion::V6->value
                        ? substr($keyFingerprint, 0, PublicKey::KEY_ID_SIZE)
                        : substr($keyFingerprint, 12, PublicKey::KEY_ID_SIZE);
            }
        } else {
            $keyID = substr($bytes, $offset, PublicKey::KEY_ID_SIZE);
            $offset += PublicKey::KEY_ID_SIZE;
            $keyVersion = 0;
            $keyFingerprint = "";
        }

        $keyAlgorithm = KeyAlgorithm::from($bytes[$offset++]);
        if ($version === self::VERSION_6) {
            Helper::assertWellFormedMPIs(
                substr($bytes, $offset),
                match ($keyAlgorithm) {
                    KeyAlgorithm::RsaEncryptSign,
                    KeyAlgorithm::RsaEncrypt,
                    KeyAlgorithm::Ecdh
                        => 1,
                    KeyAlgorithm::ElGamal => 2,
                    default => 0,
                },
                "PKESK",
            );
        }

        return new self(
            $version,
            $keyID,
            $keyVersion,
            $keyFingerprint,
            $keyAlgorithm,
            self::readMaterial(
                substr($bytes, $offset),
                $keyAlgorithm,
                $version,
            ),
        );
    }

    /**
     * Encrypt session key
     *
     * Without a version, the version follows the key version.
     * A v3 PKESK packet precedes a v1 SEIPD packet and a v6 PKESK packet
     * a v2 SEIPD packet (RFC 9580, section 10.3.2.1).
     *
     * @param KeyPacket $keyPacket
     * @param SessionKeyInterfaice $sessionKey
     * @param int $version
     * @return self
     */
    public static function encryptSessionKey(
        KeyPacket $keyPacket,
        SessionKeyInterfaice $sessionKey,
        ?int $version = null,
    ): self {
        $version ??=
            $keyPacket->getVersion() === self::VERSION_6
                ? self::VERSION_6
                : self::VERSION_3;
        return new self(
            $version,
            $keyPacket->getKeyID(),
            $keyPacket->getVersion(),
            $keyPacket->getFingerprint(),
            $keyPacket->getKeyAlgorithm(),
            self::produceSessionKeyCryptor($sessionKey, $keyPacket, $version),
            $sessionKey,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        $bytes = [chr($this->version)];
        if ($this->version === self::VERSION_6) {
            if ($this->keyVersion === 0 && $this->keyFingerprint === "") {
                // An anonymous recipient, as read.
                $bytes[] = "\0";
            } else {
                $bytes[] = chr(strlen($this->keyFingerprint) + 1);
                $bytes[] = chr($this->keyVersion);
                $bytes[] = $this->keyFingerprint;
            }
        } else {
            $bytes[] = $this->keyID;
        }
        $bytes[] = $this->keyAlgorithm->value;
        $bytes[] = $this->sessionKeyCryptor->toBytes();
        return implode($bytes);
    }

    /**
     * Get version
     *
     * @return int
     */
    public function getVersion(): int
    {
        return $this->version;
    }

    /**
     * Get public key id
     *
     * @param bool $toHex
     * @return string
     */
    public function getKeyID(bool $toHex = false): string
    {
        return $toHex ? Strings::bin2hex($this->keyID) : $this->keyID;
    }

    /**
     * Get public key version
     *
     * @return int
     */
    public function getKeyVersion(): int
    {
        return $this->keyVersion;
    }

    /**
     * Get public key fingerprint
     *
     * @param bool $toHex
     * @return string
     */
    public function getKeyFingerprint(bool $toHex = false): string
    {
        return $toHex
            ? Strings::bin2hex($this->keyFingerprint)
            : $this->keyFingerprint;
    }

    /**
     * Get public key algorithm
     *
     * @return KeyAlgorithm
     */
    public function getKeyAlgorithm(): KeyAlgorithm
    {
        return $this->keyAlgorithm;
    }

    /**
     * Get session key cryptor
     *
     * @return SessionKeyCryptor
     */
    public function getSessionKeyCryptor(): SessionKeyCryptor
    {
        return $this->sessionKeyCryptor;
    }

    /**
     * {@inheritdoc}
     */
    public function getSessionKey(): ?SessionKeyInterfaice
    {
        return $this->sessionKey;
    }

    /**
     * Decrypts session key
     *
     * @param SecretKeyPacket $secretKey
     * @return self
     */
    public function decrypt(SecretKeyPacket $secretKey): self
    {
        if ($this->sessionKey instanceof SessionKeyInterfaice) {
            return $this;
        } else {
            return new self(
                $this->version,
                $secretKey->getKeyID(),
                $secretKey->getVersion(),
                $secretKey->getFingerprint(),
                $secretKey->getKeyAlgorithm(),
                $this->sessionKeyCryptor,
                $this->decryptSessionKey($secretKey),
            );
        }
    }

    private function decryptSessionKey(
        SecretKeyPacket $secretKey,
    ): SessionKeyInterfaice {
        switch ($this->keyAlgorithm) {
            case KeyAlgorithm::RsaEncryptSign:
            case KeyAlgorithm::RsaEncrypt:
            case KeyAlgorithm::Ecdh:
                $keyData = $this->sessionKeyCryptor->decryptSessionKey(
                    $secretKey,
                );
                if ($this->version === self::VERSION_3) {
                    return SessionKey\SessionKey::fromBytes($keyData);
                } else {
                    $keyLength = strlen($keyData) - 2;
                    $sessionKey = new SessionKey\SessionKey(
                        substr($keyData, 0, $keyLength),
                    );
                    return $sessionKey->checksum(substr($keyData, $keyLength));
                }
                break;
            case KeyAlgorithm::X25519:
            case KeyAlgorithm::X448:
            case KeyAlgorithm::MlKem768X25519:
            case KeyAlgorithm::MlKem1024X448:
                $symmetric = $this->sessionKeyCryptor->getSymmetric();
                return $symmetric instanceof SymmetricAlgorithm
                    ? new SessionKey\SessionKey(
                        $this->sessionKeyCryptor->decryptSessionKey($secretKey),
                        $symmetric,
                    )
                    : new SessionKey\SessionKey(
                        $this->sessionKeyCryptor->decryptSessionKey($secretKey),
                    );
                break;
            default:
                throw new \RuntimeException(
                    "Key algorithm {$this->keyAlgorithm->name} is unsupported.",
                );
                break;
        }
    }

    private static function produceSessionKeyCryptor(
        SessionKeyInterfaice $sessionKey,
        KeyPacket $keyPacket,
        int $version,
    ): SessionKeyCryptor {
        return match ($keyPacket->getKeyAlgorithm()) {
            KeyAlgorithm::RsaEncryptSign,
            KeyAlgorithm::RsaEncrypt
                => SessionKey\RsaSessionKeyCryptor::encryptSessionKey(
                $version === self::VERSION_3
                    ? implode([
                        $sessionKey->toBytes(),
                        $sessionKey->computeChecksum(),
                    ])
                    : implode([
                        $sessionKey->getEncryptionKey(),
                        $sessionKey->computeChecksum(),
                    ]),
                $keyPacket->getKeyMaterial()->getPublicKey(),
            ),
            KeyAlgorithm::Ecdh => SessionKey\EcDhSessionKeyCryptor::encryptSessionKey(
                $version === self::VERSION_3
                    ? implode([
                        $sessionKey->toBytes(),
                        $sessionKey->computeChecksum(),
                    ])
                    : implode([
                        $sessionKey->getEncryptionKey(),
                        $sessionKey->computeChecksum(),
                    ]),
                $keyPacket,
            ),
            KeyAlgorithm::X25519,
            KeyAlgorithm::X448
                => SessionKey\MontgomerySessionKeyCryptor::encryptSessionKey(
                $sessionKey->getEncryptionKey(),
                $keyPacket->getPublicKey()->getKeyMaterial(),
                $version === self::VERSION_3
                    ? $sessionKey->getSymmetric()
                    : null,
            ),
            KeyAlgorithm::MlKem768X25519,
            KeyAlgorithm::MlKem1024X448
                => SessionKey\MlKemSessionKeyCryptor::encryptSessionKey(
                $sessionKey->getEncryptionKey(),
                $keyPacket->getPublicKey(),
                $version === self::VERSION_3
                    ? $sessionKey->getSymmetric()
                    : null,
            ),
            KeyAlgorithm::MlKem768X25519
                => SessionKey\MlKem768X25519SessionKeyCryptor::encryptSessionKey(
                $sessionKey->getEncryptionKey(),
                $keyPacket->getKeyMaterial(),
                $version === self::VERSION_3
                    ? $sessionKey->getSymmetric()
                    : null,
            ),
            default => throw new \RuntimeException(
                "Key algorithm {$keyPacket->getKeyAlgorithm()->name} is unsupported.",
            ),
        };
    }

    private static function readMaterial(
        string $bytes,
        KeyAlgorithm $keyAlgorithm,
        int $version = self::VERSION_6,
    ): SessionKeyCryptor {
        return match ($keyAlgorithm) {
            KeyAlgorithm::RsaEncryptSign,
            KeyAlgorithm::RsaEncrypt
                => SessionKey\RsaSessionKeyCryptor::fromBytes($bytes),
            KeyAlgorithm::Ecdh => SessionKey\EcDhSessionKeyCryptor::fromBytes($bytes),
            KeyAlgorithm::X25519 => SessionKey\MontgomerySessionKeyCryptor::fromBytes(
                $bytes,
                MontgomeryCurve::Curve25519,
                $version === self::VERSION_3,
            ),
            KeyAlgorithm::X448 => SessionKey\MontgomerySessionKeyCryptor::fromBytes(
                $bytes,
                MontgomeryCurve::Curve448,
                $version === self::VERSION_3,
            ),
            KeyAlgorithm::MlKem768X25519 => SessionKey\MlKemSessionKeyCryptor::fromBytes(
                $bytes,
                MontgomeryCurve::Curve25519,
                $version === self::VERSION_3,
            ),
            KeyAlgorithm::MlKem1024X448 => SessionKey\MlKemSessionKeyCryptor::fromBytes(
                $bytes,
                MontgomeryCurve::Curve448,
                $version === self::VERSION_3,
            ),
            default => throw new \RuntimeException(
                "Key algorithm {$keyAlgorithm->name} is unsupported.",
            ),
        };
    }
}
