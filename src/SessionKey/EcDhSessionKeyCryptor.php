<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\SessionKey;

use OpenPGP\Common\Helper;
use OpenPGP\Contracts\Packet\KeyPacket;
use OpenPGP\Contracts\Packet\SecretKeyPacket;
use OpenPGP\Contracts\SessionKey\SessionKeyCryptor;
use OpenPGP\Enum\EcAlgorithm;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Enum\KekSize;
use OpenPGP\Enum\KeyVersion;
use OpenPGP\Enum\SymmetricAlgorithm;
use phpseclib4\Crypt\DH;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\EC\PrivateKey;
use phpseclib4\Crypt\EC\PublicKey;
use phpseclib4\Crypt\EC\Formats\Keys\PKCS8;
use phpseclib4\Math\BigInteger;

/**
 * ECDH session key cryptor class.
 *
 * @package  OpenPGP
 * @category SessionKey
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class EcDhSessionKeyCryptor implements SessionKeyCryptor
{
    private const string ANONYMOUS_SENDER = "Anonymous Sender    ";
    private const int PKCS5_BLOCK_SIZE = 8;

    /**
     * Constructor
     *
     * @param BigInteger $ephemeralKey
     * @param string $wrappedKey
     * @return self
     */
    public function __construct(
        private readonly BigInteger $ephemeralKey,
        private readonly string $wrappedKey,
    ) {}

    /**
     * Read encrypted session key from byte string
     *
     * @param string $bytes
     * @return self
     */
    public static function fromBytes(string $bytes): self
    {
        $ephemeralKey = Helper::readMPI($bytes);
        $offset = $ephemeralKey->getLengthInBytes() + 2;
        $length = ord($bytes[$offset++]);
        return new self($ephemeralKey, substr($bytes, $offset, $length));
    }

    /**
     * Produce cryptor by encrypting session key
     *
     * @param string $sessionKey
     * @param KeyPacket $keyPacket
     * @return self
     */
    public static function encryptSessionKey(
        #[\SensitiveParameter] string $sessionKey,
        KeyPacket $keyPacket,
    ): self {
        $keyMaterial = $keyPacket->getKeyMaterial();
        if ($keyMaterial instanceof ECDHPublicKeyMaterial) {
            self::assertKdfParameters($keyMaterial, $keyPacket->getVersion(), true);
            $privateKey = EC::createKey($keyMaterial->getECPublicKey()->getCurve());

            $sharedSecret = $kek = $paddedKey = "";
            try {
                $sharedSecret = self::computeSecret(
                    $privateKey,
                    $keyMaterial->getECPublicKey(),
                );
                $kek = self::ecdhKdf(
                    $keyMaterial->getKdfHash(),
                    $sharedSecret,
                    self::kdfParameter(
                        $keyMaterial,
                        $keyPacket->getFingerprint(),
                    ),
                    $keyMaterial->getKdfSymmetric()->keySizeInByte(),
                );
                $paddedKey = self::pkcs5Encode($sessionKey);
                $keyWrapper = self::selectKeyWrapper(
                    $keyMaterial->getKdfSymmetric(),
                );
                $wrappedKey = $keyWrapper->wrap($kek, $paddedKey);
            } finally {
                // The key wrapper keeps the key encryption key in its cipher;
                // free it first, so that the key can be overwritten.
                unset($keyWrapper);
                Helper::clearSecrets($sharedSecret, $kek, $paddedKey);
            }

            $ephemeralKey = match ($keyMaterial->getEcAlgorithm()) {
                EcAlgorithm::Curve25519 => Helper::bin2BigInt(
                    "\x40" . $privateKey->getEncodedCoordinates(),
                ),
                default => Helper::bin2BigInt(
                    $privateKey->getEncodedCoordinates(),
                ),
            };

            return new self($ephemeralKey, $wrappedKey);
        } else {
            throw new \RuntimeException("Key material is not ECDH key.");
        }
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return implode([
            pack("n", $this->ephemeralKey->getLength()),
            $this->ephemeralKey->toBytes(),
            chr(strlen($this->wrappedKey)),
            $this->wrappedKey,
        ]);
    }

    /**
     * Get ephemeral key
     *
     * @return BigInteger
     */
    public function getEphemeralKey(): BigInteger
    {
        return $this->ephemeralKey;
    }

    /**
     * Get wrapped key
     *
     * @return string
     */
    public function getWrappedKey(): string
    {
        return $this->wrappedKey;
    }

    /**
     * {@inheritdoc}
     */
    public function decryptSessionKey(
        SecretKeyPacket $secretKey,
    ): string {
        return $this->decrypt($secretKey);
    }

    /**
     * Decrypt session key by using secret key material
     *
     * @param SecretKeyPacket $secretKey
     * @return string
     */
    protected function decrypt(SecretKeyPacket $secretKey): string
    {
        $keyMaterial = $secretKey->getKeyMaterial();
        $publicMaterial = $keyMaterial?->getPublicMaterial();
        if (
            $keyMaterial instanceof ECDHSecretKeyMaterial &&
            $publicMaterial instanceof ECDHPublicKeyMaterial
        ) {
            self::assertKdfParameters(
                $publicMaterial,
                $secretKey->getVersion(),
                false,
            );
            if ($publicMaterial->getEcAlgorithm() === EcAlgorithm::Curve25519) {
                $format = "MontgomeryPublic";
                $key = substr($this->ephemeralKey->toBytes(), 1);
            } else {
                $format = "PKCS8";
                $curve = $publicMaterial->getEcAlgorithm()->getCurve();
                $key = PKCS8::savePublicKey(
                    $curve,
                    PKCS8::extractPoint(
                        "\x00" . $this->ephemeralKey->toBytes(),
                        $curve,
                    ),
                );
            }

            $sharedSecret = $kek = $paddedKey = "";
            try {
                $sharedSecret = self::computeSecret(
                    $keyMaterial->getECPrivateKey(),
                    EC::loadFormat($format, $key),
                );
                $kek = self::ecdhKdf(
                    $publicMaterial->getKdfHash(),
                    $sharedSecret,
                    self::kdfParameter(
                        $publicMaterial,
                        $secretKey->getFingerprint(),
                    ),
                    $publicMaterial->getKdfSymmetric()->keySizeInByte(),
                );
                $keyWrapper = self::selectKeyWrapper(
                    $publicMaterial->getKdfSymmetric(),
                );
                $paddedKey = $keyWrapper->unwrap($kek, $this->wrappedKey);
                return self::pkcs5Decode($paddedKey);
            } finally {
                // The key wrapper keeps the key encryption key in its cipher;
                // free it first, so that the key can be overwritten.
                unset($keyWrapper);
                Helper::clearSecrets($sharedSecret, $kek, $paddedKey);
            }
        } else {
            throw new \RuntimeException("Key material is not ECDH key.");
        }
    }

    /**
     * Compute shared secret
     *
     * @return string
     */
    private static function computeSecret(
        PrivateKey $privateKey,
        PublicKey $publicKey,
    ): string {
        if (
            extension_loaded("openssl") &&
            $privateKey->getCurve() != "Curve25519" &&
            $publicKey->getCurve() != "Curve25519"
        ) {
            return openssl_pkey_derive(
                $publicKey->toString("PKCS8"),
                openssl_get_privatekey($privateKey->toString("PKCS8")),
            );
        }
        if (
            extension_loaded("sodium") &&
            $privateKey->getCurve() == "Curve25519" &&
            $publicKey->getCurve() == "Curve25519"
        ) {
            return sodium_crypto_scalarmult(
                $privateKey->toString("MontgomeryPrivate"),
                $publicKey->getEncodedCoordinates(),
            );
        }
        return DH::computeSecret(
            $privateKey,
            $publicKey->getEncodedCoordinates(),
        );
    }

    /**
     * Key Derivation Function (RFC 9580)
     *
     * @return string
     */
    private static function ecdhKdf(
        HashAlgorithm $hash,
        #[\SensitiveParameter] string $sharedSecret,
        string $param,
        int $keySize,
    ): string {
        return substr(
            $hash->hash(implode([pack("N", 1), $sharedSecret, $param])),
            0,
            $keySize,
        );
    }

    /**
     * Build KDF parameter for ECDH algorithm (RFC 9580)
     *
     * @return string
     */
    private static function kdfParameter(
        ECDHPublicKeyMaterial $keyMaterial,
        string $fingerprint,
    ): string {
        $oid = $keyMaterial->getEcAlgorithm()->value;
        return implode([
            chr(strlen($oid)),
            $oid,
            KeyAlgorithm::Ecdh->value,
            "\x03",
            $keyMaterial->getReserved(),
            $keyMaterial->getKdfHash()->value,
            $keyMaterial->getKdfSymmetric()->value,
            self::ANONYMOUS_SENDER,
            $fingerprint,
        ]);
    }

    /**
     * Add pkcs5 padding to a message
     *
     * @return string
     */
    private static function pkcs5Encode(
        #[\SensitiveParameter] string $message,
    ): string
    {
        $length = strlen($message);
        $n = self::PKCS5_BLOCK_SIZE - ($length % self::PKCS5_BLOCK_SIZE);
        return substr_replace(
            str_repeat(chr($n), $length + $n),
            $message,
            0,
            $length,
        );
    }

    /**
     * Remove pkcs5 padding from a message
     *
     * @return string
     */
    private static function pkcs5Decode(
        #[\SensitiveParameter] string $message,
    ): string
    {
        // RFC 9580, section 11.5: the sender may pad to 40 octets in total to
        // obfuscate the size of the session key (21, 13 and 5 octets of
        // padding for AES-128, AES-192 and AES-256 in a version 3 PKESK), so
        // the padding is not limited to 8 octets when reading. Every octet
        // of it equals its length, and it leaves the session key in front.
        $len = strlen($message);
        $n = ord($message[$len - 1]);
        if ($n === 0 || $n >= $len) {
            throw new \LengthException("Invalid padding length.");
        }
        $ps = substr($message, -$n);
        if (!hash_equals($ps, str_repeat(chr($n), $n))) {
            throw new \RuntimeException("Invalid padding string.");
        }
        return substr($message, 0, -$n);
    }

    /**
     * Assert the KDF and KEK parameters of an ECDH key before it is used.
     * RFC 9580, sections 9.5, 11.4 and 11.5.1.
     *
     * @param ECDHPublicKeyMaterial $keyMaterial
     * @param int $keyVersion
     * @param bool $encrypting
     * @return void
     */
    private static function assertKdfParameters(
        ECDHPublicKeyMaterial $keyMaterial,
        int $keyVersion,
        bool $encrypting,
    ): void {
        $hash = $keyMaterial->getKdfHash();
        $kek = $keyMaterial->getKdfSymmetric();
        if (
            !in_array(
                $hash,
                [
                    HashAlgorithm::Sha256,
                    HashAlgorithm::Sha384,
                    HashAlgorithm::Sha512,
                    HashAlgorithm::Sha3_256,
                    HashAlgorithm::Sha3_512,
                ],
                true,
            )
        ) {
            throw new \RuntimeException(
                "ECDH KDF hash {$hash->name} is not allowed.",
            );
        }
        if (
            !in_array(
                $kek,
                [
                    SymmetricAlgorithm::Aes128,
                    SymmetricAlgorithm::Aes192,
                    SymmetricAlgorithm::Aes256,
                    SymmetricAlgorithm::Camellia128,
                    SymmetricAlgorithm::Camellia192,
                    SymmetricAlgorithm::Camellia256,
                ],
                true,
            )
        ) {
            throw new \RuntimeException(
                "ECDH key wrap algorithm {$kek->name} is not supported.",
            );
        }
        if (
            $encrypting &&
            $keyVersion === KeyVersion::V6->value &&
            ($hash !== $keyMaterial->getEcAlgorithm()->hashAlgorithm() ||
                $kek !== $keyMaterial->getEcAlgorithm()->symmetricAlgorithm())
        ) {
            throw new \RuntimeException(
                "ECDH parameters of a version 6 key must match its curve.",
            );
        }
    }

    private static function selectKeyWrapper(
        SymmetricAlgorithm $symmetric,
    ): KeyWrapper {
        $keySize = KekSize::from($symmetric->keySizeInByte());
        return match ($symmetric) {
            SymmetricAlgorithm::Camellia128,
            SymmetricAlgorithm::Camellia192,
            SymmetricAlgorithm::Camellia256
                => KeyWrapper::CamelliaKeyWrapper($keySize),
            default => KeyWrapper::AesKeyWrapper($keySize),
        };
    }
}
