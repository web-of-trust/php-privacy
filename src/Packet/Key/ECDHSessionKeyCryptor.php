<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet\Key;

use OpenPGP\Common\Helper;
use OpenPGP\Enum\{
    Ecc,
    HashAlgorithm,
    KeyAlgorithm,
    KekSize,
    KeyVersion,
    SymmetricAlgorithm,
};
use OpenPGP\Type\{
    KeyPacketInterface,
    SecretKeyPacketInterface,
    SessionKeyCryptorInterface,
};
use phpseclib3\Crypt\{DH, EC};
use phpseclib3\Crypt\EC\{PrivateKey, PublicKey};
use phpseclib3\Crypt\EC\Formats\Keys\PKCS8;
use phpseclib3\Math\BigInteger;

/**
 * ECDH session key cryptor class.
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class ECDHSessionKeyCryptor implements SessionKeyCryptorInterface
{
    const ANONYMOUS_SENDER = "Anonymous Sender    ";
    const PKCS5_BLOCK_SIZE = 8;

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
     * @param KeyPacketInterface $keyPacket
     * @return self
     */
    public static function encryptSessionKey(
        #[\SensitiveParameter] string $sessionKey,
        KeyPacketInterface $keyPacket,
    ): self {
        $keyMaterial = $keyPacket->getKeyMaterial();
        if ($keyMaterial instanceof ECDHPublicKeyMaterial) {
            self::assertKdfParameters($keyMaterial, $keyPacket->getVersion(), true);
            $privateKey = EC::createKey($keyMaterial->getECKey()->getCurve());

            $sharedSecret = $kek = $paddedKey = "";
            try {
                $sharedSecret = self::computeSecret(
                    $privateKey,
                    $keyMaterial->getECKey(),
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

            $ephemeralKey = match ($keyMaterial->getEcc()) {
                Ecc::Curve25519 => Helper::bin2BigInt(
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
        SecretKeyPacketInterface $secretKey,
    ): string {
        return $this->decrypt($secretKey);
    }

    /**
     * Decrypt session key by using secret key material
     *
     * @param SecretKeyPacketInterface $secretKey
     * @return string
     */
    protected function decrypt(SecretKeyPacketInterface $secretKey): string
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
            if ($publicMaterial->getEcc() === Ecc::Curve25519) {
                $format = "MontgomeryPublic";
                $key = substr($this->ephemeralKey->toBytes(), 1);
            } else {
                $format = "PKCS8";
                $curve = $publicMaterial->getEcc()->getCurve();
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
                $sharedSecret =
                    $publicMaterial->getEcc() === Ecc::Curve25519 &&
                    extension_loaded("sodium")
                        ? self::curve25519Secret($keyMaterial->getD(), $key)
                        : self::computeSecret(
                            $keyMaterial->getECKey(),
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
     * Shared secret of Curve25519 (legacy ECDH) from the secret MPI.
     * The MPI holds the scalar in reverse octet order (RFC 9580, section
     * 5.5.5.6.1.1); it is padded to 32 octets and reversed here directly. A round
     * trip through phpseclib's MontgomeryPrivate format moves a scalar whose
     * first octet is zero by one octet, and the shared secret is wrong.
     *
     * @param BigInteger $d
     * @param string $ephemeralKey
     * @return string
     */
    private static function curve25519Secret(
        #[\SensitiveParameter] BigInteger $d,
        string $ephemeralKey,
    ): string {
        $scalar = strrev(str_pad($d->toBytes(), 32, "\x00", STR_PAD_LEFT));
        try {
            return sodium_crypto_scalarmult($scalar, $ephemeralKey);
        } finally {
            Helper::clearSecrets($scalar);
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
        $oid = $keyMaterial->getEcc()->encodeOid();
        return implode([
            chr(strlen($oid)),
            $oid,
            chr(KeyAlgorithm::Ecdh->value),
            "\x03",
            chr($keyMaterial->getReserved()),
            chr($keyMaterial->getKdfHash()->value),
            chr($keyMaterial->getKdfSymmetric()->value),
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
            ($hash !== $keyMaterial->getEcc()->hashAlgorithm() ||
                $kek !== $keyMaterial->getEcc()->symmetricAlgorithm())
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
                => new CamelliaKeyWrapper($keySize),
            default => new AesKeyWrapper($keySize),
        };
    }
}
