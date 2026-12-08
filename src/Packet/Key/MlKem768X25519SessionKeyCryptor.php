<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet\Key;

use OpenPGP\Enum\{KekSize, KeyAlgorithm, MontgomeryCurve, SymmetricAlgorithm};
use OpenPGP\Type\{SecretKeyPacketInterface, SessionKeyCryptorInterface};

/**
 * ML-KEM-768+X25519 session key cryptor class (RFC 9980, sections 4.2 and 5.2).
 *
 * The ML-KEM-768 part needs the sodium_crypto_kem_mlkem768_* functions
 * (ext/sodium built against a libsodium that provides ML-KEM-768).
 * Support is detected by the functions, never by a version number.
 * The key combiner is the one of RFC 9980, section 4.2.1 (not X-Wing).
 *
 * @package  OpenPGP
 * @category Packet
 */
class MlKem768X25519SessionKeyCryptor implements SessionKeyCryptorInterface
{
    /**
     * ML-KEM-768 ciphertext size
     */
    const MLKEM_CIPHERTEXT_SIZE = 1088;

    /**
     * Domain separation of the key combiner (RFC 9980, section 4.2.1)
     */
    const DOMAIN_SEPARATION = "OpenPGPCompositeKDFv1";

    /**
     * Constructor
     *
     * @param string $ecdhCipherText
     * @param string $mlkemCipherText
     * @param string $wrappedKey
     * @param SymmetricAlgorithm $symmetric - only in a v3 PKESK packet
     * @param int $symmetricOctet - the octet as read, if it is not one of
     *                              AES-128, AES-192 or AES-256
     * @return self
     */
    public function __construct(
        private readonly string $ecdhCipherText,
        private readonly string $mlkemCipherText,
        private readonly string $wrappedKey,
        private readonly ?SymmetricAlgorithm $symmetric = null,
        private readonly ?int $symmetricOctet = null,
    ) {}

    /**
     * Whether ML-KEM-768 is available on this system
     *
     * @return bool
     */
    public static function isSupported(): bool
    {
        return function_exists("sodium_crypto_kem_mlkem768_seed_keypair") &&
            function_exists("sodium_crypto_kem_mlkem768_secretkey") &&
            function_exists("sodium_crypto_kem_mlkem768_publickey") &&
            function_exists("sodium_crypto_kem_mlkem768_enc") &&
            function_exists("sodium_crypto_kem_mlkem768_dec") &&
            function_exists("sodium_crypto_scalarmult") &&
            in_array("sha3-256", hash_algos(), true);
    }

    /**
     * Throw if ML-KEM-768 is not available on this system
     *
     * @return void
     */
    public static function assertSupported(): void
    {
        if (!self::isSupported()) {
            throw new \RuntimeException(
                "ML-KEM-768+X25519 is not supported on this system: " .
                    "ext/sodium has no ML-KEM-768 functions.",
            );
        }
    }

    /**
     * Read encrypted session key from byte string
     *
     * The fields are the X25519 ciphertext, the ML-KEM-768 ciphertext,
     * a size octet, in a v3 PKESK packet the symmetric algorithm octet
     * (RFC 9980, section 5.2), and the wrapped session key.
     *
     * @param string $bytes
     * @param bool $v3 - read from a v3 PKESK packet
     * @return self
     */
    public static function fromBytes(string $bytes, bool $v3 = false): self
    {
        $ecdhSize = MontgomeryCurve::Curve25519->payloadSize();
        $offset = $ecdhSize + self::MLKEM_CIPHERTEXT_SIZE;
        if (strlen($bytes) < $offset + 1) {
            throw new \LengthException(
                "ML-KEM-768+X25519 encrypted session key is too short.",
            );
        }
        $size = ord($bytes[$offset++]);
        $symmetric = null;
        $symmetricOctet = null;
        if ($v3) {
            if ($size < 1) {
                throw new \LengthException(
                    "ML-KEM-768+X25519 encrypted session key has no " .
                        "symmetric algorithm octet.",
                );
            }
            if (strlen($bytes) <= $offset) {
                throw new \LengthException(
                    "ML-KEM-768+X25519 encrypted session key is too short.",
                );
            }
            $octet = ord($bytes[$offset++]);
            $symmetric = match (SymmetricAlgorithm::tryFrom($octet)) {
                SymmetricAlgorithm::Aes128 => SymmetricAlgorithm::Aes128,
                SymmetricAlgorithm::Aes192 => SymmetricAlgorithm::Aes192,
                SymmetricAlgorithm::Aes256 => SymmetricAlgorithm::Aes256,
                default => null,
            };
            if ($symmetric === null) {
                $symmetricOctet = $octet;
            }
            $size--;
        }
        $wrappedKey = substr($bytes, $offset, $size);
        if (strlen($wrappedKey) !== $size) {
            throw new \LengthException(
                "ML-KEM-768+X25519 wrapped session key is truncated.",
            );
        }
        return new self(
            substr($bytes, 0, $ecdhSize),
            substr($bytes, $ecdhSize, self::MLKEM_CIPHERTEXT_SIZE),
            $wrappedKey,
            $symmetric,
            $symmetricOctet,
        );
    }

    /**
     * Produce cryptor by encrypting session key
     *
     * @param string $sessionKey
     * @param MlKem768X25519PublicKeyMaterial $publicMaterial
     * @param SymmetricAlgorithm $symmetric - only for a v3 PKESK packet
     * @return self
     */
    public static function encryptSessionKey(
        #[\SensitiveParameter] string $sessionKey,
        MlKem768X25519PublicKeyMaterial $publicMaterial,
        ?SymmetricAlgorithm $symmetric = null,
    ): self {
        self::assertSupported();
        if (
            $symmetric instanceof SymmetricAlgorithm &&
            $symmetric->keySizeInByte() !== strlen($sessionKey)
        ) {
            throw new \InvalidArgumentException(
                "Session key length does not match {$symmetric->name}.",
            );
        }

        $ecdhSecret = random_bytes(SODIUM_CRYPTO_SCALARMULT_SCALARBYTES);
        $ecdhKeyShare = $mlkemKeyShare = $kek = "";
        try {
            $ecdhCipherText = sodium_crypto_scalarmult_base($ecdhSecret);
            $ecdhKeyShare = sodium_crypto_scalarmult(
                $ecdhSecret,
                $publicMaterial->getEcdhPublicKey(),
            );
            [
                $mlkemCipherText,
                $mlkemKeyShare,
            ] = sodium_crypto_kem_mlkem768_enc(
                $publicMaterial->getMlkemPublicKey(),
            );
            $kek = self::combine(
                $mlkemKeyShare,
                $ecdhKeyShare,
                $ecdhCipherText,
                $publicMaterial->getEcdhPublicKey(),
            );
            $wrappedKey = self::wrap($kek, $sessionKey);
        } finally {
            self::clear($ecdhSecret, $ecdhKeyShare, $mlkemKeyShare, $kek);
        }

        return new self(
            $ecdhCipherText,
            $mlkemCipherText,
            $wrappedKey,
            $symmetric,
        );
    }

    /**
     * Key combiner (RFC 9980, section 4.2.1)
     *
     * @param string $mlkemKeyShare
     * @param string $ecdhKeyShare
     * @param string $ecdhCipherText
     * @param string $ecdhPublicKey
     * @return string
     */
    public static function combine(
        #[\SensitiveParameter] string $mlkemKeyShare,
        #[\SensitiveParameter] string $ecdhKeyShare,
        #[\SensitiveParameter] string $ecdhCipherText,
        #[\SensitiveParameter] string $ecdhPublicKey,
    ): string {
        return hash(
            "sha3-256",
            implode([
                $mlkemKeyShare,
                $ecdhKeyShare,
                $ecdhCipherText,
                $ecdhPublicKey,
                chr(KeyAlgorithm::MlKem768X25519->value),
                self::DOMAIN_SEPARATION,
                chr(strlen(self::DOMAIN_SEPARATION)),
            ]),
            true,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        $octet = null;
        if ($this->symmetricOctet !== null) {
            $octet = $this->symmetricOctet;
        } elseif ($this->symmetric instanceof SymmetricAlgorithm) {
            $octet = $this->symmetric->value;
        }
        if ($octet !== null) {
            return implode([
                $this->ecdhCipherText,
                $this->mlkemCipherText,
                chr(strlen($this->wrappedKey) + 1),
                chr($octet),
                $this->wrappedKey,
            ]);
        }
        return implode([
            $this->ecdhCipherText,
            $this->mlkemCipherText,
            chr(strlen($this->wrappedKey)),
            $this->wrappedKey,
        ]);
    }

    /**
     * Get X25519 ciphertext
     *
     * @return string
     */
    public function getEcdhCipherText(): string
    {
        return $this->ecdhCipherText;
    }

    /**
     * Get ML-KEM-768 ciphertext
     *
     * @return string
     */
    public function getMlkemCipherText(): string
    {
        return $this->mlkemCipherText;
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
     * Get symmetric algorithm, as carried in a v3 PKESK packet
     *
     * @return SymmetricAlgorithm
     */
    public function getSymmetric(): ?SymmetricAlgorithm
    {
        return $this->symmetric;
    }

    /**
     * {@inheritdoc}
     */
    public function decryptSessionKey(
        SecretKeyPacketInterface $secretKey,
    ): string {
        self::assertSupported();
        if ($this->symmetricOctet !== null) {
            throw new \InvalidArgumentException(
                "Symmetric algorithm {$this->symmetricOctet} in a v3 PKESK " .
                    "packet is not AES-128, AES-192 or AES-256.",
            );
        }
        $keyMaterial = $secretKey->getKeyMaterial();
        if (!$keyMaterial instanceof MlKem768X25519SecretKeyMaterial) {
            throw new \InvalidArgumentException(
                "Secret key is not ML-KEM-768+X25519.",
            );
        }
        $publicMaterial = $keyMaterial->getPublicMaterial();

        $mlkemSecretKey = $ecdhKeyShare = $mlkemKeyShare = $kek = "";
        try {
            $ecdhKeyShare = sodium_crypto_scalarmult(
                $keyMaterial->getEcdhSecretKey(),
                $this->ecdhCipherText,
            );
            $mlkemSecretKey = $keyMaterial->getMlkemSecretKey();
            $mlkemKeyShare = sodium_crypto_kem_mlkem768_dec(
                $this->mlkemCipherText,
                $mlkemSecretKey,
            );
            $kek = self::combine(
                $mlkemKeyShare,
                $ecdhKeyShare,
                $this->ecdhCipherText,
                $publicMaterial->getEcdhPublicKey(),
            );
            $sessionKey = self::unwrap($kek, $this->wrappedKey);
        } finally {
            self::clear(
                $mlkemSecretKey,
                $ecdhKeyShare,
                $mlkemKeyShare,
                $kek,
            );
        }
        if (
            $this->symmetric instanceof SymmetricAlgorithm &&
            $this->symmetric->keySizeInByte() !== strlen($sessionKey)
        ) {
            throw new \LengthException(
                "Session key length does not match {$this->symmetric->name}.",
            );
        }
        return $sessionKey;
    }

    /**
     * Wrap the session key with AES-256 key wrap. An exception of the key
     * wrapper carries the key encryption key in its trace, so it is replaced
     * by one that does not.
     *
     * @param string $kek
     * @param string $sessionKey
     * @return string
     */
    private static function wrap(
        #[\SensitiveParameter] string $kek,
        #[\SensitiveParameter] string $sessionKey,
    ): string {
        try {
            return (new AesKeyWrapper(KekSize::High))->wrap($kek, $sessionKey);
        } catch (\Throwable $e) {
            throw self::withoutTrace($e);
        }
    }

    /**
     * Unwrap the session key with AES-256 key wrap. An exception of the key
     * wrapper carries the key encryption key in its trace, so it is replaced
     * by one that does not.
     *
     * @param string $kek
     * @param string $wrappedKey
     * @return string
     */
    private static function unwrap(
        #[\SensitiveParameter] string $kek,
        string $wrappedKey,
    ): string {
        try {
            return (new AesKeyWrapper(KekSize::High))->unwrap(
                $kek,
                $wrappedKey,
            );
        } catch (\Throwable $e) {
            throw self::withoutTrace($e);
        }
    }

    /**
     * A new exception with the message of the given one, without the
     * given one as previous exception and so without its trace
     *
     * @param \Throwable $e
     * @return \Exception
     */
    private static function withoutTrace(\Throwable $e): \Exception
    {
        return $e instanceof \LengthException
            ? new \LengthException($e->getMessage())
            : new \RuntimeException($e->getMessage());
    }

    /**
     * Overwrite secret values after use. A value is zeroed in memory when
     * it is not shared with another variable, and set empty in any case.
     *
     * @param string ...$values
     * @return void
     */
    private static function clear(
        #[\SensitiveParameter] string &...$values,
    ): void {
        foreach ($values as &$value) {
            if ($value !== "") {
                sodium_memzero($value);
            }
            $value = "";
        }
    }
}
