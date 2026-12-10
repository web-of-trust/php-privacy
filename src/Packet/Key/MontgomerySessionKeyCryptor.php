<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet\Key;

use OpenPGP\Common\Helper;
use OpenPGP\Enum\{MontgomeryCurve, SymmetricAlgorithm};
use OpenPGP\Type\{SecretKeyPacketInterface, SessionKeyCryptorInterface};
use phpseclib3\Crypt\{DH, EC};

/**
 * Montgomery session key cryptor class.
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class MontgomerySessionKeyCryptor implements SessionKeyCryptorInterface
{
    /**
     * Constructor
     *
     * @param string $ephemeralKey
     * @param string $wrappedKey
     * @param MontgomeryCurve $curve
     * @param SymmetricAlgorithm $symmetric - only in a v3 PKESK packet
     * @param int $symmetricOctet - the octet as read, if it is not one of
     *                              AES-128, AES-192 or AES-256
     * @return self
     */
    public function __construct(
        private readonly string $ephemeralKey,
        private readonly string $wrappedKey,
        private readonly MontgomeryCurve $curve = MontgomeryCurve::Curve25519,
        private readonly ?SymmetricAlgorithm $symmetric = null,
        private readonly ?int $symmetricOctet = null,
    ) {}

    /**
     * Read encrypted session key from byte string
     *
     * In a v3 PKESK packet the symmetric algorithm octet follows the size
     * octet in plaintext (RFC 9580, sections 5.1.6 and 5.1.7). A wrapped
     * key is a multiple of 8 octets long, so the size tells whether the
     * octet is there; v3 packets written without it are still read.
     *
     * @param string $bytes
     * @param MontgomeryCurve $curve
     * @param bool $v3 - read from a v3 PKESK packet
     * @return self
     */
    public static function fromBytes(
        string $bytes,
        MontgomeryCurve $curve = MontgomeryCurve::Curve25519,
        bool $v3 = false,
    ): self {
        $offset = $curve->payloadSize();
        $size = ord($bytes[$offset++]);
        $symmetric = null;
        $symmetricOctet = null;
        if ($v3 && $size % 8 === 1) {
            // The octet is sent in plaintext and "MUST be AES-128, AES-192,
            // or AES-256" (RFC 9580, section 5.1.6). Any other value is kept
            // as read, so that the packet can still be parsed, and is
            // rejected when this packet is used to decrypt.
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
        return new self(
            substr($bytes, 0, $curve->payloadSize()),
            substr($bytes, $offset, $size),
            $curve,
            $symmetric,
            $symmetricOctet,
        );
    }

    /**
     * Produce cryptor by encrypting session key
     *
     * @param string $sessionKey
     * @param EC $publicKey
     * @param SymmetricAlgorithm $symmetric - only for a v3 PKESK packet
     * @return self
     */
    public static function encryptSessionKey(
        #[\SensitiveParameter] string $sessionKey,
        EC $publicKey,
        ?SymmetricAlgorithm $symmetric = null,
    ): self {
        $publicCurve = $publicKey->getCurve();
        switch ($publicCurve) {
            case MontgomeryCurve::Curve25519->name:
            case MontgomeryCurve::Curve448->name:
                $curve = constant(MontgomeryCurve::class . "::" . $publicCurve);
                $privateKey = EC::createKey($publicCurve);
                $ephemeralKey = $privateKey->getPublicKey()->getEncodedCoordinates();

                $sharedSecret = $ikm = $kek = "";
                try {
                    $sharedSecret = self::computeSecret($privateKey, $publicKey);
                    $ikm = implode([
                        $ephemeralKey,
                        MontgomerySecretKeyMaterial::encodedPublicKey(
                            $publicKey,
                            $curve->payloadSize(),
                        ),
                        $sharedSecret,
                    ]);
                    $kek = hash_hkdf(
                        $curve->hkdfHash(),
                        $ikm,
                        $curve->kekSize()->value,
                        $curve->hkdfInfo(),
                    );
                    $keyWrapper = new AesKeyWrapper($curve->kekSize());
                    $wrappedKey = $keyWrapper->wrap($kek, $sessionKey);
                } finally {
                    // The key wrapper keeps the key encryption key in its cipher;
                    // free it first, so that the key can be overwritten.
                    unset($keyWrapper);
                    Helper::clearSecrets($sharedSecret, $ikm, $kek);
                }

                return new self(
                    $ephemeralKey,
                    $wrappedKey,
                    $curve,
                    $symmetric,
                );
            default:
                throw new \InvalidArgumentException(
                    "{$publicCurve} is not Montgomery Curve.",
                );
        }
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        if ($this->symmetricOctet !== null) {
            return implode([
                $this->ephemeralKey,
                chr(strlen($this->wrappedKey) + 1),
                chr($this->symmetricOctet),
                $this->wrappedKey,
            ]);
        }
        if ($this->symmetric instanceof SymmetricAlgorithm) {
            return implode([
                $this->ephemeralKey,
                chr(strlen($this->wrappedKey) + 1),
                chr($this->symmetric->value),
                $this->wrappedKey,
            ]);
        }
        return implode([
            $this->ephemeralKey,
            chr(strlen($this->wrappedKey)),
            $this->wrappedKey,
        ]);
    }

    /**
     * Get ephemeral key
     *
     * @return string
     */
    public function getEphemeralKey(): string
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
        if ($this->symmetricOctet !== null) {
            throw new \InvalidArgumentException(
                "Symmetric algorithm {$this->symmetricOctet} in a v3 PKESK " .
                    "packet is not AES-128, AES-192 or AES-256.",
            );
        }
        $keyMaterial = $secretKey->getECKeyMaterial();
        return $this->decrypt(
            $keyMaterial->getECKey(),
            $keyMaterial->toBytes(),
        );
    }

    /**
     * Decrypt session key by using private key
     *
     * @param EC $privateKey
     * @param string $secret - the secret key as stored, if known
     * @return string
     */
    private function decrypt(
        EC $privateKey,
        #[\SensitiveParameter] string $secret = "",
    ): string {
        $curve = $privateKey->getCurve();
        switch ($curve) {
            case MontgomeryCurve::Curve25519->name:
            case MontgomeryCurve::Curve448->name:
                if ($curve != $this->curve->name) {
                    throw new \InvalidArgumentException(
                        "Private {$curve} is not match ephemeral {$this->curve->name}.",
                    );
                }
                $sharedSecret = $ikm = $kek = "";
                try {
                    // X25519 with the secret key as stored (RFC 7748, RFC 9580
                    // section 5.5.5.7). A round trip through phpseclib's
                    // MontgomeryPrivate format moves a secret key whose first
                    // octet is zero by one octet, and the shared secret is wrong.
                    $sharedSecret =
                        $this->curve === MontgomeryCurve::Curve25519 &&
                        $secret !== "" &&
                        extension_loaded("sodium")
                            ? sodium_crypto_scalarmult(
                                $secret,
                                $this->ephemeralKey,
                            )
                            : self::computeSecret(
                                $privateKey,
                                EC::loadFormat(
                                    "MontgomeryPublic",
                                    $this->ephemeralKey,
                                ),
                            );
                    $ikm = implode([
                        $this->ephemeralKey,
                        MontgomerySecretKeyMaterial::encodedPublicKey(
                            $privateKey,
                            $this->curve->payloadSize(),
                        ),
                        $sharedSecret,
                    ]);
                    $kek = hash_hkdf(
                        $this->curve->hkdfHash(),
                        $ikm,
                        $this->curve->kekSize()->value,
                        $this->curve->hkdfInfo(),
                    );
                    $keyWrapper = new AesKeyWrapper($this->curve->kekSize());
                    return $keyWrapper->unwrap($kek, $this->wrappedKey);
                } finally {
                    // The key wrapper keeps the key encryption key in its cipher;
                    // free it first, so that the key can be overwritten.
                    unset($keyWrapper);
                    Helper::clearSecrets($sharedSecret, $ikm, $kek);
                }
            default:
                throw new \InvalidArgumentException(
                    "{$curve} is not Montgomery Curve.",
                );
        }
    }

    /**
     * Compute shared secret
     *
     * @return string
     */
    private static function computeSecret(
        EC $privateKey,
        EC $publicKey,
    ): string {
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
}
