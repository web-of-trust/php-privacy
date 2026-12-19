<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\SessionKey;

use OpenPGP\Common\Helper;
use OpenPGP\Contracts\KeyMaterial\HasEcPrivateKeyInterface;
use OpenPGP\Contracts\KeyMaterial\HasEcPublicKeyInterface;
use OpenPGP\Contracts\KeyMaterial\KeyMaterialInterface;
use OpenPGP\Contracts\Packet\SecretKeyPacketInterface;
use OpenPGP\Contracts\SessionKey\SessionKeyCryptorInterface;
use OpenPGP\Enum\MontgomeryCurve;
use OpenPGP\Enum\SymmetricAlgorithm;
use phpseclib4\Crypt\DH;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\PrivateKey;
use phpseclib4\Crypt\PublicKey;

/**
 * Montgomery session key cryptor class.
 *
 * @package  OpenPGP
 * @category SessionKey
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
     * @param string $symmetricOctet - the octet as read, if it is not one of
     *                                 AES-128, AES-192 or AES-256
     * @return self
     */
    public function __construct(
        private readonly string $ephemeralKey,
        private readonly string $wrappedKey,
        private readonly MontgomeryCurve $curve = MontgomeryCurve::Curve25519,
        private readonly ?SymmetricAlgorithm $symmetric = null,
        private readonly ?string $symmetricOctet = null,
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
            $octet = $bytes[$offset++];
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
     * @param KeyMaterialInterface $keyMaterial
     * @param SymmetricAlgorithm $symmetric - only for a v3 PKESK packet
     * @return self
     */
    public static function encryptSessionKey(
        #[\SensitiveParameter] string $sessionKey,
        KeyMaterialInterface $keyMaterial,
        ?SymmetricAlgorithm $symmetric = null,
    ): self {
        $publicMaterial = $keyMaterial->getPublicMaterial();
        if ($publicMaterial instanceof HasEcPublicKeyInterface) {
            $ecPublicKey = $publicMaterial->getEcPublicKey(); 
            $publicCurve = $ecPublicKey->getCurve();
            switch ($publicCurve) {
                case MontgomeryCurve::Curve25519->name:
                case MontgomeryCurve::Curve448->name:
                    $curve = constant(MontgomeryCurve::class . "::" . $publicCurve);
                    [$ephemeralKey, $sharedSecret] = self::generateEphemeral($ecPublicKey);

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
                        $keyWrapper = KeyWrapper::AesKeyWrapper($curve->kekSize());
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
        throw new \InvalidArgumentException(
            "key material is not EC public key.",
        );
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
    public function toBytes(): string
    {
        if ($this->symmetricOctet !== null) {
            return implode([
                $this->ephemeralKey,
                chr(strlen($this->wrappedKey) + 1),
                $this->symmetricOctet,
                $this->wrappedKey,
            ]);
        }
        if ($this->symmetric instanceof SymmetricAlgorithm) {
            return implode([
                $this->ephemeralKey,
                chr(strlen($this->wrappedKey) + 1),
                $this->symmetric->value,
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
        $keyMaterial = $secretKey->getKeyMaterial();
        if ($keyMaterial instanceof HasEcPrivateKeyInterface) {
            return $this->decrypt($keyMaterial->getEcPrivateKey());
        }
        throw new \InvalidArgumentException(
            "{$secretKey->getKeyAlgorithm()->name} is not EC secret key.",
        );
    }

    /**
     * Decrypt session key by using private key
     *
     * @param PrivateKey $privateKey
     * @return string
     */
    private function decrypt(PrivateKey $privateKey): string
    {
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
                    $sharedSecret = self::computeSecret(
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
                    $keyWrapper = KeyWrapper::AesKeyWrapper($this->curve->kekSize());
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
     * Generate shared secret and ephemeral public key for encryption
     *
     * @param PublicKey $publicKey
     * @return array
     */
    public static function generateEphemeral(
        PublicKey $publicKey
    ): array
    {
        $curveName = $publicKey->getCurve();
        $curve = constant(MontgomeryCurve::class . "::" . $curveName);
        $privateKey = EC::loadPrivateKeyFormat(
            "MontgomeryPrivate", $curve->generateSecretKey()
        );
        return [
            MontgomerySecretKeyMaterial::encodedPublicKey(
                $privateKey,
                $curve->payloadSize(),
            ),
            self::computeSecret($privateKey, $publicKey->getEncodedCoordinates()),
        ];
    }

    /**
     * Compute shared secret
     *
     * @param PrivateKey $privateKey
     * @param string $publicKey
     * @return string
     */
    public static function computeSecret(
        PrivateKey $privateKey,
        string $ephemeralKey,
    ): string {
        $sharedSecret = DH::computeSecret(
            $privateKey,
            $ephemeralKey,
        );
        self::assertNonZero($sharedSecret);
        return $sharedSecret;
    }

    /**
     * x25519 and x448 produce an all-zero value when given as input a point with small order.
     * This does not lead to a security issue in the context of ECDH, but it is still unexpected,
     * hence we throw.
     * @param string sharedSecret
     */
    private static function assertNonZero(string $sharedSecret): void
    {
        $acc = Helper::ZERO_CHAR;
        $len = strlen($sharedSecret);
        for ($i = 0; $i < $len; $i++) {
            $acc |= $sharedSecret[$i];
        }
        if ($acc === Helper::ZERO_CHAR) {
            throw new \RuntimeException('Unexpected low order point');
        }
    }
}
