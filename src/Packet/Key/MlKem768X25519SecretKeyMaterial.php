<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet\Key;

use OpenPGP\Enum\MontgomeryCurve;
use OpenPGP\Type\KeyMaterialInterface;
use phpseclib3\Crypt\Common\AsymmetricKey;

/**
 * ML-KEM-768+X25519 secret key material class (RFC 9980, section 5.3.2).
 *
 * The material is the 32 octets X25519 secret key followed by the
 * 64 octets ML-KEM-768 seed (d || z, FIPS 203).
 * The ML-KEM-768 key pair is expanded from the seed with
 * sodium_crypto_kem_mlkem768_seed_keypair(), when that function exists.
 *
 * @package  OpenPGP
 * @category Packet
 */
class MlKem768X25519SecretKeyMaterial implements KeyMaterialInterface
{
    /**
     * ML-KEM-768 seed size
     */
    const MLKEM_SEED_SIZE = 64;

    private readonly MontgomerySecretKeyMaterial $ecdhMaterial;

    /**
     * Constructor
     *
     * @param string $ecdhSecretKey
     * @param string $mlkemSeed
     * @param MlKem768X25519PublicKeyMaterial $publicMaterial
     * @return self
     */
    public function __construct(
        #[\SensitiveParameter] private readonly string $ecdhSecretKey,
        #[\SensitiveParameter] private readonly string $mlkemSeed,
        private readonly MlKem768X25519PublicKeyMaterial $publicMaterial,
    ) {
        if (
            strlen($ecdhSecretKey) !==
            MontgomeryCurve::Curve25519->payloadSize()
        ) {
            throw new \LengthException(
                "X25519 secret key of ML-KEM-768+X25519 has an invalid length.",
            );
        }
        if (strlen($mlkemSeed) !== self::MLKEM_SEED_SIZE) {
            throw new \LengthException(
                "ML-KEM-768 seed has an invalid length.",
            );
        }
        $this->ecdhMaterial = new MontgomerySecretKeyMaterial(
            $ecdhSecretKey,
            new MontgomeryPublicKeyMaterial(
                $publicMaterial->getEcdhPublicKey(),
            ),
        );
    }

    /**
     * Read key material from bytes
     *
     * @param string $bytes
     * @param KeyMaterialInterface $publicMaterial
     * @return self
     */
    public static function fromBytes(
        #[\SensitiveParameter] string $bytes,
        KeyMaterialInterface $publicMaterial,
    ): self {
        if (!$publicMaterial instanceof MlKem768X25519PublicKeyMaterial) {
            throw new \InvalidArgumentException(
                "Public material is not ML-KEM-768+X25519.",
            );
        }
        $size = MontgomeryCurve::Curve25519->payloadSize();
        if (strlen($bytes) < $size + self::MLKEM_SEED_SIZE) {
            throw new \LengthException(
                "ML-KEM-768+X25519 secret key material is too short.",
            );
        }
        return new self(
            substr($bytes, 0, $size),
            substr($bytes, $size, self::MLKEM_SEED_SIZE),
            $publicMaterial,
        );
    }

    /**
     * Get X25519 secret key
     *
     * @return string
     */
    public function getEcdhSecretKey(): string
    {
        return $this->ecdhSecretKey;
    }

    /**
     * Get the expanded ML-KEM-768 secret (decapsulation) key.
     *
     * @return string
     */
    public function getMlkemSecretKey(): string
    {
        MlKem768X25519SessionKeyCryptor::assertSupported();
        $keyPair = sodium_crypto_kem_mlkem768_seed_keypair($this->mlkemSeed);
        try {
            return sodium_crypto_kem_mlkem768_secretkey($keyPair);
        } finally {
            sodium_memzero($keyPair);
        }
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyLength(): int
    {
        return $this->publicMaterial->getKeyLength();
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicMaterial(): KeyMaterialInterface
    {
        return $this->publicMaterial;
    }

    /**
     * {@inheritdoc}
     * The X25519 component; the ML-KEM-768 component has no phpseclib key.
     */
    public function getAsymmetricKey(): AsymmetricKey
    {
        return $this->ecdhMaterial->getAsymmetricKey();
    }

    /**
     * {@inheritdoc}
     */
    public function getParameters(): array
    {
        return [
            "ecdh" => $this->ecdhSecretKey,
            "mlkem" => $this->mlkemSeed,
        ];
    }

    /**
     * {@inheritdoc}
     * The X25519 part is always checked. The ML-KEM-768 part is checked
     * against the public key when the ML-KEM-768 functions exist; without
     * them the subkey cannot be used, and it is not rejected here.
     */
    public function isValid(): bool
    {
        if (!$this->ecdhMaterial->isValid()) {
            return false;
        }
        if (!MlKem768X25519SessionKeyCryptor::isSupported()) {
            return true;
        }
        $keyPair = sodium_crypto_kem_mlkem768_seed_keypair($this->mlkemSeed);
        try {
            return hash_equals(
                $this->publicMaterial->getMlkemPublicKey(),
                sodium_crypto_kem_mlkem768_publickey($keyPair),
            );
        } finally {
            sodium_memzero($keyPair);
        }
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return $this->ecdhSecretKey . $this->mlkemSeed;
    }
}
