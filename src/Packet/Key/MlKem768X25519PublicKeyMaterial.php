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
 * ML-KEM-768+X25519 public key material class (RFC 9980, section 5.3.1).
 *
 * The material is the 32 octets X25519 public key followed by the
 * 1184 octets ML-KEM-768 public (encapsulation) key.
 * It can be read on every system; using it needs the ML-KEM-768 functions
 * of ext/sodium (see MlKem768X25519SessionKeyCryptor::isSupported()).
 *
 * @package  OpenPGP
 * @category Packet
 */
class MlKem768X25519PublicKeyMaterial implements KeyMaterialInterface
{
    /**
     * ML-KEM-768 public key size
     */
    const MLKEM_PUBLIC_KEY_SIZE = 1184;

    private readonly MontgomeryPublicKeyMaterial $ecdhMaterial;

    /**
     * Constructor
     *
     * @param string $ecdhPublicKey
     * @param string $mlkemPublicKey
     * @return self
     */
    public function __construct(
        private readonly string $ecdhPublicKey,
        private readonly string $mlkemPublicKey,
    ) {
        if (
            strlen($ecdhPublicKey) !==
            MontgomeryCurve::Curve25519->payloadSize()
        ) {
            throw new \LengthException(
                "X25519 public key of ML-KEM-768+X25519 has an invalid length.",
            );
        }
        if (strlen($mlkemPublicKey) !== self::MLKEM_PUBLIC_KEY_SIZE) {
            throw new \LengthException(
                "ML-KEM-768 public key has an invalid length.",
            );
        }
        $this->ecdhMaterial = new MontgomeryPublicKeyMaterial($ecdhPublicKey);
    }

    /**
     * Read key material from bytes
     *
     * @param string $bytes
     * @return self
     */
    public static function fromBytes(string $bytes): self
    {
        $size = MontgomeryCurve::Curve25519->payloadSize();
        return new self(
            substr($bytes, 0, $size),
            substr($bytes, $size, self::MLKEM_PUBLIC_KEY_SIZE),
        );
    }

    /**
     * Get X25519 public key
     *
     * @return string
     */
    public function getEcdhPublicKey(): string
    {
        return $this->ecdhPublicKey;
    }

    /**
     * Get ML-KEM-768 public key
     *
     * @return string
     */
    public function getMlkemPublicKey(): string
    {
        return $this->mlkemPublicKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyLength(): int
    {
        return $this->ecdhMaterial->getKeyLength();
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicMaterial(): KeyMaterialInterface
    {
        return $this;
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
            "ecdh" => $this->ecdhPublicKey,
            "mlkem" => $this->mlkemPublicKey,
        ];
    }

    /**
     * {@inheritdoc}
     */
    public function isValid(): bool
    {
        return true;
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return $this->ecdhPublicKey . $this->mlkemPublicKey;
    }
}
