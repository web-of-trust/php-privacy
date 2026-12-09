<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet\Key;

use OpenPGP\Enum\MontgomeryCurve;
use OpenPGP\Type\{ECKeyMaterialInterface, KeyMaterialInterface};
use phpseclib3\Crypt\Common\{AsymmetricKey, PrivateKey, PublicKey};
use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\EC\PrivateKey as ECPrivateKey;
use phpseclib3\Crypt\EC\Formats\Keys\MontgomeryPrivate;

/**
 * Montgomery secret key material class
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class MontgomerySecretKeyMaterial implements
    ECKeyMaterialInterface,
    KeyMaterialInterface
{
    /**
     * phpseclib3 EC private key
     */
    private readonly ECPrivateKey $privateKey;

    /**
     * Constructor
     *
     * @param string $secret
     * @param KeyMaterialInterface $publicMaterial
     * @return self
     */
    public function __construct(
        #[\SensitiveParameter] private readonly string $secret,
        private readonly KeyMaterialInterface $publicMaterial,
    ) {
        $this->privateKey = EC::loadPrivateKeyFormat(
            "MontgomeryPrivate",
            $secret,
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
        MontgomeryCurve $curve = MontgomeryCurve::Curve25519,
    ): self {
        return new self(
            substr($bytes, 0, $curve->payloadSize()),
            $publicMaterial,
        );
    }

    /**
     * Generate Montgomery key material
     *
     * @param MontgomeryCurve $curve
     * @return self
     */
    public static function generate(
        MontgomeryCurve $curve = MontgomeryCurve::Curve25519,
    ): self {
        $secret = $curve->generateSecretKey();
        $privateKey = EC::loadPrivateKeyFormat("MontgomeryPrivate", $secret);
        return new self(
            $secret,
            new MontgomeryPublicKeyMaterial(
                self::encodedPublicKey($privateKey, strlen($secret)),
            ),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getECKey(): EC
    {
        return $this->privateKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getPrivateKey(): PrivateKey
    {
        return $this->privateKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicKey(): PublicKey
    {
        return $this->privateKey->getPublicKey();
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
     */
    public function getAsymmetricKey(): AsymmetricKey
    {
        return $this->privateKey;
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
    public function getParameters(): array
    {
        return MontgomeryPrivate::load(
            $this->privateKey->toString("MontgomeryPrivate"),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function isValid(): bool
    {
        if ($this->publicMaterial instanceof MontgomeryPublicKeyMaterial) {
            return hash_equals(
                self::encodedPublicKey($this->privateKey, strlen($this->secret)),
                $this->publicMaterial->toBytes(),
            );
        }
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return $this->secret;
    }

    /**
     * Return the encoded public key of a Montgomery private key with its
     * full length. The u-coordinate is little-endian, so a value with a
     * zero most significant octet is padded with "\0" on the right.
     *
     * @param EC $privateKey
     * @param int $size 32 for X25519, 56 for X448
     * @return string
     */
    public static function encodedPublicKey(
        EC $privateKey,
        int $size,
    ): string {
        return str_pad(
            $privateKey->getEncodedCoordinates(),
            $size,
            "\0",
            STR_PAD_RIGHT,
        );
    }
}
