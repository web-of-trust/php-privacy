<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\KeyMaterial;

use OpenPGP\Contracts\KeyMaterial\HasEcPrivateKeyInterface;
use OpenPGP\Contracts\KeyMaterial\KeyMaterialInterface;
use OpenPGP\Enum\MontgomeryCurve;
use phpseclib4\Crypt\Common\PrivateKey;
use phpseclib4\Crypt\Common\PublicKey;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\EC\PrivateKey as EcPrivateKey;
use phpseclib4\Crypt\EC\PublicKey as EcPublicKey;
use phpseclib4\Crypt\EC\Formats\Keys\MontgomeryPrivate;

/**
 * Montgomery secret key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class MontgomerySecretKeyMaterial implements
    HasEcPrivateKeyInterface, KeyMaterialInterface
{
    /**
     * Constructor
     *
     * @param EcPrivateKey $privateKey
     * @param MontgomeryPublicKeyMaterial $publicMaterial
     * @return self
     */
    public function __construct(
        private readonly EcPrivateKey $privateKey,
        private readonly MontgomeryPublicKeyMaterial $publicMaterial,
    ) {
    }

    /**
     * Read key material from bytes
     *
     * @param string $bytes
     * @param KeyMaterial $publicMaterial
     * @return self
     */
    public static function fromBytes(
        #[\SensitiveParameter] string $bytes,
        MontgomeryPublicKeyMaterial $publicMaterial,
    ): self {
        $privateKey = EC::loadPrivateKeyFormat(
            "MontgomeryPrivate",
            $bytes,
        );
        return new self($privateKey, $publicMaterial);
    }

    public static function generate(
        MontgomeryCurve $curve = MontgomeryCurve::Curve25519,
    ): self {
        $privateKey = EC::loadPrivateKeyFormat(
            "MontgomeryPrivate", $curve->generateSecretKey()
        );
        return new self(
            $privateKey,
            new MontgomeryPublicKeyMaterial(EC::loadPublicKeyFormat(
                "MontgomeryPublic",
                self::encodedPublicKey($privateKey, $curve->payloadSize()),
            )),
        );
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
    public function getEcPrivateKey(): EcPrivateKey
    {
        return $this->privateKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getEcPublicKey(): EcPublicKey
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
        $curveName = $this->publicMaterial->getPublicKey()->getCurve();
        $curve = constant(MontgomeryCurve::class . "::" . $curveName);
        return hash_equals(
            self::encodedPublicKey($this->privateKey, $curve->payloadSize()),
            $this->publicMaterial->getPublicKey()->getEncodedCoordinates(),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return $this->privateKey->toString("MontgomeryPrivate");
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
