<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\KeyMaterial;

use OpenPGP\Contracts\KeyMaterial\HasEcPublicKeyInterface;
use OpenPGP\Contracts\KeyMaterial\KeyMaterialInterface;
use OpenPGP\Contracts\KeyMaterial\VerificationKeyMaterialInterface;
use OpenPGP\Enum\EdDsaCurve;
use OpenPGP\Enum\HashAlgorithm;
use phpseclib4\Crypt\Common\PublicKey;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\EC\PublicKey as EcPublicKey;
use phpseclib4\Crypt\EC\BaseCurves\TwistedEdwards;
use phpseclib4\Crypt\EC\Formats\Keys\PKCS8;

/**
 * EdDSA public key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class EdDsaPublicKeyMaterial implements
    HasEcPublicKeyInterface, VerificationKeyMaterialInterface
{
    /**
     * Constructor
     *
     * @param EcPublicKey $publicKey
     * @return self
     */
    public function __construct(
        private readonly EcPublicKey $publicKey,
    ) {
    }

    /**
     * Read Ed25519 key material from bytes
     *
     * @param string $bytes
     * @return self
     */
    public static function fromEd25519Bytes(
        string $bytes,
    ): self {
        return self::fromEdDsaBytes($bytes, EdDsaCurve::Ed25519);
    }

    /**
     * Read Ed448 key material from bytes
     *
     * @param string $bytes
     * @return self
     */
    public static function fromEd448Bytes(
        string $bytes,
    ): self {
        return self::fromEdDsaBytes($bytes, EdDsaCurve::Ed448);
    }

    private static function fromEdDsaBytes(
        string $bytes,
        EdDsaCurve $curve,
    ): self {
        $ed = $curve->getCurve();
        return new self(EC::loadPublicKeyFormat(
            "PKCS8",
            PKCS8::savePublicKey(
                $ed,
                PKCS8::extractPoint(
                    substr($bytes, 0, $curve->payloadSize()), $ed
                ),
            ),
        ));
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicKey(): PublicKey
    {
        return $this->publicKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getEcPublicKey(): EcPublicKey
    {
        return $this->publicKey;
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
     */
    public function getKeyLength(): int
    {
        return $this->publicKey->getLength();
    }

    /**
     * {@inheritdoc}
     */
    public function getParameters(): array
    {
        return PKCS8::load($this->publicKey->toString("PKCS8"));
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
        return $this->publicKey->getEncodedCoordinates();
    }

    /**
     * {@inheritdoc}
     */
    public function verify(
        HashAlgorithm $hash,
        string $message,
        string $signature,
    ): bool {
        return $this->publicKey->verify($hash->hash($message), $signature);
    }
}
