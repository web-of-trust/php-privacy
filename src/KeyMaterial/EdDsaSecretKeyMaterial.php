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
use OpenPGP\Contracts\KeyMaterial\SigningKeyMaterialInterface;
use OpenPGP\Enum\EdDsaCurve;
use OpenPGP\Enum\HashAlgorithm;
use phpseclib4\Crypt\Common\PrivateKey;
use phpseclib4\Crypt\Common\PublicKey;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\EC\PrivateKey as EcPrivateKey;
use phpseclib4\Crypt\EC\PublicKey as EcPublicKey;
use phpseclib4\Crypt\EC\Formats\Keys\PKCS8;

/**
 * EdDSA secret key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class EdDsaSecretKeyMaterial implements
    HasEcPrivateKeyInterface, SigningKeyMaterialInterface
{
    /**
     * Constructor
     *
     * @param EcPrivateKey $privateKey
     * @param EdDsaPublicKeyMaterial $publicMaterial
     * @return self
     */
    public function __construct(
        private readonly EcPrivateKey $privateKey,
        private readonly EdDsaPublicKeyMaterial $publicMaterial,
    ) {
    }

    /**
     * Read key material from bytes
     *
     * @param string $bytes
     * @param EdDsaPublicKeyMaterial $publicMaterial
     * @return self
     */
    public static function fromBytes(
        #[\SensitiveParameter] string $bytes,
        EdDsaPublicKeyMaterial $publicMaterial,
    ): self {
        $params = $publicMaterial->getParameters();
        $curve = $params["curve"];
        $arr = $curve->extractSecret(substr($bytes, 0, $curve::SIZE));
        $privateKey = EC::loadPrivateKeyFormat(
            "PKCS8",
            PKCS8::savePrivateKey(
                $arr["dA"],
                $curve,
                $params["QA"],
                $arr["secret"],
            ),
        );

        return new self($privateKey, $publicMaterial);
    }

    /**
     * Generate key material by using EC create key
     *
     * @return self
     */
    public static function generate(EdDsaCurve $curve): self
    {
        $size = $curve->payloadSize();
        do {
            $privateKey = EC::createKey($curve->name);
            $params = PKCS8::load($privateKey->toString("PKCS8"));
            $secret = $params["secret"];
        } while (strlen($secret) !== $size);
        return new self(
            $privateKey,
            new EdDsaPublicKeyMaterial(
                $privateKey->getPublicKey(),
            ),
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
        return PKCS8::load($this->privateKey->toString("PKCS8"));
    }

    /**
     * {@inheritdoc}
     */
    public function isValid(): bool
    {
        return hash_equals(
            $this->privateKey->getEncodedCoordinates(),
            $this->publicMaterial->getPublicKey()->getEncodedCoordinates(),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        $params = PKCS8::load($this->privateKey->toString("PKCS8"));
        return $params["secret"];
    }

    /**
     * {@inheritdoc}
     */
    public function sign(HashAlgorithm $hash, string $message): string
    {
        return $this->privateKey->sign($hash->hash($message));
    }
}
