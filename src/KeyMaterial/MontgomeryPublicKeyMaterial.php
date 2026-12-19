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
use phpseclib4\Crypt\Common\PublicKey;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\EC\PublicKey as EcPublicKey;
use phpseclib4\Crypt\EC\Formats\Keys\MontgomeryPublic;

/**
 * Montgomery public key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class MontgomeryPublicKeyMaterial implements
    HasEcPublicKeyInterface, KeyMaterialInterface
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
     * Read key material from bytes
     *
     * @param string $bytes
     * @return self
     */
    public static function fromBytes(string $bytes): self
    {
        return new self(EC::loadPublicKeyFormat(
            "MontgomeryPublic",
            $bytes,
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
        return MontgomeryPublic::load(
            $this->publicKey->toString("MontgomeryPublic"),
        );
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
}
