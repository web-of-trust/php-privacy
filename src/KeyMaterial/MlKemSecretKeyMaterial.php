<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\KeyMaterial;

use OpenPGP\Contracts\KeyMaterial\KeyMaterial;
use OpenPGP\Contracts\KeyMaterial\HasDecapsulationKey;
use OpenPGP\Enum\MlKemAlgorithm;
use OpenPGP\Enum\MontgomeryCurve;
use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\DecapsKeyInterface;
use ParagonIE\PQCrypto\MLKem768\DecapsulationKey as MLKem768DecapKey;
use ParagonIE\PQCrypto\MLKem1024\DecapsulationKey as MLKem1024DecapKey;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\EC\PrivateKey;

/**
 * Post-quantum ML-KEM secret key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class MlKemSecretKeyMaterial extends MontgomerySecretKeyMaterial
    implements HasDecapsulationKey
{
    /**
     * Constructor
     *
     * @param PrivateKey $privateKey
     * @param DecapsKeyInterface $decapsulationKey
     * @param KeyMaterial $publicMaterial
     * @return self
     */
    public function __construct(
        PrivateKey $privateKey,
        private readonly DecapsKeyInterface $decapsulationKey,
        KeyMaterial $publicMaterial,
    ) {
        parent::__construct($privateKey, $publicMaterial);
    }

    /**
     * Read key material from bytes
     *
     * @param string $bytes
     * @param KeyMaterial $publicMaterial
     * @return self
     */
    public static function fromBytes(
        string $bytes,
        KeyMaterial $publicMaterial,
    ): self {
        $curveName = $publicMaterial->getPublicKey()->getCurve();
        $curve = constant(MontgomeryCurve::class . "::" . $curveName);

        $privateKey = EC::loadPrivateKeyFormat(
            "MontgomeryPrivate",
            substr($bytes, 0, $curve->payloadSize()),
        );
        $decapsulationKey = match ($curve) {
            MontgomeryCurve::Curve25519 => new MLKem768DecapKey(
                substr($bytes, $curve->payloadSize(), MlKemAlgorithm::MlKem768->decapsulationSize())
            ),
            MontgomeryCurve::Curve448 => new MLKem1024DecapKey(
                substr($bytes, $curve->payloadSize(), MlKemAlgorithm::MlKem1024->decapsulationSize())
            ),
        };
        return new self(
            $privateKey, $decapsulationKey, $publicMaterial,
        );
    }

    /**
     * Generate ML-KEM 768 key material
     *
     * @param MontgomeryCurve $curve
     * @return self
     */
    public static function generate(
        MontgomeryCurve $curve = MontgomeryCurve::Curve25519
    ): self {
        $eccKey = EC::loadPrivateKeyFormat(
            "MontgomeryPrivate", $curve->generateSecretKey()
        );

        [$decapsKey, $encapsKey] = match ($curve) {
            MontgomeryCurve::Curve25519 => Compat::mlkem768_keygen(),
            MontgomeryCurve::Curve448 => Compat::mlkem1024_keygen(),
        };
        return new self(
            $eccKey,
            $decapsKey,
            new MlKemPublicKeyMaterial(
                $eccKey->getPublicKey(),
                $encapsKey,
            ),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getDecapsulationKey(): DecapsKeyInterface
    {
        return $this->decapsulationKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getParameters(): array
    {
        return [
            ...parent::getParameters(),
            "decapsulationKey" => $this->decapsulationKey->bytes(),
        ];
    }

    /**
     * {@inheritdoc}
     */
    public function isValid(): bool
    {
        $publicMaterial = $this->getPublicMaterial();
        if ($publicMaterial instanceof MlKemPublicKeyMaterial) {
            $curveName = $publicMaterial->getPublicKey()->getCurve();
            $curve = constant(MontgomeryCurve::class . "::" . $curveName);
            $seed = $this->decapsulationKey->bytes();

            [$decapsKey, $encapsKey] = match ($curve) {
                MontgomeryCurve::Curve25519 => Compat::mlkem768_seed_keypair($seed),
                MontgomeryCurve::Curve448 => Compat::mlkem1024_seed_keypair($seed),
            };

            $isValid = hash_equals(
                $encapsKey->bytes(),
                $publicMaterial->getEncapsulationKey()->bytes(),
            );

            return $isValid && parent::isValid();
        }
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return implode([
            parent::toBytes(),
            $this->decapsulationKey->bytes(),
        ]);
    }
}
