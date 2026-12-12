<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\KeyMaterial;

use OpenPGP\Common\Helper;
use OpenPGP\Contracts\KeyMaterial\KeyMaterial;
use OpenPGP\Contracts\KeyMaterial\SecretKeyMaterial;
use OpenPGP\Enum\EcAlgorithm;
use OpenPGP\Enum\HashAlgorithm;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\EC\Formats\Keys\PKCS8;

/**
 * ECDSA secret key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class EcDsaSecretKeyMaterial extends ECSecretKeyMaterial implements
    SecretKeyMaterial
{
    /**
     * Read key material from bytes
     *
     * @param string $bytes
     * @param KeyMaterial $publicMaterial
     * @return self
     */
    public static function fromBytes(
        #[\SensitiveParameter] string $bytes,
        KeyMaterial $publicMaterial,
    ): self {
        return new self(Helper::readMPI($bytes), $publicMaterial);
    }

    /**
     * Generate key material by using EC create key
     *
     * @param EcAlgorithm $curve
     * @return self
     */
    public static function generate(EcAlgorithm $curve): self
    {
        switch ($curve) {
            case EcAlgorithm::Ed25519:
            case EcAlgorithm::Curve25519:
                throw new \InvalidArgumentException(
                    "Curve {$curve->name} is not supported for ECDSA key generation.",
                );
            default:
                $privateKey = EC::createKey($curve->name);
                $params = PKCS8::load($privateKey->toString("PKCS8"));
                return new self(
                    $params["dA"],
                    new EcDsaPublicKeyMaterial(
                        $curve->value,
                        Helper::bin2BigInt(
                            $privateKey->getEncodedCoordinates(),
                        ),
                    ),
                );
        }
    }

    /**
     * {@inheritdoc}
     */
    public function sign(HashAlgorithm $hash, string $message): string
    {
        $signature = $this->privateKey
            ->withSignatureFormat("Raw")
            ->withHash(strtolower(str_replace("_", "-", $hash->name)))
            ->sign($message);
        return implode([
            pack("n", $signature["r"]->getLength()),
            $signature["r"]->toBytes(),
            pack("n", $signature["s"]->getLength()),
            $signature["s"]->toBytes(),
        ]);
    }
}
