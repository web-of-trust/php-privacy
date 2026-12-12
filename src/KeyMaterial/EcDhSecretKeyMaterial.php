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
use OpenPGP\Enum\EcAlgorithm;
use OpenPGP\Enum\MontgomeryCurve;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\EC\Formats\Keys\PKCS8;

/**
 * ECDH secret key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class EcDhSecretKeyMaterial extends ECSecretKeyMaterial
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
        if ($curve !== EcAlgorithm::Ed25519) {
            if ($curve === EcAlgorithm::Curve25519) {
                $secret = MontgomeryCurve::Curve25519->generateSecretKey();
                $d = Helper::bin2BigInt(strrev($secret));
                $privateKey = EC::loadPrivateKeyFormat(
                    "MontgomeryPrivate",
                    $secret,
                );
                $q = Helper::bin2BigInt(
                    "\x40" . self::encodedPublicKey($privateKey, 32),
                );
            } else {
                $privateKey = EC::createKey($curve->name);
                $params = PKCS8::load($privateKey->toString("PKCS8"));
                $d = $params["dA"];
                $q = Helper::bin2BigInt($privateKey->getEncodedCoordinates());
            }
            return new self(
                $d,
                new EcDhPublicKeyMaterial(
                    $curve->value,
                    $q,
                    $curve->hashAlgorithm(),
                    $curve->symmetricAlgorithm(),
                    EcDhPublicKeyMaterial::DEFAULT_RESERVED,
                ),
            );
        } else {
            throw new \InvalidArgumentException(
                "Curve {$curve->name} is not supported for ECDH key generation.",
            );
        }
    }
}
