<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\KeyMaterial;

use OpenPGP\Common\Helper;
use OpenPGP\Contracts\KeyMaterial\SigningKeyMaterialInterface;
use OpenPGP\Enum\EcAlgorithm;
use OpenPGP\Enum\HashAlgorithm;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\EC\Curves\Ed25519;
use phpseclib4\Crypt\EC\Formats\Keys\PKCS8;

/**
 * EdDSALegacy secret key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class EdDsaLegacySecretKeyMaterial extends EcSecretKeyMaterial implements
    SigningKeyMaterialInterface
{
    /**
     * Read key material from bytes
     *
     * @param string $bytes
     * @param EdDsaLegacyPublicKeyMaterial $publicMaterial
     * @return self
     */
    public static function fromBytes(
        #[\SensitiveParameter] string $bytes,
        EdDsaLegacyPublicKeyMaterial $publicMaterial,
    ): self {
        return new self(Helper::readMPI($bytes), $publicMaterial);
    }

    /**
     * Generate key material by using EC create key
     *
     * @return self
     */
    public static function generate(): self
    {
        $curve = EcAlgorithm::Ed25519;
        do {
            $privateKey = EC::createKey($curve->name);
            $params = PKCS8::load($privateKey->toString("PKCS8"));
            $d = Helper::bin2BigInt($params["secret"]);
        } while ($d->getLengthInBytes() !== Ed25519::SIZE);
        return new self(
            $d,
            new EdDSALegacyPublicKeyMaterial(
                $curve->value,
                Helper::bin2BigInt(
                    "\x40" . $privateKey->getEncodedCoordinates(),
                ),
            ),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function sign(HashAlgorithm $hash, string $message): string
    {
        $signature = $this->getPrivateKey()->sign($hash->hash($message));

        // R and S are written as MPIs (RFC 9580, section 5.2.3.3), which
        // carry no leading zero octets (section 3.2).
        $r = Helper::bin2BigInt(substr($signature, 0, Ed25519::SIZE));
        $s = Helper::bin2BigInt(substr($signature, Ed25519::SIZE));
        return implode([
            pack("n", $r->getLength()), // R bit length
            $r->toBytes(), // MPI of an EC point R
            pack("n", $s->getLength()), // S bit length
            $s->toBytes(), // MPI of EdDSA value S
        ]);
    }
}
