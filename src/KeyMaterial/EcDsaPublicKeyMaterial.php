<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\KeyMaterial;

use OpenPGP\Contracts\KeyMaterial\VerificationKeyMaterialInterface;
use OpenPGP\Common\Helper;
use OpenPGP\Enum\HashAlgorithm;

/**
 * ECDSA public key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class EcDsaPublicKeyMaterial extends EcPublicKeyMaterial implements
    VerificationKeyMaterialInterface
{
    /**
     * Read key material from bytes
     *
     * @param string $bytes
     * @return self
     */
    public static function fromBytes(string $bytes): self
    {
        $length = ord($bytes[0]);
        return new self(
            substr($bytes, 1, $length),
            Helper::readMPI(substr($bytes, $length + 1)),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function verify(
        HashAlgorithm $hash,
        string $message,
        string $signature,
    ): bool {
        $r = Helper::readMPI($signature);
        $s = Helper::readMPI(substr($signature, $r->getLengthInBytes() + 2));
        return $this->publicKey
            ->withSignatureFormat("Raw")
            ->withHash(strtolower(str_replace("_", "-", $hash->name)))
            ->verify($message, ["r" => $r, "s" => $s]);
    }
}
