<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet\Key;

use OpenPGP\Enum\{MontgomeryCurve, SymmetricAlgorithm};
use OpenPGP\Type\{
    KeyMaterialInterface,
	SecretKeyPacketInterface,
	MlKemSecretKeyMaterialInterface,
};
use phpseclib4\Crypt\{DH, EC};

/**
 * Post-quantum ML-KEM session key cryptor class.
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class MlKemSessionKeyCryptor extends MontgomerySessionKeyCryptor
{
	private const string DOM_SEP = "\x4F\x70\x65\x6E\x50\x47\x50\x43\x6F\x6D\x70\x6F\x73\x69\x74\x65\x4B\x44\x46\x76\x31"

    /**
     * Produce cryptor by encrypting session key
     *
     * @param string $sessionKey
     * @param KeyMaterialInterface $keyMaterial
     * @param SymmetricAlgorithm $symmetric - only for a v3 PKESK packet
     * @return self
     */
    public static function encryptSessionKey(
        string $sessionKey,
        KeyMaterialInterface $keyMaterial,
        ?SymmetricAlgorithm $symmetric = null,
    ): self {
    }

    /**
     * {@inheritdoc}
     */
    public function decryptSessionKey(
        SecretKeyPacketInterface $secretKey,
    ): string {
        if ($this->symmetricOctet !== null) {
            throw new \InvalidArgumentException(
                "Symmetric algorithm {$this->symmetricOctet} in a v3 PKESK " .
                    "packet is not AES-128, AES-192 or AES-256.",
            );
        }
        return $this->decrypt($secretKey);
    }

    /**
     * Decrypt session key by using private key
     *
     * @param EC $privateKey
     * @return string
     */
    private function decrypt(SecretKeyPacketInterface $secretKey): string
    {
    	$keyMaterial = $secretKey->getSecretKeyMaterial();
    	if ($keyMaterial instanceof MlKemSecretKeyMaterialInterface) {
    		// code...
    	}
        throw new \InvalidArgumentException(
            "Key algorithm is not post-quantum ML-KEM",
        );
    }

    /**
     * KEM key combiner
     *
     * @return string
     */
    private static function multiKeyCombine(): string
    {

    }
}
