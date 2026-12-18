<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Cryptor\Asymmetric;

use OpenPGP\Enum\SlhDsaAlgorithm;
use ParagonIE\PQCrypto\Compat;

/**
 * SLH-DSA abstract class
 *
 * @package  OpenPGP
 * @category Cryptor
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
abstract class SlhDsa
{
    /**
     * Algorithm Name
     *
     * @var string
     */
    public const ALGORITHM = 'SLH-DSA';

    /**
     * Constructor
     *
     * @param SlhDsaAlgorithm $algorithm
     * @return self
     */
    public function __construct(
        protected readonly SlhDsaAlgorithm $algorithm,
    ) {
    }

    /**
     * Create public / private key pair.
     * Return the private key
     *
     * @param SlhDsaAlgorithm $algorithm
     * @return SlhDSA\PrivateKey
     */
    public static function createKey(
        SlhDsaAlgorithm $algorithm
    ): SlhDSA\PrivateKey {
        ['signingKey' => $sk, 'verificationKey' => $vk] = Compat::slhdsa_keygen(
            $algorithm->hash(), $algorithm->speed()
        );

        return new SlhDsa\PrivateKey(
            $algorithm,
            $sk,
        );
    }

    protected static function onLoad(array $components): SlhDsa
    {
        if (isset($components['signingKey'])) {
            $new = new SlhDsa\PrivateKey(
                $components['signingKey'], $components['signingKey']
            );
        }
        else {
            $new = new SlhDsa\PublicKey(
                $components['signingKey'], $components['verificationKey']
            );
        }
        return $new;
    }

    /**
     * Get SLH-DSA algorithm
     *
     * @return SlhDsaAlgorithm
     */
    public function getSlhDsaAlgorithm(): SlhDsaAlgorithm
    {
        return $this->algorithm;
    }

    /**
     * Get bit size
     *
     * @return int
     */
    public function getBitSize(): int
    {
        return $this->algorithm->publicSize() * 8;
    }
}
