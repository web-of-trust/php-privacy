<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Cryptor\Asymmetric;

use OpenPGP\Enum\SlhDsaAlgorithm;
use phpseclib4\Crypt\Common\AsymmetricKey;

/**
 * SLH-DSA abstract class
 *
 * @package  OpenPGP
 * @category Cryptor
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
abstract class SlhDSA extends AsymmetricKey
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
        private readonly SlhDsaAlgorithm $algorithm,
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
        $slh = $algorithm->SLHDSA();
        [$signingKey, $_] = $slh->generateKeypair();

        return new SlhDSA\PrivateKey(
            $algorithm,
            $signingKey->bytes(),
        );
    }

    protected static function onLoad(array $components): SlhDSA
    {
        if (isset($components['signingKey'])) {
            $new = new SlhDSA\PrivateKey($components['signingKey']);
        }
        else {
            $new = new SlhDSA\PublicKey($components['verificationKey']);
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
