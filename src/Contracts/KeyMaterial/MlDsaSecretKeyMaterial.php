<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\KeyMaterial;

use OpenPGP\Enum\HashAlgorithm;
use ParagonIE\PQCrypto\SigningKeyInterface;

/**
 * ML-DSA secret key material interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   KeyMaterial
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface MlDsaSecretKeyMaterial extends KeyMaterial
{
    /**
     * Get ML-DSA signing key
     *
     * @return SigningKeyInterface
     */
    function getSigningKey(): SigningKeyInterface;

    /**
     * Sign a message and return signature
     *
     * @param HashAlgorithm $hash
     * @param string $message
     * @return string
     */
    function sign(HashAlgorithm $hash, string $message): string;
}
