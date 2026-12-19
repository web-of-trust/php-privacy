<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\KeyMaterial;

use OpenPGP\Enum\HashAlgorithm;

/**
 * Verification key material interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   KeyMaterial
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface VerificationKeyMaterialInterface extends KeyMaterialInterface
{
    /**
     * Verify a signature with message
     *
     * @param HashAlgorithm $hash
     * @param string $message
     * @param string $signature
     * @return bool
     */
    function verify(
        HashAlgorithm $hash,
        string $message,
        string $signature,
    ): bool;
}
