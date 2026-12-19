<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\KeyMaterial;

use ParagonIE\PQCrypto\SigningKeyInterface;

/**
 * Has PQ signing key interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   KeyMaterial
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface HasSigningKeyInterface extends HasVerificationKeyInterface
{
    /**
     * Get PQ signing key
     *
     * @return SigningKeyInterface
     */
    function getSigningKey(): SigningKeyInterface;
}
