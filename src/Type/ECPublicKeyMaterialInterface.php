<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Type;

use phpseclib4\Crypt\EC\PublicKey;

/**
 * EC public key material interface
 *
 * @package  OpenPGP
 * @category Type
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface ECPublicKeyMaterialInterface
{
    /**
     * Get EC public key
     *
     * @return PublicKey
     */
    function getECPublicKey(): PublicKey;
}
