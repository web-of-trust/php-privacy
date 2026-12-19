<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\KeyMaterial;

use phpseclib4\Crypt\EC\PrivateKey;

/**
 * Has phpseclib4 EC private key interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   KeyMaterial
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface HasEcPrivateKeyInterface extends HasPrivateKeyInterface, HasEcPublicKeyInterface
{
    /**
     * Get phpseclib4 EC private key
     *
     * @return PrivateKey
     */
    function getEcPrivateKey(): PrivateKey;
}
