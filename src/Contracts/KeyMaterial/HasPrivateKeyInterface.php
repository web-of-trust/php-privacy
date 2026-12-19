<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\KeyMaterial;

use phpseclib4\Crypt\Common\PrivateKey;

/**
 * Has phpseclib4 private key material interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   KeyMaterial
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface HasPrivateKeyInterface extends HasPublicKeyInterface
{
    /**
     * Get phpseclib4 private key
     *
     * @return PrivateKey
     */
    function getPrivateKey(): PrivateKey;
}
