<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\KeyMaterial;

use OpenPGP\Enum\HashAlgorithm;
use phpseclib4\Crypt\Common\PrivateKey;
use phpseclib4\Crypt\Common\PublicKey;

/**
 * Secret key material interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   KeyMaterial
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface SecretKeyMaterial extends KeyMaterial
{
    /**
     * Get phpseclib4 private key
     *
     * @return PrivateKey
     */
    function getPrivateKey(): PrivateKey;

    /**
     * Get phpseclib4 public key
     *
     * @return PublicKey
     */
    function getPublicKey(): PublicKey;

    /**
     * Sign a message and return signature
     *
     * @param HashAlgorithm $hash
     * @param string $message
     * @return string
     */
    function sign(HashAlgorithm $hash, string $message): string;
}

