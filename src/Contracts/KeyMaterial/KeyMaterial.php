<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\KeyMaterial;

use phpseclib4\Crypt\Common\PublicKey;

/**
 * Key material interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   KeyMaterial
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface KeyMaterial
{
    /**
     * Get public key material
     *
     * @return KeyMaterial
     */
    function getPublicMaterial(): KeyMaterial;

    /**
     * Get phpseclib4 public key
     *
     * @return PublicKey
     */
    function getPublicKey(): PublicKey;

    /**
     * Get key length
     *
     * @return int
     */
    function getKeyLength(): int;

    /**
     * Get key material parameters
     *
     * @return array<mixed>
     */
    function getParameters(): array;

    /**
     * Return key material is valid
     *
     * @return bool
     */
    function isValid(): bool;

    /**
     * Serialize key material to bytes
     *
     * @return string
     */
    function toBytes(): string;
}
