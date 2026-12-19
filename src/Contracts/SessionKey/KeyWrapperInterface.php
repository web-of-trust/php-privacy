<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\SessionKey;

/**
 * Key wrapper interface
 *
 * An implementation of the key wrapper based on RFC 3394.
 * 
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   SessionKey
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface KeyWrapperInterface
{
    /**
     * Wrap the key
     *
     * @param string $kek
     * @param string $key
     * @return string
     */
    public function wrap(
        #[\SensitiveParameter] string $kek,
        #[\SensitiveParameter] string $key,
    ): string;

    /**
     * Unwrap the key
     *
     * @param string $kek
     * @param string $wrappedKey
     * @return string
     */
    public function unwrap(
        #[\SensitiveParameter] string $kek,
        string $wrappedKey,
    ): string;
}
