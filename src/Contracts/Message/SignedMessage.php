<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Message;

use DateTimeInterface;
use OpenPGP\Contracts\Common\Armorable;

/**
 * Signed message interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   Message
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface SignedMessage extends Armorable
{
    /**
     * Get signature of signed message
     *
     * @return Signature
     */
    function getSignature(): Signature;

    /**
     * Verify signature of signed message
     * Return verification array
     *
     * @param array $verificationKeys
     * @param DateTimeInterface $time
     * @return array
     */
    function verify(
        array $verificationKeys,
        ?DateTimeInterface $time = null,
    ): array;
}
