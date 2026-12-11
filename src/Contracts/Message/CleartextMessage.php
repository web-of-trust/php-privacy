<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Message;

use DateTimeInterface;
use OpenPGP\Contracts\Common\NotationData;

/**
 * Cleartext message interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   Message
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface CleartextMessage
{
    /**
     * Get cleartext
     *
     * @return string
     */
    function getText(): string;

    /**
     * Get normalized cleartext
     *
     * @return string
     */
    function getNormalizeText(): string;

    /**
     * Sign the message
     *
     * @param array $signingKeys
     * @param array $recipients
     * @param SignedMessage $notationData
     * @param DateTimeInterface $time
     * @return SignedMessageInterface
     */
    function sign(
        array $signingKeys,
        array $recipients = [],
        ?NotationData $notationData = null,
        ?DateTimeInterface $time = null,
    ): SignedMessage;

    /**
     * Create a detached signature for the message
     *
     * @param array $signingKeys
     * @param array $recipients
     * @param NotationData $notationData
     * @param DateTimeInterface $time
     * @return Signature
     */
    function signDetached(
        array $signingKeys,
        array $recipients = [],
        ?NotationData $notationData = null,
        ?DateTimeInterface $time = null,
    ): Signature;

    /**
     * Verify detached signature & return verification array
     *
     * @param array $verificationKeys
     * @param Signature $signature
     * @param DateTimeInterface $time
     * @return array
     */
    function verifyDetached(
        array $verificationKeys,
        Signature $signature,
        ?DateTimeInterface $time = null,
    ): array;
}
