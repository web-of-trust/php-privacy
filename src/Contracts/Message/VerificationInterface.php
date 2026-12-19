<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Message;

use OpenPGP\Contracts\Packet\SignaturePacketInterface;

/**
 * Verification interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   Message
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface VerificationInterface
{
    /**
     * Get verification key Id
     *
     * @param bool $toHex
     * @return string
     */
    function getKeyId(bool $toHex = false): string;

    /**
     * Get signature packet
     *
     * @return SignaturePacketInterface
     */
    function getSignaturePacket(): SignaturePacketInterface;

    /**
     * Get verification error
     *
     * @return string
     */
    function getVerificationError(): string;

    /**
     * Is verified
     *
     * @return bool
     */
    function isVerified(): bool;

    /**
     * Get verification user IDs
     *
     * @return array
     */
    function getUserIds(): array;
}
