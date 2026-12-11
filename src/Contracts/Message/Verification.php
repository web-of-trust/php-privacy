<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Message;

use OpenPGP\Contracts\Packet\SignaturePacket;

/**
 * Verification interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   Message
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface Verification
{
    /**
     * Get verification key ID
     *
     * @param bool $toHex
     * @return string
     */
    function getKeyID(bool $toHex = false): string;

    /**
     * Get signature packet
     *
     * @return SignaturePacket
     */
    function getSignaturePacket(): SignaturePacket;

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
    function getUserIDs(): array;
}
