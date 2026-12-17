<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Message;

use OpenPGP\Contracts\Common\Armorable;
use OpenPGP\Contracts\Common\PacketContainer;
use OpenPGP\Contracts\Packet\EncryptedDataPacket;
use OpenPGP\Contracts\SessionKey\SessionKey;

/**
 * Encrypted message interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   Message
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface EncryptedMessage extends Armorable
{
    /**
     * Return encrypted packet.
     *
     * @return EncryptedDataPacket
     */
    function getEncryptedPacket(): EncryptedDataPacket;

    /**
     * Return session key.
     *
     * @return SessionKey
     */
    function getSessionKey(): ?SessionKey;

    /**
     * Decrypt the message.
     * One of `decryptionKeys` or `passwords` must be specified.
     * Return new message with decrypted content.
     *
     * @param array $decryptionKeys
     * @param array $passwords
     * @return LiteralMessage
     */
    function decrypt(
        array $decryptionKeys = [],
        array $passwords = [],
    ): LiteralMessage;
}
