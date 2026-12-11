<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\SessionKey;

use OpenPGP\Contracts\Packet\SecretKeyPacket;

/**
 * Session key cryptor interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   SessionKey
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface SessionKeyCryptor
{
    /**
     * Decrypt session key by using secret key packet
     *
     * @param SecretKeyPacket $secretKey
     * @return string
     */
    function decryptSessionKey(SecretKeyPacket $secretKey): string;

    /**
     * Serialize session key cryptor to bytes
     *
     * @return string
     */
    function toBytes(): string;
}
