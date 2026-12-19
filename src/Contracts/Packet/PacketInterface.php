<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Packet;

use OpenPGP\Enum\PacketTag;

/**
 * Packet interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   Packet
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface PacketInterface extends \Stringable
{
    /**
     * Read packet data from byte string
     *
     * @param string $bytes
     * @return self
     */
    static function fromBytes(string $bytes): self;

    /**
     * Get packet tag
     *
     * @return PacketTag
     */
    function getTag(): PacketTag;

    /**
     * Serialize packet to bytes
     *
     * @return string
     */
    function encode(): string;

    /**
     * Serialize packet data to bytes
     *
     * @return string
     */
    function toBytes(): string;
}
