<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Common;

use OpenPGP\Contracts\Packet\PacketList;

/**
 * Packet container interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   Common
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface PacketContainer
{
    /**
     * Get packet list
     *
     * @return PacketList
     */
    function getPacketList(): PacketList;

    /**
     * Get contained packets
     *
     * @return array
     */
    function getPackets(): array;
}
