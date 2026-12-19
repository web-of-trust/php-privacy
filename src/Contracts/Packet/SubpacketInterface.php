<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Packet;

/**
 * Sub-packet interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   Packet
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface SubpacketInterface
{
    /**
     * Get data
     *
     * @return string
     */
    function getData(): string;

    /**
     * Serialize sub-packet to bytes
     *
     * @return string
     */
    function toBytes(): string;
}
