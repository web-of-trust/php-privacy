<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Packet;

/**
 * User Id packet interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   Packet
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface UserIdPacketInterface extends ForSigningInterface, PacketInterface {
    /**
     * Get user Id
     *
     * @return string
     */
    function getUserId(): string;

    /**
     * Get user name
     *
     * @return string
     */
    function getName(): string;

    /**
     * Get user email
     *
     * @return string
     */
    function getEmail(): string;

    /**
     * Get user comment
     *
     * @return string
     */
    function getComment(): string;
}
