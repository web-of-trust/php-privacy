<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Message;

use DateTimeInterface;
use OpenPGP\Contracts\Common\ArmorableInterface;
use OpenPGP\Contracts\Common\PacketContainerInterface;
use OpenPGP\Contracts\Packet\LiteralDataInterface;

/**
 * Signature interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   Message
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface SignatureInterface extends
    ArmorableInterface, PacketContainerInterface
{
    /**
     * Get signing key Ids
     *
     * @param bool $toHex
     * @return array
     */
    function getSigningKeyIds(bool $toHex = false): array;

    /**
     * Get verification errors
     *
     * @return array
     */
    function getVerificationErrors(): array;

    /**
     * Verify signature with literal data
     * Return verification array
     *
     * @param array $verificationKeys
     * @param LiteralDataInterface $literalData
     * @param DateTimeInterface $time
     * @return array
     */
    function verify(
        array $verificationKeys,
        LiteralDataInterface $literalData,
        ?DateTimeInterface $time = null,
    ): array;

    /**
     * Verify signature with cleartext
     * Return verification array
     *
     * @param array $verificationKeys
     * @param CleartextMessageInterface $cleartext
     * @param DateTimeInterface $time
     * @return array
     */
    function verifyCleartext(
        array $verificationKeys,
        CleartextMessageInterface $cleartext,
        ?DateTimeInterface $time = null,
    ): array;
}
