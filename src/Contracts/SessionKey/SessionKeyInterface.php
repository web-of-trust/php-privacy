<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\SessionKey;

use OpenPGP\Enum\AeadAlgorithm;
use OpenPGP\Enum\SymmetricAlgorithm;

/**
 * Session key interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   SessionKey
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface SessionKeyInterface
{
    /**
     * Get encryption key
     *
     * @return string
     */
    function getEncryptionKey(): string;

    /**
     * Get symmetric algorithm to encrypt the message with
     *
     * @return SymmetricAlgorithm
     */
    function getSymmetric(): SymmetricAlgorithm;

    /**
     * Get AEAD algorithm to encrypt the message with
     *
     * @return AeadAlgorithm
     */
    function getAead(): ?AeadAlgorithm;

    /**
     * Checksum the encryption key
     *
     * @param string $checksum
     * @return self
     */
    function checksum(string $checksum): self;

    /**
     * Compute checksum
     *
     * @return string
     */
    function computeChecksum(): string;

    /**
     * Serialize session key to bytes
     *
     * Symmetric algorithm octet and key, without checksum,
     * as encrypted in a v4 SKESK packet (RFC 9580, section 5.3).
     * Use toBytesWithChecksum() for the input of fromBytes().
     * 
     * @return string
     */
    function toBytes(): string;

    /**
     * Symmetric algorithm octet, key and two octets checksum,
     * as encrypted in a v3 PKESK packet (RFC 9580, section 5.1).
     * This is the inverse of fromBytes().
     *
     * @return string
     */
    function toBytesWithChecksum(): string;
}
