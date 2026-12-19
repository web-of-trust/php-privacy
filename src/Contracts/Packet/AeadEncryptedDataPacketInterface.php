<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Packet;

use OpenPGP\Enum\AeadAlgorithm;
use OpenPGP\Enum\SymmetricAlgorithm;

/**
 * Aead encrypted data packet interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   Packet
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface AeadEncryptedDataPacketInterface extends EncryptedDataPacketInterface
{
    const string AEAD_ENCRYPT = "encrypt";
    const string AEAD_DECRYPT = "decrypt";

    /**
     * Get version
     *
     * @return int
     */
    function getVersion(): int;

    /**
     * Get symmetric algorithm
     *
     * @return SymmetricAlgorithm
     */
    function getSymmetric(): SymmetricAlgorithm;

    /**
     * Get AEAD algorithm
     *
     * @return AeadAlgorithm
     */
    function getAead(): ?AeadAlgorithm;

    /**
     * Get chunk size byte
     *
     * @return int
     */
    function getChunkSize(): int;
}
