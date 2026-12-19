<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet;

use OpenPGP\Contracts\Packet\PacketListInterface;
use OpenPGP\Contracts\SessionKey\SessionKeyInterface;
use OpenPGP\Enum\SymmetricAlgorithm;

/**
 * Encrypted data packet trait
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
trait EncryptedDataTrait
{
    /**
     * {@inheritdoc}
     */
    public function getEncrypted(): string
    {
        return $this->encrypted;
    }

    /**
     * {@inheritdoc}
     */
    public function getPacketList(): ?PacketListInterface
    {
        return $this->packetList;
    }

    /**
     * {@inheritdoc}
     */
    public function encrypt(
        #[\SensitiveParameter] string $key,
        SymmetricAlgorithm $symmetric = SymmetricAlgorithm::Aes256,
    ): self {
        if ($this->packetList instanceof PacketListInterface) {
            return self::encryptPackets($key, $this->packetList, $symmetric);
        }
        return $this;
    }

    /**
     * {@inheritdoc}
     */
    public function encryptWithSessionKey(
        SessionKeyInterface $sessionKey
    ): self
    {
        return $this->encrypt(
            $sessionKey->getEncryptionKey(),
            $sessionKey->getSymmetric(),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function decryptWithSessionKey(
        SessionKeyInterface $sessionKey
    ): self
    {
        return $this->decrypt(
            $sessionKey->getEncryptionKey(),
            $sessionKey->getSymmetric(),
        );
    }

    /**
     * Check the length of the key before it reaches the cipher of a
     * library below, which keeps it in the arguments of its trace.
     *
     * @param string $key
     * @param SymmetricAlgorithm $symmetric
     */
    private static function assertKeyLength(
        #[\SensitiveParameter] string $key,
        SymmetricAlgorithm $symmetric,
    ): void {
        if (strlen($key) !== $symmetric->keySizeInByte()) {
            throw new \LengthException(
                "Key of size " . strlen($key) . " does not fit {$symmetric->name}.",
            );
        }
    }
}
