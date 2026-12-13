<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\SessionKey;

use OpenPGP\Common\Helper;
use OpenPGP\Contracts\SessionKey\SessionKey as SessionKeyInterface;
use OpenPGP\Enum\AeadAlgorithm;
use OpenPGP\Enum\SymmetricAlgorithm;

/**
 * Session key class
 *
 * @package  OpenPGP
 * @category SessionKey
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class SessionKey implements SessionKeyInterface
{
    /**
     * Constructor
     *
     * @param string $encryptionKey
     * @param SymmetricAlgorithm $symmetric
     * @param AeadAlgorithm $aead
     * @return self
     */
    public function __construct(
        #[\SensitiveParameter] private readonly string $encryptionKey,
        private readonly SymmetricAlgorithm $symmetric = SymmetricAlgorithm::Aes256,
        private readonly ?AeadAlgorithm $aead = null,
    ) {}

    /**
     * Read session key from binary string
     *
     * Expects the layout of a v3 PKESK session key:
     * one octet symmetric algorithm, the key, two octets checksum.
     * This is the inverse of toBytesWithChecksum(), not of toBytes().
     *
     * @param string $bytes
     * @return self
     */
    public static function fromBytes(
        #[\SensitiveParameter] string $bytes
    ): self
    {
        if (strlen($bytes) < 3) {
            throw new \LengthException("Session key data is too short.");
        }
        $symmetric = SymmetricAlgorithm::from($bytes[0]);
        $key = substr($bytes, 1, strlen($bytes) - 3);
        if (strlen($key) !== $symmetric->keySizeInByte()) {
            throw new \LengthException(
                "Session key length does not match {$symmetric->name}.",
            );
        }
        $sessionKey = new self($key, $symmetric);
        return $sessionKey->checksum(substr($bytes, strlen($bytes) - 2));
    }

    /**
     * Produce session key specify by symmetric algorithm
     *
     * @param SymmetricAlgorithm $symmetric
     * @param AeadAlgorithm $aead
     * @return self
     */
    public static function produceKey(
        SymmetricAlgorithm $symmetric = SymmetricAlgorithm::Aes256,
        ?AeadAlgorithm $aead = null,
    ): self {
        return new self(
            random_bytes($symmetric->keySizeInByte()),
            $symmetric,
            $aead,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getEncryptionKey(): string
    {
        return $this->encryptionKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getSymmetric(): SymmetricAlgorithm
    {
        return $this->symmetric;
    }

    /**
     * {@inheritdoc}
     */
    public function getAead(): ?AeadAlgorithm
    {
        return $this->aead;
    }

    /**
     * {@inheritdoc}
     */
    public function checksum(string $checksum): self
    {
        if (!hash_equals($this->computeChecksum(), $checksum)) {
            throw new \RuntimeException("Session key checksum mismatch!");
        }
        return $this;
    }

    /**
     * {@inheritdoc}
     */
    public function computeChecksum(): string
    {
        return Helper::computeChecksum($this->encryptionKey);
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return implode([$this->symmetric->value, $this->encryptionKey]);
    }

    /**
     * {@inheritdoc}
     */
    public function toBytesWithChecksum(): string
    {
        return implode([$this->toBytes(), $this->computeChecksum()]);
    }
}
