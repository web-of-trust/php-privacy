<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\KeyMaterial;

use OpenPGP\Common\Helper;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Enum\SymmetricAlgorithm;
use phpseclib4\Crypt\EC\PublicKey;
use phpseclib4\Math\BigInteger;

/**
 * ECDH public key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class EcDhPublicKeyMaterial extends ECPublicKeyMaterial
{
    public const string DEFAULT_RESERVED = "\x01";

    /**
     * Constructor
     *
     * @param string $oid
     * @param BigInteger $q
     * @param HashAlgorithm $kdfHash
     * @param SymmetricAlgorithm $kdfSymmetric
     * @param string $reserved
     * @return self
     */
    public function __construct(
        string $oid,
        BigInteger $q,
        private readonly HashAlgorithm $kdfHash,
        private readonly SymmetricAlgorithm $kdfSymmetric,
        private readonly string $reserved = self::DEFAULT_RESERVED,
    ) {
        parent::__construct($oid, $q);
        Helper::assertHash($kdfHash);
        Helper::assertSymmetric($kdfSymmetric);
    }

    /**
     * Read key material from bytes
     *
     * @param string $bytes
     * @return self
     */
    public static function fromBytes(string $bytes): self
    {
        $offset = 0;
        $length = ord($bytes[$offset++]);
        $oid = substr($bytes, $offset, $length);

        $offset += $length;
        $q = Helper::readMPI(substr($bytes, $offset));

        $offset += $q->getLengthInBytes() + 2;
        $kdfBytes = substr($bytes, $offset);
        if (strlen($kdfBytes) < 4 || ord($kdfBytes[0]) !== 3) {
            throw new \UnexpectedValueException('Cannot read kdf bytes');
        }
        return new self(
            $oid,
            $q,
            HashAlgorithm::from($kdfBytes[2]),
            SymmetricAlgorithm::from($kdfBytes[3]),
            $kdfBytes[1],
        );
    }

    /**
     * Get kdf hash
     *
     * @return HashAlgorithm
     */
    public function getKdfHash(): HashAlgorithm
    {
        return $this->kdfHash;
    }

    /**
     * Get kdf symmetric
     *
     * @return SymmetricAlgorithm
     */
    public function getKdfSymmetric(): SymmetricAlgorithm
    {
        return $this->kdfSymmetric;
    }

    /**
     * Get reserved
     *
     * @return string
     */
    public function getReserved(): string
    {
        return $this->reserved;
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return implode([
            parent::toBytes(),
            "\x03",
            $this->reserved,
            $this->kdfHash->value,
            $this->kdfSymmetric->value,
        ]);
    }
}
