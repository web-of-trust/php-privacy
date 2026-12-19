<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\KeyMaterial;

use OpenPGP\Common\Helper;
use OpenPGP\Contracts\KeyMaterial\HasRsaPublicKeyInterface;
use OpenPGP\Contracts\KeyMaterial\KeyMaterialInterface;
use OpenPGP\Contracts\KeyMaterial\VerificationKeyMaterialInterface;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Enum\RsaKeySize;
use phpseclib4\Crypt\Common\PublicKey;
use phpseclib4\Crypt\RSA;
use phpseclib4\Crypt\RSA\PublicKey as RsaPublicKey;

/**
 * RSA public key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class RsaPublicKeyMaterial implements
    HasRsaPublicKeyInterface, VerificationKeyMaterialInterface
{
    private readonly array $parameters;

    /**
     * Constructor
     *
     * @param RsaPublicKey $publicKey
     * @return self
     */
    public function __construct(
        private readonly RsaPublicKey $publicKey,
    ) {
        $this->parameters = $publicKey->toArray();
    }

    /**
     * Reads parameters from bytes
     *
     * @param string $bytes
     * @return self
     */
    public static function fromBytes(string $bytes): self
    {
        $modulus = Helper::readMPI($bytes);
        return new self(RSA::loadPublicKey([
            "modulus" => $modulus,
            "publicExponent" => Helper::readMPI(
                substr($bytes, $modulus->getLengthInBytes() + 2)
            ),
        ]));
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyLength(): int
    {
        return $this->publicKey->getLength();
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicMaterial(): KeyMaterialInterface
    {
        return $this;
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicKey(): PublicKey
    {
        return $this->publicKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getRsaPublicKey(): RsaPublicKey
    {
        return $this->publicKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getParameters(): array
    {
        return $this->parameters;
    }

    /**
     * {@inheritdoc}
     */
    public function isValid(): bool
    {
        return true;
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return implode([
            pack("n", $this->parameters["n"]->getLength()),
            $this->parameters["n"]->toBytes(),
            pack("n", $this->parameters["e"]->getLength()),
            $this->parameters["e"]->toBytes(),
        ]);
    }

    /**
     * {@inheritdoc}
     *
     * The signature is stored as an MPI, which carries no leading zero
     * octets (RFC 9580, section 3.2). PKCS#1 v1.5 verification expects
     * the signature as an octet string of the length of the modulus
     * (RFC 8017, section 8.2.2), so it is left-padded with zero octets.
     * A value longer than the modulus is rejected, and so is any signature
     * made with a key shorter than RsaKeySize::Normal value.
     */
    public function verify(
        HashAlgorithm $hash,
        string $message,
        string $signature,
    ): bool {
        if ($this->getKeyLength() < RsaKeySize::Normal->value) {
            return false;
        }
        if (strlen($signature) < 2) {
            return false;
        }
        $length = Helper::bit2ByteLength(Helper::bytesToShort($signature));
        $value = substr($signature, 2, $length);
        $modulusLength = $this->parameters["n"]->getLengthInBytes();
        if ($length > $modulusLength || strlen($value) !== $length) {
            return false;
        }
        $value = str_pad($value, $modulusLength, "\0", STR_PAD_LEFT);
        return $this->publicKey
            ->withHash(strtolower(str_replace("_", "-", $hash->name)))
            ->withPadding(RSA::SIGNATURE_PKCS1)
            ->verify($message, $value);
    }
}
