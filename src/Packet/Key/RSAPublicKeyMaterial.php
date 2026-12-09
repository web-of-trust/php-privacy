<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet\Key;

use OpenPGP\Common\Helper;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Type\{KeyMaterialInterface, PublicKeyMaterialInterface};
use phpseclib3\Crypt\Common\{AsymmetricKey, PublicKey};
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\RSA\PublicKey as RSAPublicKey;
use phpseclib3\Crypt\RSA\Formats\Keys\PKCS8;
use phpseclib3\Math\BigInteger;

/**
 * RSA public key material class
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class RSAPublicKeyMaterial implements PublicKeyMaterialInterface
{
    /**
     * An implementation MUST NOT encrypt, sign, or verify using RSA keys
     * of a size less than 2048 bits (RFC 9580, section 12.4).
     */
    const MINIMUM_KEY_LENGTH = 2048;

    /**
     * phpseclib3 RSA public key
     */
    private readonly RSAPublicKey $publicKey;

    /**
     * Constructor
     *
     * @param BigInteger $modulus
     * @param BigInteger $exponent
     * @return self
     */
    public function __construct(
        private readonly BigInteger $modulus,
        private readonly BigInteger $exponent,
    ) {
        $this->publicKey = RSA::loadPublicKey([
            "modulus" => $modulus,
            "publicExponent" => $exponent,
        ]);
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
        return new self(
            $modulus,
            Helper::readMPI(substr($bytes, $modulus->getLengthInBytes() + 2)),
        );
    }

    /**
     * Get modulus n
     *
     * @return BigInteger
     */
    public function getModulus(): BigInteger
    {
        return $this->modulus;
    }

    /**
     * Get exponent e
     *
     * @return BigInteger
     */
    public function getExponent(): BigInteger
    {
        return $this->exponent;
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
    public function getAsymmetricKey(): AsymmetricKey
    {
        return $this->publicKey;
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
    public function getParameters(): array
    {
        return PKCS8::load($this->publicKey->toString("PKCS8"));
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
            pack("n", $this->modulus->getLength()),
            $this->modulus->toBytes(),
            pack("n", $this->exponent->getLength()),
            $this->exponent->toBytes(),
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
     * made with a key shorter than MINIMUM_KEY_LENGTH.
     */
    public function verify(
        HashAlgorithm $hash,
        string $message,
        string $signature,
    ): bool {
        if ($this->getKeyLength() < self::MINIMUM_KEY_LENGTH) {
            return false;
        }
        if (strlen($signature) < 2) {
            return false;
        }
        $length = Helper::bit2ByteLength(Helper::bytesToShort($signature));
        $value = substr($signature, 2, $length);
        $modulusLength = $this->modulus->getLengthInBytes();
        if ($length > $modulusLength || strlen($value) !== $length) {
            return false;
        }
        $value = str_pad($value, $modulusLength, "\0", STR_PAD_LEFT);
        if (extension_loaded("openssl")) {
            return openssl_verify(
                $message,
                $value,
                openssl_pkey_get_public($this->publicKey->toString("PKCS8")),
                strtolower(str_replace("_", "-", $hash->name)),
            ) === 1;
        }
        return $this->publicKey
            ->withHash(strtolower(str_replace("_", "-", $hash->name)))
            ->withPadding(RSA::SIGNATURE_PKCS1)
            ->verify($message, $value);
    }
}
