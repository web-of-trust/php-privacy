<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\SessionKey;

use OpenPGP\Common\Helper;
use OpenPGP\Contracts\Packet\SecretKeyPacketInterface;
use OpenPGP\Contracts\SessionKey\SessionKeyCryptorInterface;
use OpenPGP\KeyMaterial\KeyMaterialInterface;
use OpenPGP\KeyMaterial\RsaPublicKeyMaterialInterface;
use OpenPGP\KeyMaterial\RsaSecretKeyMaterialInterface;
use phpseclib4\Crypt\RSA;
use phpseclib4\Crypt\RSA\PrivateKey;
use phpseclib4\Crypt\RSA\PublicKey;
use phpseclib4\Math\BigInteger;

/**
 * RSA session key cryptor class.
 *
 * @package  OpenPGP
 * @category SessionKey
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class RsaSessionKeyCryptor implements SessionKeyCryptorInterface
{
    /**
     * Constructor
     *
     * @param BigInteger $encrypted
     * @return self
     */
    public function __construct(private readonly BigInteger $encrypted) {}

    /**
     * Read encrypted session key from byte string
     *
     * @param string $bytes
     * @return self
     */
    public static function fromBytes(string $bytes): self
    {
        return new self(Helper::readMPI($bytes));
    }

    /**
     * Produce cryptor by encrypting session key
     *
     * @param string $sessionKey
     * @param KeyMaterialInterface $KeyMaterial
     * @return self
     */
    public static function encryptSessionKey(
        string $sessionKey,
        KeyMaterialInterface $KeyMaterial,
    ): self {
        $publicMaterial = $keyMaterial->getPublicMaterial();
        if ($publicMaterial instanceof RsaPublicKeyMaterialInterface) {
            $publicKey = $publicMaterial->getPublicKey(); 
            $encrypted = $publicKey
                ->withPadding(RSA::ENCRYPTION_PKCS1)
                ->encrypt($sessionKey);
            return new self(Helper::bin2BigInt($encrypted));
        }
        throw new \InvalidArgumentException(
            "Key material is not RSA public key."
        );
    }

    /**
     * {@inheritdoc}
     */
    public function decryptSessionKey(
        SecretKeyPacketInterface $secretKey,
    ): string {
        if (
            $secretKey->getLength() <
            RsaKeySize::Normal->value
        ) {
            throw new \RuntimeException(
                "RSA key is shorter than 2048 bits and cannot encrypt."
            );
        }
        $keyMaterial = $secretKey->getKeyMaterial();
        if ($keyMaterial instanceof RsaSecretKeyMaterialInterface) {
            return $this->decrypt($keyMaterial->getPrivateKey());
        }
        throw new \InvalidArgumentException(
            "Key packet is not RSA secret key."
        );
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return implode([
            pack("n", $this->encrypted->getLength()),
            $this->encrypted->toBytes(),
        ]);
    }

    /**
     * Get encrypted session key
     *
     * @return BigInteger
     */
    public function getEncrypted(): BigInteger
    {
        return $this->encrypted;
    }

    /**
     * Decrypt session key by using private key
     *
     * @param PrivateKey $privateKey
     * @return string
     */
    private function decrypt(PrivateKey $privateKey): string
    {
        return $privateKey
            ->withPadding(RSA::ENCRYPTION_PKCS1)
            ->decrypt($this->ciphertext($privateKey));
    }

    /**
     * The encrypted value as an octet string of the length of the
     * modulus. An MPI carries no leading zero octets (RFC 9580, section
     * 3.2), but RSA decryption expects the full length (RFC 8017,
     * section 7.2.2); without it about one message in 256 fails to
     * decrypt when the openssl extension is not loaded.
     *
     * @param PrivateKey $privateKey
     * @return string
     */
    private function ciphertext(PrivateKey $privateKey): string
    {
        return str_pad(
            $this->encrypted->toBytes(),
            ($privateKey->getLength() + 7) >> 3,
            "\x00",
            STR_PAD_LEFT,
        );
    }
}
