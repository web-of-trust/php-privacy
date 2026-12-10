<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet\Key;

use OpenPGP\Common\Helper;
use phpseclib3\Crypt\Common\AsymmetricKey;
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\RSA\{PrivateKey, PublicKey};
use phpseclib3\Math\BigInteger;

/**
 * RSA session key cryptor class.
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class RSASessionKeyCryptor extends SessionKeyCryptor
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
     * @param AsymmetricKey $publicKey
     * @return self
     */
    public static function encryptSessionKey(
        string $sessionKey,
        AsymmetricKey $publicKey,
    ): self {
        if ($publicKey instanceof PublicKey) {
            if (
                $publicKey->getLength() <
                RSAPublicKeyMaterial::MINIMUM_KEY_LENGTH
            ) {
                throw new \RuntimeException(
                    "RSA key is shorter than 2048 bits and cannot encrypt."
                );
            }
            if (extension_loaded("openssl")) {
                openssl_public_encrypt(
                    $sessionKey,
                    $encrypted,
                    openssl_pkey_get_public($publicKey->toString("PKCS8")),
                    OPENSSL_PKCS1_PADDING,
                );
            } else {
                $encrypted = $publicKey
                    ->withPadding(RSA::ENCRYPTION_PKCS1)
                    ->encrypt($sessionKey);
            }
            return new self(Helper::bin2BigInt($encrypted));
        } else {
            throw new \RuntimeException("Public key is not RSA key.");
        }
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
     * {@inheritdoc}
     */
    protected function decrypt(AsymmetricKey $privateKey): string
    {
        if ($privateKey instanceof PrivateKey) {
            $ciphertext = $this->ciphertext($privateKey);
            if (extension_loaded("openssl")) {
                openssl_private_decrypt(
                    $ciphertext,
                    $decrypted,
                    openssl_pkey_get_private($privateKey->toString("PKCS8")),
                    OPENSSL_PKCS1_PADDING,
                );
                return $decrypted;
            }
            return $privateKey
                ->withPadding(RSA::ENCRYPTION_PKCS1)
                ->decrypt($ciphertext);
        } else {
            throw new \RuntimeException("Private key is not RSA key.");
        }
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
