<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Cryptor\Aead;

use OpenPGP\Enum\SymmetricAlgorithm;
use phpseclib4\Crypt\Common\BlockCipher;

/**
 * GCM Authenticated-Encryption class
 * Implements the Galois/Counter mode (GCM) detailed in NIST Special Publication 800-38D.
 *
 * @package  OpenPGP
 * @category Cryptor
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
final class GCM implements AeadCipher
{
    const string CIPHER_MODE = "gcm";
    const int TAG_LENGTH = 16;

    private readonly BlockCipher $cipher;

    /**
     * Constructor
     *
     * @param string $key - The encryption key
     * @param SymmetricAlgorithm $symmetric - The symmetric cipher algorithm to use
     * @return self
     */
    public function __construct(
        #[\SensitiveParameter] string $key,
        SymmetricAlgorithm $symmetric = SymmetricAlgorithm::Aes256,
    ) {
        $this->cipher = $symmetric->cipherEngine(self::CIPHER_MODE);
        $this->cipher->setKey($key);
    }

    /**
     * {@inheritdoc}
     */
    public function encrypt(
        string $plainText,
        string $nonce,
        string $aData = "",
    ): string {
        return implode([
            $this->crypt($plainText, $nonce, $aData),
            $this->cipher->getTag(),
        ]);
    }

    /**
     * {@inheritdoc}
     */
    public function decrypt(
        string $cipherText,
        string $nonce,
        string $aData = "",
    ): string {
        $length = strlen($cipherText);
        if ($length < self::TAG_LENGTH) {
            throw new \LengthException("Invalid GCM cipher text.");
        }
        $this->cipher->setNonce($nonce);
        $this->cipher->setAAD($aData);
        $this->cipher->setTag(substr($cipherText, $length - self::TAG_LENGTH));
        try {
            return $this->cipher->decrypt(
                substr($cipherText, 0, $length - self::TAG_LENGTH),
            );
        } catch (\phpseclib4\Exception\BadDecryptionException $e) {
            throw new \RuntimeException("Authentication tag mismatch!");
        }
    }

    /**
     * {@inheritdoc}
     */
    public function getNonce(string $iv, string $chunkIndex): string
    {
        return substr_replace($iv, substr($iv, 4) ^ $chunkIndex, 4);
    }

    private function crypt(
        string $text,
        string $nonce,
        string $aData = "",
    ): string {
        $this->cipher->setNonce($nonce);
        $this->cipher->setAAD($aData);
        return $this->cipher->encrypt($text);
    }
}
