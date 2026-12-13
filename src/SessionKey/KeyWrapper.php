<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet\Key;

use OpenPGP\Contracts\SessionKey\KeyWrapper as KeyWrapperInterface;
use OpenPGP\Enum\KekSize;
use phpseclib4\Crypt\Common\BlockCipher;

/**
 * KeyWrapper class
 *
 * An implementation of the key wrapper based on RFC 3394.
 *
 * @package  OpenPGP
 * @category SessionKey
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
final class KeyWrapper implements KeyWrapperInterface
{
    private const string IV = "\xa6\xa6\xa6\xa6\xa6\xa6\xa6\xa6";

    /**
     * Constructor
     *
     * @param BlockCipher $cipher
     * @param KekSize $kekSize
     * @return self
     */
    private function __construct(
        private readonly BlockCipher $cipher,
        private readonly KekSize $kekSize,
    ) {
        $this->cipher->disablePadding();
    }

    /**
     * Return AES key wrapper based on RFC 3394.
     *
     * @param KekSize $kekSize
     * @return self
     */
    public static function AesKeyWrapper(KekSize $kekSize = KekSize::Normal): self
    {
        return new self(new \phpseclib4\Crypt\AES("ecb"), $kekSize);
    }

    /**
     * Return camellia key wrapper based on RFC 3657/RFC 3394.
     *
     * @param KekSize $kekSize
     * @return self
     */
    public static function CamelliaKeyWrapper(KekSize $kekSize = KekSize::Normal): self
    {
        return new self(
            new \OpenPGP\Cryptor\Symmetric\Camellia("ecb"),
            $kekSize,
        );
    }

    /**
     * Wrap the key
     *
     * @param string $kek
     * @param string $key
     * @return string
     */
    public function wrap(
        #[\SensitiveParameter] string $kek,
        #[\SensitiveParameter] string $key,
    ): string
    {
        $this->validateKeySize($kek, $key);
        $this->cipher->setKey($kek);

        $a = self::IV;
        $r = $key;
        $n = intval(strlen($key) / 8);
        for ($j = 0; $j <= 5; $j++) {
            for ($i = 1; $i <= $n; $i++) {
                $buffer = implode([$a, substr($r, ($i - 1) * 8, 8)]);
                $buffer = $this->cipher->encrypt($buffer);

                $a = substr($buffer, 0, 8);
                $a[7] = chr(ord($a[7]) ^ (($n * $j + $i) & 0xff));

                $r = substr_replace($r, substr($buffer, 8, 8), ($i - 1) * 8, 8);
            }
        }
        return implode([$a, $r]);
    }

    /**
     * Unwrap the key
     *
     * @param string $kek
     * @param string $wrappedKey
     * @return string
     */
    public function unwrap(
        #[\SensitiveParameter] string $kek,
        string $wrappedKey,
    ): string
    {
        $this->validateKeySize($kek, $wrappedKey);
        $this->cipher->setKey($kek);

        $a = substr($wrappedKey, 0, 8);
        $r = substr($wrappedKey, 8);
        $n = intval(strlen($wrappedKey) / 8) - 1;
        for ($j = 5; $j >= 0; $j--) {
            for ($i = $n; $i >= 1; $i--) {
                $a[7] = chr(ord($a[7]) ^ (($n * $j + $i) & 0xff));
                $buffer = implode([$a, substr($r, ($i - 1) * 8, 8)]);
                $buffer = $this->cipher->decrypt($buffer);

                $a = substr($buffer, 0, 8);
                $r = substr_replace($r, substr($buffer, 8, 8), ($i - 1) * 8, 8);
            }
        }

        if (!hash_equals(self::IV, $a)) {
            throw new \RuntimeException("Integrity check failed.");
        }

        return $r;
    }

    private function validateKeySize(
        #[\SensitiveParameter] string $kek,
        #[\SensitiveParameter] string $key,
    ): void
    {
        if (strlen($kek) !== $this->kekSize->value) {
            throw new \LengthException(
                "Key encryption key size must be {$this->kekSize->value} bytes.",
            );
        }
        if (strlen($key) < KekSize::Normal->value) {
            throw new \LengthException(
                "Key length must be at least " .
                    KekSize::Normal->value .
                    " octets.",
            );
        }
        if (strlen($key) % 8 !== 0) {
            throw new \LengthException(
                "Key length must be a multiple of 64 bits.",
            );
        }
    }
}
