<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Key;

use DateTimeInterface;
use OpenPGP\Enum\EcAlgorithm;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Enum\RsaKeySize;

/**
 * Key generator interface
 *
 * @package    OpenPGP
 * @subpackage Key
 * @category   Packet
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface KeyGenerator
{
    /**
     * Generate a new OpenPGP key pair.
     * Support Rsa, Ecc, Curve25519. Curve448, MlDsa65Ed25519, MlDsa87Ed448,
     * SlhDsaShake128s, SlhDsaShake128f & SlhDsaShake256s key types.
     * The generated primary key will have signing capabilities.
     * One subkey with encryption capabilities is also generated if `signOnly` is false.
     *
     * @param DateTimeInterface $keyAlgorithm
     * @param bool $signOnly
     * @return PrivateKey
     */
    function generate(
        bool $signOnly = false, ?DateTimeInterface $time = null
    ): PrivateKey;

    /**
     * With the specified key algorithm.
     *
     * @param KeyAlgorithm $keyAlgorithm
     * @return self
     */
    function withKeyAlgorithm(KeyAlgorithm $keyAlgorithm): KeyGenerator;

    /**
     * With the specified RSA key size.
     *
     * @param RsaKeySize $rsaKeySize
     * @return self
     */
    function withRsaKeySize(RsaKeySize $rsaKeySize): KeyGenerator;

    /**
     * With the specified Elliptic-curve algorithm.
     *
     * @param EcAlgorithm $ecAlgorithm
     * @return self
     */
    function withEcAlgorithm(EcAlgorithm $ecAlgorithm): KeyGenerator;

    /**
     * With the specified passphrase.
     *
     * @param string $passphrase
     * @return self
     */
    function withPassphrase(#[\SensitiveParameter] string $passphrase): KeyGenerator;

    /**
     * With the specified key expiry.
     *
     * @param int $keyExpiry
     * @return self
     */
    function withKeyExpiry(int $keyExpiry): KeyGenerator;

    /**
     * Add the specified user ID.
     *
     * @param string $userId
     * @return self
     */
    function addUserId(string $userId): KeyGenerator;

    /**
     * With the specified subkey key algorithm.
     *
     * @param KeyAlgorithm $keyAlgorithm
     * @return self
     */
    function withSubkeyKeyAlgorithm(KeyAlgorithm $keyAlgorithm): KeyGenerator;

    /**
     * With the specified subkey RSA key size.
     *
     * @param RsaKeySize $rsaKeySize
     * @return self
     */
    function withSubkeyRsaKeySize(RsaKeySize $rsaKeySize): KeyGenerator;

    /**
     * With the specified subkey Elliptic-curve algorithm.
     *
     * @param EcAlgorithm $ecAlgorithm
     * @return self
     */
    function withSubkeyEcAlgorithm(EcAlgorithm $ecAlgorithm): KeyGenerator;

    /**
     * With the specified subkey passphrase.
     *
     * @param string $passphrase
     * @return self
     */
    function withSubkeyPassphrase(#[\SensitiveParameter] string $passphrase): KeyGenerator;
}
