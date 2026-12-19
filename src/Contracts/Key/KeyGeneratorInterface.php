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
interface KeyGeneratorInterface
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
     * @return PrivateKeyInterface
     */
    function generate(
        bool $signOnly = false, ?DateTimeInterface $time = null
    ): PrivateKeyInterface;

    /**
     * With the specified key algorithm.
     *
     * @param KeyAlgorithm $keyAlgorithm
     * @return self
     */
    function withKeyAlgorithm(KeyAlgorithm $keyAlgorithm): self;

    /**
     * With the specified RSA key size.
     *
     * @param RsaKeySize $rsaKeySize
     * @return self
     */
    function withRsaKeySize(RsaKeySize $rsaKeySize): self;

    /**
     * With the specified Elliptic-curve algorithm.
     *
     * @param EcAlgorithm $ecAlgorithm
     * @return self
     */
    function withEcAlgorithm(EcAlgorithm $ecAlgorithm): self;

    /**
     * With the specified passphrase.
     *
     * @param string $passphrase
     * @return self
     */
    function withPassphrase(#[\SensitiveParameter] string $passphrase): self;

    /**
     * With the specified key expiry.
     *
     * @param int $keyExpiry
     * @return self
     */
    function withKeyExpiry(int $keyExpiry): self;

    /**
     * Add the specified user Id.
     *
     * @param string $userId
     * @return self
     */
    function addUserId(string $userId): self;

    /**
     * With the specified subkey key algorithm.
     *
     * @param KeyAlgorithm $keyAlgorithm
     * @return self
     */
    function withSubkeyKeyAlgorithm(KeyAlgorithm $keyAlgorithm): self;

    /**
     * With the specified subkey RSA key size.
     *
     * @param RsaKeySize $rsaKeySize
     * @return self
     */
    function withSubkeyRsaKeySize(RsaKeySize $rsaKeySize): self;

    /**
     * With the specified subkey Elliptic-curve algorithm.
     *
     * @param EcAlgorithm $ecAlgorithm
     * @return self
     */
    function withSubkeyEcAlgorithm(EcAlgorithm $ecAlgorithm): self;

    /**
     * With the specified subkey passphrase.
     *
     * @param string $passphrase
     * @return self
     */
    function withSubkeyPassphrase(#[\SensitiveParameter] string $passphrase): self;
}
