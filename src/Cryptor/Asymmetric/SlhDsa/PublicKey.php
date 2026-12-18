<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Cryptor\Asymmetric\SlhDsa;

use OpenPGP\Enum\SlhDsaAlgorithm;
use OpenPGP\Cryptor\Asymmetric\SlhDsa;
use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\VerificationKeyInterface;
use phpseclib4\Crypt\Common\PublicKey as PublicKeyInterface;

/**
 * SLH-DSA public key class
 *
 * @package  OpenPGP
 * @category Cryptor
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class PublicKey extends SlhDsa implements PublicKeyInterface
{
    /**
     * Constructor
     *
     * @param SlhDsaAlgorithm $algorithm
     * @param VerificationKeyInterface $verificationKey
     * @return self
     */
    public function __construct(
        SlhDsaAlgorithm $algorithm,
        private readonly VerificationKeyInterface $verificationKey,
    ) {
        parent::__construct($algorithm);
    }

    /**
     * Return verifying key
     *
     * @return VerificationKeyInterface
     */
    public function getVerifyingKey()
    {
        return $this->verificationKey;
    }

    /**
     * Verify a signature
     *
     * @return bool
     */
    public function verify(string $message, string|array $signature): bool
    {
        if (is_array($signature)) {
            throw new UnexpectedValueException("Signature format must be string");
        }
        return Compat::slhdsa_verify(
            $this->verificationKey,
            $signature,
            $message,
            $this->algorithm->hash(),
            $this->algorithm->speed()
        );
    }

    /**
     * Return the public key bytes
     *
     * @param string $type
     * @param array<string> $options
     * @return string
     */
    public function toString($type = "raw", array $options = []): string
    {
        return $this->verificationKey->bytes();
    }

    public function getFingerprint(string $algorithm = "raw"): string
    {
        return hash("sha256", $this->verificationKey->bytes(), true);
    }
}
