<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Cryptor\Asymmetric\SlhDSA;

use OpenPGP\Enum\SlhDsaAlgorithm;
use OpenPGP\Cryptor\Asymmetric\SlhDSA;
use phpseclib4\Crypt\Common\PublicKey as PublicKeyInterface;
use PQCrypto\SLHDSA\VerifyingKey;

/**
 * SlhDSA public key class
 *
 * @package  OpenPGP
 * @category Cryptor
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class PublicKey extends SlhDSA implements PublicKeyInterface
{
    private readonly VerifyingKey $verifyingKey;

    /**
     * Constructor
     *
     * @param SlhDsaAlgorithm $algorithm
     * @param string $publicBytes
     * @return self
     */
    public function __construct(
        SlhDsaAlgorithm $algorithm,
        string $publicBytes,
    ) {
        parent::__construct($algorithm);
        $slh = $algorithm->SLHDSA();
        $this->verifyingKey = $slh->importVerifyingKey(
            substr($publicBytes, 0, $algorithm->publicSize())
        );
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
        return $this->verifyingKey->verify($signature, $message);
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
        return $this->verifyingKey->bytes();
    }

    public function getFingerprint(string $algorithm = "raw"): string
    {
        return hash("sha256", $this->verifyingKey->bytes(), true);
    }
}
