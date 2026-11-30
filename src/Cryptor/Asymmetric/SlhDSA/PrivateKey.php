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
use phpseclib4\Crypt\Common\PrivateKey as PrivateKeyInterface;
use phpseclib4\Crypt\Common\PublicKey as PublicKeyInterface;
use phpseclib4\File\Common\Signable;
use PQCrypto\SLHDSA\SigningKey;

/**
 * SlhDSA private key class
 *
 * @package  OpenPGP
 * @category Cryptor
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class PrivateKey extends SlhDSA implements PrivateKeyInterface
{
    private readonly SigningKey $signingKey;

    private readonly PublicKeyInterface $publicKey;

    /**
     * Constructor
     *
     * @param SlhDsaAlgorithm $algorithm
     * @param string $secretBytes
     * @return self
     */
    public function __construct(
        SlhDsaAlgorithm $algorithm,
        string $secretBytes,
    ) {
        parent::__construct($algorithm);
        $slh = $algorithm->SLHDSA();
        $this->signingKey = $slh->importSigningKey(
            substr($secretBytes, 0, $algorithm->secretSize())
        );
        $publicSize = $algorithm->publicSize();
        $this->publicKey = new PublicKey(
            $algorithm, substr($secretBytes, $publicSize, $publicSize)
        );
    }

    /**
     * Create a signature
     *
     * @return string|array
     */
    public function sign(string|Signable $source): string|array
    {
        if ($source instanceof Signable) {
            if ($source instanceof CSR && !$source->hasPublicKey()) {
                $source->setPublicKey($this->getPublicKey());
            }
            $source->identifySignatureAlgorithm($this);
            $message = $source->getSignableSection();
        } else {
            $message = $source;
        }
        $signature = $this->signingKey->sign($message);
        if ($source instanceof Signable) {
            $source->setSignature($signature);
        }
        return $signature;
    }

    /**
     * Return the public key
     *
     * @return PublicKeyInterface
     */
    public function getPublicKey(): PublicKeyInterface
    {
        return $this->publicKey;
    }

    /**
     * Return the secret key bytes
     *
     * @param string $type
     * @param array<string> $options
     * @return string
     */
    public function toString($type = "raw", array $options = []): string
    {
        return $this->signingKey->bytes();
    }

    public function getFingerprint(string $algorithm = "raw"): string
    {
        return hash("sha256", $this->signingKey->bytes(), true);
    }

    public function withPassword(#[\SensitiveParameter] ?string $password = null): PrivateKeyInterface
    {
        return $this;;
    }
}
