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
use ParagonIE\PQCrypto\SigningKeyInterface;
use phpseclib4\Crypt\Common\PrivateKey as PrivateKeyInterface;
use phpseclib4\Crypt\Common\PublicKey as PublicKeyInterface;
use phpseclib4\File\Common\Signable;

/**
 * SLH-DSA private key class
 *
 * @package  OpenPGP
 * @category Cryptor
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class PrivateKey extends SlhDsa implements PrivateKeyInterface
{
    private readonly PublicKeyInterface $publicKey;

    /**
     * Constructor
     *
     * @param SlhDsaAlgorithm $algorithm
     * @param SigningKeyInterface $signingKey
     * @return self
     */
    public function __construct(
        SlhDsaAlgorithm $algorithm,
        private readonly SigningKeyInterface $signingKey,
    ) {
        parent::__construct($algorithm);
        $this->publicKey = new PublicKey(
            $algorithm, $signingKey->getVerificationKey()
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
        $signature = Compat::slhdsa_sign(
            $this->signingKey,
            $message,
            $this->algorithm->hash(),
            $this->algorithm->speed()
        );
        if ($source instanceof Signable) {
            $source->setSignature($signature);
        }
        return $signature;
    }

    /**
     * Return signing key
     *
     * @return SigningKeyInterface
     */
    public function getSigningKey()
    {
        return $this->signingKey;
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
