<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\KeyMaterial;

use OpenPGP\Contracts\KeyMaterial\HasSigningKeyInterface;
use OpenPGP\Contracts\KeyMaterial\KeyMaterialInterface;
use OpenPGP\Contracts\KeyMaterial\SigningKeyMaterialInterface;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Enum\SlhDsaAlgorithm;
use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\SigningKeyInterface;
use ParagonIE\PQCrypto\VerificationKeyInterface;

/**
 * Post-quantum SLH-DSA secret key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class SlhDsaSecretKeyMaterial implements
    HasSigningKeyInterface,
    SigningKeyMaterialInterface
{
    /**
     * Constructor
     *
     * @param SigningKeyInterface $signingKey
     * @param SlhDsaPublicKeyMaterial $publicMaterial
     * @return self
     */
    public function __construct(
        private readonly SigningKeyInterface $signingKey,
        private readonly SlhDsaPublicKeyMaterial $publicMaterial,
    ) {
    }

    /**
     * Read key material from bytes
     *
     * @param string $bytes
     * @param SlhDSA $slhDSA
     * @param SlhDsaPublicKeyMaterial $publicMaterial
     * @return self
     */
    public static function fromBytes(
        string $bytes,
        SlhDsaAlgorithm $algo,
        SlhDsaPublicKeyMaterial $publicMaterial,
    ): self {
        $slh = $algo->SLHDSA();
        return new self(
            $slh->importSigningKey(
                substr($bytes, 0, $algo->secretSize())
            ),
            $publicMaterial,
        );
    }

    /**
     * Generate key material by using SLHDSA generate key pair
     *
     * @param SlhDsaAlgorithm $algo
     * @return self
     */
    public static function generate(
        SlhDsaAlgorithm $algo = SlhDsaAlgorithm::SlhDsaShake128s,
    ): self {
        $privateKey = SlhDSA::createKey($algo);

        return new self(
            $privateKey,
            new SlhDsaPublicKeyMaterial(
                $privateKey->getPublicKey(),
            ),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getVerifyingKey(): VerificationKeyInterface
    {
        return $this->signingKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getVerificationKey(): VerificationKeyInterface
    {
        return $this->signingKey->getVerificationKey();
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicMaterial(): KeyMaterialInterface
    {
        return $this->publicMaterial;
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyLength(): int
    {
        return $this->publicMaterial->getKeyLength();
    }

    /**
     * {@inheritdoc}
     */
    public function getParameters(): array
    {
        return ["privateKey" => $this->toBytes()];
    }

    /**
     * {@inheritdoc}
     */
    public function isValid(): bool
    {
        return hash_equals(
            $this->signingKey->getVerificationKey()->bytes(),
            $this->publicMaterial->getVerificationKey()->bytes(),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return $this->signingKey->bytes();
    }

    /**
     * {@inheritdoc}
     */
    public function sign(HashAlgorithm $hash, string $message): string
    {
        // The signature hash algo MUST have digest larger than 256 bits
        // https://www.rfc-editor.org/rfc/rfc9980.html#section-9.4
        if ($hash->digestSize() < 32) {
            throw new \RuntimeException(
                "SLH-DSA does not support {$hash->name} hash algorithm.",
            );
        }
        $algorithm = $this->publicMaterial->getSlhDsaAlgorithm();
        $signature = Compat::slhdsa_sign(
            $this->signingKey,
            $message,
            $algorithm->hash(),
            $algorithm->speed()
        );
        return $signature->bytes();
    }
}
