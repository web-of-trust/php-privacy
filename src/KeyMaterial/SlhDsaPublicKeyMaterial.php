<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\KeyMaterial;

use OpenPGP\Contracts\KeyMaterial\HasVerificationKeyInterface;
use OpenPGP\Contracts\KeyMaterial\KeyMaterialInterface;
use OpenPGP\Contracts\KeyMaterial\VerificationKeyMaterialInterface;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Enum\SlhDsaAlgorithm;
use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\VerificationKeyInterface;

/**
 * Post-quantum SLH-DSA public key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class SlhDsaPublicKeyMaterial implements
    HasVerificationKeyInterface,
    VerificationKeyMaterialInterface
{
    /**
     * Constructor
     *
     * @param SlhDsaAlgorithm $algorithm
     * @param VerificationKeyInterface $verificationKey
     * @return self
     */
    public function __construct(
        protected readonly SlhDsaAlgorithm $algorithm,
        private readonly VerificationKeyInterface $verificationKey,
    ) {
    }

    /**
     * Read key material from bytes
     *
     * @param string $bytes
     * @param SlhDsaAlgorithm $algorithm
     * @return self
     */
    public static function fromBytes(
        string $bytes, SlhDsaAlgorithm $algorithm
    ): self
    {
        $slh = $algorithm->SLHDSA();
        return new self($algorithm, $slh->importVerifyingKey(
            substr($bytes, 0, $algorithm->publicSize())
        ));
    }

    /**
     * Get SLH-DSA algorithm
     *
     * @return SlhDsaAlgorithm
     */
    public function getSlhDsaAlgorithm(): SlhDsaAlgorithm
    {
        return $this->algorithm;
    }

    /**
     * {@inheritdoc}
     */
    public function getVerifyingKey(): VerificationKeyInterface
    {
        return $this->verificationKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicMaterial(): KeyMaterialInterface
    {
        return $this;
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyLength(): int
    {
        return $this->algorithm->publicSize() * 8;
    }

    /**
     * {@inheritdoc}
     */
    public function getParameters(): array
    {
        return ["publicKey" => $this->toBytes()];
    }

    /**
     * {@inheritdoc}
     */
    public function isValid(): bool
    {
        return true;
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return $this->verificationKey->bytes();
    }

    /**
     * {@inheritdoc}
     */
    public function verify(
        HashAlgorithm $hash,
        string $message,
        string $signature,
    ): bool {
        // The signature hash algo MUST have digest larger than 256 bits
        // https://www.rfc-editor.org/rfc/rfc9980.html#section-9.4
        if ($hash->digestSize() < 32) {
            throw new \RuntimeException(
                "SLH-DSA does not support {$hash->name} hash algorithm.",
            );
        }
        $slh = $this->algorithm->SLHDSA();
        return Compat::slhdsa_verify(
            $this->verificationKey,
            $slh->importSignature($signature),
            $hash->hash($message),
            $this->algorithm->hash(),
            $this->algorithm->speed()
        );
    }
}
