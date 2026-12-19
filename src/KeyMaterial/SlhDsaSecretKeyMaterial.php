<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\KeyMaterial;

use OpenPGP\Contracts\KeyMaterial\KeyMaterial;
use OpenPGP\Contracts\KeyMaterial\SecretKeyMaterial;
use OpenPGP\Cryptor\Asymmetric\SlhDsa;
use OpenPGP\Cryptor\Asymmetric\SlhDsa\PrivateKey as SlhDsaPrivateKey;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Enum\SlhDsaAlgorithm;
use phpseclib4\Crypt\Common\PrivateKey;
use phpseclib4\Crypt\Common\PublicKey;

/**
 * Post-quantum SLH-DSA secret key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class SlhDsaSecretKeyMaterial implements SecretKeyMaterial
{
    /**
     * Constructor
     *
     * @param SlhDsaPrivateKey $privateKey
     * @param KeyMaterial $publicMaterial
     * @return self
     */
    public function __construct(
        private readonly SlhDsaPrivateKey $privateKey,
        private readonly KeyMaterial $publicMaterial,
    ) {
    }

    /**
     * Read key material from bytes
     *
     * @param string $bytes
     * @param SlhDSA $slhDSA
     * @param KeyMaterial $publicMaterial
     * @return self
     */
    public static function fromBytes(
        string $bytes,
        SlhDsaAlgorithm $algo,
        KeyMaterial $publicMaterial,
    ): self {
        $slh = $algo->SLHDSA();
        return new self(
            new SlhDsaPrivateKey(
                $algo,
                $slh->importSigningKey(
                    substr($bytes, 0, $algo->secretSize())
                )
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
    public function getPrivateKey(): PrivateKey
    {
        return $this->privateKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicKey(): PublicKey
    {
        return $this->privateKey->getPublicKey();
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicMaterial(): KeyMaterial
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
        if ($this->publicMaterial instanceof SlhDsaPublicKeyMaterial) {
            return hash_equals(
                $this->privateKey->getPublicKey()->toString(),
                $this->publicMaterial->getPublicKey()->toString(),
            );
        }
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return $this->privateKey->toString();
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
        return $this->privateKey->sign($hash->hash($message));
    }
}
