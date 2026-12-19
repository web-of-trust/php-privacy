<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\KeyMaterial;

use OpenPGP\Contracts\KeyMaterial\KeyMaterial;
use OpenPGP\Contracts\KeyMaterial\PublicKeyMaterial;
use OpenPGP\Cryptor\Asymmetric\SlhDsa\PublicKey as SlhDsaPublicKey;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Enum\SlhDsaAlgorithm;
use phpseclib4\Crypt\Common\PublicKey;
use ParagonIE\PQCrypto\SLHDSA;

/**
 * Post-quantum SLH-DSA public key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class SlhDsaPublicKeyMaterial implements PublicKeyMaterial
{
    /**
     * Constructor
     *
     * @param SlhDsaPublicKey $publicKey
     * @return self
     */
    public function __construct(
        private readonly SlhDsaPublicKey $publicKey,
    ) {
    }

    /**
     * Read key material from bytes
     *
     * @param string $bytes
     * @param SlhDsaAlgorithm $algo
     * @return self
     */
    public static function fromBytes(
        string $bytes, SlhDsaAlgorithm $algo
    ): self
    {
        $slh = $algo->SLHDSA();
        return new self(new SlhDsaPublicKey(
            $algo,
            $slh->importVerifyingKey(
                substr($bytes, 0, $algo->publicSize())
            )
        ));
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyLength(): int
    {
        return $this->publicKey->getBitSize();
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicKey(): PublicKey
    {
        return $this->publicKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicMaterial(): KeyMaterial
    {
        return $this;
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
        return $this->publicKey->toString();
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
        return $this->publicKey->verify($hash->hash($message), $signature);
    }
}
