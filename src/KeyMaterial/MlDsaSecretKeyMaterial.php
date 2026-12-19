<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\KeyMaterial;

use OpenPGP\Contracts\KeyMaterial\HasSigningKeyInterface;
use OpenPGP\Enum\EdDsaCurve;
use OpenPGP\Enum\HashAlgorithm;
use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\SigningKeyInterface;
use ParagonIE\PQCrypto\VerificationKeyInterface;
use ParagonIE\PQCrypto\MLDSA65\SigningKey as MlDsa65SigningKey;
use ParagonIE\PQCrypto\MLDSA87\SigningKey as MlDsa87SigningKey;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\EC\PrivateKey;
use phpseclib4\Crypt\EC\Formats\Keys\PKCS8;

/**
 * Post-quantum ML-DSA secret key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class MlDsaSecretKeyMaterial extends EdDsaSecretKeyMaterial
    implements HasSigningKeyInterface
{
    /**
     * Constructor
     *
     * @param PrivateKey $privateKey
     * @param SigningKeyInterface $signingKey
     * @param MlDsaPublicKeyMaterial $publicMaterial
     * @return self
     */
    public function __construct(
        PrivateKey $privateKey,
        private readonly SigningKeyInterface $signingKey,
        MlDsaPublicKeyMaterial $publicMaterial,
    ) {
        parent::__construct($privateKey, $publicMaterial);
    }

    /**
     * Read key material from bytes
     *
     * @param string $bytes
     * @param MlDsaPublicKeyMaterial $publicMaterial
     * @return self
     */
    public static function fromBytes(
        string $bytes,
        MlDsaPublicKeyMaterial $publicMaterial,
    ): self {
        $params = $publicMaterial->getParameters();
        $curve = $params["curve"];
        $arr = $curve->extractSecret(substr($bytes, 0, $curve::SIZE));
        $privateKey = EC::loadPrivateKeyFormat(
            "PKCS8",
            PKCS8::savePrivateKey(
                $arr["dA"],
                $curve,
                $params["QA"],
                $arr["secret"],
            ),
        );
        $signingKey = match ($curve::SIZE) {
            EdDsaCurve::Ed25519->payloadSize() => MlDsa65SigningKey::fromBytes(
                substr($bytes, $curve::SIZE, Compat::MLDSA65_SIGNINGKEY_BYTES)
            ),
            EdDsaCurve::Ed448->payloadSize() => MlDsa87SigningKey::fromBytes(
                substr($bytes, $curve::SIZE, Compat::MLDSA87_SIGNINGKEY_BYTES)
            ),
        };
        return new self(
            $privateKey, $signingKey, $publicMaterial,
        );
    }

    /**
     * Generate key material by using EC create key
     *
     * @param EdDsaCurve $curve
     * @return self
     */
    public static function generate(
        EdDsaCurve $curve = EdDsaCurve::Ed25519
    ): self {
        $size = $curve->payloadSize();
        do {
            $privateKey = EC::createKey($curve->name);
            $params = PKCS8::load($privateKey->toString("PKCS8"));
            $secret = $params["secret"];
        } while (strlen($secret) !== $size);

        if ($curve === EdDsaCurve::Ed25519) {
            ['signingKey' => $sk, 'verificationKey' => $vk] = Compat::mldsa65_keygen();
        }
        else {
            ['signingKey' => $sk, 'verificationKey' => $vk] = Compat::mldsa87_keygen();
        }

        return new self(
            $privateKey,
            $sk,
            new MlDsaPublicKeyMaterial(
                $privateKey->getPublicKey(),
                $vk,
            ),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getSigningKey(): SigningKeyInterface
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
    public function getParameters(): array
    {
        return [
            ...parent::getParameters(),
            "signingKey" => $this->signingKey->bytes(),
        ];
    }

    /**
     * {@inheritdoc}
     */
    public function isValid(): bool
    {
        $verificationKey = $this->getPublicMaterial()->getVerificationKey();
        $isValid = hash_equals(
            $verificationKey->bytes(),
            $this->signingKey->getVerificationKey()->bytes(),
        );

        return $isValid && parent::isValid();
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return implode([
            parent::toBytes(),
            $this->signingKey->bytes(),
        ]);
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
                "ML-DSA does not support {$hash->name} hash algorithm.",
            );
        }
        $curveName = $this->getPrivateKey()->getCurve();
        $curve = constant(EdDsaCurve::class . "::" . $curveName);
        $signature = match ($curve) {
            EdDsaCurve::Ed25519 => Compat::mldsa65_sign(
                $this->signingKey, $hash->hash($message)
            ),
            EdDsaCurve::Ed448 => Compat::mldsa87_sign(
                $this->signingKey, $hash->hash($message)
            ),
        };
        return parent::sign($hash, $message) . $signature->bytes();
    }
}
