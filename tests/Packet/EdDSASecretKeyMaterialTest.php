<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Enum\{EdDSACurve, HashAlgorithm};
use OpenPGP\Packet\Key\{EdDSAPublicKeyMaterial, EdDSASecretKeyMaterial};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for EdDSA secret key material.
 */
class EdDSASecretKeyMaterialTest extends OpenPGPTestCase
{
    public function testEd25519SignatureMatchesLibsodium()
    {
        $material = EdDSASecretKeyMaterial::generate(EdDSACurve::Ed25519);
        $keyPair = sodium_crypto_sign_seed_keypair($material->toBytes());
        $this->assertSame(
            sodium_crypto_sign_publickey($keyPair),
            $material->getPublicMaterial()->toBytes(),
        );

        $loaded = EdDSASecretKeyMaterial::fromBytes(
            $material->toBytes(),
            $material->getPublicMaterial(),
            EdDSACurve::Ed25519,
        );
        $this->assertTrue($loaded->isValid());
        foreach ([HashAlgorithm::Sha256, HashAlgorithm::Sha512] as $hash) {
            $message = random_bytes(100);
            $this->assertSame(
                sodium_crypto_sign_detached(
                    $hash->hash($message),
                    sodium_crypto_sign_secretkey($keyPair),
                ),
                $loaded->sign($hash, $message),
            );
        }
    }

    public function testEd25519WithOtherPublicKeyIsNotValid()
    {
        $material = EdDSASecretKeyMaterial::generate(EdDSACurve::Ed25519);
        $other = EdDSASecretKeyMaterial::generate(EdDSACurve::Ed25519);
        $mixed = EdDSASecretKeyMaterial::fromBytes(
            $material->toBytes(),
            $other->getPublicMaterial(),
            EdDSACurve::Ed25519,
        );
        $this->assertFalse($mixed->isValid());
    }

    public function testEd448WithOtherPublicKeyIsNotValid()
    {
        $material = EdDSASecretKeyMaterial::generate(EdDSACurve::Ed448);
        $other = EdDSASecretKeyMaterial::generate(EdDSACurve::Ed448);
        $this->assertTrue(
            EdDSASecretKeyMaterial::fromBytes(
                $material->toBytes(),
                $material->getPublicMaterial(),
                EdDSACurve::Ed448,
            )->isValid(),
        );
        $this->assertFalse(
            EdDSASecretKeyMaterial::fromBytes(
                $material->toBytes(),
                $other->getPublicMaterial(),
                EdDSACurve::Ed448,
            )->isValid(),
        );
    }
}
