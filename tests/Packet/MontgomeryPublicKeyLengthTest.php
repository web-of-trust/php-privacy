<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Enum\MontgomeryCurve;
use OpenPGP\Packet\Key\{
    MontgomeryPublicKeyMaterial,
    MontgomerySecretKeyMaterial,
    MontgomerySessionKeyCryptor,
};
use OpenPGP\Tests\OpenPGPTestCase;
use phpseclib4\Crypt\EC;

/**
 * Testcase class for X25519 and X448 keys whose public key ends with a
 * zero octet. phpseclib can return such a public key one octet short when
 * it derives it from the private key with OpenSSL.
 */
class MontgomeryPublicKeyLengthTest extends OpenPGPTestCase
{
    /**
     * Secret keys whose public key (little-endian) ends with 0x00.
     */
    private const KEYS = [
        "Curve448" => [
            "f8121a951da6912c75e8de71bcbbf72c4e49ccd86557aea2d3cf70796a782e284553503879ba095d44c63c134cd79f724201f628692bc68b",
            "a459fb2fb6c1e0d257f7ae55c2be9d3d08825e05bd0aec1c8d639b436180d4d5318490615f0515d8ab80498828eb2bd7b2f746a357aa7a00",
        ],
        "Curve25519" => [
            "5872e150391c355979067bca8457438a9cc53ae148b69e50b5da53cfb56d0e4e",
            "cd5b9fd3f0a560e6e34ca2278c4591c7adf3dae3c6b78be065289e69adc19a00",
        ],
    ];

    protected function setUp(): void
    {
        parent::setUp();
        if (!function_exists("openssl_pkey_get_private")) {
            $this->markTestSkipped("The openssl extension is not loaded.");
        }
    }

    protected function tearDown(): void
    {
        EC::forceEngine();
        parent::tearDown();
    }

    private static function material(string $name): MontgomerySecretKeyMaterial
    {
        [$secret, $public] = self::KEYS[$name];
        // The short public key comes from the OpenSSL engine of phpseclib,
        // which loads the private key here.
        EC::forceEngine("OpenSSL");
        $material = new MontgomerySecretKeyMaterial(
            EC::loadPrivateKeyFormat(
                "MontgomeryPrivate",
                hex2bin($secret),
            ),
            new MontgomeryPublicKeyMaterial(EC::loadPublicKeyFormat(
                "MontgomeryPublic",
                hex2bin($public),
            )),
        );
        EC::forceEngine();
        return $material;
    }

    public function testKeyIsValid()
    {
        foreach (array_keys(self::KEYS) as $name) {
            $this->assertTrue(self::material($name)->isValid(), $name);
        }
    }

    public function testEncodedPublicKeyHasFullLength()
    {
        foreach (self::KEYS as $name => [$secret, $public]) {
            EC::forceEngine("OpenSSL");
            $key = EC::loadPrivateKeyFormat("MontgomeryPrivate", hex2bin($secret));
            EC::forceEngine();
            $this->assertSame(
                bin2hex(hex2bin($public)),
                bin2hex(MontgomerySecretKeyMaterial::encodedPublicKey(
                    $key,
                    strlen(hex2bin($secret)),
                )),
                $name,
            );
        }
    }

    public function testSessionKeyRoundTrip()
    {
        $decrypt = new \ReflectionMethod(MontgomerySessionKeyCryptor::class, "decrypt");
        foreach (array_keys(self::KEYS) as $name) {
            $material = self::material($name);
            $sessionKey = random_bytes(32);
            $cryptor = MontgomerySessionKeyCryptor::encryptSessionKey(
                $sessionKey,
                $material->getPublicMaterial()->getECPublicKey(),
            );
            $this->assertSame(
                $sessionKey,
                $decrypt->invoke($cryptor, $material->getECPrivateKey()),
                $name,
            );
        }
    }

    public function testOtherKeysAreUnchanged()
    {
        foreach ([MontgomeryCurve::Curve25519, MontgomeryCurve::Curve448] as $curve) {
            for ($i = 0; $i < 5; $i++) {
                $material = MontgomerySecretKeyMaterial::generate($curve);
                $this->assertSame($curve->payloadSize(), strlen($material->getPublicMaterial()->toBytes()));
                $this->assertTrue($material->isValid());
            }
        }
    }
}
