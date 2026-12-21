<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Common\Helper;
use OpenPGP\Enum\EcAlgorithm;
use OpenPGP\Packet\Key\{
    ECDHPublicKeyMaterial,
    ECDHSecretKeyMaterial,
};
use OpenPGP\Tests\OpenPGPTestCase;
use phpseclib4\Crypt\EC;

/**
 * Testcase class for v4 ECDH Curve25519 keys whose public key ends with a
 * zero octet. phpseclib can return such a public key one octet short when
 * it derives it from the private key with OpenSSL.
 */
class ECDHPublicKeyLengthTest extends OpenPGPTestCase
{
    /**
     * A Curve25519 secret key (as stored in an X25519 key, little-endian)
     * whose public key (little-endian) ends with 0x00.
     */
    private const SECRET = "5872e150391c355979067bca8457438a9cc53ae148b69e50b5da53cfb56d0e4e";
    private const PUBLIC = "cd5b9fd3f0a560e6e34ca2278c4591c7adf3dae3c6b78be065289e69adc19a00";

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

    private static function material(): ECDHSecretKeyMaterial
    {
        $curve = EcAlgorithm::Curve25519;
        // The short public key comes from the OpenSSL engine of phpseclib,
        // which loads the private key here.
        EC::forceEngine("OpenSSL");
        $material = new ECDHSecretKeyMaterial(
            Helper::bin2BigInt(strrev(hex2bin(self::SECRET))),
            new ECDHPublicKeyMaterial(
                $curve->value,
                Helper::bin2BigInt("\x40" . hex2bin(self::PUBLIC)),
                $curve->hashAlgorithm(),
                $curve->symmetricAlgorithm(),
                ECDHPublicKeyMaterial::DEFAULT_RESERVED,
            ),
        );
        EC::forceEngine();
        return $material;
    }

    public function testKeyIsValid()
    {
        $this->assertTrue(self::material()->isValid());
    }

    public function testEncodedPublicKeyHasFullLength()
    {
        EC::forceEngine("OpenSSL");
        $key = EC::loadPrivateKeyFormat("MontgomeryPrivate", hex2bin(self::SECRET));
        EC::forceEngine();
        $this->assertSame(
            self::PUBLIC,
            bin2hex(ECDHSecretKeyMaterial::encodedPublicKey($key, 32)),
        );
    }

    public function testOtherKeysAreUnchanged()
    {
        for ($i = 0; $i < 5; $i++) {
            $material = ECDHSecretKeyMaterial::generate(EcAlgorithm::Curve25519);
            $q = $material->getPublicMaterial()->getQ()->toBytes();
            $this->assertSame(33, strlen($q));
            $this->assertSame("\x40", $q[0]);
            $this->assertTrue($material->isValid());
        }
    }
}
