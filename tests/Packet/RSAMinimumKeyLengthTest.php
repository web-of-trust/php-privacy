<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Common\Helper;
use OpenPGP\Enum\{HashAlgorithm, KeyAlgorithm, KeyVersion, RSAKeySize};
use OpenPGP\Packet\{PublicKey, SecretKey};
use OpenPGP\Packet\Key\{
    RSAPublicKeyMaterial,
    RSASecretKeyMaterial,
    RSASessionKeyCryptor,
};
use OpenPGP\Tests\OpenPGPTestCase;
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\RSA\Formats\Keys\PKCS8;

/**
 * Testcase class for the minimum RSA key length (RFC 9580, section 12.4):
 * no encrypting, signing, or verifying with keys shorter than 2048 bits.
 */
class RSAMinimumKeyLengthTest extends OpenPGPTestCase
{
    private static function material(int $bits): RSASecretKeyMaterial
    {
        $params = PKCS8::load(RSA::createKey($bits)->toString("PKCS8"));
        $primeP = $params["primes"][1];
        $primeQ = $params["primes"][2];
        return new RSASecretKeyMaterial(
            $params["privateExponent"],
            $primeP,
            $primeQ,
            $primeP->modInverse($primeQ),
            new RSAPublicKeyMaterial(
                $params["modulus"],
                $params["publicExponent"],
            ),
        );
    }

    /**
     * A PKCS#1 v1.5 signature made without php-privacy, written as an MPI.
     */
    private static function foreignSignature(
        RSASecretKeyMaterial $material,
        string $message,
    ): string {
        $signature = $material->getAsymmetricKey()
            ->withHash("sha256")
            ->withPadding(RSA::SIGNATURE_PKCS1)
            ->sign($message);
        $value = Helper::bin2BigInt($signature);
        return implode([pack("n", $value->getLength()), $value->toBytes()]);
    }

    public function testShortKeyDoesNotVerify()
    {
        $material = self::material(1024);
        $public = $material->getPublicMaterial();
        $this->assertSame(1024, $public->getKeyLength());
        $this->assertFalse($public->verify(
            HashAlgorithm::Sha256,
            "message",
            self::foreignSignature($material, "message"),
        ));
    }

    public function testShortKeyDoesNotSign()
    {
        $this->expectException(\RuntimeException::class);
        self::material(1024)->sign(HashAlgorithm::Sha256, "message");
    }

    public function testShortKeyDoesNotEncrypt()
    {
        $this->expectException(\RuntimeException::class);
        RSASessionKeyCryptor::encryptSessionKey(
            random_bytes(16),
            self::material(1024)->getPublicMaterial()->getPublicKey(),
        );
    }

    public function testShortKeyStillDecrypts()
    {
        // Section 12.4 asks only for a warning when decrypting with a short
        // key, so a message to such a key can still be read.
        $material = self::material(1024);
        $sessionKey = random_bytes(16);
        $encrypted = $material->getPublicMaterial()->getPublicKey()
            ->withPadding(RSA::ENCRYPTION_PKCS1)
            ->encrypt($sessionKey);
        $value = Helper::bin2BigInt($encrypted);
        $cryptor = RSASessionKeyCryptor::fromBytes(
            implode([pack("n", $value->getLength()), $value->toBytes()])
        );
        $secretKey = new SecretKey(
            new PublicKey(
                KeyVersion::V4->value,
                new \DateTime(),
                KeyAlgorithm::RsaEncryptSign,
                $material->getPublicMaterial(),
            ),
            "",
            $material,
        );
        $this->assertSame($sessionKey, $cryptor->decryptSessionKey($secretKey));
    }

    public function testKeyOf2048BitsSignsVerifiesAndEncrypts()
    {
        $material = RSASecretKeyMaterial::generate(RSAKeySize::Normal);
        $public = $material->getPublicMaterial();
        $this->assertSame(2048, $public->getKeyLength());
        $signature = $material->sign(HashAlgorithm::Sha256, "message");
        $this->assertTrue(
            $public->verify(HashAlgorithm::Sha256, "message", $signature)
        );
        $this->assertTrue($public->verify(
            HashAlgorithm::Sha256,
            "message",
            self::foreignSignature($material, "message"),
        ));
        $this->assertInstanceOf(
            RSASessionKeyCryptor::class,
            RSASessionKeyCryptor::encryptSessionKey(
                random_bytes(16),
                $public->getPublicKey(),
            ),
        );
    }
}
