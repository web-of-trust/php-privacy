<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Common\Config;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Packet\SecretKey;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for rfc9980 key package generation.
 */
class Rfc9980KeyPackageGenerationTest extends OpenPGPTestCase
{
    const PASSPHRASE = "password";

    public function testGenerateMlDsa65Ed25519Key()
    {
        $secretKey = SecretKey::generate(KeyAlgorithm::MlDsa65Ed25519);
        $this->assertFalse($secretKey->isEncrypted());
        $this->assertTrue($secretKey->getKeyMaterial()->isValid());
        $this->assertSame(6, $secretKey->getVersion());

        $encryptedSecretKey = $secretKey->encrypt(
            self::PASSPHRASE,
            Config::getPreferredSymmetric(),
            Config::getPreferredAead()
        );
        $this->assertTrue($encryptedSecretKey->isEncrypted());

        $decryptedSecretKey = SecretKey::fromBytes(
            $encryptedSecretKey->toBytes()
        )->decrypt(self::PASSPHRASE);
        $this->assertSame(
            $encryptedSecretKey->getFingerprint(),
            $decryptedSecretKey->getFingerprint()
        );
    }

    public function testGenerateMlDsa87Ed448Key()
    {
        $secretKey = SecretKey::generate(KeyAlgorithm::MlDsa87Ed448);
        $this->assertFalse($secretKey->isEncrypted());
        $this->assertTrue($secretKey->getKeyMaterial()->isValid());
        $this->assertSame(6, $secretKey->getVersion());

        $encryptedSecretKey = $secretKey->encrypt(
            self::PASSPHRASE,
            Config::getPreferredSymmetric(),
            Config::getPreferredAead()
        );
        $this->assertTrue($encryptedSecretKey->isEncrypted());

        $decryptedSecretKey = SecretKey::fromBytes(
            $encryptedSecretKey->toBytes()
        )->decrypt(self::PASSPHRASE);
        $this->assertSame(
            $encryptedSecretKey->getFingerprint(),
            $decryptedSecretKey->getFingerprint()
        );
    }

    public function testGenerateMlKem768X25519Key()
    {
        $secretKey = SecretKey::generate(KeyAlgorithm::MlKem768X25519);
        $this->assertFalse($secretKey->isEncrypted());
        $this->assertTrue($secretKey->getKeyMaterial()->isValid());
        $this->assertSame(6, $secretKey->getVersion());

        $encryptedSecretKey = $secretKey->encrypt(
            self::PASSPHRASE,
            Config::getPreferredSymmetric(),
            Config::getPreferredAead()
        );
        $this->assertTrue($encryptedSecretKey->isEncrypted());

        $decryptedSecretKey = SecretKey::fromBytes(
            $encryptedSecretKey->toBytes()
        )->decrypt(self::PASSPHRASE);
        $this->assertSame(
            $encryptedSecretKey->getFingerprint(),
            $decryptedSecretKey->getFingerprint()
        );
    }

    public function testGenerateMlKem1024X448Key()
    {
        $secretKey = SecretKey::generate(KeyAlgorithm::MlKem1024X448);
        $this->assertFalse($secretKey->isEncrypted());
        $this->assertTrue($secretKey->getKeyMaterial()->isValid());
        $this->assertSame(6, $secretKey->getVersion());

        $encryptedSecretKey = $secretKey->encrypt(
            self::PASSPHRASE,
            Config::getPreferredSymmetric(),
            Config::getPreferredAead()
        );
        $this->assertTrue($encryptedSecretKey->isEncrypted());

        $decryptedSecretKey = SecretKey::fromBytes(
            $encryptedSecretKey->toBytes()
        )->decrypt(self::PASSPHRASE);
        $this->assertSame(
            $encryptedSecretKey->getFingerprint(),
            $decryptedSecretKey->getFingerprint()
        );
    }
}

if (extension_loaded('pqcrypto')) {
    /**
     * Testcase class for rfc9980 SLH-DSA key package generation.
     */
    class Rfc9980SlhDsaKeyPackageGenerationTest extends OpenPGPTestCase
    {
        public function testGenerateSlhDsaShake128sKey()
        {
            $secretKey = SecretKey::generate(KeyAlgorithm::SlhDsaShake128s);
            $this->assertFalse($secretKey->isEncrypted());
            $this->assertTrue($secretKey->getKeyMaterial()->isValid());
            $this->assertSame(6, $secretKey->getVersion());

            $encryptedSecretKey = $secretKey->encrypt(
                self::PASSPHRASE,
                Config::getPreferredSymmetric(),
                Config::getPreferredAead()
            );
            $this->assertTrue($encryptedSecretKey->isEncrypted());

            $decryptedSecretKey = SecretKey::fromBytes(
                $encryptedSecretKey->toBytes()
            )->decrypt(self::PASSPHRASE);
            $this->assertSame(
                $encryptedSecretKey->getFingerprint(),
                $decryptedSecretKey->getFingerprint()
            );
        }

        public function testGenerateSlhDsaShake128fKey()
        {
            $secretKey = SecretKey::generate(KeyAlgorithm::SlhDsaShake128f);
            $this->assertFalse($secretKey->isEncrypted());
            $this->assertTrue($secretKey->getKeyMaterial()->isValid());
            $this->assertSame(6, $secretKey->getVersion());

            $encryptedSecretKey = $secretKey->encrypt(
                self::PASSPHRASE,
                Config::getPreferredSymmetric(),
                Config::getPreferredAead()
            );
            $this->assertTrue($encryptedSecretKey->isEncrypted());

            $decryptedSecretKey = SecretKey::fromBytes(
                $encryptedSecretKey->toBytes()
            )->decrypt(self::PASSPHRASE);
            $this->assertSame(
                $encryptedSecretKey->getFingerprint(),
                $decryptedSecretKey->getFingerprint()
            );
        }

        public function testGenerateSlhDsaShake256sKey()
        {
            $secretKey = SecretKey::generate(KeyAlgorithm::SlhDsaShake256s);
            $this->assertFalse($secretKey->isEncrypted());
            $this->assertTrue($secretKey->getKeyMaterial()->isValid());
            $this->assertSame(6, $secretKey->getVersion());

            $encryptedSecretKey = $secretKey->encrypt(
                self::PASSPHRASE,
                Config::getPreferredSymmetric(),
                Config::getPreferredAead()
            );
            $this->assertTrue($encryptedSecretKey->isEncrypted());

            $decryptedSecretKey = SecretKey::fromBytes(
                $encryptedSecretKey->toBytes()
            )->decrypt(self::PASSPHRASE);
            $this->assertSame(
                $encryptedSecretKey->getFingerprint(),
                $decryptedSecretKey->getFingerprint()
            );
        }
    }
}
