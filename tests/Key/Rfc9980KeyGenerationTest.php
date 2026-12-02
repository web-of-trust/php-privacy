<?php declare(strict_types=1);

namespace OpenPGP\Tests\Key;

use OpenPGP\OpenPGP;
use OpenPGP\Common\Config;
use OpenPGP\Enum\{KeyAlgorithm, KeyType};
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for OpenPGP Rfc9980 key generation.
 */
class Rfc9980KeyGenerationTest extends OpenPGPTestCase
{
    public function testGenerateV6MlDsa65Ed25519KeyWithAeadProtect()
    {
        Config::presetRFC9580();
        Config::setAeadProtect(true);

        $name = $this->faker->unique()->name();
        $email = $this->faker->unique()->safeEmail();
        $comment = $this->faker->unique()->sentence(1);
        $passphrase = $this->faker->unique()->password();
        $userID = implode([$name, "($comment)", "<$email>"]);

        $privateKey = OpenPGP::generateKey(
            [$userID],
            $passphrase,
            KeyType::MlDsa65Ed25519
        );
        $this->assertSame(6, $privateKey->getVersion());
        $this->assertSame(
            KeyAlgorithm::MlDsa65Ed25519,
            $privateKey->getKeyAlgorithm()
        );
        $this->assertTrue($privateKey->verify());
        $this->assertTrue($privateKey->aeadProtected());

        $signature = $privateKey->getLatestDirectSignature();
        $this->assertSame(6, $signature->getVersion());

        $subkey = $privateKey->getSubKeys()[0];
        $this->assertTrue($subkey->verify());
        $this->assertSame(6, $subkey->getVersion());
        $this->assertSame(KeyAlgorithm::MlKem768X25519, $subkey->getKeyAlgorithm());

        $user = $privateKey->getPrimaryUser();
        $this->assertTrue($user->verify());
        $this->assertSame(6, $user->getLatestSelfCertification()->getVersion());
        $this->assertSame($userID, $user->getUserID());

        Config::setAeadProtect(false);
        Config::presetRFC4880();
    }

    public function testGenerateV6MlDsa87Ed448KeyWithAeadProtect()
    {
        Config::presetRFC9580();
        Config::setAeadProtect(true);

        $name = $this->faker->unique()->name();
        $email = $this->faker->unique()->safeEmail();
        $comment = $this->faker->unique()->sentence(1);
        $passphrase = $this->faker->unique()->password();
        $userID = implode([$name, "($comment)", "<$email>"]);

        $privateKey = OpenPGP::generateKey(
            [$userID],
            $passphrase,
            KeyType::MlDsa87Ed448
        );
        $this->assertSame(6, $privateKey->getVersion());
        $this->assertSame(
            KeyAlgorithm::MlDsa87Ed448,
            $privateKey->getKeyAlgorithm()
        );
        $this->assertTrue($privateKey->verify());
        $this->assertTrue($privateKey->aeadProtected());

        $signature = $privateKey->getLatestDirectSignature();
        $this->assertSame(6, $signature->getVersion());

        $subkey = $privateKey->getSubKeys()[0];
        $this->assertTrue($subkey->verify());
        $this->assertSame(6, $subkey->getVersion());
        $this->assertSame(KeyAlgorithm::MlKem1024X448, $subkey->getKeyAlgorithm());

        $user = $privateKey->getPrimaryUser();
        $this->assertTrue($user->verify());
        $this->assertSame(6, $user->getLatestSelfCertification()->getVersion());
        $this->assertSame($userID, $user->getUserID());

        Config::setAeadProtect(false);
        Config::presetRFC4880();
    }

    public function testGenerateV6SlhDsaShake128sKeyWithAeadProtect()
    {
        Config::presetRFC9580();
        Config::setAeadProtect(true);

        $name = $this->faker->unique()->name();
        $email = $this->faker->unique()->safeEmail();
        $comment = $this->faker->unique()->sentence(1);
        $passphrase = $this->faker->unique()->password();
        $userID = implode([$name, "($comment)", "<$email>"]);

        $privateKey = OpenPGP::generateKey(
            [$userID],
            $passphrase,
            KeyType::SlhDsaShake128s
        );
        $this->assertSame(6, $privateKey->getVersion());
        $this->assertSame(
            KeyAlgorithm::SlhDsaShake128s,
            $privateKey->getKeyAlgorithm()
        );
        $this->assertTrue($privateKey->verify());
        $this->assertTrue($privateKey->aeadProtected());

        $signature = $privateKey->getLatestDirectSignature();
        $this->assertSame(6, $signature->getVersion());

        $subkey = $privateKey->getSubKeys()[0];
        $this->assertTrue($subkey->verify());
        $this->assertSame(6, $subkey->getVersion());
        $this->assertSame(KeyAlgorithm::MlKem768X25519, $subkey->getKeyAlgorithm());

        $user = $privateKey->getPrimaryUser();
        $this->assertTrue($user->verify());
        $this->assertSame(6, $user->getLatestSelfCertification()->getVersion());
        $this->assertSame($userID, $user->getUserID());

        Config::setAeadProtect(false);
        Config::presetRFC4880();
    }

    public function testGenerateV6SlhDsaShake128fKeyWithAeadProtect()
    {
        Config::presetRFC9580();
        Config::setAeadProtect(true);

        $name = $this->faker->unique()->name();
        $email = $this->faker->unique()->safeEmail();
        $comment = $this->faker->unique()->sentence(1);
        $passphrase = $this->faker->unique()->password();
        $userID = implode([$name, "($comment)", "<$email>"]);

        $privateKey = OpenPGP::generateKey(
            [$userID],
            $passphrase,
            KeyType::SlhDsaShake128f
        );
        $this->assertSame(6, $privateKey->getVersion());
        $this->assertSame(
            KeyAlgorithm::SlhDsaShake128f,
            $privateKey->getKeyAlgorithm()
        );
        $this->assertTrue($privateKey->verify());
        $this->assertTrue($privateKey->aeadProtected());

        $signature = $privateKey->getLatestDirectSignature();
        $this->assertSame(6, $signature->getVersion());

        $subkey = $privateKey->getSubKeys()[0];
        $this->assertTrue($subkey->verify());
        $this->assertSame(6, $subkey->getVersion());
        $this->assertSame(KeyAlgorithm::MlKem768X25519, $subkey->getKeyAlgorithm());

        $user = $privateKey->getPrimaryUser();
        $this->assertTrue($user->verify());
        $this->assertSame(6, $user->getLatestSelfCertification()->getVersion());
        $this->assertSame($userID, $user->getUserID());

        Config::setAeadProtect(false);
        Config::presetRFC4880();
    }

    public function testGenerateV6SlhDsaShake256sKeyWithAeadProtect()
    {
        Config::presetRFC9580();
        Config::setAeadProtect(true);

        $name = $this->faker->unique()->name();
        $email = $this->faker->unique()->safeEmail();
        $comment = $this->faker->unique()->sentence(1);
        $passphrase = $this->faker->unique()->password();
        $userID = implode([$name, "($comment)", "<$email>"]);

        $privateKey = OpenPGP::generateKey(
            [$userID],
            $passphrase,
            KeyType::SlhDsaShake256s
        );
        $this->assertSame(6, $privateKey->getVersion());
        $this->assertSame(
            KeyAlgorithm::SlhDsaShake256s,
            $privateKey->getKeyAlgorithm()
        );
        $this->assertTrue($privateKey->verify());
        $this->assertTrue($privateKey->aeadProtected());

        $signature = $privateKey->getLatestDirectSignature();
        $this->assertSame(6, $signature->getVersion());

        $subkey = $privateKey->getSubKeys()[0];
        $this->assertTrue($subkey->verify());
        $this->assertSame(6, $subkey->getVersion());
        $this->assertSame(KeyAlgorithm::MlKem1024X448, $subkey->getKeyAlgorithm());

        $user = $privateKey->getPrimaryUser();
        $this->assertTrue($user->verify());
        $this->assertSame(6, $user->getLatestSelfCertification()->getVersion());
        $this->assertSame($userID, $user->getUserID());

        Config::setAeadProtect(false);
        Config::presetRFC4880();
    }
}
