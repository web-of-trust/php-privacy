<?php declare(strict_types=1);

namespace OpenPGP\Tests\Key;

use OpenPGP\Common\Config;
use OpenPGP\Enum\{Ecc, KeyType};
use OpenPGP\OpenPGP;
use OpenPGP\Packet\UserID;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for generating a version 6 key without User ID.
 * RFC 9580, section 10.1.1: in a version 6 certificate the User ID is
 * optional; the Direct Key signature carries what a version 4 key keeps in
 * the User ID self-signature. A version 4 key still needs a User ID.
 */
class KeyWithoutUserIdTest extends OpenPGPTestCase
{
    private const PASSPHRASE = "password";

    protected function tearDown(): void
    {
        Config::presetRFC4880();
        parent::tearDown();
    }

    public static function v6Types(): array
    {
        return [
            "Curve25519" => [KeyType::Curve25519],
            "Curve448" => [KeyType::Curve448],
        ];
    }

    /**
     * @dataProvider v6Types
     */
    public function testGenerateV6KeyWithoutUserId(KeyType $type): void
    {
        $privateKey = OpenPGP::generateKey([], self::PASSPHRASE, $type);
        $this->assertSame(6, $privateKey->getVersion());
        $this->assertSame([], $privateKey->getUsers());
        $this->assertNull($privateKey->getPrimaryUser());
        $this->assertCount(1, $privateKey->getDirectSignatures());
        foreach ($privateKey->getPacketList() as $packet) {
            $this->assertNotInstanceOf(UserID::class, $packet);
        }
        $this->assertTrue($privateKey->verify());

        // The certificate reads back and verifies without a User ID.
        $publicKey = OpenPGP::readPublicKey($privateKey->toPublic()->armor());
        $this->assertSame([], $publicKey->getUsers());
        $this->assertTrue($publicKey->verify());
    }

    /**
     * @dataProvider v6Types
     */
    public function testEncryptDecryptAndSignVerify(KeyType $type): void
    {
        $privateKey = OpenPGP::generateKey([], self::PASSPHRASE, $type)
            ->decrypt(self::PASSPHRASE);
        $publicKey = OpenPGP::readPublicKey($privateKey->toPublic()->armor());
        $text = "Hello World :)";

        $encrypted = OpenPGP::encrypt(
            OpenPGP::createLiteralMessage($text),
            [$publicKey],
        );
        $decrypted = OpenPGP::decrypt(
            OpenPGP::readEncryptedMessage($encrypted->armor()),
            [$privateKey],
        );
        $this->assertSame($text, $decrypted->getLiteralData()->getData());

        $signature = OpenPGP::signDetached(
            OpenPGP::createLiteralMessage($text),
            [$privateKey],
        );
        $verifications = OpenPGP::verifyDetached(
            $text,
            $signature->armor(),
            [$publicKey],
        );
        $this->assertCount(1, $verifications);
        $this->assertTrue($verifications[0]->isVerified());
    }

    public function testRsaKeyWithRfc9580PresetIsV6(): void
    {
        Config::presetRFC9580();
        $privateKey = OpenPGP::generateKey([], self::PASSPHRASE, KeyType::Rsa);
        $this->assertSame(6, $privateKey->getVersion());
        $this->assertSame([], $privateKey->getUsers());
        $this->assertTrue($privateKey->verify());
    }

    public function testV4KeyStillRequiresUserId(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        OpenPGP::generateKey([], self::PASSPHRASE, KeyType::Ecc, curve: Ecc::Ed25519);
    }

    public function testPassphraseStillRequired(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        OpenPGP::generateKey([], "", KeyType::Curve25519);
    }

    public function testV6KeyWithUserIdIsUnchanged(): void
    {
        $privateKey = OpenPGP::generateKey(
            ["Alice <alice@example.com>"],
            self::PASSPHRASE,
            KeyType::Curve25519,
        );
        $this->assertCount(1, $privateKey->getUsers());
        $this->assertCount(1, $privateKey->getDirectSignatures());
        $this->assertTrue($privateKey->verify());
    }
}
